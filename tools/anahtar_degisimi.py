"""Sunucunun TLS 1.3'te hibrit post-kuantum anahtar değişimi yapıp yapmadığını ölçer.

Bu betik bağlantının gizlilik tarafına bakar. Güncel Chrome'unkine benzer bir
ClientHello gönderir (X25519MLKEM768 ve X25519 anahtar payları, TLS 1.3 ve 1.2)
ve sunucunun seçtiği grubu ServerHello'dan okur. Hibrit grup seçildiyse bugün
kaydedilen trafik, ileride kuantum bilgisayarla çözülmeye karşı korunur
("şimdi kaydet, sonra çöz"). Kimlik doğrulama tarafı, yani sertifika zinciri,
için zincir_kontrol.py'ye bakın.

El sıkışması ServerHello'dan sonra kesilir: şifreli kısma geçilmez, sertifika
doğrulanmaz, uygulama verisi gönderilmez. Yalnızca standart kütüphane kullanılır.

Kullanım:
    python3 anahtar_degisimi.py host[:port]
    python3 anahtar_degisimi.py https://host/yol

Sınırlar:
  * Sonuç tek bir teklifin karşılığıdır. Başka gruplar teklif eden bir istemci
    sunucudan farklı yanıt alabilir.
  * Yalnızca anahtar değişimi ölçülür. Sertifika imzaları bugün hâlâ klasik
    (RSA/ECDSA); hibrit grup kimlik doğrulamayı post-kuantum yapmaz.
  * TLS'i bir CDN ya da yük dengeleyici sonlandırıyorsa onun ayarı ölçülür,
    arkadaki sunucunun değil.

Çıkış kodları: 0 hibrit grup seçildi · 1 klasik grup seçildi ya da TLS 1.3 yok
· 2 girdi, bağlantı ya da protokol hatası · 3 belirlenemedi (sunucu teklifi
reddetti ya da yanıt vermedi)
"""
import argparse
import ipaddress
import re
import secrets
import socket
import struct
import sys
from urllib.parse import urlsplit

TLS_SURUMLERI = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
TLS12, TLS13 = 0x0303, 0x0304
# RFC 8446 §4.1.3: HelloRetryRequest, "random" alanı bu sabit olan bir ServerHello'dur.
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

X25519MLKEM768, X25519, SECP256R1, SECP384R1 = 0x11EC, 0x001D, 0x0017, 0x0018
GRUP_ADLARI = {X25519MLKEM768: "X25519MLKEM768", X25519: "x25519",
               SECP256R1: "secp256r1", SECP384R1: "secp384r1"}
HIBRIT = {X25519MLKEM768}
# Chrome benzeri teklif: gruplar tercih sırasıyla; ilk ikisi için anahtar payı gönderilir.
TEKLIF = (X25519MLKEM768, X25519, SECP256R1, SECP384R1)
# Sunucu payının uzunluğu: ML-KEM-768 şifreli metni (1088) + X25519 (32); yalnız X25519 için 32.
SUNUCU_PAYI = {X25519MLKEM768: 1120, X25519: 32}

# El sıkışması ServerHello'da kesildiği için eski takımları teklif etmek risk taşımaz; böylece
# TLS 1.0-1.2'ye kadar inen sunucular da reddetmek yerine sürümlerini söyler.
SIFRE_TAKIMLARI = (
    0x1301, 0x1302, 0x1303,                          # TLS 1.3
    0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,  # TLS 1.2 ECDHE-AEAD
    0x009C, 0x009D,                                  # TLS 1.2 RSA-AEAD
    0xC009, 0xC013, 0xC00A, 0xC014, 0x002F, 0x0035,  # TLS 1.0-1.2 CBC
)
IMZA_ALGORITMALARI = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807)
UYARILAR = {0: "close_notify", 10: "unexpected_message", 40: "handshake_failure",
            47: "illegal_parameter", 50: "decode_error", 70: "protocol_version",
            71: "insufficient_security", 80: "internal_error", 109: "missing_extension",
            112: "unrecognized_name"}
EN_UZUN_KAYIT = 2**14 + 256  # RFC 8446 §5.1-5.2
EN_UZUN_MESAJ = 2**16
_AD_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
                    r"(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$")


class TLSHatasi(ValueError):
    """Yanıt TLS değil ya da protokole aykırı."""


class YanitYok(Exception):
    """ClientHello gönderildi ama sunucu hiç yanıt vermeden kapattı ya da sustu."""


def hedef_coz(metin):
    """'host', 'host:port', '[v6]:port' ya da URL'den (ana makine, port) çıkarır."""
    metin = metin.strip()
    if not metin:
        raise ValueError("hedef boş")
    p = urlsplit(metin if "://" in metin else "//" + metin)
    try:
        port = p.port
    except ValueError:
        raise ValueError("geçersiz port") from None
    if port == 0:
        raise ValueError("geçersiz port")
    port = 443 if port is None else port
    host = (p.hostname or "").rstrip(".")
    if not host:
        raise ValueError("ana makine adı yok")
    try:
        return str(ipaddress.ip_address(host)), port
    except ValueError:
        pass
    try:
        ad = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError(f"geçersiz ana makine adı: {host!r}") from None
    if not _AD_RE.match(ad):
        raise ValueError(f"geçersiz ana makine adı: {host!r}")
    return ad, port


def _ip_mi(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _u8(veri):
    return bytes([len(veri)]) + veri


def _u16(veri):
    return struct.pack("!H", len(veri)) + veri


def _uzanti(tip, veri):
    return struct.pack("!H", tip) + _u16(veri)


def _liste16(degerler):
    return b"".join(struct.pack("!H", d) for d in degerler)


def mlkem768_acilim_anahtari():
    """Biçimce geçerli bir ML-KEM-768 açılım (encapsulation) anahtarı üretir.

    El sıkışması ServerHello'da kesildiği için kapsül hiç açılmaz, gizli anahtar
    da gerekmez. Sunucunun FIPS 203 §7.2 girdi denetimini (her katsayı < q)
    geçmesi için 768 katsayı [0, 3329) aralığından seçilip 12'şer bitle
    paketlenir (ByteEncode12), sonuna 32 baytlık rho eklenir: toplam 1184 bayt.
    """
    q = 3329
    k = [secrets.randbelow(q) for _ in range(768)]
    paket = bytearray()
    for a, b in zip(k[0::2], k[1::2]):
        paket += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(paket) + secrets.token_bytes(32)


def client_hello(sunucu_adi=None):
    """Tek bir TLS kaydı içinde ClientHello döndürür."""
    # X25519MLKEM768 payında ML-KEM önce gelir (draft-ietf-tls-ecdhe-mlkem). X25519 payı
    # rastgele 32 bayttır: sunucu bu grubu seçse bile el sıkışması tamamlanmaz.
    paylar = (struct.pack("!H", X25519MLKEM768) + _u16(mlkem768_acilim_anahtari() + secrets.token_bytes(32))
              + struct.pack("!H", X25519) + _u16(secrets.token_bytes(32)))
    uzantilar = b""
    if sunucu_adi:
        uzantilar += _uzanti(0x0000, _u16(b"\x00" + _u16(sunucu_adi.encode("ascii"))))
    uzantilar += (
        _uzanti(0x000B, _u8(b"\x00"))                    # ec_point_formats (TLS 1.2)
        + _uzanti(0x000A, _u16(_liste16(TEKLIF)))         # supported_groups
        + _uzanti(0x000D, _u16(_liste16(IMZA_ALGORITMALARI)))
        + _uzanti(0x0017, b"")                           # extended_master_secret (TLS 1.2)
        + _uzanti(0xFF01, b"\x00")                       # renegotiation_info (TLS 1.2)
        + _uzanti(0x002B, _u8(_liste16((TLS13, TLS12))))  # supported_versions
        + _uzanti(0x002D, _u8(b"\x01"))                  # psk_key_exchange_modes: psk_dhe_ke
        + _uzanti(0x0033, _u16(paylar))                  # key_share
    )
    govde = (struct.pack("!H", TLS12) + secrets.token_bytes(32) + _u8(secrets.token_bytes(32))
             + _u16(_liste16(SIFRE_TAKIMLARI)) + b"\x01\x00" + _u16(uzantilar))
    mesaj = b"\x01" + len(govde).to_bytes(3, "big") + govde
    return b"\x16\x03\x01" + _u16(mesaj)


def ilk_yanit(oku):
    """Sunucunun ilk el sıkışma mesajını ya da uyarısını okur.

    `oku(n)` tam n bayt döndürmelidir. Döner: ("uyari", kod) ya da
    ("el_sikisma", tip, govde). Birden çok kayda bölünmüş mesajları birleştirir.
    """
    tampon = b""
    for _ in range(8):
        baslik = oku(5)
        tur, ana_surum = baslik[0], baslik[1]
        uzunluk = struct.unpack("!H", baslik[3:5])[0]
        if tur not in (21, 22) or ana_surum != 3:
            raise TLSHatasi("yanıt TLS değil")
        if not 0 < uzunluk <= EN_UZUN_KAYIT:
            raise TLSHatasi(f"geçersiz TLS kaydı uzunluğu: {uzunluk}")
        icerik = oku(uzunluk)
        if tur == 21:
            if tampon or len(icerik) != 2:
                raise TLSHatasi("bozuk TLS uyarı kaydı")
            return ("uyari", icerik[1])
        tampon += icerik
        if len(tampon) >= 4:
            mesaj_uzunlugu = int.from_bytes(tampon[1:4], "big")
            if mesaj_uzunlugu > EN_UZUN_MESAJ:
                raise TLSHatasi(f"el sıkışma mesajı çok uzun: {mesaj_uzunlugu}")
            if len(tampon) >= 4 + mesaj_uzunlugu:
                return ("el_sikisma", tampon[0], tampon[4:4 + mesaj_uzunlugu])
    raise TLSHatasi("el sıkışma mesajı çok fazla kayda bölünmüş")


class _Imlec:
    def __init__(self, veri, ne):
        self.veri, self.o, self.ne = veri, 0, ne

    def al(self, n):
        if self.o + n > len(self.veri):
            raise TLSHatasi(f"{self.ne} kısa ya da bozuk")
        parca = self.veri[self.o:self.o + n]
        self.o += n
        return parca

    def u8(self):
        return self.al(1)[0]

    def u16(self):
        return struct.unpack("!H", self.al(2))[0]

    def bitti(self):
        return self.o == len(self.veri)


def server_hello_coz(govde):
    """ServerHello gövdesinden sürümü, HelloRetryRequest olup olmadığını ve seçilen grubu çıkarır."""
    i = _Imlec(govde, "ServerHello")
    eski_surum = i.u16()
    hrr = i.al(32) == HRR_RANDOM
    i.al(i.u8())          # legacy_session_id_echo
    i.al(3)               # cipher_suite, legacy_compression_method
    uzantilar = {}
    if not i.bitti():
        u = _Imlec(i.al(i.u16()), "ServerHello uzantıları")
        while not u.bitti():
            tip = u.u16()
            if tip in uzantilar:
                raise TLSHatasi(f"ServerHello'da yinelenen uzantı: 0x{tip:04x}")
            uzantilar[tip] = u.al(u.u16())
    if not i.bitti():
        raise TLSHatasi("ServerHello sonunda fazladan bayt")
    sv = uzantilar.get(0x002B)
    if sv is not None and len(sv) != 2:
        raise TLSHatasi("supported_versions uzantısı bozuk")
    surum = struct.unpack("!H", sv)[0] if sv is not None else eski_surum
    grup = pay = None
    ks = uzantilar.get(0x0033)
    if ks is not None:
        k = _Imlec(ks, "key_share uzantısı")
        grup = k.u16()
        if not hrr:
            pay = k.al(k.u16())
        if not k.bitti():
            raise TLSHatasi("key_share uzantısı bozuk")
    return {"surum": surum, "hrr": hrr, "grup": grup, "pay": pay}


def degerlendir(yanit):
    """İlk yanıttan (çıkış kodu, açıklama) üretir; protokol ihlalinde TLSHatasi verir."""
    if yanit[0] == "uyari":
        kod = yanit[1]
        ad = f"{UYARILAR.get(kod, 'bilinmeyen')} ({kod})"
        if kod == 70:
            return 1, f"TLS 1.3 yok: sunucu teklif edilen sürümleri reddetti (uyarı {ad})"
        return 3, f"sunucu teklifi reddetti (TLS uyarısı {ad})"
    _, tip, govde = yanit
    if tip != 2:
        raise TLSHatasi(f"ServerHello beklenirken {tip} tipli el sıkışma mesajı geldi")
    sh = server_hello_coz(govde)
    if sh["surum"] != TLS13:
        if sh["hrr"] or sh["surum"] not in TLS_SURUMLERI:
            raise TLSHatasi(f"geçersiz sürüm: 0x{sh['surum']:04x}")
        return 1, f"TLS 1.3 yok: sunucu {TLS_SURUMLERI[sh['surum']]} seçti; hibrit gruplar TLS 1.3 gerektirir"
    grup = sh["grup"]
    if grup is None:
        if sh["hrr"]:
            return 3, "sunucu HelloRetryRequest gönderdi ama grup belirtmedi"
        raise TLSHatasi("TLS 1.3 ServerHello'da key_share yok")
    if grup not in TEKLIF:
        raise TLSHatasi(f"sunucu teklif edilmeyen grubu seçti: 0x{grup:04x}")
    ad = GRUP_ADLARI[grup]
    if sh["hrr"]:
        if grup in SUNUCU_PAYI:
            raise TLSHatasi(f"HelloRetryRequest payı zaten gönderilmiş grubu istedi: {ad}")
        return 1, f"{ad} (klasik; sunucu bu grubu HelloRetryRequest ile istedi)"
    if grup not in SUNUCU_PAYI:
        raise TLSHatasi(f"sunucu payı gönderilmemiş grubu seçti: {ad}")
    if len(sh["pay"]) != SUNUCU_PAYI[grup]:
        raise TLSHatasi(f"{ad} payı {len(sh['pay'])} bayt, beklenen {SUNUCU_PAYI[grup]}")
    if grup in HIBRIT:
        return 0, f"{ad} (hibrit post-kuantum)"
    return 1, f"{ad} (klasik)"


def _baglan(host, port, zaman_asimi):
    try:
        return socket.create_connection((host, port), timeout=zaman_asimi)
    except socket.gaierror:
        raise OSError("ad çözülemedi") from None
    except socket.timeout:
        raise OSError(f"{zaman_asimi:g} saniyede bağlanılamadı") from None
    except ConnectionRefusedError:
        raise OSError("bağlantı reddedildi") from None


def yokla(host, port, zaman_asimi=10.0):
    """Sunucuya ClientHello gönderip ilk yanıtını döndürür."""
    with _baglan(host, port, zaman_asimi) as sok:
        sok.sendall(client_hello(None if _ip_mi(host) else host))
        alinan = 0

        def oku(n):
            nonlocal alinan
            veri = bytearray()
            while len(veri) < n:
                try:
                    parca = sok.recv(n - len(veri))
                except socket.timeout:
                    if not alinan:
                        raise YanitYok(f"sunucu {zaman_asimi:g} saniye içinde yanıt vermedi") from None
                    raise TLSHatasi("yanıt yarıda kaldı (zaman aşımı)") from None
                except ConnectionResetError:
                    if not alinan:
                        raise YanitYok("sunucu yanıt vermeden bağlantıyı sıfırladı") from None
                    raise TLSHatasi("yanıt yarıda kesildi (bağlantı sıfırlandı)") from None
                if not parca:
                    if not alinan:
                        raise YanitYok("sunucu yanıt vermeden bağlantıyı kapattı")
                    raise TLSHatasi("yanıt yarıda kesildi")
                alinan += len(parca)
                veri += parca
            return bytes(veri)

        return ilk_yanit(oku)


def _saniye(metin):
    deger = float(metin)
    if not 0 < deger <= 120:
        raise argparse.ArgumentTypeError("0 ile 120 saniye arasında olmalı")
    return deger


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Sunucunun hibrit post-kuantum anahtar değişimi (X25519MLKEM768) yapıp yapmadığını ölçer.")
    ap.add_argument("hedef", help="host, host:port ya da https://host/ biçiminde")
    ap.add_argument("--zaman-asimi", type=_saniye, default=10.0, metavar="SN",
                    help="bağlantı ve yanıt için saniye (varsayılan 10)")
    a = ap.parse_args(argv)
    try:
        host, port = hedef_coz(a.hedef)
    except ValueError as hata:
        print(f"hata: {hata}", file=sys.stderr)
        return 2
    etiket = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    print(f"Hedef: {etiket}")
    sys.stdout.flush()
    dogrula = (f"openssl s_client -connect {etiket} -groups X25519MLKEM768:X25519 </dev/null "
               "(OpenSSL 3.5+) ile doğrulayın")
    try:
        kod, aciklama = degerlendir(yokla(host, port, a.zaman_asimi))
    except YanitYok as hata:
        kod, aciklama = 3, f"{hata}; büyük ClientHello'yu işleyemeyen bir sunucu ya da ara cihaz olabilir"
    except (OSError, TLSHatasi) as hata:
        print(f"hata: {etiket}: {hata}", file=sys.stderr)
        return 2

    if kod == 3:
        print("Anahtar değişimi: belirlenemedi")
        sys.stdout.flush()
        print(f"uyarı: {aciklama}. {dogrula}", file=sys.stderr)
        return 3
    isaret = "  <-- şimdi kaydet, sonra çöz riski" if kod == 1 else ""
    print(f"Anahtar değişimi: {aciklama}{isaret}")
    return kod


if __name__ == "__main__":
    sys.exit(main())
