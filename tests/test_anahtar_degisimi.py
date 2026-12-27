import datetime
import os
import socket
import ssl
import struct
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import anahtar_degisimi as ad  # noqa: E402


# --- Sunucu yanıtı kurucuları ---------------------------------------------------

def kayit(tur, veri):
    return bytes([tur]) + b"\x03\x03" + struct.pack("!H", len(veri)) + veri


def uyari(kod):
    return kayit(21, bytes([2, kod]))


def server_hello_mesaji(grup=None, pay_uzunlugu=None, hrr=False, surum=ad.TLS13):
    uz = b""
    if surum is not None:
        uz += struct.pack("!HHH", 0x002B, 2, surum)
    if grup is not None:
        if hrr:
            ks = struct.pack("!H", grup)
        else:
            n = ad.SUNUCU_PAYI.get(grup, 32) if pay_uzunlugu is None else pay_uzunlugu
            ks = struct.pack("!HH", grup, n) + os.urandom(n)
        uz += struct.pack("!HH", 0x0033, len(ks)) + ks
    rastgele = ad.HRR_RANDOM if hrr else os.urandom(32)
    govde = b"\x03\x03" + rastgele + b"\x20" + os.urandom(32) + b"\x13\x01\x00" + struct.pack("!H", len(uz)) + uz
    return b"\x02" + len(govde).to_bytes(3, "big") + govde


def server_hello(**kw):
    return kayit(22, server_hello_mesaji(**kw))


# --- ClientHello'yu araçtan bağımsız ayrıştırma ---------------------------------

def client_hello_coz(ch):
    assert ch[:3] == b"\x16\x03\x01"
    assert struct.unpack("!H", ch[3:5])[0] == len(ch) - 5
    m = ch[5:]
    assert m[0] == 1 and int.from_bytes(m[1:4], "big") == len(m) - 4
    g = m[4:]
    o = 2 + 32
    o += 1 + g[o]                                  # session id
    o += 2 + struct.unpack("!H", g[o:o + 2])[0]    # cipher suites
    o += 1 + g[o]                                  # compression
    son = o + 2 + struct.unpack("!H", g[o:o + 2])[0]
    assert son == len(g)
    o += 2
    uz = {}
    while o < son:
        tip, n = struct.unpack("!HH", g[o:o + 4])
        uz[tip] = g[o + 4:o + 4 + n]
        o += 4 + n
    assert o == son
    return uz


def paylar_coz(veri):
    n = struct.unpack("!H", veri[:2])[0]
    assert n == len(veri) - 2
    o, paylar = 2, []
    while o < len(veri):
        grup, uzunluk = struct.unpack("!HH", veri[o:o + 4])
        paylar.append((grup, veri[o + 4:o + 4 + uzunluk]))
        o += 4 + uzunluk
    return paylar


def test_client_hello_chrome_benzeri_teklif_yapar():
    uz = client_hello_coz(ad.client_hello("site.test"))
    sni = uz[0x0000]
    assert sni[5:] == b"site.test"
    gruplar = uz[0x000A][2:]
    assert [struct.unpack("!H", gruplar[i:i + 2])[0] for i in range(0, len(gruplar), 2)] == list(ad.TEKLIF)
    assert uz[0x002B][1:3] == b"\x03\x04"
    paylar = paylar_coz(uz[0x0033])
    assert [(g, len(p)) for g, p in paylar] == [(ad.X25519MLKEM768, 1216), (ad.X25519, 32)]


def test_mlkem_anahtari_fips203_girdi_denetimini_gecer():
    ek = ad.mlkem768_acilim_anahtari()
    assert len(ek) == 1184
    katsayilar = []
    for i in range(0, 1152, 3):
        b0, b1, b2 = ek[i:i + 3]
        katsayilar += [b0 | ((b1 & 0x0F) << 8), (b1 >> 4) | (b2 << 4)]
    assert len(katsayilar) == 768 and max(katsayilar) < 3329


def test_ip_hedefte_sni_gonderilmez():
    assert 0x0000 not in client_hello_coz(ad.client_hello(None))


@pytest.mark.parametrize("girdi,beklenen", [
    ("example.com", ("example.com", 443)),
    ("Example.COM.:8443", ("example.com", 8443)),
    ("https://example.com/yol?x=1", ("example.com", 443)),
    ("[::1]:8443", ("::1", 8443)),
    ("127.0.0.1", ("127.0.0.1", 443)),
    ("bücher.example", ("xn--bcher-kva.example", 443)),
])
def test_hedef_coz(girdi, beklenen):
    assert ad.hedef_coz(girdi) == beklenen


@pytest.mark.parametrize("girdi", ["", "   ", "example.com:99999", "example.com:0", "exa mple.com",
                                   "https://", "a" * 64 + ".com"])
def test_hedef_coz_gecersiz(girdi):
    with pytest.raises(ValueError):
        ad.hedef_coz(girdi)


# --- Sahte sunucuyla uçtan uca --------------------------------------------------

def _tam_oku(b, n):
    veri = b""
    while len(veri) < n:
        parca = b.recv(n - len(veri))
        if not parca:
            break
        veri += parca
    return veri


def sahte_sunucu(*parcalar, bekle=False):
    """Bir bağlantı kabul eder, ClientHello'yu okur, `parcalar`ı sırayla yollar."""
    sok = socket.create_server(("127.0.0.1", 0))

    def calis():
        with sok:
            b, _ = sok.accept()
            with b:
                b.settimeout(5)
                baslik = _tam_oku(b, 5)
                _tam_oku(b, struct.unpack("!H", baslik[3:5])[0])
                for p in parcalar:
                    b.sendall(p)
                if bekle:
                    try:
                        b.recv(1)
                    except OSError:
                        pass

    threading.Thread(target=calis, daemon=True).start()
    return sok.getsockname()[1]


def calistir(port, *ek):
    return ad.main([f"127.0.0.1:{port}", *ek])


def test_hibrit_grup_secilirse_0(capsys):
    assert calistir(sahte_sunucu(server_hello(grup=ad.X25519MLKEM768))) == 0
    assert "X25519MLKEM768 (hibrit post-kuantum)" in capsys.readouterr().out


def test_klasik_grup_secilirse_1(capsys):
    assert calistir(sahte_sunucu(server_hello(grup=ad.X25519))) == 1
    assert "x25519 (klasik)" in capsys.readouterr().out


def test_hrr_ile_klasik_grup_istenirse_1(capsys):
    assert calistir(sahte_sunucu(server_hello(grup=ad.SECP256R1, hrr=True))) == 1
    assert "HelloRetryRequest" in capsys.readouterr().out


def test_tls12_secilirse_1(capsys):
    assert calistir(sahte_sunucu(server_hello(surum=None))) == 1
    assert "TLS 1.2 seçti" in capsys.readouterr().out


def test_surum_uyarisi_1():
    assert calistir(sahte_sunucu(uyari(70))) == 1


def test_handshake_failure_belirlenemedi_3(capsys):
    assert calistir(sahte_sunucu(uyari(40))) == 3
    assert "handshake_failure" in capsys.readouterr().err


def test_yanitsiz_kapanirsa_3(capsys):
    assert calistir(sahte_sunucu()) == 3
    assert "kapattı" in capsys.readouterr().err


def test_yanitsiz_susarsa_zaman_asimiyla_3(capsys):
    assert calistir(sahte_sunucu(bekle=True), "--zaman-asimi", "0.5") == 3
    assert "yanıt vermedi" in capsys.readouterr().err


def test_parcali_server_hello_birlestirilir():
    m = server_hello_mesaji(grup=ad.X25519MLKEM768)
    assert calistir(sahte_sunucu(kayit(22, m[:700]), kayit(22, m[700:]))) == 0


@pytest.mark.parametrize("yanit", [
    b"HTTP/1.1 400 Bad Request\r\n\r\n",                          # TLS değil
    server_hello(grup=ad.X25519MLKEM768, pay_uzunlugu=32),         # ML-KEM şifreli metni yok
    server_hello(grup=ad.SECP384R1),                               # payı gönderilmemiş grup
    server_hello(grup=0x6399),                                     # teklif edilmemiş grup
    server_hello(grup=ad.X25519MLKEM768, hrr=True),                # payı zaten gönderilmiş grup için HRR
    server_hello(grup=ad.X25519MLKEM768)[:-10],                    # yarıda kesilmiş
    kayit(22, b"\x0b\x00\x00\x00"),                                # ServerHello yerine başka mesaj
    b"\x16\x03\x03\xff\xff",                                       # aşırı uzun kayıt
])
def test_protokol_hatasi_2(yanit, capsys):
    assert calistir(sahte_sunucu(yanit)) == 2
    assert "hata:" in capsys.readouterr().err


def test_kapali_port_2(capsys):
    s = socket.create_server(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert calistir(port) == 2
    assert "hata:" in capsys.readouterr().err


def test_gecersiz_hedef_2(capsys):
    assert ad.main(["exa mple.com"]) == 2
    assert "geçersiz ana makine adı" in capsys.readouterr().err


# --- Gerçek OpenSSL sunucusuyla (OpenSSL 3.5+ gerekir) --------------------------

OPENSSL_PQ = ssl.OPENSSL_VERSION.startswith("OpenSSL") and ssl.OPENSSL_VERSION_INFO >= (3, 5)


@pytest.fixture(scope="module")
def sertifika(tmp_path_factory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    anahtar = ec.generate_private_key(ec.SECP256R1())
    ad_ = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    simdi = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(ad_).issuer_name(ad_).public_key(anahtar.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(simdi)
         .not_valid_after(simdi + datetime.timedelta(days=1)).sign(anahtar, hashes.SHA256()))
    d = tmp_path_factory.mktemp("sertifika")
    (d / "c.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))
    (d / "k.pem").write_bytes(anahtar.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))
    return str(d / "c.pem"), str(d / "k.pem")


def openssl_sunucu(sertifika, ayarla=lambda ctx: None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*sertifika)
    ayarla(ctx)
    sok = socket.create_server(("127.0.0.1", 0))

    def calis():
        with sok:
            b, _ = sok.accept()
            b.settimeout(5)
            try:
                with ctx.wrap_socket(b, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass  # betik ServerHello'dan sonra bağlantıyı keser

    threading.Thread(target=calis, daemon=True).start()
    return sok.getsockname()[1]


@pytest.mark.skipif(not OPENSSL_PQ, reason="OpenSSL 3.5+ gerekir")
def test_openssl_varsayilan_hibrit_secer(sertifika, capsys):
    assert calistir(openssl_sunucu(sertifika)) == 0
    assert "X25519MLKEM768 (hibrit post-kuantum)" in capsys.readouterr().out


@pytest.mark.skipif(not OPENSSL_PQ, reason="OpenSSL 3.5+ gerekir")
def test_openssl_yalniz_x25519_ise_klasik(sertifika, capsys):
    assert calistir(openssl_sunucu(sertifika, lambda ctx: ctx.set_ecdh_curve("X25519"))) == 1
    assert "x25519 (klasik)" in capsys.readouterr().out


@pytest.mark.skipif(not OPENSSL_PQ, reason="OpenSSL 3.5+ gerekir")
def test_openssl_tls12_sunucusu(sertifika, capsys):
    def tls12(ctx):
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    assert calistir(openssl_sunucu(sertifika, tls12)) == 1
    assert "TLS 1.2 seçti" in capsys.readouterr().out
