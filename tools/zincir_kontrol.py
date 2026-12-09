"""Sunucunun gönderdiği sertifika zincirindeki CA anahtar tiplerini sınıflandırır.

Chrome, 15 Mart 2027'den itibaren Chrome Root Store'daki bir köke bağlanan ve
zincirinde ECDSA P-256 anahtarlı herhangi bir CA (kök, ara veya çapraz imza)
bulunan TLS sertifikalarına güvenmemeyi planlıyor. Abone (uç) anahtarları bu
kuralın dışında. Bu betik o CA'ları işaretler.

Kullanım:
    openssl s_client -connect host:443 -servername host -showcerts </dev/null > zincir.txt
    python3 zincir_kontrol.py zincir.txt [--kokler /etc/ssl/cert.pem]
    openssl s_client ... </dev/null | python3 zincir_kontrol.py -

Sınırlar:
  * Yalnızca sunucunun gönderdiği zincir incelenir; Chrome çapraz imza veya AIA
    ile başka bir yol kurabilir.
  * Sunucular kökü genelde göndermez. Kökü de denetlemek için --kokler ile bir
    PEM kök paketi verin. Kök denetlenemezse betik "eksik denetim" ile çıkar.
  * Kural yalnızca Chrome Root Store köklerine bağlanan zincirler için geçerli;
    kurum içi (özel) PKI zincirleri işaretlense de Chrome kuralından etkilenmez.

Çıkış kodları: 0 risk yok · 1 P-256 CA bulundu · 2 girdi hatası · 3 eksik denetim (kök görülmedi)
"""
import argparse
import re
import sys
import warnings

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
RISKLI = "ECDSA-secp256r1"


def anahtar_tipi(pub):
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA-{pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA-{pub.curve.name}"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448"
    return type(pub).__name__


def pem_yukle(metin):
    """Metindeki bütün PEM sertifikalarını yükler; bozuk blokta ValueError verir."""
    sertifikalar = []
    for i, blok in enumerate(PEM_RE.findall(metin.replace("\r\n", "\n"))):
        try:
            with warnings.catch_warnings():
                # Bazı eski kökler RFC 5280'e aykırı seri numarası taşır; sınıflandırma için sorun değil.
                warnings.simplefilter("ignore", CryptographyDeprecationWarning)
                sertifikalar.append(x509.load_pem_x509_certificate(blok.encode()))
        except ValueError as hata:
            raise ValueError(f"{i}. sertifika okunamadı: {hata}") from None
    return sertifikalar


def _verdi_mi(veren, alan):
    """`veren`, `alan` sertifikasını imzalamış mı (ad eşleşmesi ve imza)."""
    if veren.subject != alan.issuer:
        return False
    try:
        alan.verify_directly_issued_by(veren)
        return True
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False


def _ca_mi(c, zincir):
    try:
        return c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        # BasicConstraints içermeyen eski (v1) CA'lar: kendinden imzalı ya da zincirde bir sertifikayı imzalamış
        return _verdi_mi(c, c) or any(_verdi_mi(c, d) for d in zincir if d is not c)


def _satir(sira, c, ca, kaynak):
    tip = anahtar_tipi(c.public_key())
    return {"sira": sira, "konu": c.subject.rfc4514_string(), "ca": ca, "anahtar": tip,
            "kaynak": kaynak, "chrome_p256_ca_riski": ca and tip == RISKLI}


def incele(pem_metin, kokler=()):
    """Zinciri sınıflandırır.

    Döner: (satırlar, kok_denetlendi). Zincirin sonu kendinden imzalı bir kökse
    ya da `kokler` içinde imzalayan kök bulunduysa kok_denetlendi True olur.
    """
    zincir = pem_yukle(pem_metin)
    if not zincir:
        raise ValueError("girdide sertifika bulunamadı (bağlantı başarısız olmuş olabilir)")
    satirlar = [_satir(i, c, _ca_mi(c, zincir), "sunucu") for i, c in enumerate(zincir)]
    son = zincir[-1]
    if _verdi_mi(son, son):
        return satirlar, True
    kok = next((k for k in kokler if _verdi_mi(k, son)), None)
    if kok is None:
        return satirlar, False
    satirlar.append(_satir(len(zincir), kok, True, "kök paketi"))
    return satirlar, True


def main(argv=None):
    ap = argparse.ArgumentParser(description="Sertifika zincirindeki P-256 CA anahtarlarını işaretler.")
    ap.add_argument("dosya", help="openssl s_client -showcerts çıktısı; '-' ise standart girdi")
    ap.add_argument("--kokler", help="sunucunun göndermediği kökü bulmak için PEM kök paketi")
    a = ap.parse_args(argv)
    try:
        metin = sys.stdin.read() if a.dosya == "-" else open(a.dosya, encoding="utf-8", errors="replace").read()
        kokler = pem_yukle(open(a.kokler, encoding="utf-8", errors="replace").read()) if a.kokler else []
        satirlar, kok_denetlendi = incele(metin, kokler)
    except (OSError, ValueError) as hata:
        print(f"hata: {hata}", file=sys.stderr)
        return 2

    print("Sunucunun gönderdiği zincir:")
    for r in satirlar:
        isaret = "  <-- 15 Mart 2027 Chrome riski (Root Store zincirleri)" if r["chrome_p256_ca_riski"] else ""
        etiket = "CA  " if r["ca"] else "UÇ  "
        ek = " [kök paketinden]" if r["kaynak"] == "kök paketi" else ""
        print(f'[{r["sira"]}] {etiket}{r["anahtar"]:<18} {r["konu"]}{ek}{isaret}')

    if any(r["chrome_p256_ca_riski"] for r in satirlar):
        return 1
    if not kok_denetlendi:
        sys.stdout.flush()
        print("uyarı: kök sertifika zincirde yok ve bulunamadı; kök anahtarı denetlenmedi "
              "(--kokler ile bir kök paketi verin)", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
