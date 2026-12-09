import datetime
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import zincir_kontrol as zk  # noqa: E402

SIMDI = datetime.datetime.now(datetime.timezone.utc)


def p256():
    return ec.generate_private_key(ec.SECP256R1())


def p384():
    return ec.generate_private_key(ec.SECP384R1())


def rsa3072():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def sertifika(konu, anahtar, veren, veren_anahtar, ca, basic_constraints=True):
    ad = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])  # noqa: E731
    b = (x509.CertificateBuilder().subject_name(ad(konu)).issuer_name(ad(veren))
         .public_key(anahtar.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(SIMDI).not_valid_after(SIMDI + datetime.timedelta(days=30)))
    if basic_constraints:
        b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    return b.sign(veren_anahtar, hashes.SHA256())


def pem(*sertifikalar):
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in sertifikalar)


def zincir(kok_anahtar, ara_anahtar, uc_anahtar):
    kok = sertifika("Kok", kok_anahtar, "Kok", kok_anahtar, True)
    ara = sertifika("Ara", ara_anahtar, "Kok", kok_anahtar, True)
    uc = sertifika("site.test", uc_anahtar, "Ara", ara_anahtar, False)
    return kok, ara, uc


def calistir(tmp_path, metin, *ek):
    dosya = tmp_path / "zincir.txt"
    dosya.write_text(metin, encoding="utf-8")
    return zk.main([str(dosya), *ek])


def test_p256_ara_ca_isaretlenir(tmp_path, capsys):
    kok, ara, uc = zincir(p384(), p256(), p384())
    assert calistir(tmp_path, pem(uc, ara, kok)) == 1
    assert "Chrome riski" in capsys.readouterr().out


def test_p384_zincir_temiz(tmp_path):
    kok, ara, uc = zincir(p384(), p384(), p256())
    assert calistir(tmp_path, pem(uc, ara, kok)) == 0


def test_p256_uc_anahtar_kuralin_disinda(tmp_path):
    kok, ara, uc = zincir(rsa3072(), rsa3072(), p256())
    satirlar, _ = zk.incele(pem(uc, ara, kok))
    assert satirlar[0]["anahtar"] == "ECDSA-secp256r1"
    assert not any(r["chrome_p256_ca_riski"] for r in satirlar)


def test_gonderilmeyen_kok_eksik_denetim(tmp_path, capsys):
    kok, ara, uc = zincir(p256(), p384(), p384())
    assert calistir(tmp_path, pem(uc, ara)) == 3
    assert "kök anahtarı denetlenmedi" in capsys.readouterr().err


def test_gonderilmeyen_p256_kok_paketten_bulunur(tmp_path):
    kok, ara, uc = zincir(p256(), p384(), p384())
    paket = tmp_path / "kokler.pem"
    paket.write_text(pem(kok), encoding="utf-8")
    satirlar, denetlendi = zk.incele(pem(uc, ara), zk.pem_yukle(paket.read_text()))
    assert denetlendi
    assert satirlar[-1]["kaynak"] == "kök paketi" and satirlar[-1]["chrome_p256_ca_riski"]
    assert calistir(tmp_path, pem(uc, ara), "--kokler", str(paket)) == 1


def test_ayni_adli_ama_baska_anahtarli_kok_eslesmez(tmp_path):
    kok, ara, uc = zincir(p384(), p384(), p384())
    sahte_anahtar = p256()
    sahte_kok = sertifika("Kok", sahte_anahtar, "Kok", sahte_anahtar, True)
    satirlar, denetlendi = zk.incele(pem(uc, ara), [sahte_kok])
    assert not denetlendi
    assert not any(r["chrome_p256_ca_riski"] for r in satirlar)


def test_basic_constraints_olmayan_ca_taninir():
    anahtar = p256()
    eski_ca = sertifika("Eski CA", anahtar, "Eski CA", anahtar, True, basic_constraints=False)
    uc = sertifika("site.test", p384(), "Eski CA", anahtar, False)
    satirlar, _ = zk.incele(pem(uc, eski_ca))
    assert satirlar[1]["ca"] and satirlar[1]["chrome_p256_ca_riski"]


def test_crlf_satir_sonlari(tmp_path):
    kok, ara, uc = zincir(p384(), p256(), p384())
    assert calistir(tmp_path, pem(uc, ara, kok).replace("\n", "\r\n")) == 1


@pytest.mark.parametrize("metin", ["", "connect: Connection refused\nconnect:errno=61\n"])
def test_sertifika_yoksa_hata_verir(tmp_path, capsys, metin):
    assert calistir(tmp_path, metin) == 2
    assert "sertifika bulunamadı" in capsys.readouterr().err


def test_bozuk_pem_traceback_vermez(tmp_path, capsys):
    bozuk = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    assert calistir(tmp_path, bozuk) == 2
    assert "okunamadı" in capsys.readouterr().err


def test_olmayan_dosya(tmp_path, capsys):
    assert zk.main([str(tmp_path / "yok.txt")]) == 2
    assert "hata:" in capsys.readouterr().err
