"""Socle 3 : révocation par CRL publiée par l'intermédiaire."""
from pki import make_crl, new_key, make_cert
from validator import validate


def test_crl_signee_par_intermediaire(pki):
    assert pki["crl"].issuer == pki["inter"].subject
    assert pki["crl"].is_signature_valid(pki["inter"].public_key())


def test_certificat_revoque_rejete(pki):
    ok, why = validate([pki["revoked"], pki["inter"]], pki["root"], "revoked.localhost", pki["crl"])
    assert not ok and why == "certificat révoqué"


def test_certificat_non_revoque_accepte(pki):
    assert validate([pki["server"], pki["inter"]], pki["root"], "localhost", pki["crl"])[0]


def test_crl_forgee_par_un_tiers_refusee(pki):
    k = new_key()
    rogue = make_cert("TrustChain Intermediate", k, ca=True)  # même nom, autre clé
    fake_crl = make_crl(rogue, k, [])
    ok, why = validate([pki["revoked"], pki["inter"]], pki["root"], "revoked.localhost", fake_crl)
    assert not ok and "CRL" in why
