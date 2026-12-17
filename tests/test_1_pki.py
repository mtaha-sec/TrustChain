"""Socle 1 : hiérarchie, extensions et durées de validité."""
import sys

import pytest
from cryptography import x509

from validator import signed_by


def ext(cert, cls):
    return cert.extensions.get_extension_for_class(cls)


def test_racine_autosignee_ca_pathlen1(pki):
    root = pki["root"]
    assert root.subject == root.issuer and signed_by(root, root)
    bc = ext(root, x509.BasicConstraints)
    assert bc.critical and bc.value.ca and bc.value.path_length == 1


def test_intermediaire_signe_par_racine_pathlen0(pki):
    assert signed_by(pki["inter"], pki["root"])
    bc = ext(pki["inter"], x509.BasicConstraints).value
    assert bc.ca and bc.path_length == 0


def test_key_usage_selon_le_role(pki):
    for name in ("root", "inter"):
        ku = ext(pki[name], x509.KeyUsage)
        assert ku.critical and ku.value.key_cert_sign and ku.value.crl_sign
    for name in ("server", "client"):
        ku = ext(pki[name], x509.KeyUsage).value
        assert ku.digital_signature and not ku.key_cert_sign


def test_certificats_finaux_non_ca_et_san(pki):
    for name in ("server", "client"):
        assert not ext(pki[name], x509.BasicConstraints).value.ca
        assert signed_by(pki[name], pki["inter"])
    san = ext(pki["server"], x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["localhost"]


def test_durees_de_validite(pki):
    days = lambda c: (c.not_valid_after_utc - c.not_valid_before_utc).days
    assert days(pki["root"]) == 3650
    assert days(pki["inter"]) == 1095
    assert days(pki["server"]) == days(pki["client"]) == 90


@pytest.mark.skipif(sys.platform == "win32", reason="les droits POSIX n'existent pas sous Windows")
def test_cles_privees_protegees(pki):
    for name in ("root", "inter", "server", "client"):
        assert (pki["out"] / f"{name}.key").stat().st_mode & 0o077 == 0
