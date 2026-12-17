"""Socle 4 : banc de 10 certificats piégés, verdict attendu et comparaison avec openssl verify."""
import pytest

from traps import build_cases, openssl_verify
from validator import validate

# Seul écart connu : OpenSSL se rabat sur le CN quand il n'y a pas de SAN (RFC 6125 l'interdit).
OPENSSL_DIVERGE = {"10"}


@pytest.fixture(scope="module")
def cases(pki):
    return {c.id: c for c in build_cases(pki)}


@pytest.mark.parametrize("cid", [f"{i:02d}" for i in range(11)])
def test_verdict_trustchain(pki, cases, cid):
    c = cases[cid]
    ok, _ = validate(c.chain, pki["root"], c.hostname, pki["crl"] if c.use_crl else None)
    assert ok == c.expected


@pytest.mark.parametrize("cid", [f"{i:02d}" for i in range(11)])
def test_comparaison_openssl(pki, cases, cid):
    c = cases[cid]
    o = openssl_verify(c, pki["out"] / "root.pem", pki["out"] / "crl.pem")
    if cid in OPENSSL_DIVERGE:
        return  # repli sur le CN : dépend de la version d'OpenSSL (accepté en 3.0, refusé en 4.x)
    assert o == c.expected


def test_au_moins_dix_pieges(cases):
    assert sum(not c.expected for c in cases.values()) >= 10
