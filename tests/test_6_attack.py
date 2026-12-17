"""Attaque basicConstraints : le naïf accepte, le validateur corrigé et OpenSSL refusent."""
from attack import forge
from traps import Case, openssl_verify
from validator import validate


def chain(pki):
    return [forge(pki["server"], pki["keys"]["server"]), pki["server"], pki["inter"]]


def test_validateur_naif_accepte(pki):
    assert validate(chain(pki), pki["root"], "banque.example", check_basic_constraints=False) == (True, "OK")


def test_validateur_corrige_refuse(pki):
    ok, why = validate(chain(pki), pki["root"], "banque.example")
    assert not ok and "CN=localhost" in why


def test_openssl_refuse(pki):
    c = Case("att", "attaque", chain(pki), "banque.example", False, False)
    assert not openssl_verify(c, pki["out"] / "root.pem", pki["out"] / "crl.pem")


def test_taux_de_reussite_sur_50_essais(pki):
    naive = fixed = 0
    for _ in range(50):
        ch = chain(pki)
        naive += validate(ch, pki["root"], "banque.example", check_basic_constraints=False)[0]
        fixed += validate(ch, pki["root"], "banque.example")[0]
    assert (naive, fixed) == (50, 0)
