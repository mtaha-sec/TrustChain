"""Socle 2 : signatures, dates, basicConstraints, longueur de chemin, nom d'hôte."""
from datetime import datetime, timedelta, timezone

from pki import make_cert, new_key
from validator import validate


def test_chaine_valide(pki):
    assert validate([pki["server"], pki["inter"]], pki["root"], "localhost") == (True, "OK")


def test_signature_invalide(pki):
    forged = make_cert("x", new_key(), pki["inter"], signer=new_key(), san=["x"])
    ok, why = validate([forged, pki["inter"]], pki["root"], "x")
    assert not ok and "signature" in why


def test_dates(pki):
    later = datetime.now(timezone.utc) + timedelta(days=200)
    ok, why = validate([pki["server"], pki["inter"]], pki["root"], "localhost", now=later)
    assert not ok and "validité" in why


def test_emetteur_non_ca(pki):
    fake = make_cert("y", new_key(), pki["server"], pki["keys"]["server"], san=["y"])
    ok, why = validate([fake, pki["server"], pki["inter"]], pki["root"], "y")
    assert not ok and "n'est pas une CA" in why


def test_longueur_de_chemin(pki):
    k = new_key()
    sub = make_cert("Sous-CA", k, pki["inter"], pki["keys"]["inter"], ca=True)
    leaf = make_cert("z", new_key(), sub, k, san=["z"])
    ok, why = validate([leaf, sub, pki["inter"]], pki["root"], "z")
    assert not ok and "longueur de chemin" in why


def test_nom_hote_par_san_uniquement(pki):
    assert not validate([pki["server"], pki["inter"]], pki["root"], "evil.example")[0]
    cn_only = make_cert("cn.only", new_key(), pki["inter"], pki["keys"]["inter"])
    assert not validate([cn_only, pki["inter"]], pki["root"], "cn.only")[0]
