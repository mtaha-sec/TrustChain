"""Socle 4 : banc de certificats piégés et comparaison avec `openssl verify`."""
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pki import make_cert, new_key, to_pem


@dataclass
class Case:
    id: str
    title: str
    chain: list
    hostname: str
    use_crl: bool
    expected: bool


def build_cases(p):
    """10 pièges + 1 cas de référence, construits à partir de la hiérarchie `p` (pki.build/load)."""
    root_key, inter, inter_key = p["keys"]["root"], p["inter"], p["keys"]["inter"]
    server, server_key = p["server"], p["keys"]["server"]
    past = datetime.now(timezone.utc) - timedelta(days=100)
    future = datetime.now(timezone.utc) + timedelta(days=30)

    sub_key = new_key()  # sous-CA illégale : l'intermédiaire a pathLen=0
    sub = make_cert("Sous-CA", sub_key, inter, inter_key, ca=True)
    old_key = new_key()  # intermédiaire expiré
    old = make_cert("Inter expiré", old_key, p["root"], root_key, ca=True, start=past, days=10)
    fake_bank = make_cert("banque.example", new_key(), server, server_key, san=["banque.example"])

    return [
        Case("00", "Certificat valide (référence)", [server, inter], "localhost", True, True),
        Case("01", "Certificat expiré",
             [make_cert("a", new_key(), inter, inter_key, start=past, days=10, san=["a"]), inter], "a", False, False),
        Case("02", "Pas encore valide",
             [make_cert("b", new_key(), inter, inter_key, start=future, san=["b"]), inter], "b", False, False),
        Case("03", "Mauvais nom d'hôte", [server, inter], "evil.example", False, False),
        Case("04", "Signature invalide",
             [make_cert("c", new_key(), inter, signer=new_key(), san=["c"]), inter], "c", False, False),
        Case("05", "Certificat révoqué", [p["revoked"], inter], "revoked.localhost", True, False),
        Case("06", "Final utilisé comme CA", [fake_bank, server, inter], "banque.example", False, False),
        Case("07", "Longueur de chemin dépassée",
             [make_cert("d", new_key(), sub, sub_key, san=["d"]), sub, inter], "d", False, False),
        Case("08", "Racine inconnue (autosigné)", [make_cert("e", new_key(), san=["e"])], "e", False, False),
        Case("09", "Intermédiaire expiré",
             [make_cert("f", new_key(), old, old_key, san=["f"]), old], "f", False, False),
        Case("10", "Nom seulement dans le CN",
             [make_cert("g", new_key(), inter, inter_key), inter], "g", False, False),
    ]


def openssl_verify(case, root_pem, crl_pem):
    """Verdict de `openssl verify -x509_strict` pour un cas (True = accepté)."""
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "leaf.pem").write_bytes(to_pem(case.chain[0]))
        cmd = ["openssl", "verify", "-x509_strict", "-CAfile", str(root_pem)]
        if case.chain[1:]:
            (d / "untrusted.pem").write_bytes(b"".join(to_pem(c) for c in case.chain[1:]))
            cmd += ["-untrusted", str(d / "untrusted.pem")]
        if case.hostname:
            cmd += ["-verify_hostname", case.hostname]
        if case.use_crl:
            cmd += ["-crl_check", "-CRLfile", str(crl_pem)]
        cmd.append(str(d / "leaf.pem"))
        return subprocess.run(cmd, capture_output=True).returncode == 0
