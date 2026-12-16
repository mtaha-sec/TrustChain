"""Socle 4 : affiche le banc de test (verdict attendu / TrustChain / openssl verify)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pki import load
from traps import build_cases, openssl_verify
from validator import validate

p = load()
v = lambda b: "accepté" if b else "rejeté"
print(f"{'Cas':4} {'Piège':30} {'Attendu':9} {'TrustChain':11} {'OpenSSL':9} Motif")
ok = 0
for c in build_cases(p):
    res, reason = validate(c.chain, p["root"], c.hostname, p["crl"] if c.use_crl else None)
    o = openssl_verify(c, p["out"] / "root.pem", p["out"] / "crl.pem")
    ok += res == c.expected
    note = "" if o == res else "  <- OpenSSL diverge"
    print(f"{c.id:4} {c.title:30} {v(c.expected):9} {v(res):11} {v(o):9} {reason}{note}")
print(f"\n{ok}/11 verdicts conformes")
