"""Attaque basicConstraints : le certificat final 'localhost' signe un faux banque.example."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from attack import forge
from pki import load, to_pem
from validator import validate

p = load()
fake = forge(p["server"], p["keys"]["server"])
(p["out"] / "banque-fake.pem").write_bytes(to_pem(fake))
(p["out"] / "banque-untrusted.pem").write_bytes(to_pem(p["server"]) + to_pem(p["inter"]))
chain = [fake, p["server"], p["inter"]]

print("Chaîne présentée : banque.example -> localhost (CA=FALSE) -> Intermediate -> Root")
print(f"  émetteur du faux certificat : {fake.issuer.rfc4514_string()}")
print(f"  validateur naïf (sans basicConstraints) : {validate(chain, p['root'], 'banque.example', check_basic_constraints=False)}")
print(f"  validateur corrigé (socle)              : {validate(chain, p['root'], 'banque.example')}")
