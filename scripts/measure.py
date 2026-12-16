"""Mesures : tailles, temps, taux de réussite de l'attaque."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import socket
import ssl
import statistics
import threading
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from attack import forge
from pki import make_cert, make_crl, new_key
from validator import validate

OUT = Path("out")
load = lambda n: x509.load_pem_x509_certificate((OUT / n).read_bytes())
load_key = lambda n: serialization.load_pem_private_key((OUT / n).read_bytes(), None)
der = lambda o: len(o.public_bytes(serialization.Encoding.DER))

root, inter, server, client = load("root.pem"), load("inter.pem"), load("server.pem"), load("client.pem")
crl = x509.load_pem_x509_crl((OUT / "crl.pem").read_bytes())
ik = load_key("inter.key")

print("== Tailles (DER, octets) ==")
for n, o in [("racine", root), ("intermédiaire", inter), ("serveur", server), ("client", client), ("CRL (1 entrée)", crl)]:
    print(f"{n:16} {der(o)}")
print(f"{'chaîne serveur':16} {der(server) + der(inter)}")
print(f"{'signature ECDSA':16} {len(server.signature)} (moyenne attendue ~71)")


def bench(f, n):
    ts = []
    for _ in range(n):
        t = time.perf_counter(); f(); ts.append((time.perf_counter() - t) * 1000)
    return statistics.median(ts), min(ts), max(ts)


print("\n== Temps (ms, médiane / min / max) ==")
print("génération clé P-256      %.3f / %.3f / %.3f" % bench(new_key, 500))
print("émission certificat       %.3f / %.3f / %.3f" % bench(lambda: make_cert("x", new_key(), inter, ik, san=["x"]), 500))
print("validate() chaîne 2 niv.  %.3f / %.3f / %.3f" % bench(lambda: validate([server, inter], root, "localhost", crl), 1000))

# CRL : temps de validation selon le nombre d'entrées révoquées
for nb in (1, 10, 100, 1000, 3000, 10000, 30000):
    c = make_crl(inter, ik, [x509.random_serial_number() for _ in range(nb)])
    m = bench(lambda: validate([server, inter], root, "localhost", c), 200)
    print(f"validate() + CRL {nb:>5} entrées ({der(c):>7} o)  %.3f / %.3f / %.3f" % m)

# Poignée de main mTLS
sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
sctx.load_cert_chain("out/server-chain.pem", "out/server.key")
sctx.load_verify_locations("out/root.pem"); sctx.verify_mode = ssl.CERT_REQUIRED
cctx = ssl.create_default_context(cafile="out/root.pem")
cctx.load_cert_chain("out/client-chain.pem", "out/client.key")
ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(); port = ls.getsockname()[1]


def serve():
    while True:
        c, _ = ls.accept()
        try:
            s = sctx.wrap_socket(c, server_side=True); s.recv(1); s.close()
        except Exception:
            pass


threading.Thread(target=serve, daemon=True).start()


def handshake():
    s = cctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="localhost")
    s.send(b"x"); s.close()


print("poignée de main mTLS      %.3f / %.3f / %.3f" % bench(handshake, 200))

# Taux de réussite de l'attaque sur N essais (nouveau faux certificat à chaque fois)
N = 200
sk = load_key("server.key")
naive = socle = 0
for _ in range(N):
    fake = forge(server, sk)
    naive += validate([fake, server, inter], root, "banque.example", check_basic_constraints=False)[0]
    socle += validate([fake, server, inter], root, "banque.example")[0]
print(f"\n== Attaque ({N} essais) ==\nvalidateur naïf : {naive}/{N} acceptés\nvalidateur socle : {socle}/{N} acceptés")
