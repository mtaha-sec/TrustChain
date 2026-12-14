"""Socle 1 et 3 : hiérarchie de certification et CRL.

Racine (hors ligne) -> Intermédiaire -> certificats finaux (serveur, client),
plus une CRL publiée par l'intermédiaire.

Usage : python src/pki.py   (écrit dans out/)
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def new_key():
    """Clé ECDSA P-256 (≈128 bits de sécurité)."""
    return ec.generate_private_key(ec.SECP256R1())


def make_cert(cn, key, issuer=None, issuer_key=None, ca=False, path_len=None,
              days=365, start=None, san=None, signer=None):
    """Crée un certificat X.509 v3.

    issuer=None  -> certificat autosigné.
    signer       -> signe avec une autre clé que celle de l'émetteur (pièges).
    """
    start = start or datetime.now(timezone.utc) - timedelta(minutes=1)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder()
         .subject_name(subject)
         .issuer_name(issuer.subject if issuer else subject)
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(start)
         .not_valid_after(start + timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=path_len), critical=True)
         .add_extension(x509.KeyUsage(
             digital_signature=not ca, key_cert_sign=ca, crl_sign=ca,
             content_commitment=False, key_encipherment=False, data_encipherment=False,
             key_agreement=False, encipher_only=False, decipher_only=False), critical=True))
    # Identifiants de clé (exigés par `openssl verify -x509_strict`)
    b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    if issuer:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()),
                            critical=False)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in san]), critical=False)
    return b.sign(signer or issuer_key or key, hashes.SHA256())


def make_crl(issuer, issuer_key, revoked_serials, days=7):
    """CRL signée par `issuer`, valable `days` jours."""
    now = datetime.now(timezone.utc)
    b = (x509.CertificateRevocationListBuilder()
         .issuer_name(issuer.subject)
         .last_update(now - timedelta(minutes=1))
         .next_update(now + timedelta(days=days)))
    for s in revoked_serials:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder()
                                      .serial_number(s).revocation_date(now).build())
    return b.sign(issuer_key, hashes.SHA256())


def to_pem(obj):
    if hasattr(obj, "private_bytes"):
        return obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    return obj.public_bytes(serialization.Encoding.PEM)


def build(out="out"):
    """Génère toute la hiérarchie dans `out` et renvoie les objets créés."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    # Racine « hors ligne » : sa clé ne sert qu'ici, à signer l'intermédiaire.
    root_key = new_key()
    root = make_cert("TrustChain Root", root_key, ca=True, path_len=1, days=3650)
    inter_key = new_key()
    inter = make_cert("TrustChain Intermediate", inter_key, root, root_key, ca=True, path_len=0, days=1095)
    server_key = new_key()
    server = make_cert("localhost", server_key, inter, inter_key, days=90, san=["localhost"])
    client_key = new_key()
    client = make_cert("alice", client_key, inter, inter_key, days=90)
    revoked_key = new_key()
    revoked = make_cert("revoked.localhost", revoked_key, inter, inter_key, days=90, san=["revoked.localhost"])
    crl = make_crl(inter, inter_key, [revoked.serial_number])

    objs = {"root": root, "inter": inter, "server": server, "client": client, "revoked": revoked}
    keys = {"root": root_key, "inter": inter_key, "server": server_key,
            "client": client_key, "revoked": revoked_key}
    for name, cert in objs.items():
        (out / f"{name}.pem").write_bytes(to_pem(cert))
    for name, key in keys.items():
        (out / f"{name}.key").write_bytes(to_pem(key))
        (out / f"{name}.key").chmod(0o600)
    (out / "crl.pem").write_bytes(to_pem(crl))
    # Chaînes présentées en TLS : certificat final + intermédiaire
    (out / "server-chain.pem").write_bytes(to_pem(server) + to_pem(inter))
    (out / "client-chain.pem").write_bytes(to_pem(client) + to_pem(inter))
    return {**objs, "crl": crl, "keys": keys, "out": out}


def load(out="out"):
    """Recharge une hiérarchie déjà générée."""
    out = Path(out)
    cert = lambda n: x509.load_pem_x509_certificate((out / f"{n}.pem").read_bytes())
    key = lambda n: serialization.load_pem_private_key((out / f"{n}.key").read_bytes(), None)
    names = ["root", "inter", "server", "client", "revoked"]
    return {**{n: cert(n) for n in names},
            "crl": x509.load_pem_x509_crl((out / "crl.pem").read_bytes()),
            "keys": {n: key(n) for n in names}, "out": out}


if __name__ == "__main__":
    p = build()
    for n in ["root", "inter", "server", "client", "revoked"]:
        c = p[n]
        bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value
        print(f"{n:8} CN={c.subject.rfc4514_string()[3:]:24} CA={str(bc.ca):5} pathLen={bc.path_length}"
              f"  valide jusqu'au {c.not_valid_after_utc:%Y-%m-%d}")
    print(f"CRL      émise par {p['crl'].issuer.rfc4514_string()}, {len(list(p['crl']))} entrée(s) révoquée(s)")
    print("Hiérarchie créée dans out/")
