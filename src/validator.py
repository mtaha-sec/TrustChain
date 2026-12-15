"""Socle 2 et 3 : validateur de chaîne X.509.

chain = [certificat final, intermédiaire(s)...] ; root = ancre de confiance.
Renvoie (True, "OK") ou (False, "motif du rejet").

check_basic_constraints=False simule un validateur fautif (attaque).
"""
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec


def signed_by(cert, issuer):
    """Vrai si `cert` est signé (ECDSA) par la clé de `issuer` et nomme `issuer` comme émetteur."""
    try:
        issuer.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                   ec.ECDSA(cert.signature_hash_algorithm))
        return cert.issuer == issuer.subject
    except Exception:
        return False


def check_hostname(cert, hostname):
    """RFC 6125 : seul le subjectAltName compte, jamais le CN."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = san.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    return hostname in names


def check_crl(cert, issuer, crl):
    """Renvoie un motif de rejet, ou None si le certificat n'est pas révoqué."""
    if not crl.is_signature_valid(issuer.public_key()):
        return "CRL non signée par l'émetteur"
    if crl.get_revoked_certificate_by_serial_number(cert.serial_number):
        return "certificat révoqué"
    return None


def validate(chain, root, hostname=None, crl=None, check_basic_constraints=True, now=None):
    now = now or datetime.now(timezone.utc)
    full = chain + [root]

    for i, cert in enumerate(full):
        name = cert.subject.rfc4514_string()

        # Dates
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            return False, f"hors période de validité : {name}"

        if i == len(full) - 1:
            break  # la racine est l'ancre : on lui fait confiance
        issuer = full[i + 1]

        # Signature
        if not signed_by(cert, issuer):
            return False, f"signature invalide : {name}"

        # basicConstraints + longueur de chemin, sur l'émetteur
        if check_basic_constraints:
            bc = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not bc.ca:
                return False, f"l'émetteur n'est pas une CA : {issuer.subject.rfc4514_string()}"
            # i = nombre d'autorités intermédiaires situées sous l'émetteur
            if bc.path_length is not None and i > bc.path_length:
                return False, f"longueur de chemin dépassée : {issuer.subject.rfc4514_string()}"

    # Nom d'hôte via subjectAltName
    if hostname and not check_hostname(chain[0], hostname):
        return False, f"nom d'hôte {hostname} absent du subjectAltName"

    # Révocation (CRL de l'émetteur du certificat final)
    if crl is not None:
        reason = check_crl(chain[0], full[1], crl)
        if reason:
            return False, reason

    return True, "OK"
