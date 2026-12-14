"""Attaque basicConstraints : un certificat final légitime signe un faux banque.example."""
from pki import make_cert, new_key


def forge(leaf, leaf_key, target="banque.example"):
    """Fabrique un faux certificat pour `target`, signé par la clé d'un certificat FINAL (CA=FALSE)."""
    return make_cert(target, new_key(), leaf, leaf_key, san=[target])
