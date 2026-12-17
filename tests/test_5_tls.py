"""Socle 5 : serveur HTTPS (module ssl) et authentification mutuelle."""
import ssl
import urllib.error

import pytest

from tls import client_context, get, start_server


@pytest.fixture(scope="module")
def server(pki):
    httpd, port = start_server(pki["out"])
    yield port
    httpd.shutdown()


def test_client_avec_certificat_accepte(pki, server):
    assert get(server, client_context(pki["out"], with_cert=True)) == "Bonjour alice"


def test_client_sans_certificat_refuse(pki, server):
    with pytest.raises((ssl.SSLError, urllib.error.URLError, ConnectionError)):
        get(server, client_context(pki["out"], with_cert=False))


def test_mauvais_nom_hote_refuse(pki, server):
    with pytest.raises((ssl.SSLCertVerificationError, urllib.error.URLError)):
        get(server, client_context(pki["out"]), host="127.0.0.1")
