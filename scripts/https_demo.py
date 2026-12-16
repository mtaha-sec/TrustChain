"""Socle 5 : serveur HTTPS local + authentification mutuelle du client."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import ssl
import urllib.error

from tls import client_context, get, start_server

httpd, port = start_server(port=8443)
print(f"Serveur HTTPS mTLS en écoute sur https://localhost:{port}/")
for label, ctx in [("client avec certificat alice", client_context(with_cert=True)),
                   ("client sans certificat     ", client_context(with_cert=False))]:
    try:
        print(f"  {label} : {get(port, ctx)}")
    except (ssl.SSLError, urllib.error.URLError, ConnectionError) as e:
        print(f"  {label} : refusé ({getattr(e, 'reason', e)})")
httpd.shutdown()
