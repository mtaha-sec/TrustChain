"""Socle 5 : serveur HTTPS local (module ssl) et authentification mutuelle du client."""
import http.server
import ssl
import threading
import urllib.request
from pathlib import Path


def server_context(out="out", mutual=True):
    out = Path(out)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(out / "server-chain.pem", out / "server.key")
    if mutual:
        ctx.load_verify_locations(out / "root.pem")
        ctx.verify_mode = ssl.CERT_REQUIRED          # authentification mutuelle
    return ctx


def client_context(out="out", with_cert=True):
    out = Path(out)
    ctx = ssl.create_default_context(cafile=str(out / "root.pem"))  # vérifie chaîne + nom d'hôte
    if with_cert:
        ctx.load_cert_chain(out / "client-chain.pem", out / "client.key")
    return ctx


class Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        peer = self.connection.getpeercert()
        cn = dict(x[0] for x in peer["subject"])["commonName"] if peer else "anonyme"
        body = f"Bonjour {cn}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def start_server(out="out", port=0, mutual=True):
    """Démarre le serveur dans un thread ; renvoie (httpd, port)."""
    httpd = http.server.HTTPServer(("localhost", port), Hello)
    httpd.socket = server_context(out, mutual).wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1]


def get(port, ctx, host="localhost"):
    return urllib.request.urlopen(f"https://{host}:{port}/", context=ctx, timeout=5).read().decode()
