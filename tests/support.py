"""A local server and the guard that lets tests, and only tests, reach it."""

import io
import json
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from phishing_detector import cli
from phishing_detector.brands import Brand
from phishing_detector.netguard import Guard

BRANDS = (Brand("examplebank", ("examplebank.test",), ("examplebank", "example bank")),)


class LocalGuard(Guard):
    """Every made-up name resolves to loopback; only the test server is allowed."""

    def __init__(self, port, names=None):
        self.port, self.names, self.lookups = port, names or {}, []

    def lookup(self, host, port):
        self.lookups.append(host)
        return self.names.get(host, ["127.0.0.1"])

    def allowed(self, address, port):
        return (address, port) == ("127.0.0.1", self.port) or super().allowed(address, port)


class Server:
    """routes maps a path to (status, headers, body) or to a function(handler)."""

    def __init__(self, routes, tls=None):
        self.routes, self.requests = routes, []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                server.requests.append((self.command, self.path, dict(self.headers)))
                route = server.routes.get(self.path, (404, {}, b""))
                if callable(route):
                    return route(self)
                status, headers, body = route
                self.send_response(status)
                for name, value in {"Content-Type": "text/html", **headers}.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                server.requests.append((self.command, self.path, dict(self.headers)))

            def log_message(self, *args):
                pass

        class Quiet(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, address):
                pass

        self.httpd = Quiet(("127.0.0.1", 0), Handler)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*tls)
            self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, args=(0.05,), daemon=True).start()

    def url(self, path="/", host="site.test", scheme="http"):
        return f"{scheme}://{host}:{self.port}{path}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def make_certificate(names):
    """A throwaway self-signed certificate, valid from now."""
    directory = tempfile.mkdtemp()
    cert, key = Path(directory, "cert.pem"), Path(directory, "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "900",
         "-subj", "/CN=test", "-addext", "subjectAltName=" + ",".join("DNS:" + n for n in names),
         "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True)
    return directory, (str(cert), str(key))


def run(argv, **options):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli.run(argv, **options)
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


def ids(report):
    reasons = report["reasons"] if isinstance(report, dict) else report.reasons
    return {r["id"] for r in reasons}
