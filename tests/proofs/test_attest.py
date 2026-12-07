#!/usr/bin/env python3
"""Two-way proof for attest: an HTTPS client with verification disabled accepts a
self-signed (untrusted) certificate, while the verifying client rejects it and a
client pinned to the server's CA accepts it."""
import datetime
import http.server
import importlib.util
import os
import ssl
import sys
import tempfile
import threading

import requests
import urllib3
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

urllib3.disable_warnings()

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("attest", os.path.join(HERE, "..", "..", "src", "appsec_gates", "guards", "attest.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def make_self_signed(dirpath):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .sign(key, hashes.SHA256()))
    certp = os.path.join(dirpath, "cert.pem")
    keyp = os.path.join(dirpath, "key.pem")
    with open(certp, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(keyp, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.TraditionalOpenSSL,
                                   serialization.NoEncryption()))
    return certp, keyp


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"secret-data")

    def log_message(self, *args):
        pass


def main():
    d = tempfile.mkdtemp()
    certp, keyp = make_self_signed(d)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certp, keyp)
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"https://localhost:{port}/"

    # 1) The attack is real: verification disabled accepts the untrusted cert.
    resp = a.get_unverified(url)
    check("the attack is real: verify=False accepts an untrusted (self-signed) cert",
          resp.status_code == 200 and resp.text == "secret-data")

    # 2) The verifying client rejects the untrusted cert.
    try:
        a.get_verified(url)
        check("verify=True rejects the untrusted certificate", False, "(it connected!)")
    except requests.exceptions.SSLError:
        check("verify=True rejects the untrusted certificate", True)

    # 3) Pinning the server's own CA bundle makes verification succeed legitimately.
    resp2 = a.get_verified(url, verify=certp)
    check("verify=<pinned CA> accepts the server's real certificate",
          resp2.status_code == 200 and resp2.text == "secret-data")

    srv.shutdown()
    print()
    print("=" * 46)
    print(f" attest tls verification: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
