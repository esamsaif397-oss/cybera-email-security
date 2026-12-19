import argparse
import ipaddress
import json
import os
import secrets
import socketserver
import ssl
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from werkzeug.serving import make_server

from app import create_app
from app.security import send_email


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def write_certificate(directory):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_path = directory / "ephemeral-key.pem"
    certificate_path = directory / "ephemeral-cert.pem"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return key_path, certificate_path


class SMTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, ssl_context):
        self.ssl_context = ssl_context
        self.messages = []
        self.starttls_commands = 0
        self.tls_versions = []
        super().__init__(address, SMTPHandler)


class SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 localhost ESMTP synthetic test\r\n")
        data = []
        receiving_data = False
        while True:
            line = self.rfile.readline()
            if not line:
                return
            if receiving_data:
                if line in (b".\r\n", b".\n"):
                    receiving_data = False
                    self.server.messages.append(b"".join(data))
                    data = []
                    self.wfile.write(b"250 OK queued\r\n")
                else:
                    data.append(line)
                continue
            command = line.decode("utf-8", errors="replace").strip().upper()
            if command.startswith(("EHLO", "HELO")):
                self.wfile.write(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
            elif command == "STARTTLS":
                self.server.starttls_commands += 1
                self.wfile.write(b"220 Ready to start TLS\r\n")
                self.wfile.flush()
                self.connection = self.server.ssl_context.wrap_socket(self.connection, server_side=True)
                self.rfile = self.connection.makefile("rb")
                self.wfile = self.connection.makefile("wb", 0)
                self.server.tls_versions.append(self.connection.version())
            elif command == "DATA":
                receiving_data = True
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif command == "QUIT":
                self.wfile.write(b"221 Bye\r\n")
                return
            else:
                self.wfile.write(b"250 OK\r\n")


def run_https(app, directory):
    key_path, certificate_path = write_certificate(directory)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certificate_path, key_path)
    server = make_server("127.0.0.1", 0, app, ssl_context=server_context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client_context = ssl.create_default_context(cafile=str(certificate_path))
        connection = HTTPSConnection("127.0.0.1", server.server_port, context=client_context, timeout=10)
        connection.connect()
        tls_version = connection.sock.version() if connection.sock else "unknown"
        connection.request("GET", "/health")
        response = connection.getresponse()
        body = response.read()
        result = {
            "bind": "127.0.0.1",
            "status": response.status,
            "tls_version": tls_version,
            "body": json.loads(body.decode("utf-8")),
            "certificate": "ephemeral self-signed test certificate",
        }
        connection.close()
        require(response.status == 200 and result["body"] == {"status": "ok"}, result)
        return result
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def run_smtp(app, directory):
    key_path, certificate_path = write_certificate(directory)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certificate_path, key_path)
    server = SMTPServer(("127.0.0.1", 0), server_context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    previous_cert_file = os.environ.get("SSL_CERT_FILE")
    os.environ["SSL_CERT_FILE"] = str(certificate_path)
    try:
        app.config.update({
            "SMTP_HOST": "127.0.0.1",
            "SMTP_PORT": server.server_address[1],
            "SMTP_USE_TLS": True,
            "MAIL_FROM": "Cybera <no-reply@example.com>",
        })
        for credential_key in ("SMTP_USERNAME", "SMTP_PASSWORD"):
            app.config.pop(credential_key, None)
        with app.app_context():
            accepted = send_email(
                "recipient@example.com",
                "Synthetic integration test",
                "Synthetic loopback message body",
            )
        for _ in range(30):
            if server.messages:
                break
            time.sleep(0.1)
        result = {
            "bind": "127.0.0.1",
            "accepted_by_application": accepted,
            "messages_received": len(server.messages),
            "starttls_tested": server.starttls_commands == 1,
            "starttls_commands": server.starttls_commands,
            "tls_versions": server.tls_versions,
        }
        require(accepted and len(server.messages) == 1, result)
        require(result["starttls_tested"] and server.tls_versions, result)
        require(b"Synthetic integration test" in server.messages[0], "SMTP subject missing")
        return result
    finally:
        if previous_cert_file is None:
            os.environ.pop("SSL_CERT_FILE", None)
        else:
            os.environ["SSL_CERT_FILE"] = previous_cert_file
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description="Run local HTTPS and SMTP integration smoke tests")
    parser.add_argument("--output", default="docs/phase-five/integration-results.json")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="cybera-integration-") as directory_name:
        directory = Path(directory_name)
        app = create_app({
            "TESTING": True,
            "SECRET_KEY": secrets.token_hex(32),
            "DATABASE": str(directory / "integration.sqlite"),
            "APP_ENV": "development",
            "MISTRAL_API_KEY": None,
        })
        https_result = run_https(app, directory)
        smtp_result = run_smtp(app, directory)
        result = {
            "https": https_result,
            "smtp": smtp_result,
            "external_production_tests": {
                "https": False,
                "smtp": False,
            },
            "secrets_disclosed": False,
        }
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
