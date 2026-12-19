import json
import os
import re
import secrets
import ssl
import tempfile
import threading
import time
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

from app import create_app
from scripts.integration_smoke import SMTPServer, write_certificate


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def start_https(app, directory):
    key_path, certificate_path = write_certificate(directory)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate_path, key_path)
    server = make_server("127.0.0.1", 0, app, ssl_context=context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def start_smtp(directory):
    key_path, certificate_path = write_certificate(directory)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate_path, key_path)
    server = SMTPServer(("127.0.0.1", 0), context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, certificate_path


def verification_path(message):
    parsed = BytesParser(policy=policy.default).parsebytes(message)
    if parsed.is_multipart():
        body = parsed.get_body(preferencelist=("plain",)).get_content()
    else:
        body = parsed.get_content()
    match = re.search(r"https?://[^\s]+", body)
    require(match and "/verify/" in match.group(0), "Verification link missing from synthetic email")
    return urlparse(match.group(0)).path


def run_browser_tests(app, base_url, smtp, password, email):
    results = {"javascript_errors": []}
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page()
            page.on("pageerror", lambda error: results["javascript_errors"].append(str(error)))
            response = page.goto(base_url + "/signup", wait_until="networkidle")
            headers = response.headers
            results["security_headers"] = {
                "content_security_policy": bool(headers.get("content-security-policy")),
                "x_frame_options": headers.get("x-frame-options"),
                "x_content_type_options": headers.get("x-content-type-options"),
                "referrer_policy": headers.get("referrer-policy"),
            }
            require(results["security_headers"]["content_security_policy"], results["security_headers"])
            require(results["security_headers"]["x_frame_options"] == "DENY", results["security_headers"])
            require(results["security_headers"]["x_content_type_options"] == "nosniff", results["security_headers"])

            page.fill("input[name='name']", "Staging User")
            page.fill("input[name='email']", email)
            page.fill("input[name='password']", password)
            page.fill("input[name='confirm_password']", password)
            page.click("form.stack-form button[type='submit']")
            page.wait_for_url("**/login")
            for _ in range(50):
                if smtp.messages:
                    break
                time.sleep(0.1)
            require(len(smtp.messages) == 1, "Verification email was not received")
            verify_path = verification_path(smtp.messages[0])
            results["signup"] = {"status": "passed", "verification_email_received": True}

            page.goto(base_url + verify_path, wait_until="networkidle")
            page.wait_for_url("**/login")
            page.fill("input[name='email']", email)
            page.fill("input[name='password']", password)
            page.click("form.stack-form button[type='submit']")
            page.wait_for_url("**/dashboard")
            session_cookie = next(cookie for cookie in context.cookies() if cookie["name"] == "session")
            results["login"] = {
                "status": "passed",
                "secure_cookie": session_cookie["secure"],
                "http_only_cookie": session_cookie["httpOnly"],
            }
            require(session_cookie["secure"] and session_cookie["httpOnly"], results["login"])

            page.goto(base_url + "/scan", wait_until="networkidle")
            page.fill("input[name='subject']", "Final staging phishing test")
            page.fill("textarea[name='body']", "Verify your account password immediately. http://192.168.1.1/login")
            page.check("input[name='save_content']")
            page.click("form[data-loading-form] button[type='submit']")
            page.wait_for_url("**/scans/*")
            paste_path = page.url.split(base_url, 1)[1]
            results["paste_scan"] = {"status": "passed", "report_path": paste_path}

            page.goto(base_url + "/scan", wait_until="networkidle")
            page.check("input[name='input_mode'][value='upload']")
            eml_path = Path(tempfile.gettempdir()) / "final-staging-message.eml"
            eml_path.write_bytes(
                b"From: \"Microsoft Security\" <security@microsoft-support.example>\r\n"
                b"Subject: Final staging upload\r\n"
                b"MIME-Version: 1.0\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                b"Verify your account password immediately. http://192.168.1.1/login\r\n"
            )
            page.set_input_files("input[name='message_file']", str(eml_path))
            page.click("form[data-loading-form] button[type='submit']")
            page.wait_for_url("**/scans/*")
            upload_path = page.url.split(base_url, 1)[1]
            results["eml_upload"] = {"status": "passed", "report_path": upload_path}
            eml_path.unlink()

            page.goto(base_url + "/scans", wait_until="networkidle")
            history_text = page.locator("body").inner_text()
            results["history"] = {
                "status": "passed",
                "paste_visible": "Final staging phishing test" in history_text,
                "upload_visible": "Final staging upload" in history_text,
            }
            require(results["history"]["paste_visible"] and results["history"]["upload_visible"], results["history"])

            scan_id = paste_path.rsplit("/", 1)[-1]
            pdf_response = context.request.get(base_url + f"/scans/{scan_id}/pdf")
            pdf_body = pdf_response.body()
            results["pdf"] = {"status": pdf_response.status, "valid_header": pdf_body.startswith(b"%PDF"), "bytes": len(pdf_body)}
            require(pdf_response.status == 200 and results["pdf"]["valid_header"], results["pdf"])

            csrf_response = context.request.post(base_url + "/login", data={"email": email, "password": password})
            results["csrf_without_token"] = csrf_response.status
            require(csrf_response.status == 400, results["csrf_without_token"])

            health_statuses = []
            for _ in range(20):
                health_response = context.request.get(base_url + "/health")
                health_statuses.append(health_response.status)
            results["stability"] = {
                "requests": len(health_statuses),
                "status_counts": {str(status): health_statuses.count(status) for status in sorted(set(health_statuses))},
            }
            require(set(health_statuses) == {200}, results["stability"])
            context.close()
        finally:
            browser.close()
    require(not results["javascript_errors"], results["javascript_errors"])
    return results


def main():
    with tempfile.TemporaryDirectory(prefix="cybera-final-staging-") as directory_name:
        directory = Path(directory_name)
        https_directory = directory / "https"
        smtp_directory = directory / "smtp"
        https_directory.mkdir()
        smtp_directory.mkdir()
        smtp, smtp_thread, smtp_certificate = start_smtp(smtp_directory)
        app = create_app({
            "TESTING": False,
            "SECRET_KEY": secrets.token_hex(32),
            "DATABASE": str(directory / "staging.sqlite"),
            "APP_ENV": "production",
            "SESSION_COOKIE_SECURE": True,
            "PREFERRED_URL_SCHEME": "https",
            "MISTRAL_API_KEY": None,
            "SMTP_HOST": "127.0.0.1",
            "SMTP_PORT": smtp.server_address[1],
            "SMTP_USE_TLS": True,
            "MAIL_FROM": "Cybera <no-reply@example.com>",
        })
        for credential_key in ("SMTP_USERNAME", "SMTP_PASSWORD"):
            app.config.pop(credential_key, None)
        https, https_thread = start_https(app, https_directory)
        base_url = f"https://localhost:{https.server_port}"
        password = "StagePass1" + secrets.token_hex(4)
        email = "final-stage@example.com"
        previous_cert_file = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = str(smtp_certificate)
        try:
            results = run_browser_tests(app, base_url, smtp, password, email)
            results.update({
                "production_like_staging": True,
                "public_production_tested": False,
                "bind": "127.0.0.1",
                "external_production_tests": {"https": False, "smtp": False, "public_deployment": False},
                "secrets_disclosed": False,
            })
            output = Path("docs/phase-eight/final-staging-results.json")
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(results, ensure_ascii=False, indent=2))
        finally:
            if previous_cert_file is None:
                os.environ.pop("SSL_CERT_FILE", None)
            else:
                os.environ["SSL_CERT_FILE"] = previous_cert_file
            https.shutdown()
            https.server_close()
            https_thread.join(timeout=5)
            smtp.shutdown()
            smtp.server_close()
            smtp_thread.join(timeout=5)


if __name__ == "__main__":
    main()
