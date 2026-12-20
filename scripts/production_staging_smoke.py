import json
import secrets
import ssl
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright
from werkzeug.security import generate_password_hash
from werkzeug.serving import make_server

from app import create_app
from app.db import get_db
from scripts.integration_smoke import write_certificate


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def prepare_app(database):
    password = secrets.token_hex(16)
    app = create_app({
        "TESTING": False,
        "SECRET_KEY": secrets.token_hex(32),
        "DATABASE": str(database),
        "APP_ENV": "production",
        "SESSION_COOKIE_SECURE": True,
        "PREFERRED_URL_SCHEME": "https",
        "MISTRAL_API_KEY": None,
        "SMTP_HOST": "",
    })
    with app.app_context():
        db = get_db()
        db.execute(
            "INSERT INTO users (name, email, password_hash, verified) VALUES (?, ?, ?, 1)",
            ("Staging User", "stage@example.com", generate_password_hash(password)),
        )
        db.commit()
    return app, password


def run_browser_tests(app, password, directory):
    key_path, certificate_path = write_certificate(directory)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certificate_path, key_path)
    server = make_server("127.0.0.1", 0, app, ssl_context=server_context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"https://localhost:{server.server_port}"
    results = {"javascript_errors": []}
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                context = browser.new_context(ignore_https_errors=True)
                page = context.new_page()
                page.on("pageerror", lambda error: results["javascript_errors"].append(str(error)))
                page.goto(base_url + "/login", wait_until="networkidle")
                page.fill("input[name='email']", "stage@example.com")
                page.fill("input[name='password']", password)
                page.click("button[type='submit']")
                page.wait_for_url("**/dashboard")
                cookies = context.cookies()
                session_cookie = next(cookie for cookie in cookies if cookie["name"] == "session")
                results["login"] = {
                    "status": "passed",
                    "secure_cookie": session_cookie["secure"],
                    "http_only_cookie": session_cookie["httpOnly"],
                }
                require(session_cookie["secure"] and session_cookie["httpOnly"], results["login"])

                page.goto(base_url + "/scan", wait_until="networkidle")
                page.fill("input[name='subject']", "Staging phishing test")
                page.fill("textarea[name='body']", "Verify your account password immediately. http://192.168.1.1/login")
                page.check("input[name='save_content']")
                page.click("form[data-loading-form] button[type='submit']")
                page.wait_for_url("**/scans/*")
                paste_path = page.url.split(base_url, 1)[1]
                results["paste_scan"] = {"status": "passed", "report_path": paste_path}

                page.goto(base_url + "/scan", wait_until="networkidle")
                page.check("input[name='input_mode'][value='upload']")
                eml_path = directory / "staging-message.eml"
                eml_path.write_bytes(
                    b"From: \"Microsoft Security\" <security@microsoft-support.example>\r\n"
                    b"Subject: Staging upload\r\n"
                    b"MIME-Version: 1.0\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                    b"Verify your account password immediately. http://192.168.1.1/login\r\n"
                )
                page.set_input_files("input[name='message_file']", str(eml_path))
                page.click("form[data-loading-form] button[type='submit']")
                page.wait_for_url("**/scans/*")
                upload_path = page.url.split(base_url, 1)[1]
                results["eml_upload"] = {"status": "passed", "report_path": upload_path}

                page.goto(base_url + "/scans", wait_until="networkidle")
                history_text = page.locator("body").inner_text()
                results["history"] = {
                    "status": "passed",
                    "paste_visible": "Staging phishing test" in history_text,
                    "upload_visible": "Staging upload" in history_text,
                }
                require(results["history"]["paste_visible"] and results["history"]["upload_visible"], results["history"])

                scan_id = paste_path.rsplit("/", 1)[-1]
                pdf_response = context.request.get(base_url + f"/scans/{scan_id}/pdf")
                pdf_body = pdf_response.body()
                results["pdf"] = {
                    "status": pdf_response.status,
                    "valid_header": pdf_body.startswith(b"%PDF"),
                    "bytes": len(pdf_body),
                }
                require(pdf_response.status == 200 and results["pdf"]["valid_header"], results["pdf"])

                health_statuses = []
                for _ in range(20):
                    response = context.request.get(base_url + "/health")
                    health_statuses.append(response.status)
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
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def main():
    with tempfile.TemporaryDirectory(prefix="cybera-staging-") as directory_name:
        directory = Path(directory_name)
        app, password = prepare_app(directory / "staging.sqlite")
        results = run_browser_tests(app, password, directory)
        results.update({
            "production_like_staging": True,
            "public_production_tested": False,
            "bind": "127.0.0.1",
            "external_production_tests": {
                "https": False,
                "smtp": False,
                "public_deployment": False,
            },
            "secrets_disclosed": False,
        })
        output = Path("docs/phase-six/production-staging-results.json")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
