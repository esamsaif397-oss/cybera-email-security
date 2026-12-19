import argparse
import json
import secrets
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright
from werkzeug.security import generate_password_hash
from werkzeug.serving import make_server

from app import create_app
from app.analyzer import analyze_email
from app.db import get_db
from app.security import hash_token, make_token


VIEWS = {
    "desktop": {"width": 1280, "height": 900},
    "mobile": {"width": 390, "height": 844},
}
PUBLIC_PAGES = ("/", "/privacy", "/login", "/signup", "/forgot-password", "/does-not-exist")
PRIVATE_PAGES = ("/dashboard", "/scan", "/scans", "/settings", "/scans/1")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def prepare_app(database):
    password = secrets.token_hex(16)
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": secrets.token_hex(32),
        "DATABASE": str(database),
        "APP_ENV": "development",
        "MISTRAL_API_KEY": None,
    })
    with app.app_context():
        db = get_db()
        cursor = db.execute(
            "INSERT INTO users (name, email, password_hash, verified) VALUES (?, ?, ?, 1)",
            ("UI Test User", "ui@example.com", generate_password_hash(password)),
        )
        user_id = cursor.lastrowid
        reset_token = make_token(user_id, "reset")
        db.execute("UPDATE users SET reset_token_hash = ? WHERE id = ?", (hash_token(reset_token), user_id))
        analysis = analyze_email({
            "subject": "UI synthetic report",
            "sender_name": "Example",
            "sender_email": "example@example.com",
            "body": "A synthetic message for browser testing.",
        })
        stored = {key: value for key, value in analysis.items() if key != "body"}
        db.execute(
            """
            INSERT INTO scans (
                user_id, subject, sender_name, sender_email, domain, result,
                risk_level, risk_score, analysis_json, links_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                analysis["subject"],
                analysis["sender_name"],
                analysis["sender_email"],
                analysis["domain"],
                analysis["result"],
                analysis["risk_level"],
                analysis["risk_score"],
                json.dumps(stored, ensure_ascii=False),
                json.dumps(analysis["links"], ensure_ascii=False),
            ),
        )
        db.commit()
    return app, f"/reset-password/{reset_token}", password


def check_page(page, base_url, path, expected_status=200):
    errors = []

    def on_page_error(error):
        errors.append(str(error))

    def on_console(message):
        if message.type == "error":
            errors.append(message.text)

    page.on("pageerror", on_page_error)
    page.on("console", on_console)
    try:
        response = page.goto(base_url + path, wait_until="networkidle")
        page.evaluate("document.fonts.ready")
        dimensions = page.evaluate("({scroll: document.documentElement.scrollWidth, viewport: window.innerWidth})")
    finally:
        page.remove_listener("pageerror", on_page_error)
        page.remove_listener("console", on_console)
    if expected_status == 404:
        errors = [error for error in errors if "Failed to load resource" not in error]
    result = {
        "path": path,
        "status": response.status if response else None,
        "expected_status": expected_status,
        "horizontal_overflow": dimensions["scroll"] > dimensions["viewport"] + 1,
        "javascript_errors": errors,
    }
    require(result["status"] == expected_status, result)
    require(not result["horizontal_overflow"], result)
    require(not errors, result)
    return result


def run_view(browser, name, viewport, base_url, reset_path, password):
    context = browser.new_context(viewport=viewport)
    page = context.new_page()
    results = {"view": name, "viewport": viewport, "pages": []}
    for path in PUBLIC_PAGES:
        expected = 404 if path == "/does-not-exist" else 200
        results["pages"].append(check_page(page, base_url, path, expected))
    page.goto(base_url + "/login", wait_until="networkidle")
    page.fill("input[name='email']", "ui@example.com")
    page.fill("input[name='password']", password)
    page.click("button[type='submit']")
    page.wait_for_url("**/dashboard")
    for path in PRIVATE_PAGES + (reset_path,):
        results["pages"].append(check_page(page, base_url, path))
    page.goto(base_url + "/scan", wait_until="networkidle")
    page.check("input[name='input_mode'][value='sender']")
    sender_visible = page.locator("[data-mode-panel='sender']").is_visible()
    page.check("input[name='input_mode'][value='upload']")
    upload_visible = page.locator("[data-mode-panel='upload']").is_visible()
    results["scan_modes"] = {"sender": sender_visible, "upload": upload_visible}
    require(sender_visible and upload_visible, results["scan_modes"])
    pdf_response = context.request.get(base_url + "/scans/1/pdf")
    pdf_body = pdf_response.body()
    results["pdf"] = {"status": pdf_response.status, "bytes": len(pdf_body), "valid_header": pdf_body.startswith(b"%PDF")}
    require(results["pdf"]["status"] == 200 and results["pdf"]["valid_header"], results["pdf"])
    if name == "mobile":
        page.goto(base_url + "/dashboard", wait_until="networkidle")
        page.click("[data-nav-toggle]")
        results["mobile_nav_opens"] = "open" in (page.get_attribute("[data-nav-links]", "class") or "")
        results["mobile_nav_aria_expanded"] = page.get_attribute("[data-nav-toggle]", "aria-expanded") == "true"
        require(results["mobile_nav_opens"] and results["mobile_nav_aria_expanded"], "Mobile navigation did not open accessibly")
        page.keyboard.press("Escape")
        results["mobile_nav_escape_closes"] = (
            "open" not in (page.get_attribute("[data-nav-links]", "class") or "")
            and page.get_attribute("[data-nav-toggle]", "aria-expanded") == "false"
        )
        require(results["mobile_nav_escape_closes"], "Escape did not close mobile navigation")
    else:
        results["mobile_nav_opens"] = None
        results["mobile_nav_aria_expanded"] = None
        results["mobile_nav_escape_closes"] = None
    context.close()
    return results


def main():
    parser = argparse.ArgumentParser(description="Run Cybera browser smoke tests")
    parser.add_argument("--output", default="docs/phase-three/ui-smoke-results.json")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="cybera-ui-") as directory:
        app, reset_path, password = prepare_app(Path(directory) / "ui.sqlite")
        server = make_server("127.0.0.1", 0, app)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_port}"
        results = []
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True)
                try:
                    for name, viewport in VIEWS.items():
                        results.append(run_view(browser, name, viewport, base_url, reset_path, password))
                finally:
                    browser.close()
        finally:
            server.shutdown()
            thread.join(timeout=5)
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({
            "views": [item["view"] for item in results],
            "page_checks": sum(len(item["pages"]) for item in results),
            "pdf": [item["pdf"] for item in results],
            "mobile_nav_opens": [item["mobile_nav_opens"] for item in results],
            "mobile_nav_aria_expanded": [item["mobile_nav_aria_expanded"] for item in results],
            "mobile_nav_escape_closes": [item["mobile_nav_escape_closes"] for item in results],
            "scan_modes": [item["scan_modes"] for item in results],
            "output": str(output),
        }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
