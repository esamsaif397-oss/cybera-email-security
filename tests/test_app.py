import io
import json
import sqlite3
from urllib.parse import urlparse

import pytest
from flask import get_flashed_messages
from werkzeug.security import generate_password_hash

import app.analyzer as analyzer
from app import create_app
from app.crypto import decrypt_text
from app.db import get_db
from app.scans import csv_safe
from app.security import action_url, deliver_action_email
from scripts.backup_db import backup_database, restore_database


@pytest.fixture
def app(tmp_path):
    return create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "DATABASE": str(tmp_path / "cybera-test.sqlite"),
        "APP_ENV": "development",
        "MISTRAL_API_KEY": None,
    })


@pytest.fixture
def client(app):
    return app.test_client()


def set_csrf(client, token="test-csrf"):
    with client.session_transaction() as session:
        session["_csrf_token"] = token
    return token


def create_user(app, email="user@example.com", password="Passw0rd", verified=1, name="Test User"):
    with app.app_context():
        db = get_db()
        cursor = db.execute(
            "INSERT INTO users (name, email, password_hash, verified) VALUES (?, ?, ?, ?)",
            (name, email, generate_password_hash(password), verified),
        )
        db.commit()
        return cursor.lastrowid


def login(client, email="user@example.com", password="Passw0rd"):
    token = set_csrf(client)
    return client.post("/login", data={"email": email, "password": password, "csrf_token": token})


def flash_link(client, category):
    with client.session_transaction() as session:
        for item_category, message in session.get("_flashes", []):
            if item_category == category:
                return message
    raise AssertionError(f"Missing flash link: {category}")


def test_signup_verification_and_login(app, client):
    token = set_csrf(client)
    response = client.post("/signup", data={
        "name": "مستخدم تجريبي",
        "email": "new@example.com",
        "password": "Passw0rd",
        "confirm_password": "Passw0rd",
        "csrf_token": token,
    })
    assert response.status_code == 302
    with app.app_context():
        user = get_db().execute("SELECT * FROM users WHERE email = ?", ("new@example.com",)).fetchone()
        assert user["verified"] == 0
    verification_url = flash_link(client, "verification_url")
    assert client.get(urlparse(verification_url).path).status_code == 302
    response = login(client, "new@example.com")
    assert response.status_code == 302
    assert client.get("/dashboard").status_code == 200


def test_scan_report_pdf_and_user_isolation(app, client):
    create_user(app)
    other_id = create_user(app, email="other@example.com", name="Other")
    login(client)
    token = set_csrf(client)
    response = client.post("/scan", data={
        "input_mode": "paste",
        "subject": "تحقق من حسابك",
        "body": "الرجاء إدخال كلمة المرور ورمز التحقق http://192.168.1.1/login",
        "csrf_token": token,
    })
    assert response.status_code == 302
    with app.app_context():
        scan = get_db().execute("SELECT * FROM scans").fetchone()
        scan_id = scan["id"]
        assert scan["content"] is None
        assert "الرجاء إدخال كلمة المرور" not in scan["analysis_json"]
        assert scan["result"] in {"phishing", "high_risk"}
    assert client.get(f"/scans/{scan_id}").status_code == 200
    pdf = client.get(f"/scans/{scan_id}/pdf")
    assert pdf.status_code == 200
    assert pdf.data.startswith(b"%PDF")
    assert "تحقق من حسابك" in client.get("/scans").get_data(as_text=True)

    other_client = app.test_client()
    login(other_client, "other@example.com")
    assert other_client.get(f"/scans/{scan_id}").status_code == 404
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM scans WHERE user_id = ?", (other_id,)).fetchone()[0] == 0


def test_save_content_rescan_and_delete(app, client):
    user_id = create_user(app)
    login(client)
    token = set_csrf(client)
    response = client.post("/scan", data={
        "input_mode": "paste",
        "subject": "رسالة عادية",
        "body": "مرحبًا، هذا نص عادي للاختبار.",
        "save_content": "on",
        "csrf_token": token,
    })
    assert response.status_code == 302
    with app.app_context():
        scan = get_db().execute("SELECT * FROM scans WHERE user_id = ?", (user_id,)).fetchone()
        scan_id = scan["id"]
        assert scan["content"].startswith("fernet:")
        assert decrypt_text(scan["content"]) == "مرحبًا، هذا نص عادي للاختبار."
    assert "مرحبًا، هذا نص عادي للاختبار." in client.get(f"/scans/{scan_id}").get_data(as_text=True)
    token = set_csrf(client)
    assert client.post(f"/scans/{scan_id}/rescan", data={"csrf_token": token}).status_code == 302
    token = set_csrf(client)
    assert client.post(f"/scans/{scan_id}/delete", data={"csrf_token": token}).status_code == 302
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


def test_eml_upload_detects_spoof_and_attachment(app, client):
    create_user(app)
    login(client)
    eml = (
        b"From: \"Microsoft Security\" <security@microsoft-support.xyz>\r\n"
        b"Subject: Verify your account\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=xyz\r\n\r\n"
        b"--xyz\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Verify your account password immediately. http://192.168.1.1/login\r\n"
        b"--xyz\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Disposition: attachment; filename=invoice.exe\r\n\r\nMZ\r\n"
        b"--xyz--\r\n"
    )
    token = set_csrf(client)
    response = client.post("/scan", data={
        "input_mode": "upload",
        "message_file": (io.BytesIO(eml), "message.eml"),
        "csrf_token": token,
    }, content_type="multipart/form-data")
    assert response.status_code == 302
    with app.app_context():
        scan = get_db().execute("SELECT * FROM scans").fetchone()
        scan_id = scan["id"]
        analysis = json.loads(scan["analysis_json"])
        assert scan["domain"] == "microsoft-support.xyz"
        codes = {item["code"] for item in analysis["indicators"]}
        assert "brand_spoof" in codes
        assert "dangerous_attachment" in codes
    pdf = client.get(f"/scans/{scan_id}/pdf")
    assert pdf.status_code == 200
    assert pdf.data.startswith(b"%PDF")


def test_password_reset(app, client):
    create_user(app)
    token = set_csrf(client)
    assert client.post("/forgot-password", data={"email": "user@example.com", "csrf_token": token}).status_code == 302
    reset_url = flash_link(client, "reset_url")
    token = set_csrf(client)
    response = client.post(urlparse(reset_url).path, data={
        "password": "Newpass123",
        "confirm_password": "Newpass123",
        "csrf_token": token,
    })
    assert response.status_code == 302
    assert login(client, password="Passw0rd").status_code == 400
    assert login(client, password="Newpass123").status_code == 302


def test_production_recovery_responses_hide_account_status(tmp_path):
    production_app = create_app({
        "TESTING": True,
        "SECRET_KEY": "production-recovery-test-secret",
        "DATABASE": str(tmp_path / "production-recovery.sqlite"),
        "APP_ENV": "production",
        "SMTP_HOST": None,
    })
    create_user(production_app, email="known-reset@example.com", verified=1)
    create_user(production_app, email="unverified@example.com", verified=0)
    create_user(production_app, email="verified@example.com", verified=1)

    def post_and_flash(path, email):
        client = production_app.test_client()
        with client.session_transaction() as session:
            session["_csrf_token"] = "test-csrf"
        response = client.post(path, data={"email": email, "csrf_token": "test-csrf"})
        assert response.status_code == 302
        with client.session_transaction() as session:
            return session.get("_flashes", [])

    reset_known = post_and_flash("/forgot-password", "known-reset@example.com")
    reset_missing = post_and_flash("/forgot-password", "missing-reset@example.com")
    assert reset_known == reset_missing
    assert reset_known == [("info", "إذا كان الحساب موجودًا، فسيصلك رابط استعادة كلمة المرور.")]

    unverified = post_and_flash("/verification/resend", "unverified@example.com")
    verified = post_and_flash("/verification/resend", "verified@example.com")
    missing = post_and_flash("/verification/resend", "missing-verify@example.com")
    assert unverified == verified == missing
    assert unverified == [("info", "إذا كان الحساب موجودًا وغير مفعّل، فسيصلك رابط جديد.")]


def test_delete_account_cascades_scans(app, client):
    user_id = create_user(app)
    with app.app_context():
        db = get_db()
        db.execute(
            """INSERT INTO scans (user_id, subject, result, risk_level, risk_score, analysis_json, links_json)
               VALUES (?, ?, 'safe', 'low', 0, '{}', '[]')""",
            (user_id, "scan"),
        )
        db.commit()
    login(client)
    token = set_csrf(client)
    response = client.post("/settings/delete", data={"password": "Passw0rd", "csrf_token": token})
    assert response.status_code == 302
    with app.app_context():
        db = get_db()
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


def test_csrf_is_required(client):
    response = client.post("/login", data={"email": "user@example.com", "password": "Passw0rd"})
    assert response.status_code == 400


def test_settings_sender_scan_export_and_delete_all(app, client):
    create_user(app)
    login(client)
    for path in ["/dashboard", "/scan", "/scans", "/settings", "/privacy"]:
        assert client.get(path).status_code == 200
    token = set_csrf(client)
    response = client.post("/settings", data={
        "name": "Updated User",
        "email": "user@example.com",
        "csrf_token": token,
    })
    assert response.status_code == 302
    token = set_csrf(client)
    response = client.post("/scan", data={
        "input_mode": "sender",
        "sender_name": "Microsoft Security",
        "sender_email": "security@microsoft-support.xyz",
        "sender_subject": "Verify your account",
        "csrf_token": token,
    })
    assert response.status_code == 302
    with app.app_context():
        scan = get_db().execute("SELECT * FROM scans").fetchone()
        scan_id = scan["id"]
    assert client.get(f"/scans/{scan_id}").status_code == 200
    assert client.get(f"/scans/{scan_id}/pdf").status_code == 200
    assert client.get("/scans/export").status_code == 200
    assert client.get("/scans?q=Microsoft&result=phishing").status_code == 200
    token = set_csrf(client)
    assert client.post("/scans/delete-all", data={"csrf_token": token}).status_code == 302
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


def test_txt_upload_and_encrypted_content(app, client):
    create_user(app)
    login(client)
    token = set_csrf(client)
    response = client.post("/scan", data={
        "input_mode": "upload",
        "message_file": (io.BytesIO(b"Normal message body"), "message.txt"),
        "save_content": "on",
        "csrf_token": token,
    }, content_type="multipart/form-data")
    assert response.status_code == 302
    with app.app_context():
        scan = get_db().execute("SELECT * FROM scans").fetchone()
        scan_id = scan["id"]
        assert scan["content"].startswith("fernet:")
        assert decrypt_text(scan["content"]) == "Normal message body"
    assert "Normal message body" in client.get(f"/scans/{scan_id}").get_data(as_text=True)


def test_sqlite_data_persists_across_restart(tmp_path):
    database = str(tmp_path / "persistent.sqlite")
    config = {
        "TESTING": True,
        "SECRET_KEY": "persistent-test-secret",
        "DATABASE": database,
        "APP_ENV": "development",
        "MISTRAL_API_KEY": None,
    }
    first_app = create_app(config)
    with first_app.app_context():
        db = get_db()
        cursor = db.execute(
            "INSERT INTO users (name, email, password_hash, verified) VALUES (?, ?, ?, 1)",
            ("Persistent User", "persistent@example.com", generate_password_hash("Passw0rd")),
        )
        user_id = cursor.lastrowid
        db.execute(
            """INSERT INTO scans (user_id, subject, result, risk_level, risk_score, analysis_json, links_json)
               VALUES (?, ?, 'safe', 'low', 0, '{}', '[]')""",
            (user_id, "persistent scan"),
        )
        db.commit()

    second_app = create_app(dict(config))
    with second_app.app_context():
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email = ?", ("persistent@example.com",)).fetchone()
        assert user is not None
        assert user["name"] == "Persistent User"
        scan = db.execute("SELECT * FROM scans WHERE user_id = ?", (user["id"],)).fetchone()
        assert scan is not None
        assert scan["subject"] == "persistent scan"


def test_password_reset_invalidates_other_sessions(app):
    create_user(app)
    first_client = app.test_client()
    second_client = app.test_client()
    assert login(first_client).status_code == 302
    assert login(second_client).status_code == 302
    assert first_client.get("/dashboard").status_code == 200
    token = set_csrf(second_client)
    assert second_client.post("/forgot-password", data={"email": "user@example.com", "csrf_token": token}).status_code == 302
    reset_url = flash_link(second_client, "reset_url")
    token = set_csrf(second_client)
    response = second_client.post(urlparse(reset_url).path, data={
        "password": "Newpass123",
        "confirm_password": "Newpass123",
        "csrf_token": token,
    })
    assert response.status_code == 302
    response = first_client.get("/dashboard")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]
    assert login(first_client, password="Newpass123").status_code == 302


def test_session_version_migration(tmp_path):
    database = tmp_path / "legacy.sqlite"
    connection = sqlite3.connect(database)
    connection.execute(
        """CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_login_at TEXT,
            verified INTEGER NOT NULL DEFAULT 0,
            verification_token_hash TEXT,
            reset_token_hash TEXT
        )"""
    )
    connection.execute(
        "INSERT INTO users (name, email, password_hash, verified) VALUES (?, ?, ?, 1)",
        ("Legacy User", "legacy@example.com", generate_password_hash("Passw0rd")),
    )
    connection.commit()
    connection.close()
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "migration-test-secret",
        "DATABASE": str(database),
        "APP_ENV": "development",
    })
    with app.app_context():
        columns = {row["name"] for row in get_db().execute("PRAGMA table_info(users)")}
        assert "session_version" in columns
        user = get_db().execute("SELECT * FROM users WHERE email = ?", ("legacy@example.com",)).fetchone()
        assert user["session_version"] == 0


def test_invalid_uploads_are_rejected(app, client):
    create_user(app)
    login(client)
    token = set_csrf(client)
    response = client.post("/scan", data={
        "input_mode": "upload",
        "message_file": (io.BytesIO(b"MZ"), "payload.exe"),
        "csrf_token": token,
    }, content_type="multipart/form-data")
    assert response.status_code == 400
    token = set_csrf(client)
    response = client.post("/scan", data={
        "input_mode": "upload",
        "message_file": (io.BytesIO(b""), "empty.txt"),
        "csrf_token": token,
    }, content_type="multipart/form-data")
    assert response.status_code == 400
    token = set_csrf(client)
    response = client.post("/scan", data={
        "input_mode": "upload",
        "message_file": (io.BytesIO(b"\x00\x01"), "binary.txt"),
        "csrf_token": token,
    }, content_type="multipart/form-data")
    assert response.status_code == 400
    token = set_csrf(client)
    response = client.post("/scan", data={
        "input_mode": "upload",
        "message_file": (io.BytesIO(b"A" * (2 * 1024 * 1024 + 1)), "large.txt"),
        "csrf_token": token,
    }, content_type="multipart/form-data")
    assert response.status_code == 413
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


def test_xss_and_sql_injection_protection(app, client):
    user_id = create_user(app)
    other_id = create_user(app, email="other@example.com", name="Other")
    with app.app_context():
        db = get_db()
        db.execute(
            """INSERT INTO scans (user_id, subject, result, risk_level, risk_score, analysis_json, links_json)
               VALUES (?, 'OTHER_SECRET_SUBJECT', 'safe', 'low', 0, '{}', '[]')""",
            (other_id,),
        )
        db.commit()
    login(client)
    token = set_csrf(client)
    response = client.post("/scan", data={
        "input_mode": "paste",
        "subject": "<script>alert(1)</script>",
        "body": "<img src=x onerror=alert(1)> http://example.com",
        "save_content": "on",
        "csrf_token": token,
    })
    assert response.status_code == 302
    with app.app_context():
        scan_id = get_db().execute("SELECT id FROM scans WHERE user_id = ?", (user_id,)).fetchone()["id"]
    html = client.get(f"/scans/{scan_id}").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "<img src=x onerror=alert(1)>" not in html
    response = client.get("/scans?q=' OR 1=1 --")
    assert response.status_code == 200
    assert "OTHER_SECRET_SUBJECT" not in response.get_data(as_text=True)


def test_production_security_defaults(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("SESSION_COOKIE_SECURE", raising=False)
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "production-test-secret",
        "DATABASE": str(tmp_path / "production.sqlite"),
    })
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["PREFERRED_URL_SCHEME"] == "https"
    response = app.test_client().get("/")
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]


def test_factory_production_defaults_follow_test_config(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "factory-production-test-secret",
        "DATABASE": str(tmp_path / "factory-production.sqlite"),
        "APP_ENV": "production",
    })
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["PREFERRED_URL_SCHEME"] == "https"


def test_action_urls_reject_untrusted_hosts(app):
    with app.test_request_context("/forgot-password", headers={"Host": "attacker.example"}):
        with pytest.raises(RuntimeError, match="PUBLIC_BASE_URL"):
            action_url("auth.reset_password", token="token")
    app.config["PUBLIC_BASE_URL"] = "https://cybera.example"
    with app.test_request_context("/forgot-password", headers={"Host": "attacker.example"}):
        assert action_url("auth.reset_password", token="token") == "https://cybera.example/reset-password/token"


def test_generic_action_email_hides_untrusted_host_failure(app):
    create_user(app)
    with app.app_context():
        user = get_db().execute("SELECT * FROM users WHERE email = ?", ("user@example.com",)).fetchone()
    app.config["APP_ENV"] = "production"
    for host in ("attacker.example", "localhost:invalid"):
        with app.test_request_context("/forgot-password", method="POST", headers={"Host": host}):
            deliver_action_email(user, "reset", generic=True)
            assert get_flashed_messages(with_categories=True) == [
                ("info", "إذا كان الحساب موجودًا، فسيصلك رابط استعادة كلمة المرور.")
            ]


def test_ai_fallback_and_mocked_mistral(monkeypatch):
    text = "This is a long test message with enough words for stylometric analysis and reasons."

    def fail(*args, **kwargs):
        raise RuntimeError("network disabled")

    monkeypatch.setattr(analyzer.http.client, "HTTPSConnection", fail)
    fallback = analyzer.analyze_ai_text(text, use_ai=True, api_key="dummy-key")
    assert fallback["method"] == "local_heuristics"
    assert "warning" in fallback

    class FakeResponse:
        status = 200

        def read(self):
            content = json.dumps({
                "probability": 70,
                "confidence": 80,
                "human_indicators": ["human"],
                "machine_indicators": ["machine"],
                "reasons": ["reason"],
            })
            return json.dumps({"choices": [{"message": {"content": content}}]}).encode("utf-8")

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr(analyzer.http.client, "HTTPSConnection", FakeConnection)
    result = analyzer.analyze_ai_text(text, use_ai=True, api_key="dummy-key", model="test-model")
    assert result["method"] == "mistral"
    assert result["probability"] == 70
    assert "dummy-key" not in json.dumps(result)


def test_sqlite_backup(app, tmp_path):
    create_user(app)
    backup = tmp_path / "backup.sqlite"
    backup_database(app.config["DATABASE"], backup)
    connection = sqlite3.connect(backup)
    try:
        assert connection.execute("SELECT email FROM users WHERE email = ?", ("user@example.com",)).fetchone() is not None
    finally:
        connection.close()
    with pytest.raises(FileExistsError):
        backup_database(app.config["DATABASE"], backup)
    restored = tmp_path / "restored.sqlite"
    restore_database(backup, restored)
    connection = sqlite3.connect(restored)
    try:
        assert connection.execute("SELECT email FROM users WHERE email = ?", ("user@example.com",)).fetchone() is not None
    finally:
        connection.close()
    with pytest.raises(FileExistsError):
        restore_database(backup, restored)


def test_analyzer_caps_links():
    body = " ".join(f"http://example.com/{index}" for index in range(150))
    result = analyzer.analyze_email({"subject": "", "sender_name": "", "sender_email": "", "body": body})
    assert len(result["links"]) == analyzer.MAX_ANALYZED_LINKS


def test_invalid_csrf_token(client):
    with client.session_transaction() as session:
        session["_csrf_token"] = "expected"
    response = client.post("/login", data={
        "email": "user@example.com",
        "password": "Passw0rd",
        "csrf_token": "wrong",
    })
    assert response.status_code == 400


def test_signup_validation_logout_and_csv_safety(app, client):
    token = set_csrf(client)
    response = client.post("/signup", data={
        "name": "Test",
        "email": "invalid-email",
        "password": "Passw0rd",
        "confirm_password": "Different1",
        "csrf_token": token,
    })
    assert response.status_code == 400
    create_user(app)
    login(client)
    token = set_csrf(client)
    assert client.post("/logout", data={"csrf_token": token}).status_code == 302
    assert client.get("/dashboard").status_code == 302
    assert csv_safe("=1+1") == "'=1+1"
    assert csv_safe("Normal") == "Normal"


def test_login_rate_limit(app, client):
    create_user(app)
    token = set_csrf(client)
    for _ in range(5):
        response = client.post("/login", data={
            "email": "user@example.com",
            "password": "wrong-password",
            "csrf_token": token,
        })
        assert response.status_code == 400
    response = client.post("/login", data={
        "email": "user@example.com",
        "password": "wrong-password",
        "csrf_token": token,
    })
    assert response.status_code == 429


def test_resend_verification_rate_limit(app, client):
    create_user(app, verified=0)
    for _ in range(3):
        token = set_csrf(client)
        response = client.post("/verification/resend", data={
            "email": "user@example.com",
            "csrf_token": token,
        })
        assert response.status_code == 302
    token = set_csrf(client)
    response = client.post("/verification/resend", data={
        "email": "user@example.com",
        "csrf_token": token,
    })
    assert response.status_code == 429


def test_email_change_invalidates_reset_token(app, client):
    create_user(app)
    login(client)
    token = set_csrf(client)
    assert client.post("/forgot-password", data={
        "email": "user@example.com",
        "csrf_token": token,
    }).status_code == 302
    reset_url = flash_link(client, "reset_url")
    token = set_csrf(client)
    assert client.post("/settings", data={
        "name": "Updated User",
        "email": "new@example.com",
        "csrf_token": token,
    }).status_code == 302
    with app.app_context():
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email = ?", ("new@example.com",)).fetchone()
        assert user["reset_token_hash"] is None
        db.execute("UPDATE users SET verified = 1 WHERE id = ?", (user["id"],))
        db.commit()
    token = set_csrf(client)
    response = client.post(urlparse(reset_url).path, data={
        "password": "Newpass123",
        "confirm_password": "Newpass123",
        "csrf_token": token,
    })
    assert response.status_code == 302
    assert "/forgot-password" in response.headers["Location"]
    assert login(client, "new@example.com", "Passw0rd").status_code == 302


def test_csv_formula_prefix_with_leading_whitespace():
    for value in (" =1+1", "\t=1+1", "\r@cmd", "\n+1"):
        assert csv_safe(value).startswith("'")
    assert csv_safe("Normal") == "Normal"


def test_rate_limit_is_shared_across_app_instances(tmp_path):
    config = {
        "TESTING": True,
        "SECRET_KEY": "shared-rate-limit-test-secret",
        "DATABASE": str(tmp_path / "shared-rate-limit.sqlite"),
        "APP_ENV": "development",
        "MISTRAL_API_KEY": None,
    }
    first_app = create_app(config)
    second_app = create_app(dict(config))
    create_user(first_app)
    first_client = first_app.test_client()
    second_client = second_app.test_client()
    for index in range(5):
        client = first_client if index % 2 == 0 else second_client
        token = set_csrf(client)
        response = client.post("/login", data={
            "email": "user@example.com",
            "password": "wrong-password",
            "csrf_token": token,
        })
        assert response.status_code == 400
    token = set_csrf(second_client)
    response = second_client.post("/login", data={
        "email": "user@example.com",
        "password": "wrong-password",
        "csrf_token": token,
    })
    assert response.status_code == 429
    with first_app.app_context():
        row = get_db().execute(
            "SELECT count FROM rate_limits WHERE key LIKE 'login:%'"
        ).fetchone()
        assert row["count"] == 5


def test_health_endpoint_is_public_and_minimal(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}
    assert response.headers["X-Content-Type-Options"] == "nosniff"
