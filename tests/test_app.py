import io
import json
from urllib.parse import urlparse

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from app.crypto import decrypt_text
from app.db import get_db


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
        analysis = json.loads(scan["analysis_json"])
        assert scan["domain"] == "microsoft-support.xyz"
        codes = {item["code"] for item in analysis["indicators"]}
        assert "brand_spoof" in codes
        assert "dangerous_attachment" in codes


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
