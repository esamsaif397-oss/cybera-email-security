import hashlib
import hmac
import secrets
import smtplib
import time
from email.message import EmailMessage
from functools import wraps
from urllib.parse import urlparse

from flask import abort, current_app, flash, g, redirect, request, session, url_for
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from .db import get_db


def check_rate_limit(key, limit, window_seconds):
    if limit <= 0 or window_seconds <= 0:
        return False
    window = int(time.time() / window_seconds)
    db = get_db()
    db.execute(
        "INSERT OR IGNORE INTO rate_limits (key, window, count) VALUES (?, ?, 0)",
        (key, window),
    )
    cursor = db.execute(
        """
        UPDATE rate_limits
        SET count = CASE WHEN window = ? THEN count + 1 ELSE 1 END,
            window = ?
        WHERE key = ?
          AND (window <> ? OR count < ?)
        """,
        (window, window, key, window, limit),
    )
    db.commit()
    return cursor.rowcount == 1


def generate_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_urlsafe(32)
    return session["_csrf_token"]


def validate_csrf():
    if request.method != "POST":
        return
    expected = session.get("_csrf_token", "")
    supplied = request.form.get("csrf_token", "")
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        abort(400)


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def make_token(user_id, purpose):
    serializer = URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt=f"cybera-{purpose}")
    return serializer.dumps({"uid": user_id, "purpose": purpose})


def read_token(token, purpose, max_age):
    serializer = URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt=f"cybera-{purpose}")
    try:
        data = serializer.loads(token, max_age=max_age)
    except (BadSignature, SignatureExpired):
        return None
    if data.get("purpose") != purpose or not isinstance(data.get("uid"), int):
        return None
    return data["uid"]


def send_email(recipient, subject, text_body):
    host = current_app.config.get("SMTP_HOST")
    if not host:
        return False
    message = EmailMessage()
    message["From"] = current_app.config.get("MAIL_FROM", "Cybera <no-reply@cybera.local>")
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(text_body)
    port = int(current_app.config.get("SMTP_PORT", 587))
    username = current_app.config.get("SMTP_USERNAME")
    password = current_app.config.get("SMTP_PASSWORD")
    try:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            if current_app.config.get("SMTP_USE_TLS", True):
                smtp.starttls()
            if username and password:
                smtp.login(username, password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        current_app.logger.exception("Email delivery failed")
        return False
    return True


def action_url(endpoint, **values):
    base_url = current_app.config.get("PUBLIC_BASE_URL")
    if base_url:
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.query or parsed.fragment:
            raise RuntimeError("PUBLIC_BASE_URL must be a valid HTTP(S) base URL")
        return base_url.rstrip("/") + url_for(endpoint, **values)
    try:
        hostname = urlparse(f"//{request.host}").hostname
    except ValueError:
        hostname = None
    if hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise RuntimeError("PUBLIC_BASE_URL must be configured for action email links")
    return url_for(endpoint, _external=True, **values)


def generic_action_message(purpose):
    if purpose == "reset":
        return "إذا كان الحساب موجودًا، فسيصلك رابط استعادة كلمة المرور."
    return "إذا كان الحساب موجودًا وغير مفعّل، فسيصلك رابط جديد."


def deliver_action_email(user, purpose, generic=False):
    if purpose == "verify":
        endpoint = "auth.verify_email"
        subject = "تفعيل حساب Cybera Email Security AI"
        link_category = "verification_url"
        max_age = 86400
    else:
        endpoint = "auth.reset_password"
        subject = "استعادة كلمة مرور Cybera"
        link_category = "reset_url"
        max_age = 3600
    token = make_token(user["id"], purpose)
    try:
        link = action_url(endpoint, token=token)
    except (RuntimeError, ValueError):
        if generic and current_app.config.get("APP_ENV") == "production":
            flash(generic_action_message(purpose), "info")
            return
        raise
    db = get_db()
    if purpose == "verify":
        db.execute("UPDATE users SET verification_token_hash = ? WHERE id = ?", (hash_token(token), user["id"]))
    else:
        db.execute("UPDATE users SET reset_token_hash = ? WHERE id = ?", (hash_token(token), user["id"]))
    db.commit()
    text_body = f"افتح الرابط التالي لإكمال العملية: {link}\nصالح لمدة {max_age // 60} دقيقة."
    if generic and current_app.config.get("APP_ENV") == "production":
        send_email(user["email"], subject, text_body)
        flash(generic_action_message(purpose), "info")
        return
    if send_email(user["email"], subject, text_body):
        flash("تم إرسال الرابط إلى بريدك الإلكتروني.", "success")
    elif current_app.config.get("APP_ENV") != "production":
        flash(link, link_category)
    else:
        flash("تعذر إرسال البريد. تحقق من إعدادات SMTP ثم حاول مرة أخرى.", "error")


def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.get("user") is None:
            return redirect(url_for("auth.login"))
        return view(**kwargs)

    return wrapped_view


def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    return response
