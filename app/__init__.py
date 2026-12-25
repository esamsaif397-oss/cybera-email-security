import os
import secrets
from datetime import timedelta

from flask import Flask, g, jsonify, redirect, render_template, session, url_for

from . import db
from .auth import bp as auth_bp
from .scans import bp as scans_bp
from .security import generate_csrf_token, security_headers, validate_csrf


def load_or_create_secret(instance_path):
    path = os.path.join(instance_path, "secret_key")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    value = secrets.token_hex(32)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(value)
    except FileExistsError:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    return value


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app_env = os.environ.get("APP_ENV", "development")
    if test_config and "APP_ENV" in test_config:
        app_env = test_config["APP_ENV"]
    secure_cookie = os.environ.get("SESSION_COOKIE_SECURE")
    if secure_cookie is None:
        secure_cookie = "1" if app_env == "production" else "0"
    public_base_url = os.environ.get("PUBLIC_BASE_URL")
    if not public_base_url and os.environ.get("RENDER_EXTERNAL_HOSTNAME"):
        public_base_url = f"https://{os.environ['RENDER_EXTERNAL_HOSTNAME']}"
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        DATABASE=os.environ.get("DATABASE") or os.path.join(app.instance_path, "cybera.sqlite"),
        DATABASE_URL=os.environ.get("DATABASE_URL"),
        CLOUDFLARE_WORKER=False,
        REQUIRE_POSTGRES=os.environ.get("REQUIRE_POSTGRES", "0") == "1",
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,
        PERMANENT_SESSION_LIFETIME=timedelta(days=7),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=secure_cookie == "1",
        APP_ENV=app_env,
        PREFERRED_URL_SCHEME="https" if app_env == "production" else "http",
        PUBLIC_BASE_URL=public_base_url,
        MISTRAL_API_KEY=os.environ.get("MISTRAL_API_KEY"),
        MISTRAL_MODEL=os.environ.get("MISTRAL_MODEL", "mistral-small-latest"),
        SMTP_HOST=os.environ.get("SMTP_HOST"),
        SMTP_PORT=int(os.environ.get("SMTP_PORT", "587")),
        SMTP_USERNAME=os.environ.get("SMTP_USERNAME"),
        SMTP_PASSWORD=os.environ.get("SMTP_PASSWORD"),
        SMTP_USE_TLS=os.environ.get("SMTP_USE_TLS", "1") == "1",
        MAIL_FROM=os.environ.get("MAIL_FROM", "Cybera <no-reply@cybera.local>"),
    )
    if test_config:
        app.config.update(test_config)
    if app.config["REQUIRE_POSTGRES"] and not app.config.get("DATABASE_URL"):
        raise RuntimeError("DATABASE_URL is required when REQUIRE_POSTGRES is enabled")
    os.makedirs(app.instance_path, exist_ok=True)
    if not app.config["SECRET_KEY"]:
        if app.config.get("DATABASE_URL") or app.config.get("CLOUDFLARE_WORKER") or app.config.get("APP_ENV") == "production":
            raise RuntimeError("SECRET_KEY must be configured as a production secret")
        app.config["SECRET_KEY"] = load_or_create_secret(app.instance_path)
    db.init_app(app)
    app.register_blueprint(auth_bp)
    app.register_blueprint(scans_bp)

    @app.before_request
    def load_logged_in_user():
        g.user = None
        user_id = session.get("user_id")
        if user_id is not None:
            g.user = db.get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if g.user is None:
                session.clear()
                g.user = None
            elif session.get("session_version") != g.user["session_version"]:
                session.pop("user_id", None)
                session.pop("session_version", None)
                g.user = None

    @app.before_request
    def csrf_protect():
        validate_csrf()

    @app.context_processor
    def template_context():
        return {"csrf_token": generate_csrf_token(), "current_user": g.get("user")}

    @app.after_request
    def apply_security_headers(response):
        return security_headers(response)

    @app.get("/")
    def index():
        if g.get("user"):
            return redirect(url_for("scans.dashboard"))
        return render_template("index.html")

    @app.get("/privacy")
    def privacy():
        return render_template("privacy.html")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.errorhandler(400)
    def bad_request(error):
        return render_template("error.html", code=400, message="طلب غير صالح أو جلسة الأمان منتهية."), 400

    @app.errorhandler(404)
    def not_found(error):
        return render_template("error.html", code=404, message="الصفحة أو التقرير غير موجود."), 404

    @app.errorhandler(413)
    def too_large(error):
        return render_template("error.html", code=413, message="حجم الملف أكبر من الحد المسموح 2 ميجابايت."), 413

    @app.errorhandler(429)
    def too_many_requests(error):
        return render_template("error.html", code=429, message="محاولات كثيرة. حاول مرة أخرى بعد دقيقة."), 429

    return app
