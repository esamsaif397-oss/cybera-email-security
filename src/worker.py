"""Cloudflare Python Worker entrypoint for the Cybera Flask application."""
from workers import env, wsgi

from app import create_app

secret = getattr(env, "SECRET_KEY", None)
if not secret:
    raise RuntimeError("Configure the encrypted Cloudflare Worker secret SECRET_KEY.")

app = create_app({
    "APP_ENV": "production",
    "CLOUDFLARE_WORKER": True,
    "SECRET_KEY": str(secret),
    "SESSION_COOKIE_SECURE": True,
})
Default = wsgi.entrypoint(app)
