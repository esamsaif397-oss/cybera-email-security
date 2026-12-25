import os

from flask.sessions import SecureCookieSessionInterface
from app import create_app
from workers import wsgi


# Flask needs a value during app construction. The real secret is loaded from
# the Worker's encrypted SECRET_KEY binding before cookie verification.
os.environ["APP_ENV"] = "production"
os.environ["SECRET_KEY"] = "worker-secret-is-loaded-per-request"


class WorkerSecretSessionInterface(SecureCookieSessionInterface):
    def open_session(self, app, request):
        worker_env = request.environ.get("workers.env")
        secret = getattr(worker_env, "SECRET_KEY", None) if worker_env is not None else None
        if not secret:
            raise RuntimeError("Cloudflare SECRET_KEY binding is required")
        app.config["SECRET_KEY"] = str(secret)
        app.secret_key = str(secret)
        return super().open_session(app, request)


app = create_app({"CLOUDFLARE_WORKER": True})
app.session_interface = WorkerSecretSessionInterface()
Default = wsgi.entrypoint(app)
