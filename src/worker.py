import os

# Configure Flask to use the request's Cloudflare D1 binding instead of
# opening a local SQLite file in the ephemeral Workers filesystem.
os.environ["APP_ENV"] = "production"

from app import create_app
from workers import wsgi

app = create_app({"CLOUDFLARE_WORKER": True})
Default = wsgi.entrypoint(app)
