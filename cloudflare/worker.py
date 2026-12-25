"""Minimal Cloudflare Python Worker used to verify the D1 binding safely.

This is a deployment smoke-test entrypoint, not the full Flask application.
It intentionally exposes no database contents or secrets.
"""
from workers import Response, WorkerEntrypoint


class Default(WorkerEntrypoint):
    async def fetch(self, request):
        url = str(request.url)
        if request.method != "GET":
            return Response("Method not allowed", status=405)

        if url.endswith("/health"):
            return Response.json({"status": "ok", "runtime": "cloudflare-python"})

        if url.endswith("/health/d1"):
            try:
                result = await self.env.DB.prepare(
                    "SELECT COUNT(*) AS table_count FROM sqlite_master WHERE type = ?"
                ).bind("table").first()
                if result is None:
                    raise RuntimeError("D1 returned no result")
                return Response.json({
                    "status": "ok",
                    "database": "connected",
                    "table_count": int(result["table_count"]),
                })
            except Exception:
                return Response.json({
                    "status": "error",
                    "database": "unavailable",
                }, status=503)

        return Response.json({"error": "not_found"}, status=404)
