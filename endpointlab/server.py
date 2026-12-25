"""Loopback-only evidence API. No arbitrary SQL, command execution or uploads."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .store import ROOT, ReviewConflict, alert_package, connect, review, save_review

FONTS = {"slab": "AlfaSlab", "franklin": "LibreFranklin", "typed": "CourierPrime"}
SAME_ORIGIN = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
# The mystery page is one closed file: its own script and fonts, and no way to talk to anything.
ONE_FILE = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; frame-ancestors 'none'"


def create_server(database, port=8782):
    database = Path(database)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send(self, value, status=200, mime="application/json; charset=utf-8", filename=None):
            content = json.dumps(value, ensure_ascii=False).encode() if mime.startswith("application/json") else value
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", ONE_FILE if self.path.split("?")[0] == "/clues/" else SAME_ORIGIN)
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(content)

        def valid_host(self):
            actual_port = self.server.server_address[1]
            return self.headers.get("Host") in {f"127.0.0.1:{actual_port}", f"localhost:{actual_port}"}

        def do_GET(self):
            if not self.valid_host():
                return self.send({"error": "loopback host required"}, 403)
            url = urlsplit(self.path)
            query = parse_qs(url.query)
            try:
                with connect(database) as connection:
                    if url.path == "/api/summary":
                        return self.send(json.loads((ROOT / "reports/summary.json").read_text(encoding="utf-8")))
                    if url.path == "/api/rules":
                        return self.send(json.loads((ROOT / "rules/endpoint-rules.json").read_text(encoding="utf-8")))
                    if url.path == "/api/alerts":
                        alerts = []
                        for row in connection.execute("SELECT body FROM alerts WHERE active=1 ORDER BY id"):
                            alert = json.loads(row[0])
                            alert["review"] = review(connection, alert["id"])
                            alerts.append(alert)
                        return self.send(sorted(alerts, key=lambda item: (item["severity"] != "high", item["start"])))
                    if url.path.startswith("/api/alerts/"):
                        alert_id = url.path.rsplit("/", 1)[1]
                        package = alert_package(connection, alert_id)
                        return self.send(package, filename=f"case-{alert_id}.json" if "download" in query else None)
                    if url.path == "/api/events":
                        host = query.get("host", [""])[0]
                        scenario = query.get("scenario", [""])[0]
                        phrase = query.get("q", [""])[0][:200]
                        limit = min(200, max(1, int(query.get("limit", ["100"])[0])))
                        clauses, params = [], []
                        if host:
                            clauses.append("host=?")
                            params.append(host)
                        if scenario:
                            clauses.append("scenario=?")
                            params.append(scenario)
                        if phrase:
                            clauses.append("normalized LIKE ? ESCAPE '\\'")
                            params.append("%" + phrase.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
                        condition = " WHERE " + " AND ".join(clauses) if clauses else ""
                        count = connection.execute("SELECT count(*) FROM events" + condition, params).fetchone()[0]
                        rows = connection.execute("SELECT normalized FROM events" + condition + " ORDER BY timestamp_ms,id LIMIT ?", [*params, limit])
                        return self.send({"total": count, "limit": limit, "events": [json.loads(row[0]) for row in rows]})
                    if url.path == "/api/quality":
                        rows = connection.execute("SELECT scenario,line,reason FROM quarantine ORDER BY scenario,line LIMIT 100")
                        return self.send({"quarantine": [dict(row) for row in rows], "source": json.loads((ROOT / "data/source-manifest.json").read_text(encoding="utf-8"))})
                static = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"), "/style.css": ("style.css", "text/css; charset=utf-8"),
                          "/clues/": ("../clues/index.html", "text/html; charset=utf-8"), **{f"/fonts/{short}.woff2": (f"../clues/page/{name}.woff2", "font/woff2") for short, name in FONTS.items()}}
                if url.path in static:
                    filename, mime = static[url.path]
                    return self.send((ROOT / "web" / filename).read_bytes(), mime=mime)
                return self.send({"error": "not found"}, 404)
            except KeyError as error:
                return self.send({"error": str(error)}, 404)
            except (ValueError, TypeError) as error:
                return self.send({"error": str(error)}, 400)

        def do_POST(self):
            allowed_origins = {f"http://127.0.0.1:{self.server.server_address[1]}", f"http://localhost:{self.server.server_address[1]}"}
            if not self.valid_host() or (self.headers.get("Origin") and self.headers["Origin"] not in allowed_origins):
                return self.send({"error": "same-origin loopback request required"}, 403)
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self.send({"error": "JSON body required"}, 415)
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 20_000:
                    return self.send({"error": "body must be 1–20000 bytes"}, 413)
                payload = json.loads(self.rfile.read(length))
                if not self.path.startswith("/api/reviews/"):
                    return self.send({"error": "not found"}, 404)
                with connect(database) as connection:
                    return self.send(save_review(connection, self.path.rsplit("/", 1)[1], payload))
            except ReviewConflict as error:
                return self.send({"error": str(error)}, 409)
            except KeyError as error:
                return self.send({"error": str(error)}, 404)
            except (ValueError, TypeError) as error:
                return self.send({"error": str(error)}, 400)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)
