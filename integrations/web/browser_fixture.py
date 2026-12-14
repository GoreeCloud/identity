"""Disposable loopback-only consumer form endpoint. Never a production auth server."""
import argparse
import hmac
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
from urllib.parse import parse_qs

from sign_in import render_sign_in_form, render_sign_in_options, render_identity_space_options
from verify_gc_ui import verify_checkout


def run(root):
    verify_checkout(root)
    css = {"/tokens.css": (root / "src/tokens.css").read_bytes(),
           "/components.css": (root / "src/components.css").read_bytes()}
    session, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    state = {"available": True, "accepted": False, "secondary": False, "spaces": False}
    space_routes = {"/auth/identity/personal": ("Personal", "/accepted-personal"),
                    "/auth/identity/restricted": ("Restricted", "/accepted-restricted")}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, body=b"", content_type="text/plain; charset=utf-8", headers=()):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
            for key, value in headers:
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def session_ok(self):
            try:
                cookie = SimpleCookie(self.headers.get("Cookie", ""))
                return "fixture_session" in cookie and hmac.compare_digest(cookie["fixture_session"].value, session)
            except (ValueError, TypeError):
                return False

        def host_ok(self):
            return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

        def do_GET(self):
            if not self.host_ok():
                return self.reply(400)
            if self.path in css:
                return self.reply(200, css[self.path], "text/css; charset=utf-8")
            if self.path == "/accepted":
                if not self.session_ok() or state["accepted"] != "primary":
                    return self.reply(403)
                return self.reply(200, b"Fixture received sign-in request; no authentication performed.")
            if self.path == "/accepted-email":
                if not self.session_ok() or state["accepted"] != "email":
                    return self.reply(403)
                return self.reply(200, b"Fixture received alternate sign-in request; no authentication performed.")
            for route, (label, accepted) in space_routes.items():
                if self.path == accepted:
                    if not self.session_ok() or state["accepted"] != route:
                        return self.reply(403)
                    return self.reply(200, (label + " space selected; no authentication performed.").encode())
            if self.path not in ("/", "/unavailable", "/options", "/options-unavailable", "/primary-only",
                                 "/spaces", "/spaces-unavailable"):
                return self.reply(404)
            state["available"] = self.path in ("/", "/options", "/primary-only", "/spaces")
            state["spaces"] = self.path in ("/spaces", "/spaces-unavailable")
            state["secondary"] = self.path in ("/options", "/options-unavailable")
            state["accepted"] = False
            if state["spaces"]:
                form = render_identity_space_options(
                    [(label, route) for route, (label, _) in space_routes.items()],
                    csrf, available=state["available"])
            elif self.path in ("/", "/unavailable"):
                form = render_sign_in_form("/auth/identity/start", csrf, available=state["available"])
            else:
                form = render_sign_in_options(
                    "/auth/identity/start", csrf, available=state["available"],
                    email_password_action="/auth/identity/email" if state["secondary"] else None,
                    email_password_qualified=state["secondary"])
            body = ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
                    '<meta name="viewport" content="width=device-width,initial-scale=1">'
                    '<title>Identity integration fixture</title><link rel="stylesheet" href="/tokens.css">'
                    '<link rel="stylesheet" href="/components.css"></head>'
                    '<body class="gc-app"><main class="gc-container gc-stack">'
                    '<h1 class="gc-title">Application sign-in</h1>' + form + '</main></body></html>')
            # HTTP loopback fixture only, not a production cookie configuration.
            self.reply(200, body.encode(), "text/html; charset=utf-8",
                       [("Set-Cookie", f"fixture_session={session}; HttpOnly; SameSite=Strict; Path=/")])

        def do_POST(self):
            if not self.host_ok() or self.path not in ("/auth/identity/start", "/auth/identity/email", *space_routes):
                return self.reply(404)
            alternate = self.path == "/auth/identity/email"
            if not self.session_ok() or self.headers.get("Origin") != f"http://127.0.0.1:{self.server.server_port}":
                return self.reply(403)
            if not state["available"]:
                return self.reply(503)
            if (self.path in space_routes) != state["spaces"]:
                return self.reply(403)
            if alternate and not state["secondary"]:
                return self.reply(403)
            if self.headers.get_content_type() != "application/x-www-form-urlencoded":
                return self.reply(415)
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 1024:
                    return self.reply(400)
                values = parse_qs(self.rfile.read(length).decode("ascii"), strict_parsing=True, max_num_fields=2)
                if set(values) != {"csrf_token"} or len(values["csrf_token"]) != 1 or not hmac.compare_digest(values["csrf_token"][0], csrf):
                    return self.reply(403)
            except (ValueError, UnicodeError, TypeError):
                return self.reply(400)
            if self.path in space_routes:
                state["accepted"] = self.path
                return self.reply(303, headers=[("Location", space_routes[self.path][1])])
            state["accepted"] = "email" if alternate else "primary"
            self.reply(303, headers=[("Location", "/accepted-email" if alternate else "/accepted")])

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        print(f"http://127.0.0.1:{server.server_port}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gc_ui", type=Path)
    run(parser.parse_args().gc_ui.resolve(strict=True))
