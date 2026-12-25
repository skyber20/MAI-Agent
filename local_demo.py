"""Loopback-only admissions demo with synthetic accounts and results."""
import argparse
import json
import logging
import os
import re
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

from backend.app.agent_tools import ToolError, call_tool, list_tools
from backend.app.demo_store import ACCOUNTS, DemoStore

HOST = "127.0.0.1"
PORT = 8765
LOG = logging.getLogger(__name__)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def read_json(self):
        length = self.headers.get("Content-Length", "")
        if not re.fullmatch(r"[0-9]{1,4}", length) or not 1 <= int(length) <= 4096:
            raise ToolError(400, "invalid_body")
        if self.headers.get_content_type() != "application/json":
            raise ToolError(415, "expected_json")
        try:
            return json.loads(self.rfile.read(int(length)))
        except (ValueError, RecursionError):
            raise ToolError(400, "invalid_body") from None

    def respond(self, status, value, content_type="application/json"):
        body = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def dispatch(self):
        store = self.server.store
        route = (self.command, self.path)
        if route == ("POST", "/login"):
            return 200, store.login(self.read_json())
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer":
            raise ToolError(401, "authentication_required")
        _, principal, _ = store.authenticate(token)
        if route == ("POST", "/logout"):
            store.revoke(token)
            return 200, {"logged_out": True}
        if route == ("POST", "/chats"):
            chat_id = uuid4().hex
            store.bind(chat_id, token)
            return 201, {"chat_id": chat_id}
        match = re.fullmatch(r"/chats/([0-9a-f]{32})/tools(/call)?", self.path)
        if match is None or store.chats.get(match[1], (None,))[0] != token:
            raise ToolError(404, "chat_not_found")
        if self.command == "GET" and match[2] is None:
            return 200, {"tools": list_tools(principal)}
        if self.command == "POST" and match[2] is not None:
            return 200, {"result": call_tool(principal, store, self.read_json())}
        raise ToolError(405, "method_not_allowed")

    def handle_api(self):
        try:
            with self.server.store.lock:
                status, value = self.dispatch()
            outcome = "ok"
        except ToolError as exc:
            status, outcome = exc.status, exc.code
            value = {"error": outcome}
        LOG.info("status=%s outcome=%s", status, outcome)
        self.respond(status, value)

    def do_GET(self):
        if self.path == "/":
            self.respond(200, Path(__file__).with_name("local_demo.html").read_bytes(), "text/html")
        else:
            self.handle_api()

    def do_POST(self):
        self.handle_api()


def demo_passwords():
    # Support plain, URL-safe values in the project's .env without extra dependencies.
    path = Path(__file__).with_name(".env")
    values = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            match = re.fullmatch(r"(DEMO_[A-Z]+_PASSWORD)=([A-Za-z0-9_-]+)", line)
            if match:
                values[match[1]] = match[2]
    return {
        name: os.environ.get(key, values.get(key, ""))
        for name in ACCOUNTS
        for key in [f"DEMO_{name.upper()}_PASSWORD"]
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--open", action="store_true", help="open the demo in the default browser")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    with ThreadingHTTPServer((HOST, PORT), Handler) as server:
        server.store = DemoStore(demo_passwords())
        url = f"http://{HOST}:{PORT}/"
        print(f"Local admissions demo: {url}", flush=True)
        if args.open:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
