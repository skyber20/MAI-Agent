import secrets
import time
from threading import RLock

from .agent_tools import Principal, ToolError

ACCOUNTS = ("alice", "bob", "staff", "admin")


class DemoStore:
    def __init__(self, passwords, lookup=None):
        self.lock = RLock()
        self.lookup = lookup
        self.passwords = passwords
        self.users = {
            "alice": Principal("applicant", "2026", "A"),
            "bob": Principal("applicant", "2026", "B"),
            "staff": Principal("staff", "2026", None),
            "admin": Principal("admin", "2026", None),
        }
        self.sessions = {}
        self.chats = {}

    def results(self, campaign_id, candidate_id):
        score = {("2026", "A"): 270, ("2026", "B"): 255, ("other", "C"): 300}.get(
            (campaign_id, candidate_id)
        )
        return None if score is None else {"status": "demo", "total_score": score}

    def login(self, data):
        if not isinstance(data, dict) or set(data) != {"username", "password"}:
            raise ToolError(400, "invalid_body")
        username = data.get("username")
        supplied = data.get("password")
        if not isinstance(username, str) or username not in self.users or not isinstance(supplied, str):
            raise ToolError(401, "invalid_credentials")
        expected = self.passwords.get(username, "")
        try:
            supplied_bytes = supplied.encode()
        except UnicodeEncodeError:
            raise ToolError(401, "invalid_credentials") from None
        if (
            len(expected.strip()) < 16
            or list(self.passwords.values()).count(expected) != 1
            or not secrets.compare_digest(supplied_bytes, expected.encode())
        ):
            raise ToolError(401, "invalid_credentials")
        identity = self._identity(username)
        now = time.monotonic()
        token = secrets.token_urlsafe(32)
        with self.lock:
            for key, (_, expires, _) in list(self.sessions.items()):
                if expires <= now:
                    self.revoke(key)
            self.sessions[token] = (username, now + 3600, identity)
        return {"token": token, "role": identity[1].role}

    def _identity(self, username):
        if self.lookup is None:
            return username, self.users[username]
        return self.lookup(username)

    def revoke(self, token):
        with self.lock:
            self.sessions.pop(token, None)
            for chat_id, (owner, _) in list(self.chats.items()):
                if owner == token:
                    self.chats.pop(chat_id, None)

    def bind(self, chat_id, token):
        with self.lock:
            self.authenticate(token)
            self.chats[chat_id] = (token, secrets.token_urlsafe(32))

    def authenticate(self, token, *, for_logout=False):
        with self.lock:
            session = self.sessions.get(token)
            if session is None:
                raise ToolError(401, "authentication_required")
            username, expires, identity = session
            if expires <= time.monotonic():
                self.revoke(token)
                raise ToolError(401, "authentication_required")
        if not for_logout:
            try:
                if self._identity(username) != identity:
                    raise ToolError(401, "authentication_required")
            except ToolError as exc:
                if exc.code != "account_temporarily_blocked":
                    self.revoke(token)
                raise
        with self.lock:
            if token not in self.sessions:
                raise ToolError(401, "authentication_required")
        return username, identity[1], identity[0]
