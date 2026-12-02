import secrets
import time
from threading import Lock

from .agent_tools import Principal, ToolError

PASSWORD = "local-demo"


class DemoStore:
    def __init__(self):
        self.lock = Lock()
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
        if not isinstance(data, dict):
            raise ToolError(400, "invalid_body")
        username = data.get("username")
        if not isinstance(username, str) or username not in self.users or data.get("password") != PASSWORD:
            raise ToolError(401, "invalid_credentials")
        now = time.monotonic()
        self.sessions = {key: value for key, value in self.sessions.items() if value[1] > now}
        token = secrets.token_urlsafe(32)
        self.sessions[token] = (username, now + 3600)
        return {"token": token, "role": self.users[username].role}

    def authenticate(self, token):
        session = self.sessions.get(token)
        if session is None or session[1] <= time.monotonic():
            raise ToolError(401, "authentication_required")
        username = session[0]
        principal = self.users.get(username)
        if principal is None:
            raise ToolError(403, "access_denied")
        return username, principal
