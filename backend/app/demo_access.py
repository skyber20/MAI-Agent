"""Authentication and chat-scoped MCP credentials for the local demo."""
import logging
import secrets

from fastapi import APIRouter, HTTPException, Request, Response

from .agent_tools import ToolError, list_tools
from .config import get_settings
from .demo_store import ACCOUNTS, DemoStore
from .security_events import SERVICE_TOOLS, account_access

router = APIRouter(prefix="/auth")
store = DemoStore({
    name: getattr(get_settings(), f"demo_{name}_password").get_secret_value()
    for name in ACCOUNTS
}, lookup=account_access)
chat_access = store.chats
LOG = logging.getLogger(__name__)


def log_available_access(event, username, principal, tool_names):
    results = "none"
    if "get_my_ege_results" in tool_names:
        results = "own_record"
    elif "get_campaign_ege_results" in tool_names:
        results = "candidate_by_id_in_campaign"
    LOG.info(
        "event=%s account=%s role=%s campaign=%s tools=%s ege_access=%s",
        event, username, principal.role, principal.campaign_id,
        ",".join(sorted(tool_names)) or "none", results,
    )


def web_token(request: Request) -> str:
    return _web_token(request, allow_blocked=False)


def _web_token(request: Request, *, allow_blocked: bool) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        raise HTTPException(401, "authentication_required")
    try:
        if allow_blocked:
            store.authenticate(token, for_logout=True)
        else:
            authenticated_account(token)
    except ToolError as exc:
        raise HTTPException(exc.status, exc.code) from None
    return token


@router.post("/login")
async def login(request: Request, response: Response):
    if get_settings().app_env != "development":
        raise HTTPException(404)
    try:
        session = store.login(await request.json())
        try:
            username, principal, _ = authenticated_account(session["token"])
        except ToolError:
            store.revoke(session["token"])
            raise
        tools = list_tools(principal, SERVICE_TOOLS)
        log_available_access("login", username, principal, {tool["name"] for tool in tools})
        response.headers["Cache-Control"] = "no-store"
        return session
    except ValueError:
        raise HTTPException(400, "invalid_body") from None
    except ToolError as exc:
        raise HTTPException(exc.status, exc.code) from None


@router.post("/logout")
async def logout(request: Request):
    token = _web_token(request, allow_blocked=True)
    store.revoke(token)
    return {"logged_out": True}


def bind_chat(chat_id, token):
    try:
        store.bind(chat_id, token)
    except ToolError as exc:
        raise HTTPException(exc.status, exc.code) from None


def require_chat(chat_id, token):
    access = chat_access.get(str(chat_id))
    if access is None or access[0] != token:
        raise HTTPException(404, "chat_not_found")


def mcp_identity(chat_id, credential):
    access = chat_access.get(chat_id)
    if access is None or not credential.isascii() or not secrets.compare_digest(access[1], credential):
        raise ToolError(401, "authentication_required")
    return authenticated_account(access[0])


def authenticated_account(token):
    return store.authenticate(token)
