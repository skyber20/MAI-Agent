"""MCP tool discovery and execution share the demo permissions policy."""
import logging

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError as McpToolError
from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.middleware import Middleware

from .agent_tools import TOOLS, ToolError, call_tool
from .demo_access import log_available_access, mcp_identity, store
from .security_events import active_requests, record_denial

LOG = logging.getLogger(__name__)


def identity():
    headers = get_http_headers()
    return mcp_identity(headers.get("x-mai-chat", ""), headers.get("x-mai-credential", ""))


class AccessMiddleware(Middleware):
    async def on_list_tools(self, context, call_next):
        try:
            username, current, _ = identity()
        except ToolError:
            return []
        tools = await call_next(context)
        available = [tool for tool in tools if tool.name in TOOLS and current.role in TOOLS[tool.name].roles]
        log_available_access("mcp_list", username, current, {tool.name for tool in available})
        return available

    async def on_call_tool(self, context, call_next):
        username = "-"
        name = context.message.name
        tool_label = name if name in TOOLS else "unknown"
        try:
            username, current, account_id = identity()
            if name not in TOOLS:
                raise ToolError(403, "tool_forbidden")
            if current.role not in TOOLS[name].roles:
                chat_id = get_http_headers().get("x-mai-chat", "")
                record_denial(account_id, "mcp_access_denied", ("tool_forbidden",), active_requests.get(chat_id))
                raise ToolError(403, "tool_forbidden")
            arguments = context.message.arguments or {}
            if set(arguments) != set(TOOLS[name].properties):
                raise ToolError(400, "invalid_arguments")
            result = await call_next(context)
        except ToolError as exc:
            LOG.info("event=mcp_call account=%s tool=%s status=%d outcome=%s",
                     username, tool_label, exc.status, exc.code)
            raise McpToolError(exc.code) from None
        except McpToolError:
            LOG.info("event=mcp_call account=%s tool=%s outcome=tool_error", username, tool_label)
            raise
        LOG.info("event=mcp_call account=%s tool=%s outcome=ok", username, tool_label)
        return result


mcp = FastMCP("MAI-Agent admissions tools", middleware=[AccessMiddleware()])


def run(name, arguments):
    try:
        _, current, _ = identity()
        return call_tool(current, store, {"name": name, "arguments": arguments})
    except ToolError as exc:
        LOG.info("mcp status=%d outcome=%s", exc.status, exc.code)
        raise McpToolError(exc.code) from None


@mcp.tool
def get_admissions_faq() -> dict:
    """Return general admissions information."""
    return run("get_admissions_faq", {})


@mcp.tool
def get_my_ege_results() -> dict:
    """Return the signed-in applicant's synthetic EGE status and total score. No arguments or identity questions are needed."""
    return run("get_my_ege_results", {})


@mcp.tool
def get_campaign_ege_results(candidate_id: str) -> dict:
    """Return one candidate's synthetic EGE status and total score in the signed-in staff or admin account's campaign. Ask for the candidate ID if it is missing."""
    return run("get_campaign_ege_results", {"candidate_id": candidate_id})
