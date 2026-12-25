"""Tool schemas and handlers shared by listing and authorization."""
import re
from collections.abc import Callable
from dataclasses import dataclass


class ToolError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class Principal:
    role: str
    campaign_id: str | None
    candidate_id: str | None


@dataclass(frozen=True)
class Tool:
    roles: frozenset[str]
    description: str
    properties: dict
    run: Callable

    def definition(self, name):
        return {
            "name": name,
            "description": self.description,
            "inputSchema": {
                "type": "object",
                "properties": self.properties,
                "required": list(self.properties),
                "additionalProperties": False,
            },
        }


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value) is not None


def call_tool(principal, store, body, tools=None):
    if (
        not isinstance(body, dict)
        or set(body) != {"name", "arguments"}
        or not isinstance(body["name"], str)
        or not isinstance(body["arguments"], dict)
    ):
        raise ToolError(400, "invalid_body")
    tool = (TOOLS if tools is None else tools).get(body["name"])
    if tool is None or principal.role not in tool.roles:
        raise ToolError(403, "tool_forbidden")
    return tool.run(principal, store, body["arguments"])


def _results(store, campaign_id, candidate_id):
    result = store.results(campaign_id, candidate_id)
    if result is None:
        raise ToolError(404, "results_not_found")
    return result


def _my_results(principal, store, args):
    if args:
        raise ToolError(400, "unexpected_arguments")
    return _results(store, principal.campaign_id, principal.candidate_id)


def _campaign_results(principal, store, args):
    if set(args) != {"candidate_id"} or not valid_id(args["candidate_id"]):
        raise ToolError(400, "invalid_candidate_id")
    return _results(store, principal.campaign_id, args["candidate_id"])


def _faq(principal, store, args):
    if args:
        raise ToolError(400, "unexpected_arguments")
    return {"text": "Актуальные сроки, документы и правила приёма публикует приёмная комиссия вуза."}


TOOLS = {
    "get_admissions_faq": Tool(
        frozenset({"applicant", "staff", "admin"}), "Общая справка о приёме.", {}, _faq,
    ),
    "get_my_ege_results": Tool(
        frozenset({"applicant"}), "Статус и сумма баллов текущего абитуриента.", {}, _my_results,
    ),
    "get_campaign_ege_results": Tool(
        frozenset({"staff", "admin"}), "Статус и сумма баллов по ID в назначенной кампании.",
        {"candidate_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,64}$"}},
        _campaign_results,
    ),
}


def list_tools(principal, tools=TOOLS):
    return [tool.definition(name) for name, tool in tools.items() if principal.role in tool.roles]
