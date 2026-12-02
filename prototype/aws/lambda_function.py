"""API Gateway HTTP API v2 handler for the admissions agent."""
import json
import logging
import os
from functools import lru_cache

from agent_tools import Principal, ToolError, call_tool, list_tools, valid_id

LOG = logging.getLogger(__name__)
TOOLS_SCOPE = "agent/tools"


class DynamoStore:
    def __init__(self, client):
        self.client = client

    def _get(self, table_env, key, fields):
        return self.client.get_item(
            TableName=os.environ[table_env],
            Key={name: {"S": value} for name, value in key.items()},
            ProjectionExpression=", ".join(f"#{name}" for name in fields),
            ExpressionAttributeNames={f"#{name}": name for name in fields},
            ConsistentRead=True,
        ).get("Item", {})

    def principal(self, subject):
        item = self._get(
            "PRINCIPALS_TABLE", {"subject": subject},
            ("active", "role", "campaign_id", "candidate_id"),
        )
        if item.get("active", {}).get("BOOL") is not True:
            return None
        return Principal(
            role=item.get("role", {}).get("S", ""),
            campaign_id=item.get("campaign_id", {}).get("S"),
            candidate_id=item.get("candidate_id", {}).get("S"),
        )

    def results(self, campaign_id, candidate_id):
        item = self._get(
            "RESULTS_TABLE",
            {"campaign_id": campaign_id, "candidate_id": candidate_id},
            ("status", "total_score"),
        )
        if not item:
            return None
        return {
            "status": item["status"]["S"],
            "total_score": int(item["total_score"]["N"]),
        }


@lru_cache(maxsize=1)
def _store():
    import boto3

    return DynamoStore(boto3.client("dynamodb"))


def _identity(event):
    jwt = event.get("requestContext", {}).get("authorizer", {}).get("jwt", {})
    claims = jwt.get("claims", {})
    subject = claims.get("sub")
    if (
        claims.get("iss") != os.environ["JWT_ISSUER"]
        or not isinstance(subject, str)
        or not subject
        or len(subject.encode("utf-8")) > 2048
        or TOOLS_SCOPE not in jwt.get("scopes", [])
    ):
        raise ToolError(401, "authentication_required")
    return subject


def _valid_principal(principal):
    if principal is None or principal.role not in {"applicant", "staff", "admin"}:
        return False
    if not valid_id(principal.campaign_id):
        return False
    return principal.role != "applicant" or valid_id(principal.candidate_id)


def _response(status, payload):
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps(payload, ensure_ascii=False),
    }


def _call(event, principal, store):
    raw = event.get("body")
    if event.get("isBase64Encoded") or not isinstance(raw, str) or len(raw) > 4096:
        raise ToolError(400, "invalid_body")
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        raise ToolError(400, "invalid_body") from None
    return call_tool(principal, store, body)


def lambda_handler(event, context):
    request_id = getattr(context, "aws_request_id", "-")
    try:
        route = event.get("routeKey")
        if event.get("version") != "2.0" or route not in {"GET /tools", "POST /tools/call"}:
            raise ToolError(404, "route_not_found")
        subject = _identity(event)
        store = _store()
        principal = store.principal(subject)
        if not _valid_principal(principal):
            raise ToolError(403, "access_denied")
        if route == "GET /tools":
            result = {"tools": list_tools(principal)}
        else:
            result = {"result": _call(event, principal, store)}
        LOG.info("agent_request request_id=%s route=%s role=%s status=200", request_id, route, principal.role)
        return _response(200, result)
    except ToolError as exc:
        LOG.info("agent_request request_id=%s status=%d outcome=%s", request_id, exc.status, exc.code)
        return _response(exc.status, {"error": exc.code})
    except Exception as exc:
        LOG.error("agent_request request_id=%s status=500 error_type=%s", request_id, type(exc).__name__)
        return _response(500, {"error": "internal_error"})
