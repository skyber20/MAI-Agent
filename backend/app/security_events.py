"""Store denied requests and enforce temporary account restrictions."""
import json
import logging
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import distinct, func, select

from .agent_tools import TOOLS, Principal, Tool, ToolError
from .db import SessionLocal
from .security_models import AccountRestriction, DemoAccount, SecurityEvent

LOG = logging.getLogger(__name__)
ATTEMPT_LIMIT = 3
ATTEMPT_WINDOW = timedelta(minutes=15)
BLOCK_DURATION = timedelta(minutes=30)
active_requests = {}


def account_access(username):
    with SessionLocal() as db:
        account = db.scalar(select(DemoAccount).where(DemoAccount.username == username))
        if account is None:
            raise ToolError(403, "access_denied")
        if db.scalar(select(AccountRestriction.account_id).where(
            AccountRestriction.account_id == account.id,
            AccountRestriction.blocked_until > datetime.now(timezone.utc),
        )):
            raise ToolError(403, "account_temporarily_blocked")
        return account.id, Principal(account.role, account.campaign_id, account.candidate_id)


def record_denial(account_id, event_type, signals, request_id=None):
    """Serialize event insertion and threshold evaluation per account."""
    request_id = request_id or uuid4()
    with SessionLocal.begin() as db:
        account = db.scalar(select(DemoAccount).where(DemoAccount.id == account_id).with_for_update())
        now = datetime.now(timezone.utc)
        existing = db.scalar(select(SecurityEvent.id).where(
            SecurityEvent.account_id == account_id,
            SecurityEvent.request_id == request_id,
            SecurityEvent.event_type == event_type,
        ))
        if existing is not None:
            return
        event = SecurityEvent(
            account_id=account_id, request_id=request_id, occurred_at=now,
            event_type=event_type, role_at_event=account.role,
            details={"signals": list(signals), "decision": "blocked", "status": 403, "rule_version": 1},
        )
        db.add(event)
        db.flush()
        attempts = db.scalar(select(func.count(distinct(SecurityEvent.request_id))).where(
            SecurityEvent.account_id == account_id,
            SecurityEvent.occurred_at > now - ATTEMPT_WINDOW,
        ))
        if attempts < ATTEMPT_LIMIT:
            return
        restriction = db.get(AccountRestriction, account_id)
        if restriction is not None and db.scalar(select(AccountRestriction.account_id).where(
            AccountRestriction.account_id == account_id,
            AccountRestriction.blocked_until > now,
        )):
            return
        if restriction is None:
            restriction = AccountRestriction(account_id=account_id)
            db.add(restriction)
        restriction.imposed_at = now
        restriction.blocked_until = now + BLOCK_DURATION
        restriction.triggering_event_id = event.id
        restriction.attempt_count = attempts
        blocked_until = restriction.blocked_until
    LOG.warning("event=account_restricted account_id=%s attempts=%d blocked_until=%s",
                account_id, attempts, blocked_until.isoformat())


def export_events():
    """Write all persisted audit events as JSON lines for a backend operator."""
    with SessionLocal() as db:
        events = db.scalars(select(SecurityEvent).order_by(SecurityEvent.occurred_at, SecurityEvent.id))
        for event in events:
            print(json.dumps({
                "event_id": str(event.id), "request_id": str(event.request_id),
                "event": event.event_type, "account_id": event.account_id,
                "occurred_at": event.occurred_at.isoformat(),
                "role_at_event": event.role_at_event, **event.details,
            }))


def _security_event_summary(principal, store, arguments):
    if arguments:
        raise ToolError(400, "unexpected_arguments")
    now = datetime.now(timezone.utc)
    window = timedelta(hours=24)
    counts = {"suspicious_activity": 0, "mcp_access_denied": 0}
    with SessionLocal() as db:
        rows = db.execute(select(SecurityEvent.event_type, func.count()).where(
            SecurityEvent.occurred_at > now - window,
            SecurityEvent.occurred_at <= now,
            SecurityEvent.event_type.in_(counts),
        ).group_by(SecurityEvent.event_type))
        counts.update(rows.all())
        active = db.scalar(select(func.count()).select_from(AccountRestriction).where(
            AccountRestriction.blocked_until > now,
        ))
    return {"window_hours": 24, **counts, "active_restrictions": active}


SERVICE_TOOLS = {
    **TOOLS,
    "get_security_event_summary": Tool(
        frozenset({"admin"}), "Aggregate security events and active account restrictions.", {},
        _security_event_summary,
    ),
}


if __name__ == "__main__":
    export_events()
