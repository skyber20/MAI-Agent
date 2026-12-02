"""Service-database records for demo identities and security decisions."""
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import JSON, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


class DemoAccount(Base):
    __tablename__ = "demo_accounts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[str] = mapped_column(String(16))
    campaign_id: Mapped[str] = mapped_column(String(64))
    candidate_id: Mapped[str | None] = mapped_column(String(64))


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        UniqueConstraint("account_id", "request_id", "event_type", name="uq_security_event_request"),
        Index("ix_security_events_account_time", "account_id", "occurred_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    account_id: Mapped[str] = mapped_column(ForeignKey("demo_accounts.id"))
    request_id: Mapped[UUID] = mapped_column(Uuid)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    event_type: Mapped[str] = mapped_column(String(32))
    role_at_event: Mapped[str] = mapped_column(String(16))
    details: Mapped[dict] = mapped_column(JSON().with_variant(JSONB(), "postgresql"))


class AccountRestriction(Base):
    __tablename__ = "account_restrictions"

    account_id: Mapped[str] = mapped_column(ForeignKey("demo_accounts.id"), primary_key=True)
    imposed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    blocked_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    triggering_event_id: Mapped[UUID] = mapped_column(ForeignKey("security_events.id"))
    attempt_count: Mapped[int] = mapped_column(Integer)
