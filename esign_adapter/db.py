"""SQLAlchemy 2 models. Every business table carries the platform columns."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from esign_adapter.contracts import EsignFlowStatus, SignerStatus


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class BusinessColumns:
    """id / org_id / site_id / audit columns / soft delete, shared by all tables."""

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    org_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    site_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
                                                 default=utcnow, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
                                                 default=utcnow, onupdate=utcnow,
                                                 nullable=False)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True),
                                                        nullable=True)


class EsignFlowRow(BusinessColumns, Base):
    __tablename__ = "esign_flow"

    flow_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    file_key: Mapped[str] = mapped_column(String(255), nullable=False)
    callback_url: Mapped[str] = mapped_column(Text, nullable=False)
    expire_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False,
                                        default=EsignFlowStatus.SENT.value)
    cancelled_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    signed_file_key: Mapped[str | None] = mapped_column(String(255), nullable=True)

    signers: Mapped[list["EsignSignerRow"]] = relationship(
        back_populates="flow", cascade="all, delete-orphan", lazy="selectin",
        order_by="EsignSignerRow.position")


class EsignSignerRow(BusinessColumns, Base):
    __tablename__ = "esign_signer"
    __table_args__ = (UniqueConstraint("flow_id", "signer_id", name="uq_esign_signer_flow_signer"),)

    flow_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("esign_flow.flow_id", ondelete="CASCADE"), nullable=False,
        index=True)
    signer_id: Mapped[str] = mapped_column(String(64), nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    mobile: Mapped[str] = mapped_column(String(32), nullable=False)
    id_number: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False,
                                        default=SignerStatus.PENDING.value)
    signed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    viewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    flow: Mapped[EsignFlowRow] = relationship(back_populates="signers")


class EsignEventRow(BusinessColumns, Base):
    __tablename__ = "esign_event"
    __table_args__ = (UniqueConstraint("event_id", name="uq_esign_event_event_id"),)

    event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    flow_id: Mapped[str] = mapped_column(String(128), unique=False, nullable=False, index=True)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    signer_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    signature_valid: Mapped[bool] = mapped_column(default=True, nullable=False)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


Index("ix_esign_event_flow_type", EsignEventRow.flow_id, EsignEventRow.type)


class EsignFieldRow(BusinessColumns, Base):
    __tablename__ = "esign_sign_field"

    flow_id: Mapped[str] = mapped_column(String(128), unique=False, nullable=False, index=True)
    signer_id: Mapped[str] = mapped_column(String(64), nullable=False)
    page: Mapped[int] = mapped_column(Integer, nullable=False)
    x: Mapped[int] = mapped_column(Integer, nullable=False)
    y: Mapped[int] = mapped_column(Integer, nullable=False)
    width: Mapped[int] = mapped_column(Integer, nullable=False)
    height: Mapped[int] = mapped_column(Integer, nullable=False)
    field_type: Mapped[str] = mapped_column(String(16), nullable=False, default="signature")
