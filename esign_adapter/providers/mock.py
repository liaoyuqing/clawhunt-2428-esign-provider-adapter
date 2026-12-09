"""MockEsignProvider: a local, database backed implementation of EsignProvider.

Flow state lives in three tables (esign_flow / esign_signer / esign_event);
the developer endpoint advances a flow step by step and posts a signed
callback to the flow callback_url after every state change.
"""
from __future__ import annotations

import hashlib
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from esign_adapter.contracts import (
    CreateFlowResult,
    EsignErrorCode,
    EsignEvent,
    EsignEventType,
    EsignFlowStatus,
    EsignProviderError,
    FlowState,
    SignedFile,
    Signer,
    SignerState,
    SignerStatus,
    SignField,
)
from esign_adapter.db import EsignEventRow, EsignFieldRow, EsignFlowRow, EsignSignerRow, utcnow
from esign_adapter.logging_setup import log_event
from esign_adapter.security import check_signature, sign_headers
from esign_adapter.tenant import TenantContext

ADVANCE_STEPS: dict[str, EsignEventType] = {
    "view": EsignEventType.SIGNER_VIEWED,
    "sign": EsignEventType.SIGNER_SIGNED,
    "reject": EsignEventType.SIGNER_REJECTED,
    "cancel": EsignEventType.FLOW_CANCELLED,
    "expire": EsignEventType.FLOW_EXPIRED,
}
TERMINAL = {
    EsignFlowStatus.COMPLETED.value,
    EsignFlowStatus.REJECTED.value,
    EsignFlowStatus.EXPIRED.value,
    EsignFlowStatus.CANCELLED.value,
}


def _bad(message: str, status: int = 400) -> EsignProviderError:
    return EsignProviderError(EsignErrorCode.ESIGN_BAD_REQUEST, message, http_status=status)


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


class MockEsignProvider:
    """Local provider used in dev/test and as the reference implementation."""

    name = "mock"

    def __init__(self, session_factory: sessionmaker[Session], *,
                 callback_secret: str = "",
                 callback_client: httpx.Client | None = None,
                 callback_timeout: float = 10.0) -> None:
        self._session_factory = session_factory
        self.callback_secret = callback_secret
        self._callback_client = callback_client
        self._callback_client_factory = None
        self.callback_timeout = callback_timeout
        self.callbacks_sent: list[dict[str, object]] = []
        self._pending_rows: list[EsignEventRow] = []

    def _flush_events(self, session: Session) -> list[EsignEventRow]:
        rows, self._pending_rows = self._pending_rows, []
        for row in rows:
            session.add(row)
        return rows

    # -- contract -------------------------------------------------------
    def create_flow(self, file_key: str, signers: list[Signer], sign_fields: list[SignField],
                    callback_url: str, expire_at: datetime | None = None, *,
                    tenant: TenantContext | None = None) -> CreateFlowResult:
        if not signers:
            raise _bad("at least one signer is required")
        signer_ids = [s.signer_id for s in signers]
        if len(set(signer_ids)) != len(signer_ids):
            raise _bad("duplicate signer_id in signers")
        unknown = sorted({f.signer_id for f in sign_fields} - set(signer_ids))
        if unknown:
            raise _bad("sign field refers to unknown signer: " + ",".join(unknown))
        ctx = tenant or TenantContext.default()
        flow_id = "mockflow_" + uuid.uuid4().hex[:20]
        expire = _as_utc(expire_at)
        with self._session_factory() as session, session.begin():
            row = EsignFlowRow(
                org_id=ctx.org_id, site_id=ctx.site_id, created_by=ctx.actor,
                flow_id=flow_id, provider=self.name, file_key=file_key,
                callback_url=callback_url, expire_at=expire,
                status=EsignFlowStatus.SENT.value,
            )
            session.add(row)
            for position, signer in enumerate(signers):
                session.add(EsignSignerRow(
                    org_id=ctx.org_id, site_id=ctx.site_id, created_by=ctx.actor,
                    flow_id=flow_id, signer_id=signer.signer_id, position=position,
                    name=signer.name, mobile=signer.mobile, id_number=signer.id_number,
                    status=SignerStatus.PENDING.value,
                ))
            for field_ in sign_fields:
                session.add(EsignFieldRow(
                    org_id=ctx.org_id, site_id=ctx.site_id, created_by=ctx.actor,
                    flow_id=flow_id, signer_id=field_.signer_id, page=field_.page,
                    x=int(field_.x), y=int(field_.y), width=int(field_.width),
                    height=int(field_.height), field_type=field_.field_type,
                ))
        log_event("mock_flow_created", "mock flow created", flow_id=flow_id,
                  payload={"signers": len(signers), "fields": len(sign_fields),
                           "signer_mobiles": [s.mobile for s in signers],
                           "signer_id_numbers": [s.id_number for s in signers],
                           "expire_at": expire.isoformat() if expire else None})
        return CreateFlowResult(flow_id=flow_id, status=EsignFlowStatus.SENT)

    def get_flow(self, flow_id: str) -> FlowState:
        with self._session_factory() as session:
            row = self._load(session, flow_id)
            self._expire_if_due(session, row)
            return FlowState(
                flow_id=row.flow_id,
                status=EsignFlowStatus(row.status),
                created_at=_as_utc(row.created_at),
                expire_at=_as_utc(row.expire_at),
                signers=[SignerState(signer_id=s.signer_id,
                                     status=SignerStatus(s.status),
                                     signed_at=_as_utc(s.signed_at),
                                     updated_at=_as_utc(s.updated_at))
                         for s in row.signers],
            )

    def _expire_if_due(self, session: Session, row: EsignFlowRow) -> None:
        due = row.expire_at is not None and _as_utc(row.expire_at) <= utcnow()
        if due and row.status not in TERMINAL:
            row.status = EsignFlowStatus.EXPIRED.value
            session.commit()
            log_event("mock_flow_expired", "mock flow expired by time", flow_id=row.flow_id)

    def _load(self, session: Session, flow_id: str) -> EsignFlowRow:
        row = session.scalar(select(EsignFlowRow).where(EsignFlowRow.flow_id == flow_id,
                                                       EsignFlowRow.deleted_at.is_(None)))
        if row is None:
            raise _bad(f"flow not found: {flow_id}", status=404)
        return row
    def download_signed(self, flow_id: str) -> SignedFile:
        with self._session_factory() as session:
            row = self._load(session, flow_id)
            status = row.status
            signers = [(s.signer_id, s.name, s.signed_at) for s in row.signers]
        if status != EsignFlowStatus.COMPLETED.value:
            raise _bad("signed file is only available after flow_completed", status=409)
        lines = [f"flow_id={flow_id}", f"provider={self.name}", "signers="]
        for signer_id, name, signed_at in signers:
            stamp = _as_utc(signed_at).isoformat() if signed_at else "-"
            lines.append(f"  - {signer_id} {name} signed_at={stamp}")
        body = ("\n".join(lines) + "\n").encode("utf-8")
        manifest = hashlib.sha256(body).hexdigest()[:16]
        return SignedFile(flow_id=flow_id, filename=f"{flow_id}_signed.txt",
                          content_type="text/plain; charset=utf-8", content=body,
                          sha256_prefix=manifest)

    def cancel_flow(self, flow_id: str, reason: str) -> None:
        with self._session_factory() as session, session.begin():
            row = self._load(session, flow_id)
            if row.status in TERMINAL:
                raise _bad(f"flow already {row.status}, cannot cancel", status=409)
            row.status = EsignFlowStatus.CANCELLED.value
            row.cancelled_reason = reason
        log_event("mock_flow_cancelled", "mock flow cancelled", flow_id=flow_id,
                  payload={"reason": reason})

    def urge(self, flow_id: str, signer_id: str) -> None:
        with self._session_factory() as session:
            row = self._load(session, flow_id)
            target = next((s for s in row.signers if s.signer_id == signer_id), None)
            if target is None:
                raise _bad(f"signer not found in flow: {signer_id}", status=404)
            if target.status != SignerStatus.PENDING.value:
                raise _bad(f"signer {signer_id} is {target.status}, urge not applicable",
                           status=409)
        log_event("mock_urge", "mock urge recorded", flow_id=flow_id, signer_id=signer_id)
        self.callbacks_sent.append({"kind": "urge", "flow_id": flow_id,
                                    "signer_id": signer_id})

    def verify_callback(self, headers: Mapping[str, str], raw_body: bytes) -> EsignEvent:
        check_signature(self.callback_secret, headers, raw_body)
        import json
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _bad("callback body is not valid JSON") from exc
        try:
            occurred = datetime.fromisoformat(str(data["occurred_at"]))
        except (KeyError, ValueError) as exc:
            raise _bad("callback body misses occurred_at") from exc
        try:
            return EsignEvent(event_id=str(data["event_id"]), flow_id=str(data["flow_id"]),
                              type=EsignEventType(data["type"]),
                              signer_id=data.get("signer_id"), occurred_at=occurred)
        except KeyError as exc:
            raise _bad(f"callback body misses field {exc}") from exc
        except ValueError as exc:
            raise _bad("callback event type is not one of the six allowed types") from exc

    # -- mock only: developer progress endpoint --------------------------
    def advance(self, flow_id: str, step: str, signer_id: str | None = None,
                reason: str | None = None) -> dict[str, object]:
        """Move a mock flow one step forward and deliver a signed callback."""
        event_type = ADVANCE_STEPS.get(step)
        if event_type is None:
            raise _bad(f"unknown step {step}; allowed: " + ",".join(ADVANCE_STEPS))
        with self._session_factory() as session, session.begin():
            row = self._load(session, flow_id)
            if row.status in TERMINAL:
                raise _bad(f"flow is already {row.status}", status=409)
            target = None
            if event_type in {EsignEventType.SIGNER_VIEWED, EsignEventType.SIGNER_SIGNED,
                              EsignEventType.SIGNER_REJECTED} or step == "urge":
                target = self._next_signers(row, signer_id)
            emitted = self._apply(row, event_type, step, target, reason)
            self._flush_events(session)
            callback_url = row.callback_url
            snapshot = {"flow_id": row.flow_id, "status": row.status}
        delivered = [self._deliver(callback_url, event) for event in emitted]
        log_event("mock_flow_advanced", "mock flow advanced", flow_id=flow_id,
                  status=snapshot["status"],
                  payload={"step": step, "events": [str(e.type) for e in emitted],
                           "callbacks": [d["status_code"] for d in delivered]})
        return {"flow_id": flow_id, "flow_status": snapshot["status"],
                "events": [{"event_id": e.event_id, "type": str(e.type),
                            "signer_id": e.signer_id, "occurred_at": e.occurred_at.isoformat()}
                           for e in emitted], "callbacks": delivered}
    # -- internals ------------------------------------------------------
    @staticmethod
    def _next_signers(row: EsignFlowRow, signer_id: str | None) -> list[EsignSignerRow]:
        if signer_id is not None:
            found = next((s for s in row.signers if s.signer_id == signer_id), None)
            if found is None:
                raise _bad(f"signer not found in flow: {signer_id}", status=404)
            return [found]
        for signer in row.signers:
            if signer.status != SignerStatus.SIGNED.value:
                return [signer]
        raise _bad("every signer already signed", status=409)

    def _apply(self, row: EsignFlowRow, event_type: EsignEventType, step: str,
               targets: list[EsignSignerRow], reason: str | None) -> list[EsignEvent]:
        now = utcnow()
        events = [self._record(row, event_type, targets[0].signer_id if targets else None, now)]
        if event_type is EsignEventType.SIGNER_VIEWED:
            for signer in targets:
                signer.status = SignerStatus.VIEWED.value
                signer.viewed_at = now
            if row.status == EsignFlowStatus.SENT.value:
                row.status = EsignFlowStatus.IN_PROGRESS.value
        elif event_type is EsignEventType.SIGNER_SIGNED:
            for signer in targets:
                signer.status = SignerStatus.SIGNED.value
                signer.signed_at = now
            row.status = EsignFlowStatus.IN_PROGRESS.value
            if all(s.status == SignerStatus.SIGNED.value for s in row.signers):
                row.status = EsignFlowStatus.COMPLETED.value
                row.signed_file_key = f"mock-signed/{row.flow_id}.txt"
                events.append(self._record(row, EsignEventType.FLOW_COMPLETED, None, now))
        elif event_type is EsignEventType.SIGNER_REJECTED:
            for signer in targets:
                signer.status = SignerStatus.REJECTED.value
            row.status = EsignFlowStatus.REJECTED.value
            row.cancelled_reason = reason or "signer rejected"
        elif event_type is EsignEventType.FLOW_CANCELLED:
            row.status = EsignFlowStatus.CANCELLED.value
            row.cancelled_reason = reason or "cancelled by operator"
        elif event_type is EsignEventType.FLOW_EXPIRED:
            row.status = EsignFlowStatus.EXPIRED.value
        return events

    def _record(self, row: EsignFlowRow, event_type: EsignEventType,
                signer_id: str | None, occurred: datetime) -> EsignEvent:
        event_id = "evt_" + uuid.uuid4().hex[:24]
        self._pending_rows = getattr(self, "_pending_rows", [])
        self._pending_rows.append(EsignEventRow(
            org_id=row.org_id, site_id=row.site_id, created_by=row.created_by,
            event_id=event_id, flow_id=row.flow_id, type=event_type.value,
            signer_id=signer_id, occurred_at=occurred,
            raw_payload={"source": "mock-advance"},
        ))
        return EsignEvent(event_id=event_id, flow_id=row.flow_id, type=event_type,
                          signer_id=signer_id, occurred_at=occurred)

    def _deliver(self, callback_url: str, event: EsignEvent) -> dict[str, object]:
        import json
        body = json.dumps({"event_id": event.event_id, "flow_id": event.flow_id,
                           "type": str(event.type), "signer_id": event.signer_id,
                           "occurred_at": event.occurred_at.isoformat()},
                          ensure_ascii=False).encode("utf-8")
        headers = {"content-type": "application/json"}
        headers.update(sign_headers(self.callback_secret, body, event_id=event.event_id))
        record: dict[str, object] = {"event_id": event.event_id, "url": callback_url,
                                "flow_id": event.flow_id, "type": str(event.type)}
        try:
            if self._callback_client_factory is not None:
                response = self._callback_client_factory().post(callback_url, content=body, headers=headers)
            elif self._callback_client is not None:
                response = self._callback_client.post(callback_url, content=body, headers=headers)
            else:
                with httpx.Client(timeout=self.callback_timeout) as client:
                    response = client.post(callback_url, content=body, headers=headers)
            record["status_code"] = response.status_code
            record["ok"] = response.is_success
        except httpx.HTTPError as exc:
            record["status_code"] = 0
            record["ok"] = False
            record["error"] = type(exc).__name__
        self.callbacks_sent.append(record)
        return record




class CallbackLander:
    """Post a callback into an in-process ASGI app, synchronously."""

    def __init__(self, app: object) -> None:
        self._app = app

    def handle(self, request: httpx.Request) -> httpx.Response:
        import asyncio

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": request.method,
            "scheme": "http",
            "path": request.url.path,
            "raw_path": request.url.raw_path.split(b"?")[0],
            "query_string": request.url.query,
            "root_path": "",
            "headers": [(k.lower(), v) for k, v in request.headers.raw],
            "client": ("in-process", 0),
            "server": ("in-process", 80),
        }
        body = request.content
        messages: list[dict[str, object]] = []

        async def receive() -> dict[str, object]:
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message: dict[str, object]) -> None:
            messages.append(message)

        _run_sync(self._app(scope, receive, send))  # type: ignore[operator]

        status, headers, payload = 500, [], b""
        for message in messages:
            if message["type"] == "http.response.start":
                status = int(message["status"])
                headers = [(k.decode("latin-1"), v.decode("latin-1"))
                           for k, v in message.get("headers", [])]
            elif message["type"] == "http.response.body":
                payload += message.get("body", b"")
        return httpx.Response(status, headers=headers, content=payload)

    @property
    def client(self) -> "_CallbackClientFactory":
        return _CallbackClientFactory(self)


def _run_sync(awaitable: object) -> None:
    """Run a coroutine to completion, also when a loop is already running."""
    import asyncio
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(awaitable)  # type: ignore[arg-type]
        return
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(asyncio.run, awaitable).result()  # type: ignore[arg-type]


class _CallbackClientFactory:
    """Build one short lived httpx client routed through the lander."""

    def __init__(self, lander: CallbackLander) -> None:
        self._lander = lander

    def __call__(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self._lander.handle))