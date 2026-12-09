"""Tamper-evident audit log: every row stores the hash of the row before it (hash chain)."""
import json, threading
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from spgcommon.crypto import sha256_hex
from .models import AuditEvent, now

_lock = threading.Lock()
GENESIS = "0" * 64


def _digest(prev: str, seq: int, ts: str, actor: str, action: str, target: str, detail: str) -> str:
    return sha256_hex(json.dumps([prev, seq, ts, actor, action, target, detail], separators=(",", ":")))


def record(db: Session, actor: str, action: str, target: str = "", detail: dict | None = None) -> AuditEvent:
    """Add an audit row in the caller's transaction, so the log and the change it describes commit together."""
    with _lock:
        if db.bind.dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(4242)"))
        last = db.scalars(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1)).first()
        prev, seq = (last.hash, last.seq + 1) if last else (GENESIS, 1)
        ts = now().isoformat(timespec="seconds")
        d = json.dumps(detail or {}, sort_keys=True, separators=(",", ":"))
        ev = AuditEvent(seq=seq, ts=ts, actor=actor, action=action, target=target, detail=d, prev_hash=prev,
                        hash=_digest(prev, seq, ts, actor, action, target, d))
        db.add(ev)
        db.flush()
        return ev


def verify_chain(db: Session) -> dict:
    prev, n = GENESIS, 0
    for ev in db.scalars(select(AuditEvent).order_by(AuditEvent.seq)):
        n += 1
        if ev.seq != n:
            return {"ok": False, "entries": n, "broken_at": n, "reason": "a row is missing"}
        if ev.prev_hash != prev or ev.hash != _digest(prev, ev.seq, ev.ts, ev.actor, ev.action, ev.target, ev.detail):
            return {"ok": False, "entries": n, "broken_at": ev.seq, "reason": "row was changed"}
        prev = ev.hash
    return {"ok": True, "entries": n, "broken_at": None, "reason": ""}
