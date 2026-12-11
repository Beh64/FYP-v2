"""Tamper-evident audit log: every row stores the hash of the row before it (hash chain)."""
import json
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from spgcommon.crypto import sha256_hex
from .models import AuditEvent, now

GENESIS = "0" * 64


def _digest(prev: str, seq: int, ts: str, actor: str, action: str, target: str, detail: str) -> str:
    return sha256_hex(json.dumps([prev, seq, ts, actor, action, target, detail], separators=(",", ":")))


def lock(db: Session) -> None:
    """Take the one global write lock for the rest of this transaction. PostgreSQL: an advisory lock that is released at commit.
    SQLite (demo only): db.py already starts every transaction with BEGIN IMMEDIATE, so the write lock is held from the first statement.
    There is deliberately no Python-level lock as well: a thread lock plus a database lock taken in a different order can deadlock
    when two payments finish at the same moment."""
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(4242)"))


def record(db: Session, actor: str, action: str, target: str = "", detail: dict | None = None) -> AuditEvent:
    """Add an audit row in the caller's transaction, so the log and the change it describes commit together."""
    lock(db)
    last = db.scalars(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1)).first()
    prev, seq = (last.hash, last.seq + 1) if last else (GENESIS, 1)
    ts = now().isoformat(timespec="seconds")
    d = json.dumps(detail or {}, sort_keys=True, separators=(",", ":"))
    ev = AuditEvent(seq=seq, ts=ts, actor=actor, action=action, target=target, detail=d, prev_hash=prev,
                    hash=_digest(prev, seq, ts, actor, action, target, d))
    db.add(ev)
    db.flush()
    return ev


def install_append_only(engine) -> None:
    """The database itself refuses UPDATE, DELETE and TRUNCATE on audit_events. Someone with database admin rights can still
    drop these triggers, which is why every row also carries the hash of the row before it (verify_chain)."""
    name = engine.dialect.name
    with engine.begin() as c:
        if name == "sqlite":
            for ev in ("UPDATE", "DELETE"):
                c.exec_driver_sql(f"CREATE TRIGGER IF NOT EXISTS audit_no_{ev.lower()} BEFORE {ev} ON audit_events "
                                  "BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END")
        elif name == "postgresql":
            c.exec_driver_sql("CREATE OR REPLACE FUNCTION audit_append_only() RETURNS trigger AS $$ "
                              "BEGIN RAISE EXCEPTION 'audit_events is append-only'; END $$ LANGUAGE plpgsql")
            c.exec_driver_sql("DROP TRIGGER IF EXISTS audit_no_change ON audit_events")
            c.exec_driver_sql("CREATE TRIGGER audit_no_change BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION audit_append_only()")
            c.exec_driver_sql("DROP TRIGGER IF EXISTS audit_no_truncate ON audit_events")
            c.exec_driver_sql("CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only()")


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
