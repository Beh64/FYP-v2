import json
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import config, keys
from ..db import get_db
from ..models import Email, KeyVersion

router = APIRouter(prefix="/api", tags=["public"])


class Verify(BaseModel):
    receipt: str
    signature: str


@router.post("/public/verify")
def verify(body: Verify, db: Session = Depends(get_db)):
    try:
        data = json.loads(body.receipt)
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        key_id = data["key_id"]
    except Exception:
        return {"genuine": False, "message": "That is not a receipt SPG issued."}
    ok, msg = keys.verify_receipt(db, str(key_id), canonical, body.signature.strip())
    return {"genuine": ok, "message": msg, "key_id": key_id}


@router.get("/public/keys")
def public_keys(db: Session = Depends(get_db)):
    return [{"key_id": k.id, "status": k.status, "public_key": k.public_key, "alg": "Ed25519"}
            for k in db.scalars(select(KeyVersion).where(KeyVersion.purpose == "RECEIPT_SIGNING").order_by(KeyVersion.created_at))]


@router.get("/dev/emails")
def dev_emails(to: str = "", db: Session = Depends(get_db)):
    """Stand-in for Mailpit when SPG runs without Docker. Disabled when DEV_INBOX=0."""
    if not config.DEV_INBOX:
        raise HTTPException(404, "Not found")
    stmt = select(Email).order_by(Email.id.desc()).limit(50)
    if to:
        stmt = stmt.where(Email.to == to)
    return [{"id": e.id, "to": e.to, "subject": e.subject, "body": e.body, "status": e.status, "at": e.created_at.isoformat(timespec="seconds")} for e in db.scalars(stmt)]


@router.get("/health")
def health():
    return {"ok": True, "service": "spg-api"}
