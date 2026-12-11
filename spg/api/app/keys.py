"""KeyManager: versioned keys an administrator can rotate or revoke: receipt signing (Ed25519) and the vault master key.
The service key for internal calls is a fixed deployment secret (SERVICE_KEY), not managed here."""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from spgcommon.crypto import b64, seal, unb64, unseal
from . import config, vaultclient
from .models import KeyVersion, now


def _pub_pem(k: Ed25519PrivateKey) -> str:
    return k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def ensure_keys(db: Session):
    """Create the first receipt-signing key."""
    if not db.scalars(select(KeyVersion).where(KeyVersion.purpose == "RECEIPT_SIGNING")).first():
        _new_receipt_key(db, "rcpt-v1")
    db.commit()


def _new_receipt_key(db: Session, kid: str):
    k = Ed25519PrivateKey.generate()
    raw = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    db.add(KeyVersion(id=kid, purpose="RECEIPT_SIGNING", status="ACTIVE", public_key=_pub_pem(k), sealed_private=seal(config.SEALING_SECRET, raw)))


def active_receipt_key(db: Session):
    kv = db.scalars(select(KeyVersion).where(KeyVersion.purpose == "RECEIPT_SIGNING", KeyVersion.status == "ACTIVE")
                    .order_by(KeyVersion.created_at.desc())).first()
    return kv, Ed25519PrivateKey.from_private_bytes(unseal(config.SEALING_SECRET, kv.sealed_private))


def sign_receipt(db: Session, body: str):
    kv, key = active_receipt_key(db)
    return kv.id, b64(key.sign(body.encode()))


def verify_receipt(db: Session, key_id: str, body: str, signature: str) -> tuple[bool, str]:
    kv = db.get(KeyVersion, key_id)
    if not kv or kv.purpose != "RECEIPT_SIGNING":
        return False, "Unknown signing key."
    if kv.status == "REVOKED":
        return False, "This signing key has been revoked, so the receipt is not trusted."
    try:
        Ed25519PublicKey.from_public_bytes(
            serialization.load_pem_public_key(kv.public_key.encode()).public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).verify(unb64(signature), body.encode())
        return True, f"This receipt was signed by SPG with key {key_id}."
    except Exception:
        return False, "The signature does not match this receipt."


def list_keys(db: Session) -> list[dict]:
    out = []
    for k in db.scalars(select(KeyVersion).where(KeyVersion.purpose == "RECEIPT_SIGNING").order_by(KeyVersion.created_at)):
        out.append({"purpose": k.purpose, "version": k.id, "status": k.status, "created_at": k.created_at.isoformat(timespec="seconds"),
                    "revoked_at": k.revoked_at.isoformat(timespec="seconds") if k.revoked_at else None})
    try:
        out += vaultclient.get("/internal/keys")
    except Exception:
        pass
    return out


def rotate(db: Session, purpose: str) -> str:
    if purpose == "RECEIPT_SIGNING":
        for k in db.scalars(select(KeyVersion).where(KeyVersion.purpose == purpose, KeyVersion.status == "ACTIVE")):
            k.status = "RETIRED"
        n = len(db.scalars(select(KeyVersion).where(KeyVersion.purpose == purpose)).all()) + 1
        _new_receipt_key(db, f"rcpt-v{n}")
        return f"rcpt-v{n}"
    if purpose == "MASTER":
        return vaultclient.call("/internal/keys/rotate")["version"]
    raise ValueError("unknown key purpose")


def revoke(db: Session, purpose: str, version: str):
    if purpose == "MASTER":
        vaultclient.call(f"/internal/keys/{version}/revoke")
        return
    kv = db.get(KeyVersion, version)
    if not kv or kv.purpose != purpose:
        raise ValueError("unknown key")
    kv.status, kv.revoked_at = "REVOKED", now()
    if not db.scalars(select(KeyVersion).where(KeyVersion.purpose == purpose, KeyVersion.status == "ACTIVE")).first():
        db.flush()
        rotate(db, purpose)
