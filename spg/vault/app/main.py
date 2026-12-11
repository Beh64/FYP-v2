"""spg-vault: the only service that sees card numbers. Tokenises cards, keeps them encrypted (AES-256-GCM
envelope encryption with a versioned master key) and talks to the Simulated Acquirer."""
import json, os, re, secrets, time, threading
from datetime import datetime, timezone


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)  # naive UTC, same as the API

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import ForeignKey, LargeBinary, String, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from spgcommon import logscrub
from spgcommon.crypto import Keyring, PinnedKey, ec_verify, hmac_hex, seal, signed_headers, unseal, verify_internal

DATABASE_URL = os.getenv("VAULT_DATABASE_URL", "sqlite:///./data/vault.db")
SEALING_SECRET = os.getenv("SEALING_SECRET", "dev-sealing-secret-change-me")   # opens the shared service-key file (the vault must read it)
# Seals the vault's master keys. Only the vault host has this value, so a break-in on the app host (which has SEALING_SECRET) does not
# unlock the card database. When unset (plain dev run) the vault falls back to SEALING_SECRET.
VAULT_SEALING_SECRET = os.getenv("VAULT_SEALING_SECRET") or SEALING_SECRET
SECRETS_DIR = os.getenv("SECRETS_DIR", "./data/secrets")
ACQUIRER_URL = os.getenv("ACQUIRER_URL", "http://127.0.0.1:8002")
FINGERPRINT_SECRET = os.getenv("FINGERPRINT_SECRET", "dev-fingerprint-secret").encode()
ALLOWED_PARENTS = [o for o in os.getenv("ALLOWED_PARENT_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000").split(",") if o]
ACQUIRER_TIMEOUT = float(os.getenv("ACQUIRER_TIMEOUT", "10"))
# The acquirer is an outside party, so it gets its own key for our requests, never SPG's service key or sealing secret.
ACQUIRER_KEY = os.getenv("ACQUIRER_KEY", "dev-acquirer-key-change-me").encode()
# The acquirer's public key is pinned: a file put in place at set-up, never downloaded, so its signed replies can be trusted.
acquirer_public = PinnedKey(os.getenv("ACQUIRER_PUBLIC_KEY_FILE", "./data/acquirer/acquirer_public.pem"))

if DATABASE_URL.startswith("sqlite"):
    os.makedirs("data", exist_ok=True)
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(engine, expire_on_commit=False)
keyring = Keyring(os.path.join(SECRETS_DIR, "service_hmac.json"), SEALING_SECRET)


class Base(DeclarativeBase):
    pass


class MasterKeyVersion(Base):
    __tablename__ = "master_key_version"
    version: Mapped[str] = mapped_column(String(20), primary_key=True)
    status: Mapped[str] = mapped_column(String(10))  # ACTIVE, RETIRED, REVOKED
    sealed_key: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(nullable=True)


class DataKey(Base):
    __tablename__ = "data_key"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    wrapped_dek: Mapped[bytes] = mapped_column(LargeBinary)
    kek_version: Mapped[str] = mapped_column(ForeignKey("master_key_version.version"))


class CardToken(Base):
    __tablename__ = "card_token"
    token: Mapped[str] = mapped_column(String(40), primary_key=True)
    last4: Mapped[str] = mapped_column(String(4))
    brand: Mapped[str] = mapped_column(String(20))
    exp_month: Mapped[int]
    exp_year: Mapped[int]
    country: Mapped[str] = mapped_column(String(2))
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class EncryptedPan(Base):
    __tablename__ = "encrypted_pan"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    token: Mapped[str] = mapped_column(ForeignKey("card_token.token"), unique=True)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    dek_id: Mapped[str] = mapped_column(ForeignKey("data_key.id"))


Base.metadata.create_all(engine)
logscrub.install()

# Published test cards only (ENC-08): number -> (country, brand)
TEST_CARDS = {
    "4242424242424242": ("SG", "Visa"), "4111111111111111": ("SG", "Visa"), "5555555555554444": ("SG", "Mastercard"),
    "4000000000000002": ("SG", "Visa"), "4000000000009995": ("US", "Visa"), "4000000000009987": ("US", "Visa"),
    "4000000000000341": ("US", "Visa"), "4000000000000101": ("US", "Visa"),
    "4000056655665556": ("SG", "Visa"), "5200828282828210": ("SG", "Mastercard"), "2223003122003222": ("SG", "Mastercard"),
    "378282246310005": ("SG", "Amex"), "6011111111111117": ("SG", "Discover"), "3056930009020004": ("SG", "Diners"),
}
_cvc: dict[str, tuple[str, float]] = {}   # CVC kept in memory only, 60 s
TRUST_PROXY = os.getenv("TRUST_PROXY", "0") == "1"
_lock = threading.Lock()

app = FastAPI(title="spg-vault")


def luhn(n: str) -> bool:
    s, alt = 0, False
    for d in reversed(n):
        d = int(d)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        s, alt = s + d, not alt
    return s % 10 == 0


# ----------------------------------------------------------------- key manager
def ensure_master(db: Session):
    if not db.scalars(select(MasterKeyVersion)).first():
        db.add(MasterKeyVersion(version="kek-v1", status="ACTIVE", sealed_key=seal(VAULT_SEALING_SECRET, secrets.token_bytes(32))))
        db.commit()


def active_kek(db: Session):
    mk = db.scalars(select(MasterKeyVersion).where(MasterKeyVersion.status == "ACTIVE").order_by(MasterKeyVersion.created_at.desc())).first()
    return mk.version, unseal(VAULT_SEALING_SECRET, mk.sealed_key)


def kek_for(db: Session, version: str):
    mk = db.get(MasterKeyVersion, version)
    if not mk or mk.status == "REVOKED":
        raise HTTPException(409, "master key version is revoked")
    return unseal(VAULT_SEALING_SECRET, mk.sealed_key)


with SessionLocal() as _s:
    ensure_master(_s)


def encrypt_card(db: Session, pan: str, token: str):
    ver, kek = active_kek(db)
    dek = secrets.token_bytes(32)
    dk = DataKey(id="dek_" + secrets.token_hex(8), wrapped_dek=aes_key_wrap(kek, dek), kek_version=ver)
    db.add(dk)
    db.flush()
    nonce = secrets.token_bytes(12)
    db.add(EncryptedPan(id="pan_" + secrets.token_hex(8), token=token, ciphertext=AESGCM(dek).encrypt(nonce, pan.encode(), token.encode()), nonce=nonce, dek_id=dk.id))


def decrypt_card(db: Session, token: str) -> str:
    row = db.scalars(select(EncryptedPan).where(EncryptedPan.token == token)).first()
    if not row:
        raise HTTPException(404, "unknown token")
    dk = db.get(DataKey, row.dek_id)
    dek = aes_key_unwrap(kek_for(db, dk.kek_version), dk.wrapped_dek)
    return AESGCM(dek).decrypt(row.nonce, row.ciphertext, token.encode()).decode()


# ----------------------------------------------------------------- public: card frame
@app.get("/vault/fields", response_class=HTMLResponse)
def fields():
    html = open(os.path.join(os.path.dirname(__file__), "fields.html")).read()
    return HTMLResponse(html.replace("__ALLOWED__", json.dumps(ALLOWED_PARENTS)),
                        headers={"Content-Security-Policy": "frame-ancestors " + " ".join(ALLOWED_PARENTS), "X-Content-Type-Options": "nosniff"})


_rate: dict[str, list[float]] = {}


@app.post("/vault/tokens")
async def create_token(request: Request):
    fwd = request.headers.get("x-forwarded-for") if TRUST_PROXY else None
    ip = fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "?")
    now = time.time()
    for t in [t for t, (_, exp) in _cvc.items() if exp < now]:  # forget expired security codes
        _cvc.pop(t, None)
    hits = [t for t in _rate.get(ip, []) if now - t < 60]
    if len(hits) >= 30:
        raise HTTPException(429, "too many attempts")
    _rate[ip] = hits + [now]
    body = await request.json()
    pan = re.sub(r"\D", "", str(body.get("number", "")))
    # accepts 12/30, 12 / 30, 12/2030, 1230 and 122030
    m = re.match(r"^(\d{1,2})\s*/?\s*(\d{2}|\d{4})$", str(body.get("exp", "")).strip())
    cvc = re.sub(r"\D", "", str(body.get("cvc", "")))
    if not luhn(pan) or pan not in TEST_CARDS:
        raise HTTPException(422, "Only the published test cards are accepted.")
    if not m or not (1 <= int(m.group(1)) <= 12):
        raise HTTPException(422, "Check the expiry date. Use month and year, for example 12/30.")
    exp_year = int(m.group(2)[-2:]) + 2000
    today = datetime.now(timezone.utc)
    if (exp_year, int(m.group(1))) < (today.year, today.month):
        raise HTTPException(422, "This card has expired. Use a future expiry date.")
    if len(cvc) not in (3, 4):
        raise HTTPException(422, "Check the security code (3 or 4 digits).")
    country, brand = TEST_CARDS[pan]
    token = "tok_" + secrets.token_urlsafe(18)
    with SessionLocal() as db:
        db.add(CardToken(token=token, last4=pan[-4:], brand=brand, exp_month=int(m.group(1)), exp_year=exp_year,
                         country=country, fingerprint=hmac_hex(FINGERPRINT_SECRET, pan.encode())))
        db.flush()
        encrypt_card(db, pan, token)
        db.commit()
    _cvc[token] = (cvc, now + 60)
    return {"token": token, "last4": pan[-4:], "brand": brand, "exp": f"{int(m.group(1)):02d}/{str(exp_year)[2:]}"}


# ----------------------------------------------------------------- internal (HMAC-signed calls from spg-api)
async def internal(request: Request) -> dict:
    raw = await request.body()
    if not verify_internal(keyring, request.headers, request.method, request.url.path, raw):
        raise HTTPException(401, "bad internal signature")
    return json.loads(raw or b"{}")


@app.post("/internal/card_info")
async def card_info(request: Request):
    data = await internal(request)
    with SessionLocal() as db:
        c = db.get(CardToken, data["token"])
        if not c:
            raise HTTPException(404, "unknown token")
        return {"last4": c.last4, "brand": c.brand, "fingerprint": c.fingerprint, "country": c.country,
                "exp": f"{c.exp_month:02d}/{str(c.exp_year)[2:]}",
                "created": int(c.created_at.replace(tzinfo=timezone.utc).timestamp())}  # spg-api refuses old one-time tokens


async def call_acquirer(path: str, payload: dict):
    body = json.dumps(payload).encode()
    async with httpx.AsyncClient(timeout=ACQUIRER_TIMEOUT) as c:
        r = await c.post(f"{ACQUIRER_URL}{path}", content=body, headers=signed_headers("acquirer", ACQUIRER_KEY, "POST", path, body))
    r.raise_for_status()
    data = r.json()
    if not ec_verify(acquirer_public.pem(), data["result"], data["signature"]):
        raise HTTPException(502, "acquirer signature check failed")
    res = data["result"]
    if res.get("nonce") != payload["nonce"] or res.get("payment_ref") != payload["payment_ref"]:
        raise HTTPException(502, "acquirer reply does not match the request")
    return res


@app.post("/internal/authorise")
async def authorise(request: Request):
    d = await internal(request)
    with SessionLocal() as db:
        pan = decrypt_card(db, d["token"])
        c = db.get(CardToken, d["token"])
        exp = f"{c.exp_month:02d}/{str(c.exp_year)[2:]}"
    cvc, cvc_expires = _cvc.pop(d["token"], ("000", 0))
    if cvc_expires < time.time():
        cvc = "000"  # the security code is gone after 60 s (saved cards and held payments are sandbox-only here)
    payload = {"pan": pan, "exp": exp, "cvc": cvc, "amount_cents": d["amount_cents"], "currency": d["currency"],
               "payment_ref": d["payment_ref"], "nonce": d["nonce"]}
    del pan
    try:
        res = await call_acquirer("/authorise", payload)
    except (httpx.TimeoutException, httpx.TransportError):
        return {"status": "UNKNOWN", "reason": "no reply from the acquirer"}
    finally:
        payload.clear()
    return {"status": res["status"], "auth_code": res.get("auth_code"), "reason": res.get("message")}


@app.post("/internal/status")
async def status(request: Request):
    d = await internal(request)
    try:
        res = await call_acquirer("/status", {"payment_ref": d["payment_ref"], "nonce": d["nonce"]})
    except (httpx.TimeoutException, httpx.TransportError):
        return {"status": "UNKNOWN"}
    return {"status": res["status"], "auth_code": res.get("auth_code")}


@app.post("/internal/refund")
async def refund(request: Request):
    d = await internal(request)
    res = await call_acquirer("/refund", {"payment_ref": d["payment_ref"], "amount_cents": d["amount_cents"], "nonce": d["nonce"]})
    return {"status": res["status"]}


@app.get("/internal/keys")
async def list_keys(request: Request):
    await internal(request)
    with SessionLocal() as db:
        return [{"purpose": "MASTER", "version": k.version, "status": k.status, "created_at": k.created_at.isoformat(),
                 "revoked_at": k.revoked_at.isoformat() if k.revoked_at else None}
                for k in db.scalars(select(MasterKeyVersion).order_by(MasterKeyVersion.created_at))]


def do_rotate(db: Session) -> str:
    """New master key; every data key is re-wrapped under it so old versions can be revoked safely."""
    old = {k.version: unseal(VAULT_SEALING_SECRET, k.sealed_key) for k in db.scalars(select(MasterKeyVersion).where(MasterKeyVersion.status != "REVOKED"))}
    for k in db.scalars(select(MasterKeyVersion).where(MasterKeyVersion.status == "ACTIVE")):
        k.status = "RETIRED"
    n = len(db.scalars(select(MasterKeyVersion)).all()) + 1
    version, new_key = f"kek-v{n}", secrets.token_bytes(32)
    db.add(MasterKeyVersion(version=version, status="ACTIVE", sealed_key=seal(VAULT_SEALING_SECRET, new_key)))
    db.flush()
    for dk in db.scalars(select(DataKey)):
        if dk.kek_version in old:
            dk.wrapped_dek = aes_key_wrap(new_key, aes_key_unwrap(old[dk.kek_version], dk.wrapped_dek))
            dk.kek_version = version
    db.commit()
    return version


@app.post("/internal/keys/rotate")
async def rotate(request: Request):
    await internal(request)
    with SessionLocal() as db:
        return {"version": do_rotate(db)}


@app.post("/internal/keys/{version}/revoke")
async def revoke(version: str, request: Request):
    await internal(request)
    with SessionLocal() as db:
        k = db.get(MasterKeyVersion, version)
        if not k:
            raise HTTPException(404, "unknown version")
        if k.status == "ACTIVE":
            do_rotate(db)  # data keys move to the new version first
        k = db.get(MasterKeyVersion, version)
        k.status, k.revoked_at = "REVOKED", utcnow()
        db.commit()
    return {"revoked": version}


@app.post("/internal/service-keys")
async def service_keys(request: Request):
    """spg-api rotated or revoked the service key: it sends the new key list (signed with the key that is still current),
    and only saves it itself once the vault has it. On two VMs the vault keeps its own copy, so this keeps both in step."""
    d = await internal(request)
    try:
        keyring.replace(d["versions"])
    except Exception as e:
        raise HTTPException(422, f"key list refused: {e.__class__.__name__}")
    return {"ok": True}


@app.get("/health")
def health():
    return {"ok": True, "service": "spg-vault"}
