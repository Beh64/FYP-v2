"""acquirer-sim: the external Simulated Acquirer and Simulated Bank. No real money moves.
Card scenarios are chosen by test card number. Every reply is signed with ECDSA P-256 and echoes the request nonce."""
import asyncio, json, os, re, secrets, time
from datetime import datetime, timezone

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from spgcommon import logscrub
from spgcommon.crypto import ec_public_pem, ec_sign, json_object, load_or_create_ec, verify_signed

DATABASE_URL = os.getenv("ACQUIRER_DATABASE_URL", "sqlite:///./data/acquirer.db")
# The acquirer is an outside party. It holds only its own things: its signing key pair and the key SPG's vault uses to sign
# requests to it (ACQUIRER_KEY). It never gets SPG's sealing secret or service keys.
ACQUIRER_KEY = os.getenv("ACQUIRER_KEY", "dev-acquirer-key-change-me").encode()
SECRETS_DIR = os.getenv("ACQUIRER_SECRETS_DIR", "./data/acquirer")
API_URL = os.getenv("API_INTERNAL_URL", "http://127.0.0.1:8000")
TIMEOUT_SLEEP = float(os.getenv("ACQUIRER_TIMEOUT_SLEEP", "15"))  # how long the "timeout" test card stalls

os.makedirs("data", exist_ok=True)
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
Session = sessionmaker(engine, expire_on_commit=False)
signing_key = load_or_create_ec(os.path.join(SECRETS_DIR, "acquirer_ec.pem"))
# Publish the public key as a file. SPG pins this file (spg-api and spg-vault read it; on two VMs it is copied once at set-up).
with open(os.path.join(SECRETS_DIR, "acquirer_public.pem"), "w") as _f:
    _f.write(ec_public_pem(signing_key))


class Base(DeclarativeBase):
    pass


class Auth(Base):
    __tablename__ = "auth"
    payment_ref: Mapped[str] = mapped_column(primary_key=True)
    status: Mapped[str]
    auth_code: Mapped[str | None]
    message: Mapped[str | None]
    amount_cents: Mapped[int]
    refunded_cents: Mapped[int] = mapped_column(default=0)
    created_at: Mapped[datetime] = mapped_column(default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))


Base.metadata.create_all(engine)
logscrub.install()

SCENARIOS = {  # PAN -> (status, message)
    "4000000000000002": ("DECLINED", "Card declined by the issuer."),
    "4000000000009995": ("DECLINED", "Insufficient funds."),
    "4000000000009987": ("DECLINED", "Card reported lost or stolen."),
}
TIMEOUT_PAN = "4000000000000341"

app = FastAPI(title="acquirer-sim")


def reply(result: dict) -> dict:
    return {"result": result, "signature": ec_sign(signing_key, result)}


async def signed_request(request: Request) -> dict:
    raw = await request.body()
    if not verify_signed(lambda kid: ACQUIRER_KEY if kid == "acquirer" else None, request.headers, request.method, request.url.path, raw):
        raise HTTPException(401, "bad internal signature")
    body = json_object(raw)
    if body is None:
        raise HTTPException(400, "Body must be a JSON object.")
    return body


@app.post("/authorise")
async def authorise(request: Request):
    d = await signed_request(request)
    pan, ref = d["pan"], d["payment_ref"]
    with Session() as db:
        prior = db.get(Auth, ref)
        if prior:  # repeated call for the same payment: return the first answer
            res = prior
        else:
            status, msg = SCENARIOS.get(pan, ("APPROVED", None))
            res = Auth(payment_ref=ref, status=status, message=msg, amount_cents=d["amount_cents"],
                       auth_code=secrets.token_hex(3).upper() if status == "APPROVED" else None)
            db.add(res)
            db.commit()
    if pan == TIMEOUT_PAN and not prior:
        await asyncio.sleep(TIMEOUT_SLEEP)  # the caller gives up first; /status still knows the real answer
    return reply({"status": res.status, "auth_code": res.auth_code, "message": res.message,
                  "payment_ref": ref, "nonce": d["nonce"]})


@app.post("/status")
async def status(request: Request):
    d = await signed_request(request)
    with Session() as db:
        a = db.get(Auth, d["payment_ref"])
    res = {"status": a.status if a else "NOT_FOUND", "auth_code": a.auth_code if a else None,
           "payment_ref": d["payment_ref"], "nonce": d["nonce"]}
    return reply(res)


@app.post("/refund")
async def refund(request: Request):
    d = await signed_request(request)
    with Session() as db:
        a = db.get(Auth, d["payment_ref"])
        ok = bool(a and a.status == "APPROVED" and a.refunded_cents + d["amount_cents"] <= a.amount_cents)
        if ok:
            a.refunded_cents += d["amount_cents"]
            db.commit()
    return reply({"status": "REFUNDED" if ok else "REJECTED", "payment_ref": d["payment_ref"], "nonce": d["nonce"]})


# ----------------------------------------------------------------- simulated bank (QR payments)
def money(c: int) -> str:
    return f"S${c / 100:,.2f}"


async def qr_details(token: str):
    async with httpx.AsyncClient(timeout=5) as c:
        r = await c.get(f"{API_URL}/api/qr/{token}")
    return r.status_code, (r.json() if r.status_code == 200 else {})


TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,80}$")


def js_json(value) -> str:
    """JSON that is safe to place inside a <script> tag: < > & can never close the tag or start a comment."""
    return json.dumps(value).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


@app.get("/bank/qr/{token}", response_class=HTMLResponse)
async def bank_page(token: str):
    if not TOKEN_RE.match(token):
        raise HTTPException(404, "This QR code is not valid.")
    code, info = await qr_details(token)
    html = open(os.path.join(os.path.dirname(__file__), "bank.html")).read()
    return html.replace("__TOKEN__", token).replace("__INFO__", js_json(info if code == 200 else {"error": "This QR code is not valid."}))


@app.post("/bank/qr/{token}/decide")
async def bank_decide(token: str, request: Request):
    if not TOKEN_RE.match(token):
        raise HTTPException(404, "This QR code is not valid.")
    body = json_object(await request.body())
    if body is None:
        raise HTTPException(400, "Body must be a JSON object.")
    code, info = await qr_details(token)
    if code != 200 or info.get("state") != "OPEN":
        raise HTTPException(409, "This QR code is no longer valid.")
    status = "APPROVED" if body.get("approve") else "DECLINED"
    payload = {"token": token, "payment_ref": info["payment_ref"], "amount_cents": info["amount_cents"],
               "status": status, "nonce": secrets.token_hex(8), "ts": int(time.time())}
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.post(f"{API_URL}/api/bank/callback", json={"payload": payload, "signature": ec_sign(signing_key, payload)})
    if r.status_code != 200:
        raise HTTPException(502, "SPG did not accept the confirmation: " + r.text[:200])
    if status == "APPROVED":  # the bank keeps its own record, so a later refund is checked against what it really paid
        with Session() as db:
            db.merge(Auth(payment_ref=info["payment_ref"], status="APPROVED", auth_code="QR", message="Paid by QR",
                          amount_cents=info["amount_cents"]))
            db.commit()
    return {"status": status}


@app.get("/health")
def health():
    return {"ok": True, "service": "acquirer-sim"}
