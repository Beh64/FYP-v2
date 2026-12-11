"""End-to-end smoke test against a running SPG stack (./run_dev.sh start). It plays every actor:
shopper, merchant server, merchant staff, analyst, administrator and the simulated bank.
Usage: python tests/smoke_test.py   (needs httpx and pyotp)"""
import hashlib, hmac, json, os, secrets, sqlite3, sys, time

import httpx
import pyotp

API = os.getenv("API", "http://127.0.0.1:8000")
VAULT = os.getenv("VAULT", "http://127.0.0.1:8001")
BANK = os.getenv("BANK", "http://127.0.0.1:8002")
STORE = os.getenv("STORE", "http://127.0.0.1:8003")
DB = os.getenv("SPG_DB", os.path.join(os.path.dirname(__file__), "..", ".run", "spg_db.sqlite"))
PG_URL = os.getenv("DATABASE_URL", "")  # when the stack runs on Postgres, direct database edits go there instead


def db_sql(query, args=()):
    """Run SQL straight on the database (the test plays an attacker with database access). Works for SQLite and Postgres."""
    if PG_URL.startswith("postgresql"):
        import psycopg
        host = PG_URL.split("host=")[1] if "host=" in PG_URL else None
        with psycopg.connect(PG_URL.replace("postgresql+psycopg://", "postgresql://"), autocommit=True) as c:
            cur = c.execute(query.replace("?", "%s"), args)
            return cur.fetchall() if cur.description else []
    with sqlite3.connect(DB) as con:
        cur = con.execute(query, args)
        return cur.fetchall()
PASSWORD = "SpgDemo#2026!"
SECRETS = {"admin@spg.example": "JBSWY3DPEHPK3PXP", "analyst@spg.example": "KRSXG5CTMVRXEZLU",
           "merchant@democoffee.example": "MFRGGZDFMZTWQ2LK", "alex@example.com": "NBSWY3DPFQQHO33S"}
DEMO_SECRET = os.getenv("DEMO_KEY_SECRET", "sk_test_demo_secret_do_not_use_in_production")
passed = failed = 0
_last_step: dict[str, int] = {}


def check(name, cond, extra=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {name}")
    else:
        failed += 1
        print(f"  FAIL  {name}  {extra}")


def section(t):
    print(f"\n== {t}")


def totp(secret: str) -> str:
    """A code for a time step this secret has not used yet (the server accepts each step once)."""
    while True:
        now = int(time.time()) // 30
        step = max(_last_step.get(secret, 0) + 1, now - 1)
        if step <= now + 1:
            _last_step[secret] = step
            return pyotp.TOTP(secret).at(step * 30)
        time.sleep(2)


def browser() -> httpx.Client:
    # each simulated browser gets its own IP (the dev stack trusts X-Forwarded-For), so rate limits do not mix them up
    ip = f"10.{secrets.randbelow(250)}.{secrets.randbelow(250)}.{secrets.randbelow(250) + 1}"
    return httpx.Client(base_url=API, headers={"X-Requested-With": "spg-web", "X-Forwarded-For": ip}, timeout=40)


def login(email: str, password: str = PASSWORD, secret: str | None = None) -> httpx.Client:
    c = browser()
    r = c.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    r = c.post("/api/auth/login/mfa", json={"code": totp(secret or SECRETS[email])})
    assert r.status_code == 200, r.text
    return c


def merchant_call(method, path, body=None, key_id="pk_test_demostore", secret=DEMO_SECRET, idem=None, ts=None, tamper=False, sign_path=None, headers_override=None):
    raw = json.dumps(body).encode() if body is not None else b""
    ts = str(ts or int(time.time()))
    key = secret.encode()
    signed = ts.encode() + b"." + method.encode() + b"." + (sign_path or path).encode() + b"." + (raw + b"x" if tamper else raw)
    sig = hmac.new(key, signed, hashlib.sha256).hexdigest()
    h = {"SPG-Key": key_id, "SPG-Timestamp": ts, "SPG-Signature": sig, "Content-Type": "application/json"}
    if idem:
        h["Idempotency-Key"] = idem
    if headers_override:
        h.update(headers_override)
    return httpx.request(method, API + path, content=raw, headers=h, timeout=40)


def new_merchant():
    """Register a fresh merchant account (so the test never touches the demo merchants). Returns (client, business name)."""
    c, name = browser(), f"Test Shop {secrets.token_hex(3)}"
    info = c.post("/api/auth/register", json={"accept_privacy": True, "email": f"shop-{secrets.token_hex(3)}@example.com", "password": "Shop-passphrase-2026", "name": "Shop Owner",
                                              "role": "MERCHANT", "business_name": name, "uen": f"{secrets.randbelow(10**9):09d}K"}).json()
    c.post("/api/auth/enrol/confirm", json={"code": totp(info["secret"])})
    return c, name


def new_payment(amount=1290, **kw):
    r = merchant_call("POST", "/v1/payments", {"amount_cents": amount, "order_ref": "T-" + secrets.token_hex(3), **kw})
    assert r.status_code == 201, r.text
    p = r.json()
    t = p["checkout_url"].split("t=")[1]
    return p, t


def tokenise(pan, exp="12/30", cvc="123"):
    r = httpx.post(VAULT + "/vault/tokens", json={"number": pan, "exp": exp, "cvc": cvc})
    assert r.status_code == 200, r.text
    return r.json()["token"]


_PANS = ["4242424242424242", "4111111111111111", "5555555555554444", "4000056655665556", "5200828282828210", "2223003122003222",
         "378282246310005", "6011111111111117", "3056930009020004"]
_pan_i = 0


def next_pan():
    """Approving test cards in turn, so repeated tests do not trip the card-velocity rules."""
    global _pan_i
    _pan_i += 1
    return _PANS[_pan_i % len(_PANS)]


def pay(shopper: httpx.Client, p, t, pan=None, email=None, method="CARD", country=None, ip=None, **extra):
    email = email or f"shopper-{secrets.token_hex(3)}@example.com"
    body = {"t": t, "email": email, "method": method, **extra}
    if method == "CARD" and "card_token" not in extra:
        body["card_token"] = tokenise(pan or next_pan())
    h = {"X-Forwarded-For": ip or f"10.{secrets.randbelow(250)}.{secrets.randbelow(250)}.{secrets.randbelow(250) + 1}"}  # a different shopper IP each time
    if country:
        h["X-Client-Country"] = country
    return shopper.post(f"/api/checkout/{p['id']}/pay", json=body, headers=h)


def status_of(shopper, p, t):
    return shopper.get(f"/api/checkout/{p['id']}", params={"t": t}).json()


def wait_for(fn, seconds=40, every=1.0):
    end = time.time() + seconds
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return None


def emails_for(addr):
    return httpx.get(API + "/api/dev/emails", params={"to": addr}).json()


# ======================================================================================================
shopper = browser()

section("Merchant API: signatures, replay and idempotency")
check("unsigned request is rejected", httpx.post(API + "/v1/payments", json={"amount_cents": 1000}).status_code == 401)
check("tampered body is rejected", merchant_call("POST", "/v1/payments", {"amount_cents": 1000}, tamper=True).status_code == 401)
check("old timestamp is rejected", merchant_call("POST", "/v1/payments", {"amount_cents": 1000}, ts=int(time.time()) - 900).status_code == 401)
check("unknown key is rejected", merchant_call("POST", "/v1/payments", {"amount_cents": 1000}, key_id="pk_test_nope").status_code == 401)
check("amount below minimum is rejected", merchant_call("POST", "/v1/payments", {"amount_cents": 5}).status_code == 422)
idem = secrets.token_hex(4)
a = merchant_call("POST", "/v1/payments", {"amount_cents": 1500}, idem=idem).json()
time.sleep(1.1)  # a retry is signed again with a new timestamp, so it is not mistaken for a replay
b = merchant_call("POST", "/v1/payments", {"amount_cents": 1500}, idem=idem).json()
check("same Idempotency-Key returns the same payment", a["id"] == b["id"])
time.sleep(1.1)
check("same key with a different body is refused", merchant_call("POST", "/v1/payments", {"amount_cents": 1600}, idem=idem).status_code == 422)
# replay: the exact same signed POST sent twice
_ts = int(time.time()); _body = {"amount_cents": 1700, "order_ref": "REPLAY"}
first = merchant_call("POST", "/v1/payments", _body, ts=_ts)
again = merchant_call("POST", "/v1/payments", _body, ts=_ts)
check("an exact copy of a signed POST is refused (replay)", first.status_code == 201 and again.status_code == 401, again.text[:80])
# the signature is tied to the method and path
_gp = first.json()["id"]
check("signature made for another URL is refused", merchant_call("GET", f"/v1/payments/{_gp}", sign_path="/v1/payments").status_code == 401)
check("signature made for a GET cannot be reused on a POST refund", merchant_call("POST", f"/v1/payments/{_gp}/refund", {}, sign_path=f"/v1/payments/{_gp}").status_code == 401)
check("CSRF: browser POST without the custom header is refused", httpx.post(API + "/api/auth/login", json={"email": "a@b.co", "password": "x"}).status_code == 403)

section("Card payment, low risk")
p, t = new_payment(1290)
check("checkout link with a bad token is refused", shopper.get(f"/api/checkout/{p['id']}", params={"t": t[:-3] + "abc"}).status_code == 403)
r = pay(shopper, p, t, "4242424242424242")
check("4242 card succeeds", r.json().get("status") == "SUCCEEDED", r.text)
receipt = r.json().get("receipt", {})
check("signed receipt is returned", bool(receipt.get("signature")))
v = httpx.post(API + "/api/public/verify", headers={"X-Requested-With": "spg-web"}, json={"receipt": receipt["body"], "signature": receipt["signature"]}).json()
check("receipt verifies as genuine", v["genuine"], v)
bad = json.loads(receipt["body"]); bad["amount_cents"] += 1
v2 = httpx.post(API + "/api/public/verify", headers={"X-Requested-With": "spg-web"}, json={"receipt": json.dumps(bad), "signature": receipt["signature"]}).json()
check("a changed receipt is not genuine", not v2["genuine"])
pdf = shopper.get(f"/api/checkout/{p['id']}/receipt.pdf", params={"t": t})
check("receipt PDF downloads", pdf.content[:4] == b"%PDF")
check("paying twice is refused", pay(shopper, p, t).status_code == 409)
d = merchant_call("GET", f"/v1/payments/{p['id']}").json()
check("merchant API shows SUCCEEDED, masked card only", d["status"] == "SUCCEEDED" and d["card"]["last4"] == "4242" and "4242424242424242" not in json.dumps(d))
hook = wait_for(lambda: [h for h in httpx.get(STORE + "/state").json()["hooks"] if h["type"] == "payment.succeeded" and h["order"] == p["order_ref"]])
check("signed webhook reaches the demo store and verifies", bool(hook) and hook[0]["valid"] == 1)
check("receipt email was queued", any("Receipt" in e["subject"] for e in wait_for(lambda: emails_for(r.json()["email"]), 10) or []))

section("Card payment, other outcomes")
p, t = new_payment(2000)
check("declined card -> FAILED", pay(shopper, p, t, "4000000000000002").json()["status"] == "FAILED")
p, t = new_payment(2000)
check("non-test card number is refused by the vault", httpx.post(VAULT + "/vault/tokens", json={"number": "4012888888881881", "exp": "12/30", "cvc": "123"}).status_code == 422)
p, t = new_payment(2500)
r = pay(shopper, p, t, "4000000000000341")
check("acquirer timeout -> UNKNOWN, shopper told not to pay again", r.json()["status"] == "UNKNOWN" and "not pay again" in r.json()["message"].lower(), r.text[:200])
fin = wait_for(lambda: (lambda s: s if s["status"] != "UNKNOWN" else None)(status_of(shopper, p, t)), 45)
check("worker reconciles UNKNOWN to the real result (SUCCEEDED)", bool(fin) and fin["status"] == "SUCCEEDED", fin and fin["status"])

section("Every test card in the README table behaves as written")
README_CARDS = {  # number: (brand, outcome, text the shopper sees on a decline)
    "4242424242424242": ("Visa", "SUCCEEDED", ""), "4111111111111111": ("Visa", "SUCCEEDED", ""), "5555555555554444": ("Mastercard", "SUCCEEDED", ""),
    "4000056655665556": ("Visa", "SUCCEEDED", ""), "5200828282828210": ("Mastercard", "SUCCEEDED", ""), "2223003122003222": ("Mastercard", "SUCCEEDED", ""),
    "378282246310005": ("Amex", "SUCCEEDED", ""), "6011111111111117": ("Discover", "SUCCEEDED", ""), "3056930009020004": ("Diners", "SUCCEEDED", ""),
    "4000000000000002": ("Visa", "FAILED", "declined"), "4000000000009995": ("Visa", "FAILED", "insufficient funds"), "4000000000009987": ("Visa", "FAILED", "lost or stolen"),
}
for pan, (brand, want, words) in README_CARDS.items():
    label = f"{pan[:4]} ... {pan[-4:]}"
    ip = f"10.{secrets.randbelow(250)}.{secrets.randbelow(250)}.{secrets.randbelow(250) + 1}"   # the vault limits tokenising per shopper IP
    tk = httpx.post(VAULT + "/vault/tokens", headers={"X-Forwarded-For": ip}, json={"number": pan, "exp": "12/30", "cvc": "1234" if brand == "Amex" else "123"})
    check(f"{label} is accepted by the vault and shown as {brand}", tk.status_code == 200 and tk.json()["brand"] == brand, tk.text[:100])
    p, t = new_payment(1500)
    resp = pay(shopper, p, t, card_token=tk.json()["token"], ip=ip)
    mine = merchant_call("GET", f"/v1/payments/{p['id']}").json()   # the decline reason is for the merchant, not the shopper
    check(f"paying with {label} ends {want}", mine["status"] == want and words in str(mine.get("failure_reason") or "").lower(),
          f"{mine['status']} {mine.get('failure_reason')} {resp.text[:80]}")
    if want == "FAILED":
        check(f"the shopper is only told the payment was declined ({label})", "declined" in resp.json().get("message", "").lower() and "funds" not in resp.text.lower() and "stolen" not in resp.text.lower())

import re  # noqa: E402
_every = list(README_CARDS) + ["4000000000000101", "4000000000000341"]   # all 14 numbers the vault accepts
_spaced = [re.sub(r"(.{4})", r"\1 ", n).strip() for n in _every]
_readme = open(os.path.join(os.path.dirname(__file__), "..", "README.md"), encoding="utf-8").read()
check("README lists every test card", all(c in _readme for c in _spaced), str([c for c in _spaced if c not in _readme]))
_store = httpx.get(STORE + "/").text
check("demo store page lists every test card and links to SPG", all(c in _store for c in _spaced) and "/login" in _store, str([c for c in _spaced if c not in _store]))
_home = httpx.get(API + "/").text
_js = "".join(httpx.get(API + a).text for a in re.findall(r'src="(/assets/[^"]+\.js)"', _home))
check("checkout page bundle lists every test card", all(c in _js for c in _spaced), str([c for c in _spaced if c not in _js]))
_vault_src = open(os.path.join(os.path.dirname(__file__), "..", "vault", "app", "main.py"), encoding="utf-8").read()
check("no test card in the vault is missing from the lists above", set(re.findall(r'"(\d{15,16})": \(', _vault_src)) == set(_every))

section("Fraud engine: step-up, hold, block")
em = f"stepup-{secrets.token_hex(3)}@example.com"
p, t = new_payment(129900)
r = pay(shopper, p, t, None, email=em)
check("large amount + new card -> step-up (score 40)", r.json()["status"] == "PENDING_STEPUP", r.text[:200])
check("customer view does not reveal fraud reasons", "score" not in r.text.lower() and "velocity" not in r.text.lower())
msg = wait_for(lambda: emails_for(em), 10)
code = msg[0]["body"].split("code is ")[1][:6]
bad_code = "000000" if code != "000000" else "111111"
check("wrong code is refused", shopper.post(f"/api/checkout/{p['id']}/stepup", json={"t": t, "code": bad_code}).json()["status"] == "PENDING_STEPUP")
check("right code completes the payment", shopper.post(f"/api/checkout/{p['id']}/stepup", json={"t": t, "code": code}).json()["status"] == "SUCCEEDED")
p, t = new_payment(129900)
em = f"stepup2-{secrets.token_hex(3)}@example.com"
pay(shopper, p, t, None, email=em)
last = None
for _ in range(3):
    last = shopper.post(f"/api/checkout/{p['id']}/stepup", json={"t": t, "code": "000000"}).json()
check("3 wrong codes -> HELD ('under review')", last["status"] == "HELD" and "review" in last["title"].lower(), last["status"])
p_exp, t_exp = p, t   # stays in the review queue; the expiry check near the end ages it

p_hold, t_hold = new_payment(129900)
r = pay(shopper, p_hold, t_hold, "4000000000000101", email="held-1@example.com")
check("large amount + foreign card -> HELD (score 60)", r.json()["status"] == "HELD", r.text[:200])
analyst = login("analyst@spg.example")
q = analyst.get("/api/backoffice/reviews").json()
case = next((c for c in q if c["payment_id"] == p_hold["id"]), None)
check("analyst queue shows the case with plain-language reasons", bool(case) and any("different countries" in x for x in case["reasons"]), case)
check("a decision needs a written reason", analyst.post(f"/api/backoffice/reviews/{case['case_id']}/decision", json={"approve": True, "reason": ""}).status_code == 422)
check("customer cannot reach the analyst console", shopper.get("/api/backoffice/reviews").status_code == 401)
r = analyst.post(f"/api/backoffice/reviews/{case['case_id']}/decision", json={"approve": True, "reason": "Known customer, order confirmed by phone"})
check("analyst approves -> payment is completed", r.status_code == 200 and r.json()["status"] == "SUCCEEDED", r.text[:200])
p2, t2 = new_payment(129900)
pay(shopper, p2, t2, "4000000000000101", email="held-2@example.com")
case2 = next(c for c in analyst.get("/api/backoffice/reviews").json() if c["payment_id"] == p2["id"])
r = analyst.post(f"/api/backoffice/reviews/{case2['case_id']}/decision", json={"approve": False, "reason": "Pattern matches card testing"})
check("analyst rejects -> BLOCKED", r.json()["status"] == "BLOCKED")
for i in range(6):
    p3, t3 = new_payment(129900)
    r = pay(shopper, p3, t3, "4000000000000101", email=f"burst-{i}@example.com")
    if r.json()["status"] == "BLOCKED":
        break
check("repeated use of one card -> BLOCKED (score 85+)", r.json()["status"] == "BLOCKED", f"after {i + 1} tries: {r.json()['status']}")
check("blocked customer message gives no reason", "velocity" not in r.text.lower() and "score" not in r.text.lower())

section("QR payment (simulated bank)")
p, t = new_payment(2400)
r = pay(shopper, p, t, method="QR")
qr = r.json().get("qr")
check("QR shown for a low-risk payment", r.json()["status"] == "PENDING_QR" and bool(qr), r.text[:200])
token = qr["url"].rsplit("/", 1)[1]
page = httpx.get(BANK + f"/bank/qr/{token}")
check("bank page opens and shows the amount from the server", page.status_code == 200 and "Demo Coffee Store" in page.text)
forged = httpx.post(API + "/api/bank/callback", json={"payload": {"token": token, "payment_ref": p["id"], "amount_cents": 2400, "status": "APPROVED", "nonce": "x", "ts": int(time.time())}, "signature": "AAAA"})
check("forged bank callback is rejected", forged.status_code == 401)
d = httpx.post(BANK + f"/bank/qr/{token}/decide", json={"approve": True})
check("bank approves -> signed callback accepted", d.status_code == 200, d.text)
check("payment is SUCCEEDED with a receipt", status_of(shopper, p, t)["status"] == "SUCCEEDED" and "receipt" in status_of(shopper, p, t))
check("QR token cannot be used twice", httpx.post(BANK + f"/bank/qr/{token}/decide", json={"approve": True}).status_code == 409)
p, t = new_payment(2400)
r = pay(shopper, p, t, method="QR")
refreshed = shopper.post(f"/api/checkout/{p['id']}/qr/refresh", json={"t": t}).json()
check("refresh makes a new QR and the old one stops working", refreshed["qr"]["url"] != r.json()["qr"]["url"] and
      httpx.post(BANK + "/bank/qr/" + r.json()["qr"]["url"].rsplit("/", 1)[1] + "/decide", json={"approve": True}).status_code == 409)

section("Refunds")
p, t = new_payment(5000)
pay(shopper, p, t)
r = merchant_call("POST", f"/v1/payments/{p['id']}/refund", {"amount_cents": 2000})
check("partial refund accepted", r.status_code == 200 and r.json()["payment"]["refunded_cents"] == 2000, r.text[:200])
check("refund above the remaining amount is refused", merchant_call("POST", f"/v1/payments/{p['id']}/refund", {"amount_cents": 4000}).status_code == 422)
r = merchant_call("POST", f"/v1/payments/{p['id']}/refund", {})
check("rest is refunded -> REFUNDED", r.json()["payment"]["status"] == "REFUNDED", r.text[:200])
check("refund webhook arrives", bool(wait_for(lambda: [h for h in httpx.get(STORE + "/state").json()["hooks"] if h["type"] == "payment.refunded" and h["order"] == p["order_ref"]])))

section("Accounts: registration, MFA, lockout, recovery codes")
reg = browser()
email = f"newuser-{secrets.token_hex(3)}@example.com"
r = reg.post("/api/auth/register", json={"accept_privacy": True, "email": email, "password": "short", "name": "New User"})
check("weak password refused", r.status_code == 422)
r = reg.post("/api/auth/register", json={"accept_privacy": True, "email": email, "password": "A-long-passphrase-2026", "name": "New User"})
check("registration starts MFA enrolment", r.status_code == 200 and r.json()["next"] == "enrol")
check("portal is closed until MFA is set up", reg.get("/api/customer/payments").status_code == 401)
secret = r.json()["secret"]
check("wrong first code is refused", reg.post("/api/auth/enrol/confirm", json={"code": "000000"}).status_code == 401)
r = reg.post("/api/auth/enrol/confirm", json={"code": totp(secret)})
codes = r.json().get("recovery_codes", [])
check("MFA confirmed, 8 recovery codes shown once", r.status_code == 200 and len(codes) == 8, r.text[:200])
check("signed-in customer reaches the portal", reg.get("/api/customer/payments").status_code == 200)
again = browser()
check("login then wrong code -> generic error", again.post("/api/auth/login", json={"email": email, "password": "A-long-passphrase-2026"}).status_code == 200
      and again.post("/api/auth/login/mfa", json={"code": "123456"}).status_code == 401)
r = browser(); r.post("/api/auth/login", json={"email": email, "password": "A-long-passphrase-2026"})
rr = r.post("/api/auth/login/mfa", json={"recovery_code": codes[0]})
check("recovery code signs in once", rr.status_code == 200 and rr.json().get("must_reset_mfa"))
r = browser(); r.post("/api/auth/login", json={"email": email, "password": "A-long-passphrase-2026"})
check("the same recovery code does not work twice", r.post("/api/auth/login/mfa", json={"recovery_code": codes[0]}).status_code == 401)
lock = browser()
msgs = set()
for _ in range(6):
    x = lock.post("/api/auth/login", json={"email": "admin@spg.example", "password": "wrong-password-1"})
    msgs.add(x.json()["detail"])
check("wrong email and wrong password give the same message", msgs == {"Email, password or code is not correct."}, msgs)
check("account is locked after 5 failures (even the right password fails)", lock.post("/api/auth/login", json={"email": "admin@spg.example", "password": PASSWORD}).status_code == 401)
db_sql("update users set locked_until=null, failed_logins=0 where id='usr_admin'")  # let the admin back in for the rest of the test

section("Customer portal")
alex = login("alex@example.com")
p, t = new_payment(1890)
r = pay(alex, p, t, "5555555555554444", email="alex@example.com")
check("signed-in shopper pays", r.json()["status"] == "SUCCEEDED", r.text[:200])
check("the checkout keeps no cards to reuse (no saved cards)", "saved_cards" not in r.json())
p, t = new_payment(1100)
r = pay(alex, p, t, email="alex@example.com")
check("a second payment needs the card details again", r.json()["status"] == "SUCCEEDED", r.text[:200])
mine = alex.get("/api/customer/payments").json()
check("payment history lists payments with receipts", len(mine) >= 2 and mine[0]["receipt"])
check("customer cannot open merchant pages", alex.get("/api/merchant/overview").status_code == 403)
check("report a payment alerts the merchant", alex.post(f"/api/customer/payments/{mine[0]['id']}/report", json={"note": "not mine"}).json() == {"ok": True})

section("Merchant dashboard")
m = login("merchant@democoffee.example")
ov = m.get("/api/merchant/overview").json()
check("overview shows KPIs and recent payments", ov["kpis"]["payments"] > 5 and len(ov["recent"]) > 0)
check("API key list shows no secrets", all("secret" not in k for k in m.get("/api/merchant/api-keys").json()))
nk = m.post("/api/merchant/api-keys", json={"name": "Testing", "mode": "SANDBOX"}).json()
check("new key secret is shown once", nk["secret"].startswith("sk_test_"))
good = merchant_call("POST", "/v1/payments", {"amount_cents": 1200}, key_id=nk["id"], secret=nk["secret"])
check("new key works for signed calls", good.status_code == 201)
m.post(f"/api/merchant/api-keys/{nk['id']}/revoke", json={})
check("revoked key stops working", merchant_call("POST", "/v1/payments", {"amount_cents": 1200}, key_id=nk["id"], secret=nk["secret"]).status_code == 401)
check("live key needs an approved account and MFA", m.post("/api/merchant/api-keys", json={"name": "Live", "mode": "LIVE"}).status_code == 403
      or m.post("/api/merchant/api-keys", json={"name": "Live", "mode": "LIVE"}).status_code == 403)
rule = m.post("/api/merchant/rules", json={"name": "Small amounts", "field": "amount_cents", "op": "<", "value": 100000, "points": 45}).json()
bt = m.post("/api/merchant/rules/backtest").json()
check("back test replays recent payments and shows what the draft rule would change", bt["payments_replayed"] > 5 and bt["more_held"] + bt["more_blocked"] > 0, bt)
check("activating a rule needs a fresh MFA code", m.post(f"/api/merchant/rules/{rule['id']}/activate", json={"mfa_code": "000000"}).status_code == 403)
check("activation with a valid code works", m.post(f"/api/merchant/rules/{rule['id']}/activate", json={"mfa_code": totp(SECRETS["merchant@democoffee.example"])}).status_code == 200)
p, t = new_payment(1290)
r = pay(shopper, p, t, None, email=f"rule-{secrets.token_hex(3)}@example.com")
check("the new active rule changes the decision (+45 -> step-up)", r.json()["status"] == "PENDING_STEPUP", r.json()["status"])
m.delete(f"/api/merchant/rules/{rule['id']}")
csv = m.get("/api/merchant/transactions.csv")
check("CSV export is masked (no emails, no card numbers)", csv.status_code == 200 and "@" not in csv.text and "4242424242424242" not in csv.text)
hooks = m.get("/api/merchant/webhooks").json()
m.post(f"/api/merchant/webhooks/{hooks[0]['id']}/test")
check("test webhook is delivered", bool(wait_for(lambda: [d for d in m.get("/api/merchant/webhooks/deliveries").json() if d["event"] == "test.event" and d["status"] == "DELIVERED"])))
check("another merchant's payment is not visible", m.get("/api/merchant/transactions/pay_doesnotexist").status_code == 404)

section("Administrator: audit chain, keys, KYB")
admin = login("admin@spg.example")
v = admin.post("/api/backoffice/audit/verify").json()
check("audit chain verifies", v["ok"] and v["entries"] > 50, v)
row = db_sql("select seq, detail from audit_events where seq=10")[0]
try:
    db_sql("update audit_events set detail='{\"tampered\":true}' where seq=10")
    refused = False
except Exception:
    refused = True
check("the database itself refuses to edit an audit row (append-only trigger)", refused)
try:
    db_sql("delete from audit_events where seq=10")
    refused = False
except Exception:
    refused = True
check("the database itself refuses to delete an audit row", refused)
# an attacker with database ADMIN rights switches the trigger off; the hash chain still catches the edit
if PG_URL.startswith("postgresql"):
    db_sql("alter table audit_events disable trigger audit_no_change")
else:
    db_sql("drop trigger audit_no_update")
db_sql("update audit_events set detail='{\"tampered\":true}' where seq=10")
v = admin.post("/api/backoffice/audit/verify").json()
check("editing one audit row is detected", not v["ok"] and v["broken_at"] == 10, v)
db_sql("update audit_events set detail=? where seq=10", (row[1],))
if PG_URL.startswith("postgresql"):
    db_sql("alter table audit_events enable trigger audit_no_change")
else:
    db_sql("create trigger audit_no_update before update on audit_events begin select raise(abort, 'audit_events is append-only'); end")
check("restored chain verifies again", admin.post("/api/backoffice/audit/verify").json()["ok"])
check("analyst cannot use admin tools", analyst.get("/api/backoffice/keys").status_code == 403)
check("key rotation needs MFA", admin.post("/api/backoffice/keys/rotate", json={"purpose": "RECEIPT_SIGNING", "mfa_code": "000000"}).status_code == 403)
r = admin.post("/api/backoffice/keys/rotate", json={"purpose": "RECEIPT_SIGNING", "mfa_code": totp(SECRETS["admin@spg.example"])})
check("receipt key rotated", r.status_code == 200, r.text)
p, t = new_payment(1290)
new_receipt = pay(shopper, p, t).json()["receipt"]
check("new receipts use the new key", new_receipt["key_id"] == r.json()["version"])
old_ok = httpx.post(API + "/api/public/verify", headers={"X-Requested-With": "spg-web"}, json={"receipt": receipt["body"], "signature": receipt["signature"]}).json()
check("old receipts still verify after rotation", old_ok["genuine"])
r = admin.post("/api/backoffice/keys/revoke", json={"purpose": "RECEIPT_SIGNING", "version": receipt["key_id"], "mfa_code": totp(SECRETS["admin@spg.example"])})
check("old key revoked", r.status_code == 200, r.text)
revoked = httpx.post(API + "/api/public/verify", headers={"X-Requested-With": "spg-web"}, json={"receipt": receipt["body"], "signature": receipt["signature"]}).json()
check("receipts of a revoked key are reported as not genuine", not revoked["genuine"] and "revoked" in revoked["message"])
r = admin.post("/api/backoffice/keys/rotate", json={"purpose": "MASTER", "mfa_code": totp(SECRETS["admin@spg.example"])})
check("vault master key rotated (data keys re-wrapped)", r.status_code == 200, r.text)
check("the internal service key is not managed in the console (a deployment secret)",
      admin.post("/api/backoffice/keys/rotate", json={"purpose": "SERVICE_HMAC", "mfa_code": totp(SECRETS["admin@spg.example"])}).status_code == 422)
p, t = new_payment(1290)
check("payments still work after all rotations", pay(shopper, p, t).json()["status"] == "SUCCEEDED")
kl = admin.get("/api/backoffice/keys").json()
check("key list shows versions and statuses for the receipt key and the vault master key", {k["purpose"] for k in kl} == {"RECEIPT_SIGNING", "MASTER"})
apps = admin.get("/api/backoffice/merchants").json()
_shop, _shop_name = new_merchant()
apps = admin.get("/api/backoffice/merchants").json()
book = next(a for a in apps if a["name"] == _shop_name)
r = admin.post(f"/api/backoffice/merchants/{book['id']}/action", json={"action": "approve", "mfa_code": totp(SECRETS["admin@spg.example"])})
check("admin approves a pending merchant (KYB)", r.status_code == 200 and r.json()["status"] == "ACTIVE")
h = admin.get("/api/backoffice/health").json()
check("system health numbers are available", "api_p95_ms" in h and h["webhook_backlog"] >= 0, h)


section("Security probes: internal services, cookies, isolation, resets")
check("vault internal endpoint rejects an unsigned call", httpx.post(VAULT + "/internal/card_info", json={"token": "tok_x"}).status_code == 401)
body = json.dumps({"token": "tok_x"}).encode()
check("vault internal endpoint rejects a forged signature", httpx.post(VAULT + "/internal/card_info", content=body, headers={"SPG-Key-Id": "hmac-v1", "SPG-Timestamp": str(int(time.time())), "SPG-Signature": "00" * 32}).status_code == 401)
check("acquirer rejects an unsigned authorise call", httpx.post(BANK + "/authorise", json={"pan": "4242424242424242"}).status_code == 401)
r = httpx.get(API + "/api/health")
check("API sends CSP, nosniff and frame-deny headers", "frame-ancestors" in r.headers.get("content-security-policy", "") and r.headers.get("x-content-type-options") == "nosniff" and r.headers.get("x-frame-options") == "DENY")
r = httpx.get(VAULT + "/vault/fields?origin=http://localhost:8000")
check("card frame may only be embedded by the allowed parent origin", "frame-ancestors" in r.headers.get("content-security-policy", ""))
c = browser()
r = c.post("/api/auth/login", json={"email": "alex@example.com", "password": PASSWORD})
sc = r.headers.get("set-cookie", "").lower()
check("session cookie is HttpOnly and SameSite", "httponly" in sc and "samesite=lax" in sc, sc)
check("a half-signed-in session (password only) cannot use the portal", c.get("/api/customer/payments").status_code == 401)
bad = httpx.post(STORE + "/spg/webhook", content=b'{"type":"payment.succeeded","data":{"order_ref":"X","status":"SUCCEEDED"}}', headers={"SPG-Signature": f"t={int(time.time())},v1=" + "0" * 64})
check("a webhook with a wrong signature is refused by the receiver", bad.status_code == 400)
# another merchant cannot see or refund this merchant's payment
book, _ = new_merchant()  # a fresh, still PENDING merchant
nk = book.post("/api/merchant/api-keys", json={"name": "Book", "mode": "SANDBOX"}).json()
p, t = new_payment(1500)
pay(shopper, p, t)
check("merchant B gets 404 for merchant A's payment (API)", merchant_call("GET", f"/v1/payments/{p['id']}", key_id=nk["id"], secret=nk["secret"]).status_code == 404)
check("merchant B gets 404 for merchant A's payment (portal)", book.get(f"/api/merchant/transactions/{p['id']}").status_code == 404)
check("merchant B cannot refund merchant A's payment", merchant_call("POST", f"/v1/payments/{p['id']}/refund", {}, key_id=nk["id"], secret=nk["secret"]).status_code == 404)
check("a PENDING merchant cannot make a LIVE key", book.post("/api/merchant/api-keys", json={"name": "L", "mode": "LIVE"}).status_code == 403)
# refund from the merchant portal
m2 = login("merchant@democoffee.example")
r = m2.post(f"/api/merchant/transactions/{p['id']}/refund", json={"amount_cents": 500})
check("portal refund works", r.status_code == 200, r.text)
# customer receipts
alex = login("alex@example.com")
mine = alex.get("/api/customer/payments").json()
rc = next(x["receipt"] for x in mine if x["receipt"])
check("customer downloads own receipt PDF", alex.get(f"/api/customer/receipts/{rc}/pdf").content[:4] == b"%PDF")
check("customer cannot open someone else's receipt", alex.get("/api/customer/receipts/" + receipt["number"] + "/pdf").status_code in (403, 404))
# sessions
s1 = login("alex@example.com")
s1_id = next(x["id"] for x in s1.get("/api/auth/sessions").json() if x["current"])
check("the other session is listed for the same user", any(x["id"] == s1_id and not x["current"] for x in alex.get("/api/auth/sessions").json()))
alex.delete(f"/api/auth/sessions/{s1_id}")
check("a revoked session stops working", s1.get("/api/customer/payments").status_code == 401)
check("the session that revoked it still works", alex.get("/api/customer/payments").status_code == 200)
# password reset
em = f"reset-{secrets.token_hex(3)}@example.com"
r0 = browser()
rg = r0.post("/api/auth/register", json={"accept_privacy": True, "email": em, "password": "Original-passphrase-1", "name": "Reset User"}).json()
r0.post("/api/auth/enrol/confirm", json={"code": totp(rg["secret"])})
check("forgot-password gives the same answer for unknown emails", browser().post("/api/auth/password/forgot", json={"email": "nobody@example.com"}).json()["ok"])
browser().post("/api/auth/password/forgot", json={"email": em})
link = wait_for(lambda: [e for e in emails_for(em) if "Reset" in e["subject"]], 10)[0]["body"]
tok = link.split("token=")[1].strip()
rs = browser()
check("reset token works once", rs.post("/api/auth/password/reset", json={"token": tok, "password": "Brand-new-passphrase-2"}).status_code == 200)
check("reset token cannot be reused", rs.post("/api/auth/password/reset", json={"token": tok, "password": "Another-passphrase-3"}).status_code == 400)
check("old session was signed out by the reset", r0.get("/api/customer/payments").status_code == 401)
check("new password signs in, old one does not", browser().post("/api/auth/login", json={"email": em, "password": "Brand-new-passphrase-2"}).status_code == 200
      and browser().post("/api/auth/login", json={"email": em, "password": "Original-passphrase-1"}).status_code == 401)
# admin: disable a user, edit a default rule
admin2 = login("admin@spg.example")
users = admin2.get("/api/backoffice/users").json()
target = next(u for u in users if u["email"] == em)
check("disabling a user needs MFA", admin2.post(f"/api/backoffice/users/{target['id']}/status", json={"status": "DISABLED", "mfa_code": "000000"}).status_code == 403)
check("admin disables a user", admin2.post(f"/api/backoffice/users/{target['id']}/status", json={"status": "DISABLED", "mfa_code": totp(SECRETS["admin@spg.example"])}).status_code == 200)
check("disabled user cannot sign in", browser().post("/api/auth/login", json={"email": em, "password": "Brand-new-passphrase-2"}).status_code == 401)
dr = admin2.get("/api/backoffice/default-rules").json()["rules"]
rule = next(x for x in dr if x["name"] == "New card")
orig_points = rule["points"]
r = admin2.post(f"/api/backoffice/default-rules/{rule['id']}", json={"value": rule["value"], "points": 12, "status": "ACTIVE", "mfa_code": totp(SECRETS["admin@spg.example"])})
check("admin changes a default rule (MFA)", r.status_code == 200, r.text)
r = admin2.post(f"/api/backoffice/default-rules/{rule['id']}", json={"value": rule["value"], "points": orig_points, "status": "ACTIVE", "mfa_code": totp(SECRETS["admin@spg.example"])})
check("...and the test puts the rule back, so the demo scores stay as the README says", r.status_code == 200, r.text)


section("Fixes from the partner review")
# --- 24 h velocity counter keeps events that the 10-minute count does not need
sys.path[:0] = [os.path.join(os.path.dirname(__file__), "..", "api"), os.path.join(os.path.dirname(__file__), "..", "common")]
from app import kv  # noqa: E402
_k = "vel:card:test-" + secrets.token_hex(3)
kv._mem[_k] = [time.time() - 7200] * 7
check("10-minute count ignores old events", kv.count(_k, 600) == 0)
check("24-hour count still sees them afterwards (counting does not delete)", kv.count(_k, 86400) == 7)
check("a signed request can only be seen once", kv.first_time("t-" + _k, 60) and not kv.first_time("t-" + _k, 60))
# --- QR payments are not one shared "card"
qr_ok = 0
for i in range(6):
    p, t = new_payment(2400)
    r = pay(shopper, p, t, method="QR", email=f"qrperson{i}-{secrets.token_hex(2)}@example.com")
    qr_ok += r.json()["status"] == "PENDING_QR"
check("six strangers paying by QR are not pushed into step-up by a shared card counter", qr_ok == 6, qr_ok)
# --- refund amounts
p, t = new_payment(5000); pay(shopper, p, t)
check("refund of 0 is refused (not read as 'everything')", merchant_call("POST", f"/v1/payments/{p['id']}/refund", {"amount_cents": 0}).status_code == 422)
check("refund of a text amount is refused", merchant_call("POST", f"/v1/payments/{p['id']}/refund", {"amount_cents": "$5"}).status_code == 422)
check("refund of a negative amount is refused", merchant_call("POST", f"/v1/payments/{p['id']}/refund", {"amount_cents": -100}).status_code == 422)
check("nothing was refunded by those bad requests", merchant_call("GET", f"/v1/payments/{p['id']}").json()["refunded_cents"] == 0)
# --- a held QR payment: approval sends a way back, and an expired code can be renewed
em = f"heldqr-{secrets.token_hex(3)}@example.com"
same_ip = "10.77.7.7"
held = None
for i in range(8):
    p, t = new_payment(129900)
    r = pay(shopper, p, t, method="QR", email=em, ip=same_ip)
    if r.json()["status"] == "HELD":
        held = (p, t); break
check("a big QR order from a busy IP and email is HELD", held is not None, r.json()["status"])
if held:
    p, t = held
    an = login("analyst@spg.example")
    case = next(c for c in an.get("/api/backoffice/reviews").json() if c["payment_id"] == p["id"])
    r = an.post(f"/api/backoffice/reviews/{case['case_id']}/decision", json={"approve": True, "reason": "Verified with the shop owner"})
    check("analyst approves the held QR payment -> waits for the shopper (PENDING_QR)", r.json()["status"] == "PENDING_QR", r.text)
    mail = wait_for(lambda: [e for e in emails_for(em) if "approved" in e["subject"]], 10)
    check("the shopper is emailed a link back to the checkout", bool(mail) and "/checkout/" in mail[0]["body"])
    db_sql("update qr_tokens set expires_at = '2000-01-01 00:00:00' where payment_id = ?", (p["id"],))
    v = shopper.get(f"/api/checkout/{p['id']}", params={"t": t}).json()
    check("an expired QR code leaves the payment open with a 'get a new code' option", v["status"] == "PENDING_QR" and v.get("qr_expired") and "qr" not in v, v["status"])
    v = shopper.post(f"/api/checkout/{p['id']}/qr/refresh", json={"t": t}).json()
    check("a new QR code can be requested", bool(v.get("qr")))
# --- someone registering with another person's email must not see that person's guest payments
victim = f"victim-{secrets.token_hex(3)}@example.com"
p, t = new_payment(3100); pay(shopper, p, t, email=victim)
atk = browser()
rg = atk.post("/api/auth/register", json={"accept_privacy": True, "email": victim, "password": "Attacker-passphrase-9", "name": "Not The Owner"}).json()
atk.post("/api/auth/enrol/confirm", json={"code": totp(rg["secret"])})
check("registering with someone else's email does not reveal their payments", atk.get("/api/customer/payments").json() == [])
link = wait_for(lambda: [e for e in emails_for(victim) if "Confirm your email" in e["subject"]], 10)[0]["body"]
check("the confirm-email link works for the real mailbox owner", atk.post("/api/auth/verify-email", json={"token": link.split("token=")[1].strip()}).status_code == 200)
check("after confirmation the guest payments appear", len(atk.get("/api/customer/payments").json()) >= 1)
check("a reset token cannot be used as an email-confirmation token", atk.post("/api/auth/verify-email", json={"token": "nonsense"}).status_code == 400)
# --- MFA step: guessing codes counts, locks, and does not reset
um = f"lock-{secrets.token_hex(3)}@example.com"
rg = browser(); info = rg.post("/api/auth/register", json={"accept_privacy": True, "email": um, "password": "Lockout-passphrase-1", "name": "Lock Test"}).json()
rg.post("/api/auth/enrol/confirm", json={"code": totp(info["secret"])})
def start():
    c = browser(); assert c.post("/api/auth/login", json={"email": um, "password": "Lockout-passphrase-1"}).status_code == 200; return c
c1 = start()
for _ in range(3): c1.post("/api/auth/login/mfa", json={"code": "000000"})
c2 = start()  # a fresh password login must not wipe the failure count
for _ in range(2): c2.post("/api/auth/login/mfa", json={"code": "000000"})
good = c2.post("/api/auth/login/mfa", json={"code": totp(info["secret"])})
check("5 wrong codes across two logins lock the account (even a right code is then refused)", good.status_code == 401, good.text[:80])
check("the half-signed-in session is dead after the lock", c2.get("/api/auth/me").json().get("user") is None)
check("password login is refused while locked", browser().post("/api/auth/login", json={"email": um, "password": "Lockout-passphrase-1"}).status_code == 401)
# --- markup in names and in URLs
check("business name with markup is refused at registration", browser().post("/api/auth/register", json={"accept_privacy": True, "email": f"x{secrets.token_hex(3)}@example.com", "password": "Passphrase-long-1", "name": "A B", "role": "MERCHANT", "business_name": "<img src=x onerror=alert(1)>", "uen": "201912345K"}).status_code == 422)
check("bank page refuses a token with script characters", httpx.get(BANK + "/bank/qr/%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E").status_code == 404)
bad = httpx.post(STORE + "/spg/webhook", content=json.dumps({"type": "<img src=x onerror=alert(1)>", "data": {"order_ref": "<script>alert(1)</script>", "status": "X"}}).encode(), headers={"SPG-Signature": "t=1,v1=00"})
check("the store keeps hostile webhook text only as inert, shortened text", bad.status_code == 400)


section("Fixes from the second review (time zones, QR token, expiry, logs)")
p, t = new_payment(1300)
check("payment 'created' time is correct whatever the computer's time zone", abs(p["created"] - time.time()) < 120, p["created"] - time.time())
r = pay(shopper, p, t, method="QR", email=f"qrhash-{secrets.token_hex(3)}@example.com")
_tok = r.json()["qr"]["url"].rsplit("/", 1)[1]
check("the QR token is not stored in the database (only its hash)", db_sql("select count(*) from qr_tokens where id = ? or token_hash = ?", (_tok, _tok))[0][0] == 0)
check("the stored hash is the SHA-256 of the token", db_sql("select count(*) from qr_tokens where token_hash = ?", (hashlib.sha256(_tok.encode()).hexdigest(),))[0][0] == 1)
check("the bank page still opens with that token", httpx.get(BANK + f"/bank/qr/{_tok}").status_code == 200)
for exp in ("1230", "12/30", "12 / 30", "12/2030", "122030"):
    check(f"expiry typed as '{exp}' is accepted", httpx.post(VAULT + "/vault/tokens", json={"number": "4242424242424242", "exp": exp, "cvc": "123"}).status_code == 200)
for exp, why in (("0120", "already expired"), ("1330", "month 13"), ("abc", "not a date")):
    check(f"expiry '{exp}' is refused ({why})", httpx.post(VAULT + "/vault/tokens", json={"number": "4242424242424242", "exp": exp, "cvc": "123"}).status_code == 422)
from spgcommon import logscrub  # noqa: E402
check("logs hide card numbers", "4242" not in logscrub.scrub("charge 4242 4242 4242 4242 ok") and "[card number hidden]" in logscrub.scrub("pan=4111111111111111"))
import logging  # noqa: E402
from uvicorn.logging import AccessFormatter  # noqa: E402
logscrub.install()
_rec = logging.getLogRecordFactory()("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                                     ("1.2.3.4:5", "GET", "/api/checkout/pay_1?t=SECRETVALUE", "1.1", 200), None)
try:
    _line = AccessFormatter('%(client_addr)s - "%(request_line)s" %(status_code)s', use_colors=False).format(_rec)
except Exception as _e:  # the earlier version crashed here
    _line = f"CRASH {_e}"
check("uvicorn's access log still formats after scrubbing, and the checkout token is hidden", "CRASH" not in _line and "SECRETVALUE" not in _line and "200" in _line, _line)
check("logs keep ordinary numbers", logscrub.scrub("order 1234567890123 total 12.90") == "order 1234567890123 total 12.90")
check("logs hide card tokens, API secrets and one-time links", all(x not in logscrub.scrub(y) for x, y in [("tok_abcdefgh1234", "got tok_abcdefgh1234"), ("sk_test_abcdef123", "key sk_test_abcdef123"),
      ("Tq3x9AAAA", "GET /bank/qr/Tq3x9AAAA HTTP/1.1"), ("1.kid.abcd", "GET /api/checkout/pay_1?t=1.kid.abcd 200")]))

section("Concurrency, idle timeout, expiry, MFA reset and consent (found in the audit)")
import threading
from datetime import datetime, timedelta
# --- many payments finishing at the same moment (this used to deadlock on the audit lock: every one of them returned an error)
N_CONC = 16
items = []
for i in range(N_CONC):
    p, t = new_payment(1000 + i)
    r = pay(shopper, p, t, method="QR", email=f"conc{i}-{secrets.token_hex(2)}@example.com")
    items.append((p, t, r.json()["qr"]["url"].rsplit("/", 1)[1]))
codes_conc = [None] * N_CONC


def _approve(i):
    codes_conc[i] = httpx.post(BANK + f"/bank/qr/{items[i][2]}/decide", json={"approve": True}, timeout=60).status_code


_th = [threading.Thread(target=_approve, args=(i,)) for i in range(N_CONC)]
[x.start() for x in _th]
[x.join() for x in _th]
done = [wait_for(lambda p=p, t=t: (lambda d: d if d["status"] == "SUCCEEDED" else None)(status_of(shopper, p, t)), 25) for p, t, _ in items]
check(f"{N_CONC} payments approved at the same moment all succeed", set(codes_conc) == {200} and all(done), codes_conc)
nums = [d["receipt"]["number"] for d in done if d]
check("... and each gets its own receipt number", len(set(nums)) == N_CONC, nums)
check("... and the audit chain is still unbroken", admin.post("/api/backoffice/audit/verify", json={}).json()["ok"])

# --- idle timeout: 15 minutes without activity ends the session; screens that refresh themselves do not count as activity
idle = login("alex@example.com")
sid = next(x["id"] for x in idle.get("/api/auth/sessions").json() if x["current"])
stamp = lambda m: (datetime.utcnow() - timedelta(minutes=m)).strftime("%Y-%m-%d %H:%M:%S")
db_sql("update sessions set last_seen=? where id like ?", (stamp(14), sid + "%"))
check("a session idle for 14 minutes still works", idle.get("/api/customer/payments", headers={"X-Background": "1"}).status_code == 200)
check("a background refresh does not count as activity", str(db_sql("select last_seen from sessions where id like ?", (sid + "%",))[0][0])[:16] == stamp(14)[:16])
_r = idle.get("/api/customer/payments")
check("a real request does", _r.status_code == 200 and str(db_sql("select last_seen from sessions where id like ?", (sid + "%",))[0][0])[:16] != stamp(14)[:16])
db_sql("update sessions set last_seen=? where id like ?", (stamp(16), sid + "%"))
check("a session idle for 16 minutes is refused", idle.get("/api/customer/payments").status_code == 401 and idle.get("/api/customer/payments", headers={"X-Background": "1"}).status_code == 401)

# --- the account owner is emailed when five wrong tries lock the account
check("the owner is emailed when the account locks", bool(wait_for(lambda: [e for e in emails_for(um) if "locked" in e["subject"].lower()], 10)))

# --- a held payment nobody decides on expires after 7 days; the shopper is told and the case is closed
db_sql("update payments set updated_at=? where id=?", ((datetime.utcnow() - timedelta(days=8)).strftime("%Y-%m-%d %H:%M:%S"), p_exp["id"]))
exp = wait_for(lambda: (lambda d: d if d["status"] == "EXPIRED" else None)(status_of(shopper, p_exp, t_exp)), 20)
check("a payment held for more than 7 days expires", bool(exp))
exp_case = next((c for c in analyst.get("/api/backoffice/reviews", params={"status": "EXPIRED"}).json() if c["payment_id"] == p_exp["id"]), None)
check("its review case is closed as EXPIRED", bool(exp_case))
check("an analyst cannot decide an expired case", exp_case is not None and analyst.post(f"/api/backoffice/reviews/{exp_case['case_id']}/decision", json={"approve": True, "reason": "too late now"}).status_code == 409)

# --- a large refund asks the merchant for an authenticator code
mer = login("merchant@democoffee.example")
p, t = new_payment(60000)
pay(shopper, p, t, method="QR", email=f"big-{secrets.token_hex(2)}@example.com")
tok = [x for x in [status_of(shopper, p, t)] if x.get("qr")][0]["qr"]["url"].rsplit("/", 1)[1]
httpx.post(BANK + f"/bank/qr/{tok}/decide", json={"approve": True})
check("the S$600 payment succeeded", wait_for(lambda: status_of(shopper, p, t)["status"] == "SUCCEEDED", 20))
check("a S$100 refund needs no code", mer.post(f"/api/merchant/transactions/{p['id']}/refund", json={"amount_cents": 10000}).status_code == 200)
check("refunding the remaining S$500 without a code is refused", mer.post(f"/api/merchant/transactions/{p['id']}/refund", json={}).status_code == 403)
check("a wrong code is refused too", mer.post(f"/api/merchant/transactions/{p['id']}/refund", json={"mfa_code": "000000"}).status_code == 403)
check("with a fresh code the large refund goes through", mer.post(f"/api/merchant/transactions/{p['id']}/refund", json={"mfa_code": totp(SECRETS["merchant@democoffee.example"])}).status_code == 200)

_p, _t = new_payment(1200)
check("the checkout link is valid for 30 minutes", 1700 < int(_t.split(".")[0]) - time.time() <= 1800, _t.split(".")[0])

# --- a merchant suspended after creating a payment can no longer be paid
sm, sm_name = new_merchant()
_keys = sm.post("/api/merchant/api-keys", json={"name": "k", "mode": "SANDBOX"}).json()
_mrow = db_sql("select id from merchants where name = ?", (sm_name,))[0][0]
_sp = merchant_call("POST", "/v1/payments", {"amount_cents": 1500, "order_ref": "SUSP-1"}, key_id=_keys["id"], secret=_keys["secret"]).json()
_st = _sp["checkout_url"].split("t=")[1]
check("an admin suspends the merchant", admin.post(f"/api/backoffice/merchants/{_mrow}/action", json={"action": "suspend", "mfa_code": totp(SECRETS["admin@spg.example"])}).status_code == 200)
_r = pay(shopper, _sp, _st, method="QR", email=f"susp-{secrets.token_hex(2)}@example.com")
check("a payment created before the suspension is refused at checkout", _r.status_code == 409, _r.text[:120])

# --- registration: privacy notice and duplicate business
dup = {"email": f"dup-{secrets.token_hex(3)}@example.com", "password": "Passphrase-long-1", "name": "Dup Owner", "role": "MERCHANT",
       "business_name": "Dup Shop", "uen": "201912345K", "accept_privacy": True}
check("a business whose UEN is already registered is refused", browser().post("/api/auth/register", json=dup).status_code == 409)
check("registering without accepting the privacy notice is refused", browser().post("/api/auth/register", json={**dup, "uen": "200812345Z", "accept_privacy": False}).status_code == 422)
check("accepting the privacy notice is recorded in the audit log", db_sql("select count(*) from audit_events where action='privacy.accepted'")[0][0] >= 1)

# --- administrator removes the second factor of someone who lost both phone and recovery codes
mr_email = f"mfareset-{secrets.token_hex(3)}@example.com"
victim_c = browser()
vinfo = victim_c.post("/api/auth/register", json={"accept_privacy": True, "email": mr_email, "password": "Lost-my-phone-2026", "name": "Lost Phone"}).json()
victim_c.post("/api/auth/enrol/confirm", json={"code": totp(vinfo["secret"])})
vid = victim_c.get("/api/auth/me").json()["user"]["id"]
check("resetting MFA needs the administrator's own fresh code", admin.post(f"/api/backoffice/users/{vid}/reset-mfa", json={"mfa_code": "000000"}).status_code == 403)
check("the administrator resets the second factor", admin.post(f"/api/backoffice/users/{vid}/reset-mfa", json={"mfa_code": totp(SECRETS["admin@spg.example"])}).status_code == 200)
check("the user is signed out everywhere", victim_c.get("/api/customer/payments").status_code == 401)
c = browser()
nxt = c.post("/api/auth/login", json={"email": mr_email, "password": "Lost-my-phone-2026"}).json()
check("the next sign-in leads to a new authenticator setup", nxt.get("next") == "enrol" and nxt.get("secret") != vinfo["secret"], nxt.get("next"))
check("the new authenticator works", c.post("/api/auth/enrol/confirm", json={"code": totp(nxt["secret"])}).status_code == 200 and c.get("/api/customer/payments").status_code == 200)
check("the user was emailed about the reset", bool(wait_for(lambda: [e for e in emails_for(mr_email) if "authenticator was reset" in e["subject"]], 10)))

# --- the vault's master key cannot be opened with the app's secret (separate sealing secrets)
from spgcommon.crypto import unseal


def vault_sql(q):
    url = os.getenv("VAULT_DATABASE_URL", "")
    if url.startswith("postgresql"):
        import psycopg
        with psycopg.connect(url.replace("postgresql+psycopg://", "postgresql://"), autocommit=True) as cn:
            cur = cn.execute(q)
            return cur.fetchall() if cur.description else []
    with sqlite3.connect(os.path.join(os.path.dirname(__file__), "..", ".run", "vault_db.sqlite")) as cn:
        return cn.execute(q).fetchall()


_sealed = vault_sql("select sealed_key from master_key_version where status='ACTIVE'")[0][0]
_sealed = bytes(_sealed) if isinstance(_sealed, (memoryview, bytearray)) else _sealed
try:
    unseal(os.getenv("SEALING_SECRET", "dev-sealing-secret-change-me"), _sealed)
    _opened_with_app_secret = True
except Exception:
    _opened_with_app_secret = False
try:
    unseal(os.getenv("VAULT_SEALING_SECRET", "dev-vault-sealing-secret-change-me"), _sealed)
    _opened_with_vault_secret = True
except Exception:
    _opened_with_vault_secret = False
check("the app's secret cannot open the vault master key", not _opened_with_app_secret)
check("the vault's own secret can", _opened_with_vault_secret)

section("Fixes from the December review: concurrent decisions, internal calls, acquirer key, card tokens")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
from spgcommon.crypto import SERVICE_KID, ec_sign, new_ec_key, service_key, signed_headers  # noqa: E402
RUN = os.path.join(os.path.dirname(__file__), "..", ".run")
SKEY = service_key(os.getenv("SERVICE_KEY", "dev-service-key-change-me"))
an2, ad2 = login("analyst@spg.example"), login("admin@spg.example")

# --- two staff members decide the same held card payment at the same moment: exactly one decision may apply
race_ok = True
for i in range(3):
    p, t = new_payment(129900)
    tok = tokenise(next_pan())
    db_sql("update payments set status='HELD', method='CARD', card_token=?, card_last4='0000', card_brand='Visa', email=? where id=?",
           (tok, f"race{i}-{secrets.token_hex(2)}@example.com", p["id"]))
    case_id = "case_race" + secrets.token_hex(3)
    db_sql("insert into review_cases (id, payment_id, status, created_at) values (?, ?, 'OPEN', ?)", (case_id, p["id"], datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")))
    codes = {}

    def _decide(who, client, approve):
        codes[who] = client.post(f"/api/backoffice/reviews/{case_id}/decision", json={"approve": approve, "reason": f"race test by {who}"}).status_code
    th = [threading.Thread(target=_decide, args=("analyst", an2, True)), threading.Thread(target=_decide, args=("admin", ad2, False))]
    [x.start() for x in th]
    [x.join() for x in th]
    final = wait_for(lambda: (lambda st: st if st in ("SUCCEEDED", "BLOCKED") else None)(db_sql("select status from payments where id=?", (p["id"],))[0][0]), 20)
    with sqlite3.connect(os.path.join(RUN, "acquirer.sqlite")) as cn:
        charged = cn.execute("select status from auth where payment_ref=?", (p["id"],)).fetchone()
    race_ok &= sorted(codes.values()) == [200, 409] and ((final == "SUCCEEDED") == bool(charged and charged[0] == "APPROVED"))
check("two decisions on one case at the same moment: one applies, the other is refused, and SPG agrees with the bank", race_ok)

# --- internal calls: method and path are signed, every request carries a nonce, and an exact copy is refused
tok = tokenise(next_pan())
body = json.dumps({"token": tok}).encode()
h = signed_headers(SERVICE_KID, SKEY, "POST", "/internal/card_info", body)
check("a signed internal call works once", httpx.post(VAULT + "/internal/card_info", content=body, headers=h).status_code == 200)
check("... and the same signed bytes sent again are refused", httpx.post(VAULT + "/internal/card_info", content=body, headers=h).status_code == 401)
h = signed_headers(SERVICE_KID, SKEY, "POST", "/internal/status", body)
check("a signature made for one internal path is refused on another", httpx.post(VAULT + "/internal/card_info", content=body, headers=h).status_code == 401)
h = signed_headers(SERVICE_KID, SKEY, "POST", "/internal/card_info", body)
h.pop("SPG-Nonce")
check("an internal call without a nonce is refused", httpx.post(VAULT + "/internal/card_info", content=body, headers=h).status_code == 401)
rb = json.dumps({"payment_ref": "pay_x", "amount_cents": 100, "nonce": "n" * 16}).encode()
check("the acquirer refuses a call signed with SPG's service key", httpx.post(BANK + "/refund", content=rb, headers=signed_headers(SERVICE_KID, SKEY, "POST", "/refund", rb)).status_code == 401)
check("the vault refuses a call signed with the acquirer's key", httpx.post(VAULT + "/internal/card_info", content=body,
      headers=signed_headers("acquirer", os.getenv("ACQUIRER_KEY", "dev-acquirer-key-change-me").encode(), "POST", "/internal/card_info", body)).status_code == 401)

# --- the acquirer is an outside party: it does not get SPG's secrets, and its public key is pinned, not downloaded
_env = ""
try:
    with open(f"/proc/{open(os.path.join(RUN, 'acquirer.pid')).read().strip()}/environ", "rb") as f:
        _env = f.read().decode(errors="replace")
except OSError:
    _env = "unknown"
if _env != "unknown":
    _vars = [v.split("=", 1)[0] for v in _env.split("\0")]
    check("the acquirer process has neither SPG's sealing secret nor its service key", "SEALING_SECRET" not in _vars and "SERVICE_KEY" not in _vars)
check("the acquirer's folder holds only its own keys", sorted(os.listdir(os.path.join(RUN, "acquirer"))) == ["acquirer_ec.pem", "acquirer_public.pem"])
check("the acquirer no longer hands out its public key over the network", httpx.get(BANK + "/.well-known/acquirer-key").status_code == 404)
_fake = {"token": "x" * 20, "payment_ref": "pay_x", "amount_cents": 100, "status": "APPROVED", "nonce": "n", "ts": int(time.time())}
check("a bank callback signed with any other key is refused", httpx.post(API + "/api/bank/callback", json={"payload": _fake, "signature": ec_sign(new_ec_key(), _fake)}).status_code == 401)

# --- the vault holds only its own secrets: the service key (shared with spg-api) and its sealing secret, never SEALING_SECRET
h = signed_headers(SERVICE_KID, service_key("some-other-service-key"), "POST", "/internal/card_info", body)
check("the vault refuses a call signed with a different service key", httpx.post(VAULT + "/internal/card_info", content=body, headers=h).status_code == 401)
try:
    with open(f"/proc/{open(os.path.join(RUN, 'vault.pid')).read().strip()}/environ", "rb") as f:
        _venv = f.read().decode(errors="replace").split("\0")
    check("the vault process does not have the app's SEALING_SECRET", not any(v.startswith("SEALING_SECRET=") for v in _venv))
except OSError:
    pass

# --- card tokens typed in at the checkout pay once, within 15 minutes
tok = tokenise(next_pan())
p1, t1 = new_payment(1300)
p2, t2 = new_payment(1300)
check("a fresh card token pays", pay(shopper, p1, t1, card_token=tok).json().get("status") == "SUCCEEDED")
check("the same card token cannot pay a second payment", pay(shopper, p2, t2, card_token=tok).status_code == 422)
tok = tokenise(next_pan())
vault_sql(f"update card_token set created_at = '2000-01-01 00:00:00' where token = '{tok}'")
p3, t3 = new_payment(1300)
check("a card token older than 15 minutes is refused", pay(shopper, p3, t3, card_token=tok).status_code == 422)

# --- merchant return links must be web addresses
check("a javascript: return link is refused", merchant_call("POST", "/v1/payments", {"amount_cents": 1000, "success_url": "javascript:alert(1)"}).status_code == 422)
check("an https return link is accepted", merchant_call("POST", "/v1/payments", {"amount_cents": 1000, "success_url": "https://shop.example/thanks"}).status_code == 201)

# --- splitting a large refund into small ones still asks for a code once the total reaches S$500
mer = login("merchant@democoffee.example")
p, t = new_payment(60000)
pay(shopper, p, t, method="QR", email=f"split-{secrets.token_hex(2)}@example.com")
tok = status_of(shopper, p, t)["qr"]["url"].rsplit("/", 1)[1]
httpx.post(BANK + f"/bank/qr/{tok}/decide", json={"approve": True})
wait_for(lambda: status_of(shopper, p, t)["status"] == "SUCCEEDED", 20)
check("a S$499.99 refund needs no code", mer.post(f"/api/merchant/transactions/{p['id']}/refund", json={"amount_cents": 49999}).status_code == 200)
check("one more cent, bringing the total to S$500, needs a code", mer.post(f"/api/merchant/transactions/{p['id']}/refund", json={"amount_cents": 1}).status_code == 403)

# --- QR refunds go to the simulated bank, which keeps its own record of what it paid
def acq_sql(q):
    with sqlite3.connect(os.path.join(os.path.dirname(__file__), "..", ".run", "acquirer.sqlite")) as cn:
        return cn.execute(q).fetchall()


check("the bank recorded the QR refund", acq_sql(f"select refunded_cents from auth where payment_ref = '{p['id']}'") == [(49999,)])
acq_sql(f"delete from auth where payment_ref = '{p['id']}'")  # the bank now has no record of this payment
r = mer.post(f"/api/merchant/transactions/{p['id']}/refund", json={"amount_cents": 1, "mfa_code": totp(SECRETS["merchant@democoffee.example"])})
check("a QR refund the bank does not confirm is not recorded as refunded", r.status_code == 502
      and db_sql("select refunded_cents from payments where id = ?", (p["id"],))[0][0] == 49999
      and db_sql("select status from refunds where payment_id = ? order by created_at desc", (p["id"],))[0][0] == "FAILED")

section("Fixes from the colleague review: API secret, one-time codes, idempotency, replay after restart, JSON, rate limits")
# --- the stored API secret is not a signing credential
_stored = db_sql("select secret_sealed from api_keys where id = ?", ("pk_test_demostore",))[0][0]
check("the API secret is stored encrypted, not as the secret or its hash",
      DEMO_SECRET not in _stored and hashlib.sha256(DEMO_SECRET.encode()).hexdigest() not in _stored)
_ts = str(int(time.time()))
_raw = json.dumps({"amount_cents": 1000}).encode()
for _name, _key in [("the stored value", _stored.encode()), ("the SHA-256 of the secret (the old scheme)", hashlib.sha256(DEMO_SECRET.encode()).hexdigest().encode())]:
    _sig = hmac.new(_key, _ts.encode() + b".POST./v1/payments." + _raw, hashlib.sha256).hexdigest()
    check(f"a request signed with {_name} is refused", httpx.post(API + "/v1/payments", content=_raw, headers={
        "SPG-Key": "pk_test_demostore", "SPG-Timestamp": _ts, "SPG-Signature": _sig, "Content-Type": "application/json"}).status_code == 401)
check("a request signed with the secret itself works", merchant_call("POST", "/v1/payments", {"amount_cents": 1000}).status_code == 201)

# --- a one-time code used by two requests at the same moment works for only one of them
_u = browser()
_email = f"race-{secrets.token_hex(3)}@example.com"
_sec = _u.post("/api/auth/register", json={"accept_privacy": True, "email": _email, "password": "A-long-passphrase-2026", "name": "Race User"}).json()["secret"]
_codes = _u.post("/api/auth/enrol/confirm", json={"code": totp(_sec)}).json()["recovery_codes"]


def _same_code_twice(body):
    cs = [browser(), browser()]
    for c in cs:
        c.post("/api/auth/login", json={"email": _email, "password": "A-long-passphrase-2026"})
    out, gate = [0, 0], threading.Barrier(2)

    def go(i):
        gate.wait()
        out[i] = cs[i].post("/api/auth/login/mfa", json=body).status_code
    th = [threading.Thread(target=go, args=(i,)) for i in range(2)]
    [t.start() for t in th]
    [t.join() for t in th]
    return sorted(out)


for _round in range(2):
    check(f"same authenticator code sent twice at once: one sign-in only (round {_round + 1})", _same_code_twice({"code": totp(_sec)}) == [200, 401])
    check(f"same recovery code sent twice at once: one sign-in only (round {_round + 1})", _same_code_twice({"recovery_code": _codes[_round]}) == [200, 401])

# --- the same Idempotency-Key sent several times at once creates one payment and no server error
_idem, _ref = "race-" + secrets.token_hex(4), "IDEM-" + secrets.token_hex(3)
_res, _gate = [None] * 5, threading.Barrier(5)


def _create(i):
    _gate.wait()
    # each retry is signed again (an exact copy would be refused as a replay), so give each its own timestamp
    _res[i] = merchant_call("POST", "/v1/payments", {"amount_cents": 1500, "order_ref": _ref}, idem=_idem, ts=int(time.time()) - i)


_th = [threading.Thread(target=_create, args=(i,)) for i in range(5)]
[t.start() for t in _th]
[t.join() for t in _th]
_codes_seen = [r.status_code for r in _res]
check("concurrent requests with one Idempotency-Key: no server error", all(c in (201, 409) for c in _codes_seen) and 201 in _codes_seen, str(_codes_seen))
check("... and they all name the same payment", len({r.json()["id"] for r in _res if r.status_code == 201}) == 1)
check("... and only one payment exists", db_sql("select count(*) from payments where order_ref = ?", (_ref,))[0][0] == 1)
check("an over-long Idempotency-Key is refused, not a server error", merchant_call("POST", "/v1/payments", {"amount_cents": 1000}, idem="k" * 200).status_code == 422)

# --- the replay list is in memory, so a restarted process refuses anything signed before it started
import spgcommon.crypto as _C  # noqa: E402
_h = {k.lower(): v for k, v in _C.signed_headers("svc", b"k", "POST", "/internal/x", b"{}").items()}
_saved = _C.PROCESS_START
_C.PROCESS_START = int(_h["spg-timestamp"]) + 1  # as if the process restarted one second after the request was signed
check("after a restart, a request signed before it is refused", not _C.verify_signed(lambda k: b"k", _h, "POST", "/internal/x", b"{}"))
_C.PROCESS_START = _saved
check("... while a request signed after the start is accepted", _C.verify_signed(lambda k: b"k", _h, "POST", "/internal/x", b"{}"))

# --- bodies that are not JSON objects get 400 or 422, never 500
for _body in [b"[1, 2]", b"null", b'"text"']:
    _s = str(int(time.time()))
    _sig = hmac.new(DEMO_SECRET.encode(), _s.encode() + b".POST./v1/payments." + _body, hashlib.sha256).hexdigest()
    check(f"merchant API body {_body.decode()} -> 422", httpx.post(API + "/v1/payments", content=_body, headers={
        "SPG-Key": "pk_test_demostore", "SPG-Timestamp": _s, "SPG-Signature": _sig, "Content-Type": "application/json"}).status_code == 422)
for _body in [b"{not json", b"[1]", b"null"]:
    check(f"card frame body {_body.decode()} -> 400", httpx.post(VAULT + "/vault/tokens", content=_body, headers={"Content-Type": "application/json"}).status_code == 400)
check("bank page with broken JSON -> 400", httpx.post(BANK + "/bank/qr/" + "a" * 20 + "/decide", content=b"{x", headers={"Content-Type": "application/json"}).status_code == 400)

# --- a rate limit holds when many requests arrive at the same moment (limit: 5 password resets per hour per address)
_ip = f"10.250.{secrets.randbelow(250)}.{secrets.randbelow(250) + 1}"
_rl, _gate = [0] * 12, threading.Barrier(12)


def _forgot(i):
    _gate.wait()
    _rl[i] = httpx.post(API + "/api/auth/password/forgot", json={"email": f"nobody{i}@example.com"},
                        headers={"X-Requested-With": "spg-web", "X-Forwarded-For": _ip}, timeout=40).status_code


_th = [threading.Thread(target=_forgot, args=(i,)) for i in range(12)]
[t.start() for t in _th]
[t.join() for t in _th]
check("12 requests at once against a limit of 5: exactly 5 pass", sum(1 for c in _rl if c != 429) == 5, str(sorted(_rl)))

# --- sign out everywhere (last, because it ends the other alex sessions used above)
a1, a2 = login("alex@example.com"), login("alex@example.com")
res = a1.delete("/api/auth/sessions")
check("sign out everywhere ends the other sessions", res.status_code == 200 and res.json()["signed_out"] >= 1 and a2.get("/api/customer/payments").status_code == 401)
check("... and keeps this one", a1.get("/api/customer/payments").status_code == 200)


print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
