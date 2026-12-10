"""Demo Coffee Store: a stand-in merchant site that is NOT part of SPG. It uses the SPG merchant API like a real shop would:
signed payment creation, hosted checkout, signed webhooks and refunds."""
import hashlib, hmac, html, json, os, secrets, sqlite3, time

import httpx
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

SPG_API = os.getenv("SPG_API_URL", "http://127.0.0.1:8000")
KEY_ID = os.getenv("SPG_KEY_ID", "pk_test_demostore")
SECRET = os.getenv("SPG_SECRET", "sk_test_demo_secret_do_not_use_in_production")
WEBHOOK_SECRET = os.getenv("SPG_WEBHOOK_SECRET", "whsec_demo_store_secret_do_not_use_in_production")
STORE_URL = os.getenv("STORE_PUBLIC_URL", "http://localhost:8003")
SPG_PUBLIC = os.getenv("SPG_PUBLIC_URL", "http://localhost:8000").rstrip("/")   # where a person opens SPG itself (8000 without Docker, 8080 with Docker)
INBOX_URL = os.getenv("INBOX_URL", "http://localhost:8000/dev/inbox")           # step-up codes and receipts (Mailpit :8025 with Docker)
# The published test cards the card vault accepts (spg/vault/app/main.py). Keep in step with README.md and web/src/pages/Checkout.tsx.
TEST_CARDS = [
    ("4242 4242 4242 4242", "Visa", "Approved"), ("4111 1111 1111 1111", "Visa", "Approved"),
    ("5555 5555 5555 4444", "Mastercard", "Approved"), ("2223 0031 2200 3222", "Mastercard (2-series)", "Approved"),
    ("5200 8282 8282 8210", "Mastercard debit", "Approved"), ("4000 0566 5566 5556", "Visa debit", "Approved"),
    ("3782 8224 6310 005", "American Express", "Approved"), ("6011 1111 1111 1117", "Discover", "Approved"),
    ("3056 9300 0902 0004", "Diners Club", "Approved"),
    ("4000 0000 0000 0101", "Visa (issued in US)", "Approved, but card country US adds 20 risk points"),
    ("4000 0000 0000 0002", "Visa", "Declined"),
    ("4000 0000 0000 9995", "Visa (issued in US)", "Declined: insufficient funds"),
    ("4000 0000 0000 9987", "Visa (issued in US)", "Declined: lost or stolen"),
    ("4000 0000 0000 0341", "Visa (issued in US)", "Bank answers late: UNKNOWN first, then SUCCEEDED"),
]
PRODUCTS = {"beans": ("Coffee beans 250 g", "Single-origin, medium roast", 1290),
            "notebook": ("Barista notebook", "Recipes and tasting notes", 2400),
            "machine": ("Espresso machine", "15-bar pump, steam wand (a large order: expect extra checks)", 129900)}

os.makedirs("data", exist_ok=True)
db = sqlite3.connect("data/store.db", check_same_thread=False)
db.execute("create table if not exists orders(order_ref text primary key, payment_id text, amount integer, status text, created real)")
db.execute("create table if not exists hooks(id integer primary key autoincrement, type text, order_ref text, valid integer, at real)")
db.commit()
app = FastAPI(title="demo-store")


def spg(method: str, path: str, body: dict | None = None, idem: str | None = None):
    raw = json.dumps(body).encode() if body is not None else b""
    ts = str(int(time.time()))
    key = hashlib.sha256(SECRET.encode()).hexdigest().encode()  # the HMAC key is SHA-256(secret), as in the SPG docs
    signed = ts.encode() + b"." + method.encode() + b"." + path.encode() + b"." + raw  # timestamp . METHOD . path . body
    sig = hmac.new(key, signed, hashlib.sha256).hexdigest()
    headers = {"SPG-Key": KEY_ID, "SPG-Timestamp": ts, "SPG-Signature": sig, "Content-Type": "application/json"}
    if idem:
        headers["Idempotency-Key"] = idem
    try:
        r = httpx.request(method, SPG_API + path, content=raw, headers=headers, timeout=20)
    except httpx.HTTPError:
        raise HTTPException(503, "SPG is not reachable right now. Try again in a moment.")
    if r.status_code >= 400:
        raise HTTPException(r.status_code, r.text)
    return r.json()


@app.post("/buy")
def buy(product: str = Form(...)):
    name, _, amount = PRODUCTS[product]
    ref = "ORD-" + secrets.token_hex(3).upper()
    p = spg("POST", "/v1/payments", {"amount_cents": amount, "currency": "SGD", "order_ref": ref, "description": name,
                                      "success_url": f"{STORE_URL}/return?order={ref}", "cancel_url": f"{STORE_URL}/?cancelled={ref}"}, idem=ref)
    db.execute("insert into orders values(?,?,?,?,?)", (ref, p["id"], amount, p["status"], time.time()))
    db.commit()
    return RedirectResponse(p["checkout_url"], status_code=303)


@app.get("/return")
def back(order: str):
    row = db.execute("select payment_id from orders where order_ref=?", (order,)).fetchone()
    if row:
        p = spg("GET", f"/v1/payments/{row[0]}")
        db.execute("update orders set status=? where order_ref=?", (p["status"], order))
        db.commit()
    return RedirectResponse("/?thanks=" + order, status_code=303)


@app.post("/refund/{payment_id}")
def refund(payment_id: str):
    spg("POST", f"/v1/payments/{payment_id}/refund", {})
    return RedirectResponse("/", status_code=303)


@app.post("/spg/webhook")
async def webhook(request: Request):
    body = await request.body()
    try:
        parts = dict(x.split("=", 1) for x in request.headers.get("spg-signature", "").split(","))
        good = abs(time.time() - int(parts["t"])) < 300 and hmac.compare_digest(
            parts["v1"], hmac.new(WEBHOOK_SECRET.encode(), parts["t"].encode() + b"." + body, hashlib.sha256).hexdigest())
    except Exception:
        good = False
    event = json.loads(body or b"{}")
    data = event.get("data", {})
    db.execute("insert into hooks(type,order_ref,valid,at) values(?,?,?,?)", (str(event.get("type"))[:40], str(data.get("order_ref", ""))[:40], int(good), time.time()))
    if good and data.get("order_ref"):
        db.execute("update orders set status=? where order_ref=?", (data["status"], data["order_ref"]))
    db.commit()
    if not good:
        raise HTTPException(400, "bad signature")
    return {"received": True}


@app.get("/state")
def state():
    orders = db.execute("select order_ref,payment_id,amount,status from orders order by created desc limit 10").fetchall()
    hooks = db.execute("select type,order_ref,valid from hooks order by id desc limit 10").fetchall()
    return {"orders": [dict(zip(("order", "payment_id", "amount", "status"), o)) for o in orders],
            "hooks": [dict(zip(("type", "order", "valid"), h)) for h in hooks]}


@app.get("/health")
def health():
    return {"ok": True, "service": "demo-store"}


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Demo Coffee Store</title>
<style>body{margin:0;font:15px system-ui,sans-serif;background:#f6f4f1;color:#2b2118}header{background:#3b2a1d;color:#fff;padding:14px 26px;display:flex;gap:14px;align-items:center}
header b{background:#fff;color:#3b2a1d;border-radius:4px;padding:2px 8px}main{max-width:900px;margin:22px auto;padding:0 14px}
.card{background:#fff;border:1px solid #d9d2c9;border-radius:8px;padding:16px 18px;margin-bottom:14px}h3{margin:0 0 6px}.small{color:#6d6256;font-size:13px}
.prods{display:flex;gap:14px;flex-wrap:wrap}.prods .card{flex:1;min-width:230px;margin:0}.row{display:flex;justify-content:space-between;align-items:center;margin-top:12px}
button{background:#3b2a1d;color:#fff;border:0;border-radius:6px;padding:8px 16px;font-size:14px;cursor:pointer}button.alt{background:#fff;color:#3b2a1d;border:1px solid #3b2a1d;padding:2px 10px}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid #eee;font-size:14px}.pill{background:#eee;border-radius:10px;padding:1px 9px;font-size:12px}
.SUCCEEDED{background:#dcfce7}.HELD{background:#fef3c7}.FAILED,.BLOCKED{background:#fee2e2}.banner{background:#e0f2fe;border:1px solid #7dd3fc;border-radius:6px;padding:8px 12px;margin-bottom:14px}</style></head>
<body><header><b>DEMO</b> Demo Coffee Store <span class="small" style="color:#d9c9b8;margin-left:auto">A merchant site that uses SPG. Not part of SPG.</span></header>
<main>__BANNER__<div class="prods">__PRODUCTS__</div>
__GUIDE__
<div class="card" style="margin-top:14px"><h3>Merchant view: payments</h3><table id="orders"><tr><th>Order</th><th>Amount</th><th>Status</th><th></th></tr></table></div>
<div class="card"><h3>Signed webhooks received</h3><table id="hooks"><tr><th>Event</th><th>Order</th><th>Signature</th></tr></table></div></main>
<script>
const esc=v=>String(v??'').replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
const money=c=>'S$'+(c/100).toLocaleString('en-SG',{minimumFractionDigits:2});
async function load(){const s=await (await fetch('/state')).json();
 document.getElementById('orders').innerHTML='<tr><th>Order</th><th>Amount</th><th>Status</th><th></th></tr>'+s.orders.map(o=>`<tr><td>${esc(o.order)}</td><td>${money(o.amount)}</td><td><span class="pill ${esc(o.status)}">${esc(o.status)}</span></td><td>${o.status==='SUCCEEDED'?`<form method="post" action="/refund/${encodeURIComponent(o.payment_id)}"><button class="alt">Refund</button></form>`:''}</td></tr>`).join('');
 document.getElementById('hooks').innerHTML='<tr><th>Event</th><th>Order</th><th>Signature</th></tr>'+s.hooks.map(h=>`<tr><td>${esc(h.type)}</td><td>${esc(h.order||'-')}</td><td>${h.valid?'&#10003; valid':'&#10007; invalid'}</td></tr>`).join('');}
load();setInterval(load,2500);
</script></body></html>"""


@app.get("/", response_class=HTMLResponse)
def home(thanks: str = "", cancelled: str = ""):
    prods = "".join(f'<div class="card"><h3>{n}</h3><div class="small">{d}</div><div class="row"><b style="font-size:20px">S${a / 100:,.2f}</b>'
                    f'<form method="post" action="/buy"><input type="hidden" name="product" value="{k}"><button>Buy now</button></form></div></div>'
                    for k, (n, d, a) in PRODUCTS.items())
    banner = f'<div class="banner">Back from checkout for order {html.escape(thanks)}. The status below comes from SPG.</div>' if thanks else ""
    banner += f'<div class="banner">Checkout cancelled for order {html.escape(cancelled)}.</div>' if cancelled else ""
    rows = "".join(f"<tr><td><code>{n}</code></td><td>{b}</td><td>{o}</td></tr>" for n, b, o in TEST_CARDS)
    guide = (f'<div class="card" style="margin-top:14px"><h3>Try it: test cards</h3><div class="small">At checkout use any of these with any future expiry (for example 12/30) and any 3-digit security code. '
             f'Nothing here is a real card and no money moves. The Espresso machine (S$1,299) triggers the extra fraud checks.</div>'
             f'<table style="margin-top:8px"><tr><th>Card number</th><th>Type</th><th>What happens</th></tr>{rows}</table>'
             f'<div class="small" style="margin-top:10px">Open SPG itself: <a href="{html.escape(SPG_PUBLIC)}/" target="_blank">home page</a> &middot; '
             f'<a href="{html.escape(SPG_PUBLIC)}/login" target="_blank">sign in</a> (demo accounts are in the README) &middot; '
             f'<a href="{html.escape(INBOX_URL)}" target="_blank">email inbox</a> for verification codes and receipts</div></div>')
    return PAGE.replace("__PRODUCTS__", prods).replace("__BANNER__", banner).replace("__GUIDE__", guide)
