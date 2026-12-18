"""Live demo for slides 3-4 (Function 1: Create a payment) of FYP-26-S4-35_SPG_Functions_and_Security.pptx.

Plays the merchant's server against a running SPG (./run_dev.sh start) and shows, step by step, that SPG
accepts a correctly signed request and refuses replayed, tampered, old, wrongly signed and unsigned ones,
that an Idempotency-Key retry returns the same payment, and that the checkout link locks the amount.

Run from the spg folder, with the virtual environment active:   python tests/demo_api.py
Without Docker (run_dev.sh) SPG is on port 8000, the default. With Docker Compose SPG is on port 8080:
    SPG_URL=http://localhost:8080 python3 tests/demo_api.py
Either way it uses the default sandbox key secret (DEMO_KEY_SECRET, unchanged in infra/.env.example).
Uses only the Python standard library. Sandbox only: the key below is the published demo store test key.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.error
import urllib.request

SPG = os.environ.get("SPG_URL", "http://localhost:8000").rstrip("/")
KEY_ID = "pk_test_demostore"
SECRET = "sk_test_demo_secret_do_not_use_in_production"   # run_dev.sh default (DEMO_KEY_SECRET)
PATH = "/v1/payments"


def sign(ts: str, body: bytes, secret: str = SECRET, method: str = "POST", path: str = PATH) -> str:
    message = ts.encode() + b"." + method.encode() + b"." + path.encode() + b"." + body   # timestamp.METHOD.path.body
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def send(body: bytes, headers: dict, path: str = PATH, method: str = "POST"):
    req = urllib.request.Request(SPG + path, data=body if method == "POST" else None, method=method,
                                 headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def headers(ts: str, sig: str, idem: str | None = None) -> dict:
    h = {"SPG-Key": KEY_ID, "SPG-Timestamp": ts, "SPG-Signature": sig}
    if idem:
        h["Idempotency-Key"] = idem
    return h


def show(step: str, expect: str, status: int, data: dict, ok: bool):
    detail = data.get("detail") or (f"payment {data.get('id')} for S${data.get('amount_cents', 0) / 100:.2f}" if data.get("id") else "")
    print(f"\n[{'PASS' if ok else 'CHECK'}] {step}\n       expected: {expect}\n       got:      HTTP {status}  {detail}")


def main():
    order = "DEMO-" + secrets.token_hex(3).upper()
    idem = "order-" + order
    body = json.dumps({"amount_cents": 1290, "currency": "SGD", "order_ref": order, "description": "Coffee beans (live demo)"}).encode()
    print("Function 1: Create a payment  (TD Figure 13, page 25; code: api/app/routers/merchant_api.py)")

    ts = str(int(time.time()))
    sig = sign(ts, body)
    st, first = send(body, headers(ts, sig, idem))
    show("1. Correctly signed request with an Idempotency-Key", "201 Created, a new payment", st, first, st == 201)
    if st != 201:
        print("\nSPG did not accept the request. Is it running (./run_dev.sh status)?")
        return

    st, d = send(body, headers(ts, sig, idem))
    show("2. The exact same request sent again (a replay)", "401: this signed request was already used", st, d, st == 401)

    time.sleep(1.1)                                   # a new second gives a new, valid signature
    ts2 = str(int(time.time()))
    st, d = send(body, headers(ts2, sign(ts2, body), idem))
    show("3. A genuine retry: new signature, same Idempotency-Key, same body", "the SAME payment id, no second payment",
         st, d, d.get("id") == first["id"])

    other = json.dumps({"amount_cents": 99900, "currency": "SGD", "order_ref": order}).encode()
    st, d = send(other, headers(ts2, sign(ts2, other), idem))
    show("4. Same Idempotency-Key, different body", "422: key already used with a different request", st, d, st == 422)

    tampered = body.replace(b'"amount_cents": 1290', b'"amount_cents": 1')
    ts3 = str(int(time.time()))
    st, d = send(tampered, headers(ts3, sign(ts3, body)))
    show("5. Signed for S$12.90, but the amount was changed to S$0.01 on the way", "401: invalid signature", st, d, st == 401)

    old = str(int(time.time()) - 600)
    st, d = send(body, headers(old, sign(old, body)))
    show("6. A correctly signed request from 10 minutes ago", "401: timestamp outside the 5-minute window", st, d, st == 401)

    st, d = send(body, headers(ts3, sign(ts3, body, secret="sk_test_guessed_wrong")))
    show("7. Signed with the wrong secret", "401: invalid signature", st, d, st == 401)

    st, d = send(body, {"SPG-Key": KEY_ID})
    show("8. No signature at all", "401", st, d, st == 401)

    url = first["checkout_url"]
    pid, token = first["id"], url.split("t=", 1)[1]
    st, d = send(b"", {}, path=f"/api/checkout/{pid}?t={token}", method="GET")
    show("9. Open the checkout with the real signed link", "200, amount S$12.90 read from the server", st, d, st == 200)
    bad = token[:-1] + ("0" if token[-1] != "0" else "1")
    st, d = send(b"", {}, path=f"/api/checkout/{pid}?t={bad}", method="GET")
    show("10. The same link with one character of its signature changed", "403: link not valid", st, d, st == 403)

    print(f"\nOpen this checkout in the browser to continue the demo (pay with 4242 4242 4242 4242):\n{url}")


if __name__ == "__main__":
    main()
