# SPG Prototype Demo Guide

**Running with Docker?** Use `spg/infra/TESTING.md` Part C instead of the commands below (same order, port 8080, inbox on 8025).

Run sheet for presenting `FYP-26-S4-35_SPG_Functions_and_Security.pptx` (in this folder) with the SPG running live.
For each function: show the **diagram slide**, do the **live demo**, then show the **code slide** and explain why it is secure.
Code line numbers refer to files in `spg/` on branch `td-v2-simplified-design`; diagram pages refer to TD v2.11.

Paste commands one line at a time. On macOS (zsh), do not paste `#` comments into Terminal: zsh treats a quote inside them as the start of a string and waits at `quote>` (press Ctrl+C to get out).

---

## 1. One-time setup

Needs **Python 3.11 or newer** (from python.org; Apple's built-in Python 3.9 is too old) and **Node.js 20.19 or newer**. Run in the `spg` folder.

**macOS** (Terminal):

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r infra/requirements-api.txt -r infra/requirements-vault.txt
cd web
npm install
npm run build
cd ..
```

**Windows** (Git Bash): the same, but `python -m venv .venv` and `source .venv/Scripts/activate`.

## 2. Before every presentation

```bash
source .venv/bin/activate
./run_dev.sh stop
rm -rf .run demo_store/data
./run_dev.sh start
sleep 10
./run_dev.sh status
```

Every status line must say 200. If not, read `.run/api.log`, `.run/vault.log`, `.run/acquirer.log` and `.run/store.log`.

**Windows to open.** Each signed-in role needs its own browser or private window (sign-in cookies are shared inside one browser).

| Window | Open | Used for |
|---|---|---|
| Slides | `FYP-26-S4-35_SPG_Functions_and_Security.pptx` | All |
| Terminal | `spg` folder, virtual environment active | Functions 1, 2, 9 |
| Browser A | Demo store <http://localhost:8003>, inbox <http://localhost:8000/dev/inbox>, and <http://localhost:8000/login> signed in as the merchant | Shopper, merchant |
| Browser B (private) | Signed in as the analyst | Function 6 |
| Browser C (another browser) | Signed in as the admin | Functions 9, 11 |

**Demo accounts.** Password for all: `SpgDemo#2026!`. Add the authenticator keys to a phone app; each code works once.

| Role | Email | Authenticator key |
|---|---|---|
| Administrator | admin@spg.example | `JBSWY3DPEHPK3PXP` |
| Fraud analyst | analyst@spg.example | `KRSXG5CTMVRXEZLU` |
| Merchant (approved) | merchant@democoffee.example | `MFRGGZDFMZTWQ2LK` |
| Customer | alex@example.com | `NBSWY3DPFQQHO33S` |
| Merchant (awaiting KYB) | owner@bookcorner.example | `MJQXGZJTGIQGC3TD` |

**Use a new shopper email for every payment** (demo1@x.com, demo2@x.com, ...). The fraud rules count repeat use, so reusing an email or card can change the band.

Card details for every test card: expiry `12/30`, security code `123` (4 digits for Amex).

---

## 3. The walkthrough

### Slides 1 and 2: title and overview
Use the overview table as the map of the 11 functions.

### Function 1 · Create a payment (slides 3 → 4)
Slide 3 is TD Figure 13, page 25. In the terminal:

```bash
python tests/demo_api.py
```

Expect 10 `[PASS]` lines: a signed request is accepted (201); the same request again is refused (401, replay); a genuine retry with the same Idempotency-Key returns the **same payment**; the same key with a different body is refused (422); a changed amount, a 10-minute-old timestamp, a wrong secret and no signature are refused (401); the signed checkout link works (200) and the same link with one character changed is refused (403). Open the checkout link it prints in Browser A for Function 2.

Slide 4: `routers/merchant_api.py` lines 32–40 (signature, time window, key), 39 (replay), 70–85 (idempotency reservation).

### Function 2 · Tokenise the card in the vault (slides 5 → 6)
On the checkout from Function 1, open DevTools (F12, or Cmd+Option+I on a Mac):

1. **Elements:** the card box is an `<iframe>` from `localhost:8001` (the vault), not `:8000`.
2. Enter `4242 4242 4242 4242`, `12/30`, `123` and an email, and pay. **Network:** the card number only goes to `localhost:8001/vault/tokens`; the pay request to `/api/checkout/.../pay` carries only a token.
3. In the terminal, prove the number is not stored in readable form (both print `False`):

```bash
python -c "print(b'4242424242424242' in open('.run/spg_db.sqlite','rb').read())"
python -c "print(b'4242424242424242' in open('.run/vault_db.sqlite','rb').read())"
```

Slide 6: `vault/app/main.py` 182 (test-card allow-list), 134–141 (per-card key, AES-256-GCM, token as associated data), 200 (CVC in memory for 60 seconds).

### Function 3 · Pay by card: score, authorise, receipt (slides 7–9 → 10)
1. Demo store, Coffee beans, card `4242...`: Payment successful with a signed receipt.
2. Coffee beans, card `4000 0000 0000 0002`: the shopper only sees "declined".
3. Merchant portal, Transactions: each payment shows its risk score and reasons; the declined one shows the bank's reason.

Slide 10: `payments.py` 130–132 (one-time token, 15 minutes), 139–142 (scoring error holds the payment), 144–151 (bands); `vault/app/main.py` 233–238 (bank signature and nonce).

### Function 4 · Step-up verification (slides 11–13 → 14)
1. Espresso machine (S$1,299), card `5555 5555 5555 4444`, new email: score 40 (+30 over S$1,000, +10 new card), so the step-up screen appears with no reasons shown. Copy the code from the inbox and enter it: Payment successful. Keep this payment for Function 10.
2. Espresso machine again, new email, enter three wrong codes: "under review" (held). Keep it for Function 6.

Slide 14: `payments.py` 184 (only the code's hash stored), 202–205 (5 minutes, 3 tries), 210 (constant-time compare), 211 (each try audited), 214–215 (hold after 3 wrong codes).

### Function 5 · Sign in with password and MFA (slides 15–16 → 17)
1. Wrong password for `analyst@spg.example`, then an email that does not exist: the same generic message.
2. Right password: asked for the authenticator code; enter it.
3. Sign out and sign in again with the same code within 30 seconds: refused (each code works once).
4. Optional: 5 wrong attempts on `alex@example.com` lock it for 15 minutes and a "locked" email appears in the inbox.

Slide 17: `routers/auth.py` 146 (rate limit), 150–157 (password check, lockout), 192–193 (full session only after MFA, audited); `security.py` 69–74 (a code works once).

### Function 6 · Analyst reviews a held payment (slides 18–20 → 21)
In Browser B (analyst), Review:
1. The payment held in Function 4 is listed with score, reasons and masked card.
2. Approve with an empty reason: refused ("A written reason is required").
3. Open the same case in a second tab. Approve in tab 1 with a reason, then approve in tab 2: "already decided".

Slide 21: `routers/backoffice.py` 14 (role check), 41–42 (reason required), 48–49 (locks payment then case); `payments.py` 409–416 (already-decided check, audit, decision).

### Function 7 · Signed webhooks and reconciliation (slides 22–23 → 24)
1. Demo store page, "Signed webhooks received": each event with its signature checked as valid.
2. Coffee beans with `4000 0000 0000 0341`: "still confirming, do not pay again" (UNKNOWN). About 20 seconds later, refresh: SUCCEEDED, found by reconciliation, charged once.
3. Merchant portal, Webhooks: the delivery log.

Slide 24: `payments.py` 74–77 (signature), 441–451 (reconciliation); `worker.py` 43–53 (send and retry schedule).

### Function 8 · Pay by QR with a signed bank callback (slides 25–26 → 27)
1. Coffee beans, Pay by QR, Show QR code: a 5-minute countdown.
2. Open the QR link: the simulated bank page shows merchant and amount read from SPG. Approve: the checkout updates to SUCCEEDED within about 3 seconds.
3. Open the same QR link again and approve: refused (single use).

Slide 27: `payments.py` 313 (only the token hash stored), 337 (bank signature), 344 (under 5 minutes old), 346 and 349 (locks), 352 (amount and payment must match), 354 (token marked used).

### Function 9 · Signed receipts and the audit chain (slide 28 → 29)
1. On a Payment successful page, Verify this receipt: genuine (no sign-in needed). Change one character of the amount and verify again: not genuine.
2. Browser C (admin), Audit log: every action with who did it. Press Verify chain: intact.
3. In the terminal, try to rewrite history; the database refuses with `audit_events is append-only`:

```bash
python -c "import sqlite3; c=sqlite3.connect('.run/spg_db.sqlite'); c.execute(\"UPDATE audit_events SET actor='hacker' WHERE seq=1\"); c.commit()"
```

Slide 29: `payments.py` 270 (Ed25519 signature), `keys.py` 45–46 (revoked keys distrusted), `audit.py` 12–13 and 32–33 (each row hashes the previous), 61–64 (Verify chain).

### Function 10 · Merchant tools (slide 30 → 31)
Slide 30 is activity diagram Figure 10: its "directors, owners" and "notify with reason" labels go beyond the code (the code collects business name and UEN, and emails the decision).

1. Refund a Coffee beans payment: no code needed.
2. Refund the S$1,299 Espresso machine from Function 4: asks for an authenticator code (refunds reaching S$500).
3. API keys: create a sandbox key (the secret is shown once); try a live key (asks for a code).
4. Fraud rules: add a draft rule, Back test, then Activate (asks for a code).

Slide 31: `routers/merchant.py` 19 (merchant-only), 110–111 (refund MFA), 130–131 (secret sealed), 148–151 (live key needs approval and MFA), 324–328 (rule activation with MFA, audited).

### Function 11 · Admin console (slide 32 → 33)
Slide 32 is activity diagram Figure 12: in the code there are **two** managed keys and admins disable, reactivate and reset MFA (not create users or change roles).

1. Merchants: approve Book Corner (asks for a code).
2. Keys: rotate the receipt-signing key, revoke the old version, then verify an earlier receipt: not genuine (its key is revoked).
3. Audit log: the approval, rotation and revocation are recorded; Verify chain is still intact.

Slide 33: `routers/backoffice.py` 15 (admin-only), 78–80 and 165–170 (MFA then audit), 147–149 (Verify chain); `keys.py` 45–46.

### Slide 34 · Close
Optionally run the full automated test (about 5 minutes, on a clean start):

```bash
./run_dev.sh stop
rm -rf .run demo_store/data
./run_dev.sh start
python tests/smoke_test.py
```

Expect `271 passed, 0 failed`.

---

## 4. Short version (15 minutes)
Function 1 (`python tests/demo_api.py`), Function 2 (iframe and Network tab), Function 4 (Espresso machine step-up), Function 6 (approve, then "already decided"), Function 9 (tampered receipt, append-only refusal, Verify chain). Show the other functions' slides without a live demo.

## 5. If something goes wrong
- **Unexpected fraud band:** an email or card was reused. Use a new email; the merchant portal shows which rules fired.
- **"Code already used":** wait for the next 30-second code.
- **A page does not load:** `./run_dev.sh status`, then read the `.run/*.log` files. `Address already in use` means an old SPG is still running: `./run_dev.sh stop` or close that terminal.
- **`ModuleNotFoundError`:** the virtual environment is not active (`source .venv/bin/activate`).
- **Docker:** this guide uses the no-Docker stack (SPG on port 8000, SQLite files in `.run/`). To present with Docker Compose instead, follow `spg/infra/TESTING.md` Part C: the same functions in the same order, with SPG on port 8080, the inbox at <http://localhost:8025>, `SPG_URL=http://localhost:8080 python3 tests/demo_api.py`, and `docker compose exec` commands for the database checks. Reset with `docker compose down -v`, then `docker compose up -d --build`.
