# SPG: Secure Online Payment Gateway (FYP-26-S4-35)

A working sandbox implementation of the design in the Technical Documentation. No real money moves: cards are published test cards and the "bank" is a simulator.

```
spg/
  api/           spg-api (FastAPI): checkout, merchant API /v1, customer / merchant / back-office APIs, fraud engine,
                 payment state machine, receipts, audit chain, key manager.  Also run as spg-worker (app/worker.py)
  vault/         spg-vault (FastAPI): card-field iframe, tokenisation, AES-256-GCM envelope encryption, acquirer client
  acquirer_sim/  Simulated Acquirer + Simulated Bank (external actors): card scenarios, signed replies, QR bank page
  demo_store/    Demo Coffee Store: a pretend merchant that uses the signed /v1 API and webhooks (not part of SPG)
  web/           React + TypeScript + Vite single-page app (checkout, portals, consoles, receipt verifier)
  common/        spgcommon: HMAC request signing, sealing, ECDSA helpers shared by the services
  infra/         docker-compose.yml, nginx.conf, Dockerfiles, .env.example
  tests/         smoke_test.py: plays every actor against a running stack (271 checks)
                 demo_api.py: live merchant-API demo (signed, replayed, tampered, idempotent requests)
  run_dev.sh     start everything without Docker (SQLite, in-memory counters)
```

The **Preliminary User Manual** (`Preliminary User Manual/` in the repository root) describes every screen with screenshots. This README is the short version.

## Quick start without Docker

You need **Python 3.11 or newer** and **Node.js 20.19 or newer** (or 22). Nothing else. Databases are SQLite files in `spg/.run/`.

Paste the commands **one line at a time**. Do not paste explanations or `#` notes into the terminal: the macOS terminal (zsh) stops with `parse error near '#'` or waits at `quote>` (press Ctrl+C to get out), and nothing runs.

### macOS (Terminal)

1. Install Python 3.12 from <https://www.python.org/downloads/> (the `python3` that comes with macOS is 3.9, which is too old) and Node.js LTS from <https://nodejs.org/>. Check with `python3.12 --version` and `node --version`.
2. Get the code (skip this step if you already have the `FYP-v2` folder):

```bash
cd ~
git clone https://github.com/Beh64/FYP-v2.git
```

3. Go to the `spg` folder on the right branch (`td-v2-simplified-design`, until it is merged into `main`):

```bash
cd ~/FYP-v2
git checkout td-v2-simplified-design
git pull
cd spg
```

4. One-time setup: create the Python environment, install the packages, and build the web app:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r infra/requirements-api.txt -r infra/requirements-vault.txt
cd web
npm install
npm run build
cd ..
```

5. Start everything and check it. Every status line should say 200; if one does not, wait a few seconds and run `status` again.

```bash
./run_dev.sh start
./run_dev.sh status
```

6. Open **<http://localhost:8003>** (the demo store) and follow "Your first payment" below. To stop:

```bash
./run_dev.sh stop
```

**Next time** (setup is already done), open Terminal and run:

```bash
cd ~/FYP-v2/spg
source .venv/bin/activate
./run_dev.sh start
```

### Windows (Git Bash)

`run_dev.sh` is a bash script, so use **Git Bash** (installed with Git for Windows from <https://git-scm.com/download/win>), not Command Prompt or PowerShell. WSL also works; inside WSL follow the macOS steps with `python3` in place of `python3.12`.

1. Install Python 3.12 from <https://www.python.org/downloads/> (tick **"Add python.exe to PATH"** in the installer) and Node.js LTS from <https://nodejs.org/>. Open a new Git Bash window and check with `python --version` and `node --version`.
2. Get the code (skip this step if you already have the `FYP-v2` folder):

```bash
cd ~
git clone https://github.com/Beh64/FYP-v2.git
```

3. Go to the `spg` folder on the right branch:

```bash
cd ~/FYP-v2
git checkout td-v2-simplified-design
git pull
cd spg
```

4. One-time setup:

```bash
python -m venv .venv
source .venv/Scripts/activate
pip install -r infra/requirements-api.txt -r infra/requirements-vault.txt
cd web
npm install
npm run build
cd ..
```

5. Start everything and check it (every line should say 200):

```bash
./run_dev.sh start
./run_dev.sh status
```

6. Open **<http://localhost:8003>** in your browser. To stop: `./run_dev.sh stop`. If a port stays busy afterwards, close the Git Bash window.

**Next time:**

```bash
cd ~/FYP-v2/spg
source .venv/Scripts/activate
./run_dev.sh start
```

The script was written to work in Git Bash but was only tested on Linux and macOS.

### Both systems

- **Clean slate** (delete all test data): `./run_dev.sh stop`, then `rm -rf .run demo_store/data`, then start again.
- Once `.venv` is active, `python` points to the right Python on both macOS and Windows, so later commands in this README use plain `python`.
- Before the first `git checkout`, `cd ~/FYP-v2` must work: if `git clone` failed or was never run, that folder does not exist yet.

**If something does not start:** read `.run/api.log`, `.run/vault.log`, `.run/acquirer.log`, `.run/store.log` and `.run/worker.log`. The usual cause is a port already in use (8000 to 8003) or a Python older than 3.11.

## Where everything is

The ports differ between the two ways of running it. You do not need to memorise them: the demo store page has links to the others, and the checkout page lists the test cards.

| What | Without Docker | With Docker Compose |
|---|---|---|
| **Demo store: start here** (a pretend shop that uses SPG) | <http://localhost:8003> | <http://localhost:8003> |
| SPG app: home, sign in, checkout, portals, receipt verifier (`/verify`) | <http://localhost:8000> | <http://localhost:8080> |
| Email inbox: verification codes and receipts | <http://localhost:8000/dev/inbox> | <http://localhost:8025> (Mailpit) |
| Card box (the vault's iframe; the checkout page loads it for you) | :8001 | :8001 |
| Simulated bank page (opens when you pay by QR) | :8002 | :8002 |

## Your first payment (about 3 minutes)

1. Open <http://localhost:8003> and press **Buy now** on *Coffee beans*.
2. On the SPG checkout page enter any email, then a test card from the table below, for example `4242 4242 4242 4242`, expiry `12/30`, code `123`. The payment succeeds and you get a receipt. Back on the demo store the order shows SUCCEEDED and a signed webhook appears.
3. Now buy the *Espresso machine* (S$1,299). The fraud engine asks for a verification code. Open the email inbox (table above), copy the 6-digit code and enter it.
4. Try the other cards in the table (declined, insufficient funds, late bank answer) and the **Pay by QR** tab.
5. Sign in at `/login` on the SPG app with one of the demo accounts below to see the shopper, merchant, analyst and administrator views.

## Test cards

Use any **future expiry** (for example `12/30`) and any **3-digit security code** (4 digits for American Express). No real money moves. The same list is on the demo store page and in the checkout page under "Show the test cards".

| Card number | Type | What happens |
|---|---|---|
| 4242 4242 4242 4242 | Visa | Approved |
| 4111 1111 1111 1111 | Visa | Approved |
| 5555 5555 5555 4444 | Mastercard | Approved |
| 2223 0031 2200 3222 | Mastercard (2-series) | Approved |
| 5200 8282 8282 8210 | Mastercard debit | Approved |
| 4000 0566 5566 5556 | Visa debit | Approved |
| 3782 8224 6310 005 | American Express | Approved |
| 6011 1111 1111 1117 | Discover | Approved |
| 3056 9300 0902 0004 | Diners Club | Approved |
| 4000 0000 0000 0101 | Visa (issued in US) | Approved, but the card country (US) differs from the shopper's IP country (SG): +20 risk points |
| 4000 0000 0000 0002 | Visa | Declined |
| 4000 0000 0000 9995 | Visa (issued in US) | Declined: insufficient funds |
| 4000 0000 0000 9987 | Visa (issued in US) | Declined: lost or stolen |
| 4000 0000 0000 0341 | Visa (issued in US) | The bank answers after SPG gave up: the payment shows UNKNOWN, then the worker finds the real result (SUCCEEDED) |

Any other number is refused by the vault (sandbox allow-list). The shopper only sees "the payment was declined"; the reason (for example "Insufficient funds.") is shown to the merchant, in the merchant portal and in the merchant API.

## Run it with Docker Compose

This needs **Docker Desktop** (<https://www.docker.com/products/docker-desktop/>, for macOS or Windows). Install it, **open it, and wait until it says Docker is running** before the commands below; otherwise `docker` is "command not found" or "Cannot connect to the Docker daemon". You do not need Python or Node.js for this way: everything is built inside the containers.

First stop the no-Docker stack if it is running (`./run_dev.sh stop` in `spg`), because both use ports 8001 to 8003.

**macOS** (Terminal) or **Windows** (Git Bash or PowerShell), from the folder that contains `FYP-v2`:

```bash
cd FYP-v2/spg/infra
cp .env.example .env
docker compose up --build
```

In PowerShell, use `copy .env.example .env` for the second line. Change the secrets in `.env` if you share the stack. The first build takes several minutes; leave that window open, because closing it or pressing Ctrl+C stops the stack. Then open <http://localhost:8003> and follow "Your first payment" above. The ports are in the table above. Compose runs two Postgres servers (spg_db for the app, vault_db for the vault), Redis (velocity counters, rate limits), Mailpit (the inbox) and Nginx. Stop it with `docker compose down` (keeps data) or `docker compose down -v` (deletes data; do this after changing a password in `.env`).

Stop the no-Docker stack first (`./run_dev.sh stop`); both use ports 8001 to 8003.

**The card vault on one machine.** Everything runs on one machine, as the URS asks (one VM behind a reverse proxy). The vault is still kept apart: `vault-postgres` is on its own Docker network that only `spg-vault` joins, only `spg-vault` gets `VAULT_SEALING_SECRET`, and spg-api reaches the vault only through signed calls. `infra/TESTING.md` Part B checks this. Production would move the vault to its own host or cloud account with a hardware key store.

**What was checked.** The application was tested on SQLite and on a real PostgreSQL 16 server (including two database users) with `tests/smoke_test.py`. The one-machine Compose run was checked by hand on macOS with Docker Desktop (containers, Nginx, payment, webhook, step-up, rate limit). **Not run yet:** the vault's own database network and the Nginx access-log change, both made after that run. Step-by-step checks are in `infra/TESTING.md`.

## Tests

There are two ways to test, one for each way of running SPG. **Use only one at a time**: stop the other first, because both use ports 8001 to 8003. Run test commands one line at a time.

| | Without Docker (`run_dev.sh`) | With Docker Compose |
|---|---|---|
| Full automated test (`tests/smoke_test.py`, 271 checks) | Yes | **No**. It fakes shopper IP addresses (Nginx hides them), uses the dev inbox page (off in Docker) and edits the SQLite file directly. |
| Merchant API demo (`tests/demo_api.py`, 10 checks) | Yes, on port 8000 | Yes, on port 8080 (see below) |
| Step-by-step function checks | `Presentation Slides/FYP-26-S4-35_SPG_Demo_Guide.md` | `infra/TESTING.md` |

### Testing without Docker

From the `spg` folder, with the virtual environment active (`source .venv/bin/activate` on macOS, `source .venv/Scripts/activate` in Windows Git Bash):

```bash
./run_dev.sh start
python tests/smoke_test.py
python tests/demo_api.py
./run_dev.sh stop
```

The last line of `smoke_test.py` should be `271 passed, 0 failed` (about 5 minutes); `demo_api.py` prints 10 `[PASS]` lines. `smoke_test.py` plays every actor and needs pyotp and httpx (installed in the quick start). It creates its own users, merchants and payments, puts back the one demo setting it changes (the "New card" rule) and rotates the signing keys, so key versions go up. Afterwards reset with `./run_dev.sh stop`, then `rm -rf .run demo_store/data`. A TOTP code works once, so wait a moment between manual MFA actions if you sign in while the test runs.

### Testing with Docker

Start the stack (see "Run it with Docker Compose"), then work in a **second** Terminal or Git Bash window, because the first one shows the logs and closing it stops SPG. Alternatively start it with `docker compose up -d --build`, which runs it in the background so one window is enough. With Docker, SPG is at **<http://localhost:8080>**, the inbox (step-up codes, emails) is Mailpit at **<http://localhost:8025>**, and the demo store is still <http://localhost:8003>.

1. Health, from `spg/infra`:

```bash
docker compose ps
curl -s http://localhost:8080/api/health
```

Expected: 10 containers running (both Postgres `healthy`), and `{"ok":true,"service":"spg-api"}`.

2. Merchant API demo, from the `spg` folder (one level up from `infra`). macOS Terminal or Windows Git Bash:

```bash
SPG_URL=http://localhost:8080 python3 tests/demo_api.py
```

Windows PowerShell: `$env:SPG_URL="http://localhost:8080"` and then `python tests/demo_api.py`. Expected: 10 `[PASS]` lines. Only the Python standard library is needed, so no virtual environment.

3. The function-by-function checks (card vault, payments, step-up, review, webhooks, QR, receipts and audit log, merchant and admin tools) and the vault isolation checks are in **`infra/TESTING.md`**, with the expected result of each. The `docker compose exec` commands there are run from `spg/infra`.

4. Reset to clean data afterwards (this deletes everything except the demo accounts):

```bash
docker compose down -v
docker compose up -d --build
```

## Demo accounts

Shared password for all: `SpgDemo#2026!`. Every account needs an authenticator code. Add the key below to any authenticator app (or use `oathtool`/`pyotp`).

| Role | Email | Authenticator key (base32) | Lands on |
|---|---|---|---|
| Administrator | admin@spg.example | `JBSWY3DPEHPK3PXP` | /admin |
| Fraud analyst | analyst@spg.example | `KRSXG5CTMVRXEZLU` | /backoffice/review |
| Merchant (Demo Coffee Store, approved) | merchant@democoffee.example | `MFRGGZDFMZTWQ2LK` | /merchant |
| Customer | alex@example.com | `NBSWY3DPFQQHO33S` | /customer |
| Merchant (Book Corner, awaiting KYB) | owner@bookcorner.example | `MJQXGZJTGIQGC3TD` | /merchant |

To get the current 6-digit code without a phone (the virtual environment from the quick start must be active):

```bash
python -c "import pyotp; print(pyotp.TOTP('KRSXG5CTMVRXEZLU').now())"
```

Replace the key with the key of the account you are signing in with.

A TOTP code works once. Sensitive actions (live keys, rule activation, key rotation, KYB decisions, revealing a webhook secret) ask for a fresh code, so wait for the next 30-second code between them.

## Try the fraud bands

Default rules: amount over S$1,000 +30, same card more than 3 times in 10 min +30, more than 6 times in 24 h +20, same email more than 5 in 24 h +15, same IP more than 5 in 10 min +15, card country differs from IP country +20, card not seen before for this shopper +10. Bands: 0-39 allow, 40-59 step-up, 60-84 hold, 85-100 block.

| Try this in the demo store | Score | Result |
|---|---|---|
| Coffee beans, 4242 card | 10 | Paid |
| Espresso machine (S$1,299), an approved SG card this email has not paid with yet | 40 | Step-up: code is emailed (guest) or comes from the authenticator (signed-in customer) |
| Espresso machine, 4000 0000 0000 0101 | 60 | HELD: appears in the analyst console |
| Espresso machine, same US card four more times in 10 minutes | 85+ | BLOCKED |

The shopper never sees scores or reasons. Merchants and analysts do. A card that already paid successfully with the same email is not "new", so the same Espresso machine purchase then scores 30 and goes straight through.

## How the main pieces behave

- **Merchant API.** `POST /v1/payments` with headers `SPG-Key` (key id), `SPG-Timestamp`, `SPG-Signature` = HMAC-SHA256(secret, `timestamp.METHOD.path-with-query.body`) as hex; 5-minute window; an exact copy of a signed POST is refused; optional `Idempotency-Key`. SPG stores the secret encrypted with the sealing secret, so a copy of spg_db alone cannot sign requests. See `demo_store/app/main.py` for a complete client.
- **Webhooks.** Header `SPG-Signature: t=<ts>,v1=<hmac>`. Retries after 1 min, 5 min, 30 min, 2 h and 6 h (`WEBHOOK_DELAY_SCALE` shortens them for demos).
- **Card data.** Only spg-vault sees a card number. The browser sends it from an iframe on the vault origin; spg-api gets a token. Each card has its own data key, wrapped by a versioned master key (RFC 3394). The master key is sealed with `VAULT_SEALING_SECRET`, which only the vault host needs (the app host has `SEALING_SECRET` instead). The CVC lives in memory for 60 seconds.
- **Internal calls** from spg-api to spg-vault are HMAC-SHA256-signed with one service key (`SERVICE_KEY`, a deployment secret that spg-api, spg-worker and spg-vault share; the same key signs the checkout link). The signature covers the timestamp, a random nonce, the method, the path and the body; the vault refuses anything older than 5 minutes, a signature made for another path, and an exact copy of a request it has already seen. To change the key, set a new value in `.env` and restart. The vault never gets the app's `SEALING_SECRET`.
- **The acquirer is an outside party.** The vault signs its requests to the acquirer with a separate key (`ACQUIRER_KEY`), the same way, and the acquirer never gets SPG's sealing secret or service key. The acquirer's replies and the bank's QR callbacks carry an ECDSA signature that SPG checks against a **pinned** public key: the file `acquirer_public.pem`, put in place at set-up (`ACQUIRER_PUBLIC_KEY_FILE`), never downloaded at run time.
- **Card tokens** from the checkout frame are single-use and work for 15 minutes (`CARD_TOKEN_MINUTES`). SPG keeps no cards to reuse: every payment asks for the card details.
- **Managed keys.** An administrator can rotate or revoke two keys (Admin > Keys, with a fresh authenticator code): the receipt-signing key and the vault master key. Receipts are signed with Ed25519 and `/verify` checks them; rotating keeps old receipts valid, revoking makes them "not genuine". Rotating the master key re-wraps every card's data key.
- **Audit log** rows each hash the row before; the admin "Verify chain" button recomputes the chain.
- **Sessions** are cookies stored (hashed) in `spg_db`; state-changing browser calls need the `X-Requested-With` header (CSRF defence). A session ends after 15 minutes without activity (`SESSION_IDLE_MINUTES`) and never lasts more than 8 hours (`SESSION_HOURS`). Screens that refresh themselves, such as the review console, do not count as activity.
- **Lockout and recovery.** Five wrong sign-in attempts lock an account for 15 minutes and email its owner. An administrator can remove the authenticator of someone who lost both phone and recovery codes (Admin > Users > Reset MFA); that person then sets up a new one at the next sign-in.
- **Held payments** nobody decides on expire after 7 days (`HELD_REVIEW_DAYS`) and the shopper is emailed. In the merchant dashboard, a refund that brings the total refunded on a payment to S$500 or more asks for an authenticator code (`REFUND_MFA_CENTS`), so splitting a large refund into small ones does not avoid it.
- **Concurrent changes.** Every change to a payment locks its row first (analyst decisions, refunds, checkout, expiry, reconciliation), so two people or programs acting on the same payment at the same moment cannot both succeed. The smoke test has an analyst and an administrator decide the same case at once.

## Settings

All settings are environment variables; see `api/app/config.py`, `infra/.env.example` and `infra/docker-compose.yml`. Production would need real secrets, HTTPS (`SECURE_COOKIES=1`), `ALLOW_PRIVATE_WEBHOOKS=0`, and a real KMS or HSM instead of the sealing secret.

## Known limits

Sandbox only. What is not built, and what a reader should know:

- **Not built:** TLS and HTTPS certificates, a real acquirer, encrypted backups, data retention limits.
- **Deferred for the prototype, although the URS or project requirements mention them** (TD 9.1 lists each with its source): the CI pipeline with unit tests and 70% coverage, secret scanning, the uptime monitor and fault-injection test, passkeys (optional in the URS), and the anomaly-detection model (the URS has a rules-only path when the model is absent). Still planned before the final submission because the requirements use them as the way to verify a target: the k6 load test, the OWASP ZAP scan, dependency scanning and the SSL Labs check. IP country is fixed to SG unless `TRUST_COUNTRY_HEADER=1` and a proxy sets `X-Client-Country`.
- **Kept to the fundamentals.** The prototype builds the core security controls and leaves some URS features as design only: saved cards, a merchant security-health dashboard, team invitations and roles for merchants, administrator user creation and role changes, the guest refund or dispute page, fraud rule performance and rule proposals for analysts, and data retention settings. The Technical Documentation (5.3 and 5.5) lists what is built.
- **Security limits:**
  - The merchant API secret is stored encrypted with the sealing secret, so a copy of `spg_db` alone cannot sign requests, but whoever holds both the database and `SEALING_SECRET` can. Production would use per-merchant public keys.
  - The master key is sealed with a secret in an environment variable. Production would use a KMS or HSM.
  - The card security code is held in the vault's memory for 60 seconds, so a payment that waits for step-up is authorised without it (the simulator accepts that, a real acquirer would not). The vault therefore runs as one process.
  - The webhook address filter resolves the host name before sending, and the HTTP client resolves it again (DNS rebinding could bypass it). `ALLOW_PRIVATE_WEBHOOKS=1` is set in the demo and Compose files and must be `0` in production.
  - The audit chain proves edits and deletions, but someone with full database control could rewrite the whole chain. Production would copy the latest hash to a separate store.
  - Registration reports that an email address is already in use, because authenticator setup starts straight away.
  - spg-worker runs as **one** copy. Its jobs (emails, webhook retries, reconciliation) are not claimed row by row, so two workers would send some things twice. spg-api can run as several copies once `REDIS_URL` is set.
  - Replayed internal calls are remembered in the memory of the vault and the acquirer, which is why each runs as one process. After a restart the list is empty, so a process also refuses anything signed before it started (the sender signs again). spg-api uses Redis for this when `REDIS_URL` is set; without Redis it keeps the list in memory with the same rule, so run one copy.
- **Production settings** also need real secrets, HTTPS (`SECURE_COOKIES=1`), `SEED_DEMO=0`.
