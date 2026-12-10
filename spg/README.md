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
  common/        spgcommon: HMAC signing, sealing, key ring, ECDSA helpers shared by the services
  infra/         docker-compose.yml, nginx.conf, Dockerfiles, .env.example
  tests/         smoke_test.py: plays every actor against a running stack (162 checks)
  run_dev.sh     start everything without Docker (SQLite, in-memory counters)
```

## Run it without Docker (what was tested)

Needs Python 3.11+ and Node 20.19+ or 22.

```bash
cd spg
pip install -r infra/requirements-api.txt -r infra/requirements-vault.txt   # one environment is enough
(cd web && npm install && npm run build)           # the API serves web/dist
./run_dev.sh start                                  # api :8000, vault :8001, bank :8002, demo store :8003, worker
./run_dev.sh status
python tests/smoke_test.py                          # optional: 162 end-to-end checks (needs pyotp and httpx)
./run_dev.sh stop
```

**Windows:** use Git Bash or WSL. In Git Bash use `python` (the script picks it for you), activate the virtual environment with `source .venv/Scripts/activate`, and use a Python from python.org. If `./run_dev.sh stop` leaves a port busy, close the Git Bash window. The script was written to work in Git Bash but I could only test it on Linux.

**The smoke test and your demo data:** the test creates its own users, merchants and payments and puts the one demo setting it changes (the "New card" rule) back. It also rotates the signing keys, so key versions go up. For a clean slate run `./run_dev.sh stop && rm -rf .run` and start again. A TOTP code works once, so wait a moment between manual MFA actions if you test while the smoke test is running.

Open <http://localhost:8003> (demo store), buy something, pay with `4242 4242 4242 4242`, any future expiry, any 3-digit code.
Step-up codes and receipts are emailed: read them at <http://localhost:8000/dev/inbox>.

## Run it with Docker Compose

```bash
cd spg/infra && cp .env.example .env     # change the secrets
docker compose up --build                # COMPOSE_PROFILES=app,vault in .env: everything on one machine
```

App <http://localhost:8080>, card frame origin :8001, bank page :8002, demo store <http://localhost:8003>, Mailpit inbox <http://localhost:8025>.
Compose has two Postgres servers (spg_db for the app, vault_db for the vault), Redis (velocity counters, rate limits) and Mailpit.

**One host, two VMs.** The TD shows the vault on its own VM. Run the `app` profile on VM 1 and the `vault` profile on VM 2, and see `infra/TESTING.md` for the exact steps (addresses, ports, and copying the sealed key ring file `service_hmac.json` from VM 1 to VM 2). Database passwords in `.env` are applied only when a Postgres volume is first created; after changing them run `docker compose down -v`.

**Step-by-step checks for Compose, Nginx and the 2-VM layout are in `infra/TESTING.md`. They were written but not run in the sandbox where this was built** (no container runtime there). The application itself was tested on SQLite and on a real PostgreSQL 16 server (including two database users), but not inside containers.

## Demo accounts

Shared password for all: `SpgDemo#2026!`. Every account needs an authenticator code. Add the key below to any authenticator app (or use `oathtool`/`pyotp`).

| Role | Email | Authenticator key (base32) | Lands on |
|---|---|---|---|
| Administrator | admin@spg.example | `JBSWY3DPEHPK3PXP` | /admin |
| Fraud analyst | analyst@spg.example | `KRSXG5CTMVRXEZLU` | /backoffice/review |
| Merchant (Demo Coffee Store, approved) | merchant@democoffee.example | `MFRGGZDFMZTWQ2LK` | /merchant |
| Customer | alex@example.com | `NBSWY3DPFQQHO33S` | /customer |
| Merchant (Book Corner, awaiting KYB) | owner@bookcorner.example | `MJQXGZJTGIQGC3TD` | /merchant |

A TOTP code works once. Sensitive actions (live keys, rule activation, key rotation, KYB decisions, revealing a webhook secret) ask for a fresh code, so wait for the next 30-second code between them.

## Test cards

| Card number | Result |
|---|---|
| 4242 4242 4242 4242, 4111 1111 1111 1111, 5555 5555 5555 4444 and other published numbers | Approved (card country SG) |
| 4000 0000 0000 0101 | Approved, card country US (differs from the shopper's IP country SG: +20 risk points) |
| 4000 0000 0000 0002 | Declined |
| 4000 0000 0000 9995 | Declined: insufficient funds |
| 4000 0000 0000 9987 | Declined: lost or stolen |
| 4000 0000 0000 0341 | Acquirer answers after SPG gave up: payment becomes UNKNOWN, then the worker finds the real result |

Any other number is refused by the vault (sandbox allow-list).

## Try the fraud bands

Default rules: amount over S$1,000 +30, same card more than 3 times in 10 min +30, more than 6 times in 24 h +20, same email more than 5 in 24 h +15, same IP more than 5 in 10 min +15, card country differs from IP country +20, card not seen before for this shopper +10. Bands: 0-39 allow, 40-59 step-up, 60-84 hold, 85-100 block.

| Try this in the demo store | Score | Result |
|---|---|---|
| Coffee beans, 4242 card | 10 | Paid |
| Espresso machine (S$1,299), any approved SG card | 40 | Step-up: code is emailed (guest) or comes from the authenticator (signed-in customer) |
| Espresso machine, 4000 0000 0000 0101 | 60 | HELD: appears in the analyst console |
| Espresso machine, same US card four more times in 10 minutes | 85+ | BLOCKED |

The shopper never sees scores or reasons. Merchants and analysts do.

## How the main pieces behave

- **Merchant API.** `POST /v1/payments` with headers `SPG-Key` (key id), `SPG-Timestamp`, `SPG-Signature` = HMAC-SHA256(key, `timestamp.METHOD.path-with-query.body`) where key = SHA-256(secret) as hex; 5-minute window; an exact copy of a signed POST is refused; optional `Idempotency-Key`. SPG stores only the hash (note: the hash is the HMAC key, so protect spg_db). See `demo_store/app/main.py` for a complete client.
- **Webhooks.** Header `SPG-Signature: t=<ts>,v1=<hmac>`. Retries after 1 min, 5 min, 30 min, 2 h and 6 h (`WEBHOOK_DELAY_SCALE` shortens them for demos).
- **Card data.** Only spg-vault sees a card number. The browser sends it from an iframe on the vault origin; spg-api gets a token. Each card has its own data key, wrapped by a versioned master key (RFC 3394). The CVC lives in memory for 60 seconds.
- **Internal calls** between services are HMAC-signed with a versioned key ring in a shared, sealed file. The acquirer's replies carry an ECDSA signature and echo the request nonce.
- **Receipts** are signed with Ed25519; `/verify` checks them. Rotating a key keeps old receipts valid; revoking it makes them "not genuine".
- **Audit log** rows each hash the row before; the admin "Verify chain" button recomputes the chain.
- **Sessions** are cookies stored (hashed) in `spg_db`; state-changing browser calls need the `X-Requested-With` header (CSRF defence).

## Settings

All settings are environment variables; see `api/app/config.py`, `infra/.env.example` and `infra/docker-compose.yml`. Production would need real secrets, HTTPS (`SECURE_COOKIES=1`), `ALLOW_PRIVATE_WEBHOOKS=0`, and a real KMS or HSM instead of the sealing secret.

## Known limits

Sandbox only. The Compose files, Nginx and TLS are untested here; unit tests, a CI pipeline and HTTPS certificates are planned, not built. No real acquirer, no PCI audit, no passkeys, no machine-learning fraud model (rules only), single-region and single-instance design, IP country is fixed to SG unless `TRUST_COUNTRY_HEADER=1` and a proxy sets `X-Client-Country`. Docker Compose files are untested.
