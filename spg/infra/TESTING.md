# Testing the Docker Compose setup (one machine)

Part A was checked by hand on macOS with Docker Desktop, before two later changes: the Nginx access-log change and the vault's own database network (Part B). Those have not been run yet. This guide is how to run them and what should happen. All test cards are listed in the README and on the demo store page. If something fails, copy the first error and the output of `docker compose logs <service>` and it can be fixed.

**How to use this file.** Part A starts the stack and checks the setup, Part B checks that the card vault is kept apart, and Part C checks every SPG function, in the same order as the presentation deck (`Presentation Slides/FYP-26-S4-35_SPG_Functions_and_Security.pptx`). Run commands one line at a time, in a second Terminal (macOS) or Git Bash (Windows) window opened in `spg/infra`, unless a step says otherwise. Do not paste the `#` notes or table text into the terminal. Do not use `run_dev.sh` or `tests/smoke_test.py` while Docker is running.

With Docker the addresses are: SPG <http://localhost:8080>, demo store <http://localhost:8003>, inbox (Mailpit) <http://localhost:8025>.

You need Docker with the Compose plugin (Docker Desktop on Windows or macOS is fine, or Docker Engine on Linux), and about 3 GB of free disk space. Stop the no-Docker stack first (`./run_dev.sh stop`), because both use ports 8001 to 8003.

## Part A: everything on one machine (about 20 minutes)

```bash
cd spg/infra
cp .env.example .env
docker compose up --build
```

The default secrets in `.env` are fine for a test. The first build takes several minutes.

Leave that terminal running. Open a second terminal in `spg/infra` for the checks below.

| # | Check | Expected result |
|---|---|---|
| 1 | `docker compose ps` | 10 containers running: nginx, spg-api, spg-worker, spg-vault, acquirer-sim, postgres, vault-postgres, redis, mailpit, demo-store. Both Postgres show `healthy`. |
| 2 | `curl -s http://localhost:8080/api/health` | `{"ok":true,"service":"spg-api"}` |
| 3 | Open http://localhost:8080 | The SPG home page loads. |
| 4 | `curl -i http://localhost:8001/vault/fields` | `200` and an HTML card form |
| 5 | `curl -i http://localhost:8001/internal/keys` | `404` (Nginx hides the vault's internal paths) |
| 6 | `curl -i -X POST http://localhost:8002/authorise` | `404` (the bank port only serves `/bank/`) |
| 7 | `docker compose exec nginx nginx -t` | `syntax is ok` and `test is successful` |
| 8 | Open http://localhost:8003, press Buy now on Coffee beans, pay with `4242 4242 4242 4242`, any future expiry, any 3 digits | You reach `localhost:8080/checkout/...`, the card box appears, the payment succeeds, the receipt shows. |
| 9 | Back on http://localhost:8003 | The order is SUCCEEDED and "Signed webhooks received" shows `payment.succeeded` with a valid signature. This proves the worker, the webhook and the private Docker network work. |
| 10 | Buy the Espresso machine with card `5555 5555 5555 4444` | A verification screen appears. The code is in Mailpit at http://localhost:8025 (the dev inbox page is off in Docker). |
| 11 | Sign in at http://localhost:8080/login as `analyst@spg.example` (password `SpgDemo#2026!`, key in the README) | The review console opens. |
| 12 | `docker compose exec postgres psql -U spg_app -d spg_db -c "\dt"` | Lists the SPG tables, with no card tables. |
| 13 | `docker compose exec vault-postgres psql -U vault_app -d vault_db -c "select token, last4, length(ciphertext) from card_token join encrypted_pan using (token) limit 3"` | Shows last four digits and a ciphertext length, never a card number. |
| 14 | `docker compose exec postgres pg_isready -h vault-postgres -t 3` | `no response` (or an unknown-host error). The app database cannot even reach the vault database; see Part B. |
| 15 | `for i in $(seq 1 120); do curl -s -o /dev/null -w "%{http_code} " http://localhost:8080/api/health; done` | Mostly `200`, then some `503`. This is Nginx rate limiting. |
| 16 | `docker compose restart` then repeat check 8 | Still works, and the earlier payment is still listed (data survives a restart). |

**Do not run `tests/smoke_test.py` against Compose.** Behind Nginx every request looks like it comes from one address (the test relies on faking shopper IPs), the dev email inbox is off, and the test edits the database directly.

Stop with `docker compose down` (keeps data) or `docker compose down -v` (deletes all data). Use the second one after changing any database password in `.env`.

### If something fails

| Symptom | Likely cause |
|---|---|
| `port is already allocated` | The no-Docker stack is still running: `./run_dev.sh stop`. |
| Build stops at `npm ci` or `pip install` | No internet from Docker, or a proxy. |
| `PermissionError` in `acquirer-sim` logs about `/run/acquirer` | The acquirer volume ownership (Dockerfiles) is wrong. Send the log line. |
| `502 Bad Gateway` | A service behind Nginx is not up yet or crashed: `docker compose logs spg-api`. |
| Card box stays blank on the checkout page | `docker compose logs nginx spg-vault`, and the browser console. |
| `password authentication failed` in the API log | The volume was created with different passwords: `docker compose down -v`, then `up` again. |

## Part B: the card vault is kept apart (about 15 minutes)

SPG runs on one machine, as the URS asks. The vault is still kept apart from the rest: its database is on a network that only spg-vault joins, only spg-vault holds the secret that opens its master key, and spg-api can only make signed calls to it. These checks show that, with the stack from Part A still running.

| # | Check | Expected result |
|---|---|---|
| 1 | `docker compose exec spg-api python -c "import socket; socket.create_connection(('vault-postgres', 5432), 3)"` | An error (`Name or service not known` or a timeout). spg-api cannot reach the vault database. |
| 2 | `docker compose exec spg-vault python -c "import socket; socket.create_connection(('vault-postgres', 5432), 3); print('ok')"` | `ok`. Only the vault can. |
| 3 | `docker compose exec spg-api env \| grep -c VAULT_SEALING_SECRET` | `0`. spg-api never gets the secret that opens the vault master key. |
| 4 | `docker compose exec spg-vault env \| grep -c "^SEALING_SECRET"` | `0`. The vault does not get the app's secret either. |
| 5 | `docker compose exec spg-api python -c "import httpx; print(httpx.get('http://spg-vault:8001/internal/keys').status_code)"` | `401`. The vault refuses calls that are not signed. |
| 6 | `docker compose stop spg-vault`, then try a card payment in the demo store | A clear "card vault is not reachable" message and no crash. QR payments still work. |
| 7 | `docker compose start spg-vault`, then pay by card again | Works again. |
| 8 | Admin console > Keys > Rotate the vault master key | Works; the new version is listed and the vault re-wraps every card's data key. |

## Part C: every function, in presentation order (about 30 minutes)

With the stack from Part A running. Use a **new shopper email for every payment** (demo1@x.com, demo2@x.com, ...): the fraud rules count repeat use. Every test card takes expiry `12/30` and security code `123`. Demo accounts and their authenticator keys are in the README (password `SpgDemo#2026!` for all). Use one browser window per signed-in role (for example the merchant in normal Chrome, the analyst in a private window, the admin in another browser), because sign-in cookies are shared inside one browser.

| # | Function | Do this | Expected result |
|---|---|---|---|
| C1 | 1. Create a payment | From the `spg` folder: `SPG_URL=http://localhost:8080 python3 tests/demo_api.py` (PowerShell: `$env:SPG_URL="http://localhost:8080"`, then `python tests/demo_api.py`) | 10 `[PASS]` lines: signed request accepted, replay refused, idempotent retry returns the same payment, tampered, old, wrongly signed and unsigned requests refused, altered checkout link refused |
| C2 | 2. Card vault | Open the checkout link C1 prints. DevTools (Cmd+Option+I on macOS, F12 on Windows): Elements, then Network; pay with `4242 4242 4242 4242` | The card box is an iframe from `localhost:8001`; the card number is only sent to `localhost:8001/vault/tokens`; the `/pay` request carries only a token |
| C3 | 2. Card vault | From `spg/infra`: `docker compose exec vault-postgres psql -U vault_app -d vault_db -c "select token, last4, length(ciphertext) from card_token join encrypted_pan using (token) limit 3"` | Only the last four digits and a ciphertext length, never a card number |
| C4 | 3. Pay by card | Demo store, Coffee beans, card `4242 4242 4242 4242` | Payment successful, signed receipt shown |
| C5 | 3. Pay by card | Coffee beans, card `4000 0000 0000 0002` | The shopper only sees "declined" |
| C6 | 3. Pay by card | Sign in at <http://localhost:8080/login> as `merchant@democoffee.example`, open Transactions | Each payment shows its risk score and reasons; the declined one shows the bank's reason |
| C7 | 4. Step-up | Espresso machine (S$1,299), card `5555 5555 5555 4444`, new email; get the code at <http://localhost:8025> | Verification screen, no reasons shown; the right code gives Payment successful (keep this payment for C17) |
| C8 | 4. Step-up | Espresso machine again, new email, wrong code three times | "Under review": the payment is held (keep it for C11) |
| C9 | 5. Sign in | `analyst@spg.example` with a wrong password, then an email that does not exist | The same generic message both times |
| C10 | 5. Sign in | Right password, then the authenticator code | Signed in to the review console. The same code a second time is refused |
| C11 | 6. Review | Open the payment held in C8; Approve with an empty reason | Refused: "A written reason is required" |
| C12 | 6. Review | Open the same case in two tabs; approve in the first (with a reason), then in the second | The second says the case was already decided |
| C13 | 7. Webhooks | Demo store page, "Signed webhooks received" | Events listed, each with a valid signature |
| C14 | 7. Reconciliation | Coffee beans, card `4000 0000 0000 0341` | "Still confirming, do not pay again" (UNKNOWN); refresh after about 20 seconds: SUCCEEDED, charged once |
| C15 | 8. QR | Coffee beans, Pay by QR, Show QR code; open the QR link and Approve | The checkout turns SUCCEEDED within a few seconds |
| C16 | 8. QR | Open the same QR link again and Approve | Refused: the QR can be used once |
| C17 | 9. Receipts | On a Payment successful page, Verify this receipt; then change one character of the amount and verify again | Genuine; then not genuine |
| C18 | 9. Audit log | Sign in as `admin@spg.example`, Audit log, Verify chain | Every action listed with who did it; chain intact |
| C19 | 9. Audit log | From `spg/infra`: `docker compose exec postgres psql -U spg_app -d spg_db -c "UPDATE audit_events SET actor='hacker' WHERE seq=1"` | `ERROR: audit_events is append-only` (a PostgreSQL trigger refuses it) |
| C20 | 10. Merchant tools | As the merchant: refund a Coffee beans payment, then the Espresso machine from C7 | The small refund needs no code; the S$1,299 refund asks for an authenticator code |
| C21 | 10. Merchant tools | API keys: create a sandbox key; then try a live key. Fraud rules: add a draft, Back test, Activate | The secret is shown once; the live key and the rule activation ask for a code |
| C22 | 11. Admin | As the admin: Merchants, approve Book Corner | Asks for a code, then approved |
| C23 | 11. Admin | Keys: rotate the receipt-signing key, revoke the old version, then verify an earlier receipt | The earlier receipt is now not genuine (its key is revoked) |
| C24 | 11. Admin | Audit log, Verify chain | The approval, rotation and revocation are listed; chain still intact |

C23 changes which receipts verify, so keep it last. Afterwards reset to clean data from `spg/infra`:

```bash
docker compose down -v
docker compose up -d --build
```

Then wait about a minute; `curl -s http://localhost:8080/api/health` should print `{"ok":true,"service":"spg-api"}` again.

## What to send back

For each failed check: the check number, the command, what you saw, and `docker compose logs --tail 50 <service>` for the service involved.
