# Testing the Docker Compose setup (one machine)

Part A was checked by hand on macOS with Docker Desktop, before two later changes: the Nginx access-log change and the vault's own database network (Part B). Those have not been run yet. This guide is how to run them and what should happen. All test cards are listed in the README and on the demo store page. If something fails, copy the first error and the output of `docker compose logs <service>` and it can be fixed.

You need Docker with the Compose plugin (Docker Desktop on Windows or macOS is fine, or Docker Engine on Linux), and about 3 GB of free disk space. Stop the no-Docker stack first (`./run_dev.sh stop`), because both use ports 8001 to 8003.

## Part A: everything on one machine (about 20 minutes)

```bash
cd spg/infra
cp .env.example .env          # the default secrets are fine for a test
docker compose up --build     # the first build takes several minutes
```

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

## What to send back

For each failed check: the check number, the command, what you saw, and `docker compose logs --tail 50 <service>` for the service involved.
