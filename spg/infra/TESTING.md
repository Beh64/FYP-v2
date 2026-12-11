# Testing the Docker Compose setup (and the 2-VM layout)

The one-machine run (Part A) was checked by hand on macOS with Docker Desktop. The 2-VM layout (Part B) and the Nginx access-log change have not been run. This guide is how to run them and what should happen. All test cards are listed in the README and on the demo store page. If something fails, copy the first error and the output of `docker compose logs <service>` and it can be fixed.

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
| 14 | `docker compose exec postgres psql -h vault-postgres -U spg_app -d vault_db -c "select 1"` | Fails with `password authentication failed`. The app database user cannot read the vault. |
| 15 | `for i in $(seq 1 120); do curl -s -o /dev/null -w "%{http_code} " http://localhost:8080/api/health; done` | Mostly `200`, then some `503`. This is Nginx rate limiting. |
| 16 | `docker compose restart` then repeat check 8 | Still works, and the earlier payment is still listed (data survives a restart). |

**Do not run `tests/smoke_test.py` against Compose.** Behind Nginx every request looks like it comes from one address (the test relies on faking shopper IPs), the dev email inbox is off, and the test edits the database directly.

Stop with `docker compose down` (keeps data) or `docker compose down -v` (deletes all data). Use the second one after changing any database password in `.env`.

### If something fails

| Symptom | Likely cause |
|---|---|
| `port is already allocated` | The no-Docker stack is still running: `./run_dev.sh stop`. |
| Build stops at `npm ci` or `pip install` | No internet from Docker, or a proxy. |
| `PermissionError` in `spg-vault` or `spg-api` logs about `/run/spg-secrets` | The secrets volume ownership (Dockerfiles) is wrong. Send me the log line. |
| `502 Bad Gateway` | A service behind Nginx is not up yet or crashed: `docker compose logs spg-api`. |
| Card box stays blank on the checkout page | `docker compose logs nginx spg-vault`, and the browser console. |
| `password authentication failed` in the API log | The volume was created with different passwords: `docker compose down -v`, then `up` again. |

## Part B: one host, two VMs (optional, about an hour)

You need two machines (or two VMs) that can reach each other, Docker on both, and this repository on both. Browse from VM 1 itself (or through an SSH tunnel), because the URLs in the configuration use `localhost`.

1. **On VM 1**, in `spg/infra/.env` set `COMPOSE_PROFILES=app`, `VAULT_HOST=<VM 2 address>` and `VAULT_PORT=8101`. Delete the `VAULT_SEALING_SECRET` line from this file (only VM 2 should hold it). Run `docker compose up --build -d`. Card payments will fail until VM 2 is up.
2. **Copy two files once** from VM 1 to VM 2: the key ring file (the service key that signs calls from spg-api to the vault) and the acquirer's public key (the vault pins it to check the acquirer's signed replies). Later service-key rotations reach VM 2 by themselves; the public key changes only if the acquirer's key pair is replaced.
   ```bash
   # on VM 1
   docker run --rm -v spg_secrets:/s alpine cat /s/service_hmac.json > service_hmac.json
   docker run --rm -v spg_acquirer:/a alpine cat /a/acquirer_public.pem > acquirer_public.pem
   # copy both files to VM 2, then on VM 2
   docker volume create spg_secrets && docker volume create spg_acquirer
   docker run --rm -v spg_secrets:/s -v "$PWD":/in alpine sh -c "cp /in/service_hmac.json /s/ && chown 1000:1000 /s/service_hmac.json"
   docker run --rm -v spg_acquirer:/a -v "$PWD":/in alpine sh -c "cp /in/acquirer_public.pem /a/ && chown 1000:1000 /a/acquirer_public.pem"
   ```
3. **On VM 2**, in `.env` set `COMPOSE_PROFILES=vault`, `ACQUIRER_HOST=<VM 1 address>` and `ACQUIRER_PORT=8102`. Use the **same** `SEALING_SECRET` (it opens the shared service-key file), `ACQUIRER_KEY` (the vault signs its requests to the acquirer with it), `FINGERPRINT_SECRET`, `VAULT_DB_PASSWORD` and `VAULT_POSTGRES_PASSWORD` as VM 1. Set `VAULT_SEALING_SECRET` **only on VM 2** (it seals the vault master key, so VM 1 must not have it). Run `docker compose up --build -d`.
4. **Firewall:** VM 2 should accept port 8101 only from VM 1. VM 1 should accept port 8102 only from VM 2 and ports 8080, 8001 and 8002 from users.

| # | Check | Expected result |
|---|---|---|
| 1 | Pay a card payment in the demo store on VM 1 | Succeeds. The card details went to VM 2. |
| 2 | On VM 1: `docker compose exec postgres psql -U spg_app -d spg_db -c "\dt"` | No card tables. |
| 2b | On VM 1: `grep VAULT_SEALING_SECRET .env` | No match. Only VM 2 knows the vault master-key secret. |
| 3 | On VM 2: `docker compose exec vault-postgres psql -U vault_app -d vault_db -c "\dt"` | The vault tables are here. |
| 4 | `curl -i http://<VM 2 address>:8101/internal/keys` from VM 1 | `401` (the vault refuses unsigned calls). |
| 5 | On VM 2: `docker compose down`, then try a card payment on VM 1 | A clear "card vault is not reachable" error and no crash on VM 1. QR payments still work. |
| 6 | On VM 2: `docker compose up -d` again, then pay | Works again. |
| 7 | Admin console > Keys > Rotate the service HMAC key, then pay a card payment | Works. On VM 2, `docker run --rm -v spg_secrets:/s alpine cat /s/service_hmac.json` shows the new version as ACTIVE. |
| 8 | Stop VM 2, then rotate the service HMAC key again | Refused ("card vault is not reachable"); the key list on VM 1 is unchanged. |

## What to send back

For each failed check: the check number, the command, what you saw, and `docker compose logs --tail 50 <service>` for the service involved.
