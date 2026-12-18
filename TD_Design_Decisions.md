# SPG Technical Documentation: Design Decisions

FYP-26-S4-35 | Decision log v2 | 9 December 2026

The new document is `Preliminary Technical Documentation/FYP-26-S4-35_Technical_Documentation_v2.docx`. It applies every decision below. The original v1.1 file was removed from the branch and stays in the git history.

**Rule used for every decision:** each element of the Technical Documentation (TD) must trace to a URS use case or non-functional requirement. Where the URS describes something at a high level, the TD adds detail. Where it cannot be traced, the item is cut or moved to Future work. The exception is QR payment, kept by team decision and anchored in URS 4.5.

## 1. Decisions

| # | Decision | Outcome | URS anchor |
|---|---|---|---|
| 1 | How internal services trust each other | HMAC-signed internal requests with a timestamp, over the private Docker network. Mutual TLS, private CA and PKI are future work. | 4.1 |
| 2 | Managed keys | Three keys in the admin console: master key, receipt signing key, service HMAC key. Other secrets are Docker secrets or merchant-managed. | A9, M3, M9, C9, G6 |
| 3 | Integrity mechanisms | Nine mechanisms in three questions (who sent it, was it changed or repeated, can history be altered). Per-row integrity checksum cut. | 4.1, 4.2 |
| 4 | Authentication | Password + TOTP + recovery codes + emailed step-up code. Passkeys optional, built last. | C2, C3, C7, G4, C10 |
| 5 | Fraud engine | Rules, bands, velocity (card, email, IP), back test, rules-only fallback. Isolation Forest optional, trained on synthetic data. Blocklists and device fingerprint cut. | C5, M8, F9, F10, A8 |
| 6 | Containers | Keep all 8, shown as Front door, Core, Protected zone, plus simulated and external systems. | 2.x, 4.1, 4.5 |
| 7 | Scope | QR payment (simulated, generic) and signed receipts with the verifier are in Minimum. | 4.1, 4.5 |

## 2. Resulting design

### Managed keys
1. **Master key**: wraps per-card data keys (AES-256-GCM envelope encryption).
2. **Receipt signing key**: Ed25519.
3. **Service HMAC key**: signs internal calls and the checkout session token.

Rotate: new version used from then on, old versions only decrypt or verify. Revoke: old version no longer trusted; the verifier shows "key revoked". The console never shows key material. If the key service is down, the action fails and the current key stays active.

### Integrity mechanisms
- **Who sent it?** HMAC merchant requests, HMAC webhooks, HMAC internal calls, signed acquirer replies and bank callback.
- **Was it changed or repeated?** Idempotency keys, payment state machine, signed checkout session token.
- **Can history be altered?** Hash-chained audit log, Ed25519 receipts.

### Priority tiers
- **Minimum:** registration and TOTP MFA; hosted checkout with tokenisation; card and QR payment; Simulated Acquirer and bank page; rules-based fraud engine with bands, step-up, hold, block and review queue; signed requests and webhooks; idempotency; signed session tokens; audit log; signed receipts and verifier; four portals; demo store; HTTPS deployment; testing.
- **Nice-to-have:** saved cards; key management console; session management; security posture dashboard; rule back testing and performance; Isolation Forest; fraud analytics; transaction alerts; full WCAG AA.
- **Optional:** passkeys.
- **Future work:** mutual TLS and PKI; row checksums; blocklists; device fingerprint; real PayNow/SGQR; payment links; wallets; model retraining; website CMS.

### QR payment (simulated)
1. Customer picks Pay by QR. SPG shows a QR code holding a link with a single-use token.
2. The customer scans it. The link opens the simulated bank page, which shows the merchant and amount loaded from the server.
3. The customer approves. The simulated bank sends a signed callback to SPG.
4. SPG verifies it, moves the payment CREATED, PROCESSING, SUCCEEDED, issues the receipt and sends the webhook. The checkout page updates itself.

Token: single-use, tied to one payment, 5-minute expiry, only its hash stored. Offered only when the fraud band is Allow. The page says "Simulated, no real funds".

## 3. Corrections made while rebuilding the document

These were not in the earlier decisions. They bring the TD in line with the URS.

1. **Failed step-up now means HELD, not BLOCKED.** URS C7 and G4 say three wrong codes or no answer in 5 minutes holds the payment for review. The v1.1 state machine and step-up sequence diagram said BLOCKED. Figure 5, Figure 13 page 2, Figure 6 and the state table are redrawn.
2. **The customer outcome page no longer shows fraud reasons.** URS C5 and G5 say no detection logic is revealed to customers. The old wireframe showed the score and reasons.
3. **Prototype references removed.** The wireframes were screenshots of the prototype (127.0.0.1 addresses, file paths, "as built" wording). All were redrawn as designs. The Security panel and Virtual authenticator screens were dropped because they were demo tools. Table 6.9 now has a "Runs in" column instead of prototype file paths.
4. **New Section 5.5** lists the five differences from the PRD (PAY-07, INT-04/05, FRD-01, FRD-05, FRD-06) with reasons, so they can be confirmed with the supervisor.
5. **New QR_TOKEN and KEY_VERSION entities**, and a rebuilt vault ER diagram (the old one had stray "direction" and "LR" boxes).

## 4. Structure of the final document

The TD follows the sample design document and the required Preliminary Technical Documentation headings: Project Background, Business Model, Functional Hierarchy Diagram, User Categories, Requirement Specifications, Design Specifications, Major Functionalities, Wireframes and Development Tools. About 3,300 words of text and tables remain (down from about 11,000). The rest is 44 figures: business model canvas, functional hierarchy, architecture, component, data flow, state machine, 5 activity diagrams, 8 BCE sequence diagrams (14 pages), 3 BCE class diagrams, 3 ER diagrams, key management, fraud pipeline, screen flow, 14 wireframes and the CI/CD pipeline.

Removed as redundant: the use-case lists, the long class table, the entity description table, the cryptographic, key inventory, trust and compliance tables, the repository structure and the environments table. Their content is carried by the diagrams and the security table in Section 6.11.

## 5. Checks run on the final file

- **Rendered check:** a temporary GitHub Actions job converted the .docx to PDF with LibreOffice (59 pages). Every page was reviewed, and the contents page numbers match the render.
- **Structure:** valid XML in every part, 10 sections (portrait and landscape), 50 images (none from v1.1), no figure larger than its page margins, all figure and section references resolve.
- **BCE format:** every call in the sequence diagrams follows the BCE rules, every lifeline shows its stereotype and colour, and all class boxes carry a stereotype (see Section 3 of this log for the four calls that were fixed).
- **Figures:** each was read with OCR and searched for removed terms. The only hits are intended.

## 6. Open items
1. Confirm the five PRD differences in Section 5.4 of the TD with the supervisor, in particular QR payment in Minimum (PRD PAY-07 is Stretch).
2. LibreOffice, not Word, produced the check render. Word may break pages slightly differently. Open the file in Word and accept the prompt to update fields.
3. The densest diagrams (class diagrams, Figure 8) are about 4 to 5 pt on the page. They are readable when zoomed on screen.

## Prototype and alignment (December 2026)

A working prototype lives in `spg/` (see `spg/README.md`). Decisions made while building it, and the matching TD edits:

| Decision | Reason | TD change |
|---|---|---|
| Sessions are rows in spg_db; Redis only holds velocity counters and rate limits (in-memory fallback without Redis) | Matches the ER diagram; keeps Redis optional | Physical and application architecture figures, 6.1, tools table |
| Background jobs are database rows polled by spg-worker (emails, webhook retries, UNKNOWN reconciliation) | No extra queue library to explain | Same figures; RQ and Alembic removed |
| Plain CSS instead of Tailwind; Python 3.11 | Fewer build steps; version actually run | 6.1, tools table, application architecture figure |
| API is `POST /v1/payments`, `GET /v1/payments[/id]`, `POST /v1/payments/{id}/refund`; key id plus SHA-256(secret) as HMAC key | Secret never stored on the server | 6.13, key screen, create-payment sequence diagram |
| Payment states PENDING_STEPUP and PENDING_QR (was REQUIRES_ACTION); QR payments wait in PENDING_QR | QR is a separate waiting state with its own expiry | State machine figure |
| Customer and merchant sidebars trimmed to what exists; webhooks get their own screen; admin screens are separate pages | One screen per job | Wireframes 8.2 to 8.4 (new Figure 42), screen flow |
| Passkeys not built; no live/sandbox toggle in the header | Optional extension | Sign-in and dashboard wireframes |
| Scoring failure holds the payment | Never wave a payment through unchecked | Implemented (as designed in 6.11) |
| demo-store is a ninth container in compose | It stands in for the merchant | Physical architecture figure |

Not tested: Docker Compose, Nginx config, Postgres (all runs used SQLite and the local run script).

## Partner review fixes (December 2026)

| Finding | Fix | Where |
|---|---|---|
| Secrets folder owned by root in Compose | Dockerfiles create `/run/spg-secrets` owned by the service user | `infra/Dockerfile.*` |
| DB passwords hard-coded in `init-db.sql` | `init-db.sh` reads `DB_NAME`, `DB_USER`, `DB_PASSWORD`; one Postgres server per VM | `infra/` |
| Card expiry overwritten by CVC timeout | Separate variable names | `vault/app/main.py` |
| 24 h card velocity never fired | Counting no longer deletes events; events kept 24 h | `api/app/kv.py` |
| All QR payments shared one card counter | No card counters (and no "new card" points) when there is no card | `api/app/fraud.py` |
| "$5" refunded the full amount | UI rejects non-numbers; API treats only a missing amount as "all", refuses 0, negative and text | `payments.py`, `Merchant.tsx` |
| Approved held QR payment expired | A QR code lives 5 min, a QR payment waits 30 min; approval emails a link; "Get a new QR code" button | `payments.py`, `Checkout.tsx` |
| MFA lockout bypass | Locked accounts cannot continue at the code step; failures are not reset by a new password login | `routers/auth.py` |
| XSS on bank page and demo store | Values escaped, token validated, JSON encoded for `<script>`, markup refused in names | `acquirer_sim/`, `demo_store/` |
| Registering with someone's email showed their payments | Guest payments only appear after the email is confirmed | `routers/customer.py`, `routers/auth.py` |
| Merchant signature replayable, no URL binding | Signature covers method, path and query; exact copies of signed POSTs refused for the window | `routers/merchant_api.py` |
| TD labels differed from code | Sequence and class diagrams use code names; ER diagrams generated from the models; code map table | TD 6.8 to 6.10 |
| Fig 7 vs 9 vs 20 on QR rules | One rule set: 0-39 shows QR, 40-59 step-up first, 60-84 held, 85+ blocked; code 5 min, payment 30 min | state, activity and sequence figures |
| Blank boxes, cropped Fig 40 | Glyphs replaced by drawn shapes; dashboard redrawn on the portal layout | wireframes, Fig 4 |
| CI, unit tests, HTTPS | Marked as planned in 5.2, 5.3, 5.5, 9.1 and Fig 45 | TD |
| `ps_` ids, 1 machine + 2 VMs, mobile screen | `pay_` ids; one host with an app VM and a vault VM (Compose profiles); mobile wireframe and responsive CSS | TD 6.1, 6.2, 8.5, `infra/`, `web/` |

Assumption to confirm: "1 machine + 2 VMs" was read as one host running a VM for the app and a VM for the vault.

## Second review fixes (December 2026)

| Finding | Fix |
|---|---|
| Sign-in failed on computers not set to UTC | The authenticator code and the `created` time used `datetime.timestamp()` on a UTC value without a time zone, which reads it as local time. Now `time.time()` and `to_epoch()`. The smoke test runs with the clock set to Singapore and Los Angeles. |
| Folder name ending in a space broke Windows checkout | Folder renamed to `Preliminary Technical Documentation`. |
| QR token stored in plain text | `qr_tokens` keeps `id` and `token_hash`. The token in the link is rebuilt from the id with a server secret, so a copy of the database cannot open a QR link. |
| `run_dev.sh` failed on Git Bash | No `PYTHONPATH` needed (the apps find `spgcommon` themselves), Windows-style paths for Python and SQLite, `python` instead of `python3` on Windows. Written for Git Bash, tested only on Linux. |
| Expiry without a slash rejected | The card frame adds the slash while typing and the vault accepts `1230`, `12/30`, `12/2030`. Past dates and bad months get clear messages. |
| Smoke test changed demo data | The test uses its own merchants and puts the "New card" rule back. |
| TD claims controls the code lacks | Log scrubbing and an append-only audit table (database trigger) were built. Retention limits and the breach runbook are marked as planned. |
| TLS, CI, Playwright shown as present | Marked as planned everywhere (1.2, 5.1, 5.2, 5.5, 6.1, 9.1, Figures 3, 4, 46). Browser checks were done by hand, so Playwright is planned. |
| State machine missing cancel paths | Added from CREATED and PENDING_QR; figure enlarged. |
| Class diagrams too small | Seven small diagrams, left to right, 7 to 12 pt text. The full list of functions is in Table 6.9. |
| Figure 3 shows an untested 2-VM layout | Caption and figure now say it is a target deployment that has not been run. |

## Docker run findings (December 2026)

Found by reading the container logs from the first Docker Compose run on a Mac.

| Finding | Fix |
|---|---|
| Every request in `spg-api`, `spg-vault` and `acquirer-sim` printed `--- Logging error ---` (`not enough values to unpack`) | The log scrubber replaced `record.args` with an empty tuple, and uvicorn's access formatter reads five values from it. The scrubber now cleans the message and each argument and keeps the structure. `run_dev.sh` uses `--log-level warning`, so the smoke test never printed access lines. A new check formats an access record through uvicorn's formatter, and the stack was also run at the default log level (0 logging errors in 273 api lines). 163 checks. |
| Nginx access log would hold the `?t=` checkout token and QR tokens | `nginx.conf` has its own `log_format` (no query string, `[hidden]` after `/bank/qr/` and `/api/qr/`), set in each `server` block so the image's default log is replaced. **Not run**: the syntax needs a real Nginx, so the Docker run on the Mac is the first test. |
| Postgres log line `relation "key_versions" does not exist` | The worker polls before the API has created the tables. Harmless, left as is. |

## Test cards and README (December 2026)

| Problem | Fix |
|---|---|
| Only some test cards were named; the rest were "other published numbers" | All 14 cards the vault accepts are listed with type and result in the README, on the demo store page and in the checkout page ("Show the test cards"). |
| Ports had to be remembered | README has a table of every address for both ways of running; the demo store page links to SPG, sign in and the email inbox. |
| README steps not tried from a clean folder | Followed literally in a fresh copy with a new virtual environment: install, build, start, status, smoke test. |
| Only 4 of the 14 cards were paid with in tests | The smoke test pays with every card and checks the outcome and the merchant-side decline reason. It also fails if the README, demo store page, checkout bundle and vault list differ. 194 checks. |

## Audit of the TD, the prototype and the manual (December 2026)

Method: every URS use case and PRD requirement was traced to the code and the tests, the TD claims were checked one by one, and the security controls were reviewed for realism. Static checks (pyflakes, Bandit, `tsc`, `npm audit`) were already clean.

**Bugs found and fixed**

| Finding | Fix |
|---|---|
| Two payments finishing at the same moment deadlocked (a thread lock and a database lock taken in different orders in the audit log). Every concurrent payment returned an error, on SQLite and on PostgreSQL. | One database lock only; SQLite takes its write lock when a transaction starts. A test approves 16 QR payments at once. |
| Receipt numbers came from counting rows, so two payments could pick the same number. | The count now runs under the same lock. |
| A merchant suspended after creating a payment could still be paid. | `submit()` refuses merchants that are not ACTIVE or PENDING. |
| `last_seen` was never saved on read-only requests (needed for the idle timeout). | Saved at most every 30 seconds; polling screens send `X-Background` and do not count as activity. |
| Three smoke-test checks could not fail (`or True`, `or len(sess) > 1`, `>= 0`). | Replaced by real assertions (receipt of another user, a revoked session, a back test that changes something). |
| Color contrast and ARIA problems found by axe-core on 5 of 18 screens. | Darker secondary text, no opacity on the inactive sign-in step, tab roles on the sign-up switch. Re-scan: 0 violations. |

**URS gaps closed**

| URS use case | What was added |
|---|---|
| C3, C10, A1, F1 | 15-minute idle timeout (8 hours absolute), email to the owner when five failures lock the account |
| C10 | Sign out all other devices |
| C5 | Checkout link lasts 30 minutes (the review-approval link keeps 2 hours) |
| C8, G5 | A held payment nobody decides on expires after 7 days; the case closes and the shopper is emailed |
| C1, G9 | Privacy notice page, consent checkbox, consent recorded in the audit log |
| G8 | "Create an account" on the success page, email pre-filled |
| M1 | A UEN that is already registered is refused |
| AUTH-11 | Refunds of S$500 or more ask for an authenticator code |
| ADM-02 | Administrator can remove the authenticator of someone who lost phone and recovery codes (MFA-confirmed, emailed, audited) |
| NOT-02 | Receipt email has a "report this payment" line |

**Security design change:** the vault master key is sealed with `VAULT_SEALING_SECRET`, held only by the vault host. Before, it used the same secret as the app host, so a break-in on the app VM would have opened the card database, which the TD said could not happen. Existing Compose volumes must be recreated (`docker compose down -v`).

**Documented, not changed:** use cases not built or partly built (TD 5.6, 50 rows), PRD differences (TD 5.4), and the realism of each control (TD 6.11.1): API secret hash is the signing key, the master key is not in a KMS or HSM, the card security code is gone after 60 seconds, webhook DNS rebinding, the audit chain can be rewritten by someone with full database control, registration reveals an existing email, and no breached-password check.

## Security review fixes (11 December 2026)

**Rule used:** strengthen the controls SPG already has instead of adding new ones. Mutual TLS, a KMS and per-merchant key pairs stay future work. Every change stays inside the URS and PRD (PRD risk table: "concurrent refund requests or analyst decisions"; URS A9 5a: if the key service is down, the current key stays).

| Finding | Fix | Checked by |
|---|---|---|
| Two staff deciding the same held payment at the same moment were both accepted on PostgreSQL. A payment could end BLOCKED in SPG while the acquirer had approved the charge. SQLite hid this, because it runs one writer at a time. | The decision locks the payment row, then the case, and checks both again. Expiry, reconciliation, the acquirer result and the QR callback also lock the payment before changing it. | Smoke test: an analyst approves while an admin rejects the same case, three times; exactly one succeeds and SPG agrees with the acquirer. Passes on SQLite and PostgreSQL 16. |
| Internal calls were signed over timestamp and body only and nothing remembered them. One signed S$100 refund sent three times refunded S$300 at the acquirer; a signature for one path worked on another. | The signature covers timestamp, a random nonce, method, path and body (the same idea as the merchant API). The vault and the acquirer refuse an exact copy for the whole 5-minute window. | Smoke test: copy refused, wrong path refused, missing nonce refused. |
| The acquirer (an outside party) held SPG's `SEALING_SECRET` and the internal service key. | The acquirer has its own key (`ACQUIRER_KEY`, shared only with the vault) and its own folder. It never gets SPG's secrets. | Smoke test: the acquirer refuses SPG's service key, the vault refuses the acquirer's key, the acquirer process has no `SEALING_SECRET`. |
| Rotating the service key changed the file on VM 1 only, so a vault on VM 2 would refuse every call. | spg-api hands the new key list to the vault first (signed with the current key) and only then uses it. If the vault is down, the rotation is refused and the current key stays (URS A9 5a). | Smoke test, plus a hand check with the vault keeping its own copy of the key file. |
| The acquirer's public key was downloaded from the acquirer at run time, so a man in the middle could swap key and reply together. | The key is pinned: `acquirer_public.pem`, put in place at set-up, read from a file. The download endpoint is removed. | Smoke test: callback signed with another key refused; endpoint returns 404. |
| The TD said spg-worker can run as extra copies. Its jobs are not claimed row by row, so two workers would send emails and webhooks twice. | Documented as one copy (TD 5.2, README). No code change: one worker is enough for the project. | Review. |
| Card tokens never expired and could pay any number of payments. The S$500 refund code could be avoided by splitting a refund. Return links were not checked. | Tokens from the card frame pay once, within 15 minutes (saved cards excepted). The code is asked once the total refunded on a payment reaches S$500. Return links must be http(s). | Smoke test. |

**Documents:** TD v2.1 (5.2, 5.5, 5.6 M9, 6.2, 6.11, 6.11.1 with a new "Signed internal calls" row). User Manual v1.1 (Verify ledger checks SPG's audit log, not a per-merchant chain; refund code; key rotation; fraud-band example; FAQ on repeated test cards; revision record). The manual PDF is rendered again from the Word file; the previous PDF was one page out of step with the Contents.

**Not run here:** Docker Compose (images could not be downloaded in the review environment). The Compose and 2-VM changes (an `acquirer` volume, `ACQUIRER_KEY`, copying `acquirer_public.pem` once to VM 2) are written and should be checked with `infra/TESTING.md`.

## Kept to the fundamentals (11 December 2026, later)

**Rule used:** a preliminary build should show a few strong controls done properly, not many extras. Features that add code but no new security idea are moved to "design only" (TD 5.3, 5.5). The core stays: MFA and step-up, the card vault with envelope encryption, single-use card tokens, signed internal calls with replay refusal, signed acquirer replies with a pinned key, signed receipts, fraud scoring with analyst review, role checks, the audit log, sessions and devices.

| Removed from the build | Why | Kept in the design |
|---|---|---|
| Saved cards (customer "Saved cards" page, "Save this card" at checkout, reuse of a token) | Every payment now enters the card once, so each card token pays one payment only, with no exception. One fewer path into the vault. | TD 5.3 "Design only"; URS row unchanged. |
| Merchant extras: security score, Security health checklist, Verify ledger button | Dashboards about security, not security controls. The audit log and its admin view stay. | TD 5.3 "Design only". |
| Rotating the internal service key from the admin console (versioned key ring, hand-over to the vault) | The hardest part to run across two VMs and the source of a fix in the last review. The key is now one deployment secret, `SERVICE_KEY`, changed by setting a new value and restarting. Admins still rotate the receipt-signing key and the vault master key. | TD 6.2, 6.11, Table 6.9. |

**Other effects:** the vault no longer receives `SEALING_SECRET` at all (it gets only `SERVICE_KEY`, `ACQUIRER_KEY` and its own `VAULT_SEALING_SECRET`). The `secrets` volume and `SECRETS_DIR` are gone. Smoke test: 247 checks.

**Documents:** TD v2.2: section 5.6 (use case coverage) removed with its Contents entry; normal Word layout (11 pt text, space after paragraphs, each main section on a new page, cover spread over the page, Contents on its own page); Figures 13 to 20 redrawn so no label is cramped, with long diagrams split over pages ("page k of n"); Figures 8, 31, 43, 44 and 48 updated for the removals. User Manual v1.2: Figures 27 (signed-in checkout), 35 (Saved cards) and 40 (Ledger verified) removed and the figures renumbered (55 now); new screenshots of My payments, Reporting a payment, Receipts, Security, Sessions and devices, Merchant overview and Keys; same normal Word layout.

## Colleague review fixes (11 December 2026, evening)

**Rule used:** fix a reported issue only when it is a weakness in a control SPG already has; add no new feature. All seven met that rule.

| Issue raised | Confirmed? | Fix | Checked by |
|---|---|---|---|
| The stored API secret hash is the HMAC key, so the hash is itself a signing credential. | Yes. Anyone who could read `api_keys` could sign as any merchant. | The secret is stored encrypted with the sealing secret (AES-256-GCM, the same way as TOTP secrets) and the shop signs with the secret itself. A copy of spg_db alone cannot sign. | Smoke test: the stored value and the old SHA-256 key are both refused; the secret works. |
| MFA and recovery-code use may race. | Yes. The check read the row, then wrote it, with no lock: two requests with one code could both sign in on PostgreSQL. | Each code is marked used by one conditional `UPDATE ... WHERE last_step < step` (or `WHERE used = false`); only the request whose update changes the row succeeds. | Smoke test: the same TOTP code and the same recovery code, each sent twice at once, two rounds: exactly one sign-in each time. |
| Concurrent requests with one Idempotency-Key may cause database errors. | Yes: the second insert failed (500). It also showed a wider bug: `/v1` handlers were `async` but made blocking database calls, so a request waiting for a lock stopped the event loop and the request holding the lock could not finish. | The key is reserved (inserted) before the payment is created; a request that loses the insert reads the stored answer, or gets 409 while the first is still running. Keys are limited to 64 characters (longer ones overflowed the column). The `/v1` database work now runs on worker threads. | Smoke test: five requests with one key at once give one payment and no server error. |
| Replay protection without Redis resets when the app restarts. | Yes for the vault and the acquirer (always in memory) and for spg-api without Redis. Shown by hand: a copied vault call was accepted after a vault restart. | A process refuses any request signed before it started, so a restart cannot reopen the 5-minute window. No new storage. | Smoke test of the rule, and the hand test repeated: the copy is now refused after a restart. |
| QR refunds are recorded without bank confirmation. | Yes (`ok = True`). | The simulated bank records an approved QR payment; QR refunds go to its existing `/refund` endpoint through the vault, like card refunds, and are REFUNDED only on its signed reply. | Smoke test: the bank records the refund; with the bank's record removed, the refund is FAILED and nothing is counted. |
| Some invalid JSON returns 500. | Yes: a non-object body on `/v1/payments` and `/v1/payments/{id}/refund`, any bad body on the card frame (`/vault/tokens`), broken JSON on the bank page. | These answer 400 or 422 (shared `json_object` helper in the vault and the acquirer). | Smoke test, plus a probe of every endpoint that takes a body. |
| Rate-limit check and increment are not atomic. | Yes. | The hit is recorded and counted in one Redis MULTI/EXEC transaction (in memory: under a lock). | Smoke test: 12 password-reset requests at once against a limit of 5: exactly 5 pass. |

**Documents:** TD v2.3 (6.11, 6.11.1 rows for signed merchant requests, internal calls, MFA, rate limits; API description; 271-step test). User Manual v1.3 (4.10.6 text; new API keys screenshot and authenticator prompt screenshot; revision record). Smoke test: 271 checks, passing on SQLite and PostgreSQL 16.

**Page layout (both documents):** Word's standard "Normal" margins on every page (2.54 cm all round, header and footer 1.25 cm). The pages with wide diagrams stay landscape, now with the same margins, so the sequence diagrams keep readable text; their pictures were scaled to the new text area (at most about 7% smaller).

## One VM and the tool list (12 December 2026)

**Question:** is a second VM for the vault needed, and which tools are fundamentals? **Rule used:** follow the URS and ProjReqms; where they mention something that is hard to build and is not itself a security control, record it as deferred for the prototype instead of dropping it silently.

**One VM.** URS Operating Environment 3 and ProjReqms section 5 ask for "a single virtual machine ... behind a reverse proxy". The TD had moved to two VMs, which were never run and caused most of the deployment complexity (key copying, ports, firewall rules). Now: one VM, one `docker compose up`. The vault stays apart inside the machine: `vault-postgres` is on its own Docker network (`vaultdb`, internal) that only `spg-vault` joins; only `spg-vault` gets `VAULT_SEALING_SECRET`; spg-api reaches the vault only by signed calls. The limit (someone with the whole VM reaches both halves) is written in TD 6.2, with the production answer (own host or cloud account, hardware key store).

**Redis stays.** Not named in the Submissions, but URS 4.5 / ProjReqms Scalability ask for stateless services that can run as more copies behind the proxy; Redis holds the shared rate limits, velocity counters and replay list that make that possible.

| Item | In the Submissions? | Decision |
|---|---|---|
| Second VM | No (single VM asked for) | Removed |
| CI pipeline, unit tests, 70% coverage | ProjReqms IT-07, Maintainability, Definition of Done; URS 4.4 | Deferred (TD 9.2); the smoke test is the check |
| Secret scanning (gitleaks) | ProjReqms IT-08 | Deferred |
| Uptime monitor, fault injection | ProjReqms Reliability; URS 4.2 | Deferred |
| Anomaly-detection model, scikit-learn/pandas/Jupyter | ProjReqms scope, FRD-06; URS calls it optional | Design only; URS rules-only path |
| Passkeys | URS, ProjReqms | Optional after HTTPS |
| k6, OWASP ZAP, dependency scans, SSL scan | ProjReqms IT-08, IT-10, NFR table; URS 4.3 | Kept, planned before the final submission |
| Trivy, Vitest, Playwright, pytest, UptimeRobot, the CI/CD figure | No (tools, not requirements) | Removed |

**Documents:** TD v2.4 (6.1, 6.2 with a new Figure 3, Figure 4 labels, 6.10, 6.11.1 rows, 9.1, new 9.2 "Deferred for the Prototype" table replacing the CI/CD figure, 5.x rows). Figure 31 also corrected: the vault master key and the receipt key are sealed by two different secrets. README, `.env.example` and `infra/TESTING.md` (Part B now checks the vault's isolation on one machine). Not run here: Docker Compose (images cannot be downloaded in this environment).

## Diagram layout (12 December 2026, later)

**Sequence diagrams (Figures 13-20)** are now drawn whole, with every participant in one fixed row, and then cut between messages when they do not fit one page. Every continuation page repeats the same participant header, so each lifeline keeps the same position from page to page (before, each page listed only the participants it used, so the columns moved). Figures 13 and 14 fit one page (Figure 13 at about 6 pt, by choice); the others take two or three pages ("page k of n" in the caption). Step numbers are unchanged. Text size on the page: 7.3 to 9.5 pt, except Figures 15 and 20, which have 14 participants each and come out at about 6 pt; fitting them larger would mean dropping participants.

**ERDs (Figures 28-30)** are regenerated from the current models (api/app/models.py, vault/app/main.py). The old Figure 28 still showed the removed `saved_cards` table. Long tables (`payments`) are shown in two halves so the diagrams fit a landscape page.

**All figures** are sized so the picture and its caption are on the same page (checked on every page of the PDF). TD v2.5; v2.6 puts Figure 13 on one page.

## Error check (12 December 2026, evening)

Checked: smoke test (271 passed, SQLite), pyflakes, TypeScript and web build, `docker compose config`, server logs (no 500s or tracebacks), every figure/table/section reference, every Contents entry against its heading and page, every caption against its picture's page, blank pages, the numbers in the TD against the code (timeouts, limits, retry schedule), and the screens' text for removed features.

Fixed:
- TD: the user-roles table still said customers can "save cards"; ENC-07 pointed to a "Table 6.11" that does not exist (now 6.11.1); a page break before a heading that already starts a new page (Word shows a blank page); an empty spacer after a full-page table. TD v2.7.
- App privacy notice said a payment record holds the card expiry; it holds brand, last four digits, country and a keyed fingerprint, and the expiry stays in the vault. Manual Figure 6 retaken.
- User Manual: the Contents entry "1. Introduction" linked to the Document Control heading; a blank page after the revision table and another between sections 3 and 4 (empty spacer paragraphs after full-page tables, and a page break before a heading). Manual v1.5, 59 pages.

## Wireframes from the prototype (12 December 2026, evening)

The TD wireframes (Figures 34-49) had been drawn by hand and had drifted from the built screens (for example the checkout note still offered saved cards). They are now made from the running prototype: each screen is rendered with a grey wireframe stylesheet, framed in a browser outline, with yellow notes on the design choices. Figure 48 shows the admin merchants page with the audit log and keys screens beside it; Figure 49 shows the checkout, step-up and outcome pages at 360 px. TD, User Manual and README also checked for the same test cards (14, matching the vault's allow-list), demo accounts and ports. TD v2.8.

## Team wording fixes adopted (12 December 2026)

The team's TD v2.9 and User Manual v1.6 replace the repo copies. Each new claim was checked against the code before adoption.
- TD 6.12 and the threat table: fraud detection is rules-based scoring (0-100). The Isolation Forest model is future work only; it is not implemented or evaluated.
- TD 6.11: the CVC is held in vault memory for up to 60 seconds and never written to disk or the database.
- Manual 1.2: setup commands use Git Bash on Windows instead of PowerShell.
- Manual 2.5: the vault, not the API or the merchant, receives the card number and forwards it to the simulated acquirer.
- Manual 4.6.4: QR payment opens a simulated bank page, not a real PayNow/SGQR payment.
- Manual 4.12.3: Verify chain detects changes that break the recorded hash chain. Someone with full database control could rewrite the whole chain (see TD 6.11.1).
- Manual Contents: the 2.8 page number corrected (7, not 8). Manual PDF regenerated.
- Slide 10: step-up and held-payment review are shown as two separate demo scenarios, because a correct step-up code goes straight to authorisation. Slides PDF regenerated.

## Cross-document check: TD, User Manual and slides (12 December 2026)

Every claim on the ten slides was checked against the TD, the User Manual and the code: fraud bands (0-39, 40-59, 60-84, 85-100), the seven default rules, step-up (6 digits, 5 minutes, 3 tries), Ed25519 receipts, the 271-step smoke test, Nginx rate limits, fail-safe holding, the deferred items, and the TD figure numbers the slides cite (35, 37, 38, 41, 44). The manual's demo-store score table gives the scores for both demo scenarios (S$1,299 with a new card = 40, step-up; card ...0101 = 60, held).

Fixed:
- TD Figure 32 (fraud scoring pipeline) drew the anomaly model as an optional step and listed an "amount vs customer average" feature and a stored "model version", none of which the code has. Redrawn from api/app/fraud.py: the features the code builds, the seven default rules, and the model shown apart as future work, not built. TD v2.10.
- Slide 9 (roadmap): the CI pipeline moved to "Before the final submission", as TD 9.2 says; saved cards are listed as design only (TD 5.3) rather than under 9.2.
- Slide 5: the administrator rotates the receipt-signing key and the vault master key (the names the TD and manual use).

## Final check before submission (12 December 2026)

Checked in all three documents: heading numbering, figure numbering and every figure and section reference (including the manual's references into TD 6.11.1 and 9.2), Contents page numbers, blank pages, captions split from their figures, headings stranded at a page bottom, placeholders, and wording left over from removed features. Shared facts were checked against the code: lockout (5 tries, 15 minutes), 15-minute idle timeout and 8-hour session limit, 8 recovery codes, held payments expiring after 7 days, the S$500 refund code, the webhook retry schedule, the 14 test cards, the fraud bands and the step-up limits. The slide order matches its agenda, and the slide 6 architecture picture is TD Figure 3.

Fixed: in the User Manual the heading 4.10.2 Transactions sat alone at the bottom of page 40, apart from its screenshot; it now starts page 41. Layout only, so the manual stays v1.6.

## Audit-log trigger wording (12 December 2026)

A team member's fix to the TD 6.11.1 audit-log row was adopted (TD v2.11). The old text said "a dropped trigger is caught by the chain", which overstated it: verify_chain (api/app/audit.py) recomputes every row's hash and checks for missing sequence numbers, but does not check that the trigger exists, so removing the trigger alone is not detected. The new text: while active, the trigger blocks updates and deletes; chain verification detects changes that break the recorded hashes; removing the trigger alone does not change those hashes. User Manual 4.12.3, the slides and the README already said this and needed no change. Final check rerun on all three documents: structure, references, Contents pages, layout and shared facts all pass.

## Presentation and demo files added to the repo (2026-12-18)
- `Presentation Slides/FYP-26-S4-35_SPG_Functions_and_Security.pptx`: 34-slide prototype deck (for each of the 11 implemented functions: TD sequence or activity diagram, the code, and why it is secure).
- `Presentation Slides/FYP-26-S4-35_SPG_Demo_Guide.md`: live demo run sheet that follows that deck (macOS and Windows commands).
- `spg/tests/demo_api.py`: 10-step merchant API demo (signing, replay, idempotency, tampering, checkout link). Run from `spg` with `python tests/demo_api.py` against the no-Docker stack.
- No SPG application code changed. `spg/.gitignore` now also ignores `.venv/`.

## README run instructions split by system (2026-12-18)
Pasting the quick start into the macOS terminal failed with `zsh: parse error near '#'`: zsh does not accept `#` notes after commands typed or pasted interactively, so nothing ran. The README quick start now has separate macOS (Terminal) and Windows (Git Bash) steps, with no `#` notes inside any command block (the notes are now sentences under the blocks). macOS uses `python3.12` because the system `python3` is 3.9. The same notes were removed from `infra/TESTING.md`. No code changed.

## Docker build fix: .dockerignore (2026-12-18)
`spg/.dockerignore` added. Without it, `docker compose up --build` copied the whole `spg` folder into the build, including a local `web/node_modules`. After `npm install` had been run on a Mac or Windows machine (the no-Docker quick start), that folder overwrote the Linux packages installed inside the image, so the web build in `Dockerfile.api` could fail. It also copied `.venv`, `.run` and local databases, which made builds slow. The file excludes those; no Dockerfile or application code changed. The README Docker section now says Docker Desktop must be installed and running, and gives macOS and Windows commands.

## demo_api.py works with Docker Compose too (2026-12-18)
`spg/tests/demo_api.py` reads an optional `SPG_URL` (default `http://localhost:8000`), so it can run against the Compose stack with `SPG_URL=http://localhost:8080 python3 tests/demo_api.py`. It also runs on Python 3.9 now. No application code changed.

## Docker testing made explicit (2026-12-18)
README "Tests" now has two parts, "Testing without Docker" and "Testing with Docker", with a table of which test works where (`smoke_test.py` only without Docker; `demo_api.py` on both, with `SPG_URL=http://localhost:8080` for Docker). `infra/TESTING.md` gained Part C: every function checked in presentation order on Docker (C1 to C24), with Docker addresses (8080, Mailpit 8025) and `docker compose exec` database checks. The demo guide points Docker users to Part C. No code changed.
