# SPG Technical Documentation: Design Decisions

FYP-26-S4-35 | Decision log v2 | 9 December 2026

The new document is `Preliminary Technical Documentation /FYP-26-S4-35_Technical_Documentation_v2.docx`. It applies every decision below. The original v1.1 file is unchanged.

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
