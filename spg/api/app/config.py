"""Settings read from environment variables (see infra/.env.example)."""
import os


def env(name, default=""):
    return os.getenv(name, default)


DATABASE_URL = env("DATABASE_URL", "sqlite:///./data/spg.db")
SEALING_SECRET = env("SEALING_SECRET", "dev-sealing-secret-change-me")
SERVICE_KEY = env("SERVICE_KEY", "dev-service-key-change-me")    # signs calls to spg-vault; the vault has the same value
REDIS_URL = env("REDIS_URL")                      # empty: counters kept in memory (single process only)
VAULT_URL = env("VAULT_INTERNAL_URL", "http://127.0.0.1:8001")
ACQUIRER_URL = env("ACQUIRER_INTERNAL_URL", "http://127.0.0.1:8002")
PUBLIC_URL = env("PUBLIC_URL", "http://localhost:8000")          # where shoppers reach the checkout
VAULT_PUBLIC_URL = env("VAULT_PUBLIC_URL", "http://localhost:8001")  # origin of the card-field iframe
BANK_PUBLIC_URL = env("BANK_PUBLIC_URL", "http://localhost:8002")    # origin of the simulated bank page
# The bank's public key, pinned: a file put in place at set-up (written by acquirer-sim), never downloaded at run time.
ACQUIRER_PUBLIC_KEY_FILE = env("ACQUIRER_PUBLIC_KEY_FILE", "./data/acquirer/acquirer_public.pem")
SECURE_COOKIES = env("SECURE_COOKIES", "0") == "1"
SMTP_HOST = env("SMTP_HOST")
SMTP_PORT = int(env("SMTP_PORT", "1025"))
MAIL_FROM = env("MAIL_FROM", "no-reply@spg.example")
DEV_INBOX = env("DEV_INBOX", "0") == "1"        # /api/dev/emails lists outgoing emails to anyone: demo only, off by default
TRUST_COUNTRY_HEADER = env("TRUST_COUNTRY_HEADER", "0") == "1"  # lets tests simulate a shopper's country
TRUST_PROXY = env("TRUST_PROXY", "0") == "1"      # believe X-Forwarded-For (only behind nginx, which sets it)
SEED_DEMO = env("SEED_DEMO", "1") == "1"
DEMO_KEY_SECRET = env("DEMO_KEY_SECRET", "sk_test_demo_secret_do_not_use_in_production")

SESSION_HOURS = int(env("SESSION_HOURS", "8"))                 # a signed-in session never lasts longer than this
SESSION_IDLE_MINUTES = int(env("SESSION_IDLE_MINUTES", "15"))   # ... and ends after this long without the person doing anything
CHECKOUT_MINUTES = int(env("CHECKOUT_MINUTES", "30"))              # how long the checkout link a merchant gets stays valid
HELD_REVIEW_DAYS = int(env("HELD_REVIEW_DAYS", "7"))            # a held payment nobody decides on expires after this long
REFUND_MFA_CENTS = int(env("REFUND_MFA_CENTS", "50000"))        # refunds of this size or more ask the merchant for an authenticator code (S$500)
STEPUP_SECONDS = int(env("STEPUP_SECONDS", "300"))
CARD_TOKEN_MINUTES = int(env("CARD_TOKEN_MINUTES", "15"))  # a card token from the checkout frame pays once, within this time
QR_SECONDS = int(env("QR_SECONDS", "300"))               # one QR code works for 5 minutes
QR_PAYMENT_MINUTES = int(env("QR_PAYMENT_MINUTES", "30"))  # a QR payment waits this long for the shopper before it expires
RECONCILE_AFTER = int(env("RECONCILE_AFTER", "20"))
WEBHOOK_DELAY_SCALE = float(env("WEBHOOK_DELAY_SCALE", "1"))    # 1 = delays of 1 min, 5 min, 30 min, 2 h, 6 h
WEBHOOK_DELAYS = [60, 300, 1800, 7200, 21600]


# Production guard: with secure cookies on (HTTPS), refuse to start on the built-in demo secrets.
if SECURE_COOKIES and (SEALING_SECRET.startswith("dev-") or SERVICE_KEY.startswith("dev-") or (DEMO_KEY_SECRET.startswith("sk_test_demo") and SEED_DEMO)):
    raise RuntimeError("Set SEALING_SECRET and SERVICE_KEY to long random values and SEED_DEMO=0 before running with SECURE_COOKIES=1.")
