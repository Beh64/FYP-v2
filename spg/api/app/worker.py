"""spg-worker: same code as spg-api, a different job. Polls the database for work: emails, webhook retries, stuck payments."""
import smtplib, time
from datetime import timedelta
from email.message import EmailMessage

import httpx
from sqlalchemy import select

from spgcommon import logscrub
from . import config, payments
from .db import SessionLocal
from .models import Email, KeyVersion, WebhookDelivery, WebhookEndpoint, now
from .webhooks import url_ok

SCALED = [d * config.WEBHOOK_DELAY_SCALE for d in config.WEBHOOK_DELAYS]


def send_emails(db):
    for e in db.scalars(select(Email).where(Email.status == "QUEUED").order_by(Email.id).limit(20)):
        if not config.SMTP_HOST:
            e.status = "SENT"  # no mail server configured: the row stays visible in /dev/inbox
            continue
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = config.MAIL_FROM, e.to, e.subject
        msg.set_content(e.body)
        try:
            with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as s:
                s.send_message(msg)
            e.status = "SENT"
        except OSError:
            e.status = "FAILED"
    db.commit()


def deliver_webhooks(db):
    for d in db.scalars(select(WebhookDelivery).where(WebhookDelivery.status == "PENDING", WebhookDelivery.next_attempt_at <= now()).limit(20)):
        ep = db.get(WebhookEndpoint, d.endpoint_id)
        d.attempts += 1
        ok, why = url_ok(ep.url)
        try:
            if not ok:
                raise RuntimeError(why)
            r = httpx.post(ep.url, content=d.payload, headers=payments.webhook_headers(ep, d.payload), timeout=8)
            good = 200 <= r.status_code < 300
            d.last_status = f"HTTP {r.status_code}"
        except Exception as ex:  # network error, refused URL, ...
            good, d.last_status = False, f"error: {str(ex)[:120]}"
        if good:
            d.status = "DELIVERED"
        elif d.attempts > len(SCALED):
            d.status = "FAILED"
        else:
            d.next_attempt_at = now() + timedelta(seconds=SCALED[d.attempts - 1])
        db.commit()


def main():
    logscrub.install()
    while True:  # spg-api creates and seeds the tables; wait until it has finished
        try:
            with SessionLocal() as db:
                if db.scalars(select(KeyVersion)).first():
                    break
        except Exception:
            pass
        time.sleep(1)
    print("spg-worker started", flush=True)
    while True:
        try:
            with SessionLocal() as db:
                send_emails(db)
                deliver_webhooks(db)
                payments.reconcile_unknown(db)
                payments.expire_stale(db)
        except Exception as ex:
            print("worker error:", ex, flush=True)
        time.sleep(2)


if __name__ == "__main__":
    main()
