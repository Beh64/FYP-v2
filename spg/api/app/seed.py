"""Demo data: default fraud rules, key versions, and four demo accounts with published TOTP secrets (sandbox only)."""
import os
from sqlalchemy import select
from sqlalchemy.orm import Session

from spgcommon.crypto import seal, sha256_hex
from . import audit, config, fraud, keys, security
from .models import ApiKey, FraudRule, KybApplication, Merchant, MfaFactor, User, WebhookEndpoint

DEMO_PASSWORD = "SpgDemo#2026!"
DEMO = [  # id, email, name, role, merchant, TOTP secret
    ("usr_admin", "admin@spg.example", "S. Wong", "ADMIN", None, "JBSWY3DPEHPK3PXP"),
    ("usr_analyst", "analyst@spg.example", "J. Lim", "ANALYST", None, "KRSXG5CTMVRXEZLU"),
    ("usr_merchant", "merchant@democoffee.example", "Demo Coffee owner", "MERCHANT", "mer_demo", "MFRGGZDFMZTWQ2LK"),
    ("usr_customer", "alex@example.com", "Alex Tan", "CUSTOMER", None, "NBSWY3DPFQQHO33S"),
]


def seed(db: Session):
    for name, field, op, value, points in fraud.DEFAULT_RULES:
        if not db.scalars(select(FraudRule).where(FraudRule.merchant_id.is_(None), FraudRule.name == name)).first():
            db.add(FraudRule(id="rule_def_" + sha256_hex(name)[:6], merchant_id=None, name=name, field=field, op=op, value=value, points=points, status="ACTIVE"))
    keys.ensure_keys(db)
    if config.SEED_DEMO and not db.get(User, "usr_admin"):
        db.add(Merchant(id="mer_demo", name="Demo Coffee Store", uen="202012345D", status="ACTIVE"))
        db.add(Merchant(id="mer_book", name="Book Corner Pte Ltd", uen="201912345K", status="PENDING"))
        db.flush()
        db.add(KybApplication(id="kyb_demo", merchant_id="mer_demo", checks={"uen_format": True, "sanctions_screen": "clear", "owner_name_match": "matched"}, status="APPROVED"))
        db.add(KybApplication(id="kyb_book", merchant_id="mer_book", checks={"uen_format": True, "sanctions_screen": "clear", "owner_name_match": "to review"}))
        pw = security.ph.hash(DEMO_PASSWORD)
        for uid, email, name, role, mer, totp in DEMO:
            db.add(User(id=uid, email=email, name=name, password_hash=pw, role=role, merchant_id=mer, mfa_enrolled=True, email_verified=True))
            db.flush()
            db.add(MfaFactor(id="mfa_" + uid, user_id=uid, type="TOTP", secret=seal(config.SEALING_SECRET, totp.encode())))
        db.add(User(id="usr_book", email="owner@bookcorner.example", name="Book Corner owner", password_hash=pw, role="MERCHANT", merchant_id="mer_book", mfa_enrolled=True, email_verified=True))
        db.flush()
        db.add(MfaFactor(id="mfa_usr_book", user_id="usr_book", type="TOTP", secret=seal(config.SEALING_SECRET, b"MJQXGZJTGIQGC3TD")))
        # sandbox key the demo store uses (its secret comes from DEMO_KEY_SECRET)
        db.add(ApiKey(id="pk_test_demostore", merchant_id="mer_demo", name="Demo store", mode="SANDBOX", secret_sealed=seal(config.SEALING_SECRET, config.DEMO_KEY_SECRET.encode())))
        # the demo store's webhook endpoint, with a known signing secret
        db.add(WebhookEndpoint(id="we_demostore", merchant_id="mer_demo", url=os.getenv("DEMO_WEBHOOK_URL", "http://127.0.0.1:8003/spg/webhook"),
                               secret_sealed=seal(config.SEALING_SECRET, os.getenv("DEMO_WEBHOOK_SECRET", "whsec_demo_store_secret_do_not_use_in_production").encode())))
        audit.record(db, "system", "seed.demo_data", "", {})
    db.commit()
