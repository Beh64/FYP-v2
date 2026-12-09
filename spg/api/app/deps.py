import time
from collections import deque
from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from . import config, security
from .models import User

LATENCY = deque(maxlen=500)  # (seconds) of recent API requests
SCORING = deque(maxlen=500)
STARTED = time.time()


def p95(values) -> float:
    v = sorted(values)
    return v[int(len(v) * 0.95) - 1] if len(v) >= 2 else (v[0] if v else 0.0)


def ip_country(request: Request) -> str:
    c = request.headers.get("x-client-country", "") if config.TRUST_COUNTRY_HEADER else ""
    return c.upper()[:2] if len(c) == 2 else "SG"


def require_mfa(db: Session, user: User, code: str | None):
    """Sensitive actions ask for a fresh authenticator code."""
    if not code or not security.check_mfa(db, user, code):
        raise HTTPException(403, "Enter a valid code from your authenticator app to confirm this action.")
    db.flush()
