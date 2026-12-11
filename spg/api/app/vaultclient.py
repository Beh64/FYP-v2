"""Signed calls from spg-api to spg-vault: HMAC-SHA256 with the service key over timestamp, nonce, method, path and body.
spg-vault refuses an old timestamp, a signature made for another path, and an exact copy of a request it has already seen."""
import json
import httpx
from fastapi import HTTPException

from spgcommon.crypto import SERVICE_KID, service_key, signed_headers
from . import config

KEY = service_key(config.SERVICE_KEY)


def call(path: str, payload: dict | None = None, timeout: float = 20):
    body = json.dumps(payload or {}).encode()
    try:
        r = httpx.post(config.VAULT_URL + path, content=body, headers=signed_headers(SERVICE_KID, KEY, "POST", path, body), timeout=timeout)
    except httpx.HTTPError:
        raise HTTPException(503, "The card vault is not reachable.")
    if r.status_code >= 400:
        raise HTTPException(r.status_code if r.status_code < 500 else 502, r.json().get("detail", "vault error") if r.headers.get("content-type", "").startswith("application/json") else "vault error")
    return r.json()


def get(path: str):
    try:
        r = httpx.get(config.VAULT_URL + path, headers=signed_headers(SERVICE_KID, KEY, "GET", path, b""), timeout=10)
    except httpx.HTTPError:
        raise HTTPException(503, "The card vault is not reachable.")
    r.raise_for_status()
    return r.json()
