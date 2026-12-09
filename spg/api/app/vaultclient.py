"""Signed calls from spg-api to spg-vault (HMAC with the active service key)."""
import json
import httpx
from fastapi import HTTPException

from spgcommon.crypto import Keyring, internal_headers
from . import config
import os

keyring = Keyring(os.path.join(config.SECRETS_DIR, "service_hmac.json"), config.SEALING_SECRET)


def call(path: str, payload: dict | None = None, timeout: float = 20):
    body = json.dumps(payload or {}).encode()
    try:
        r = httpx.post(config.VAULT_URL + path, content=body, headers=internal_headers(keyring, body), timeout=timeout)
    except httpx.HTTPError:
        raise HTTPException(503, "The card vault is not reachable.")
    if r.status_code >= 400:
        raise HTTPException(r.status_code if r.status_code < 500 else 502, r.json().get("detail", "vault error") if r.headers.get("content-type", "").startswith("application/json") else "vault error")
    return r.json()


def get(path: str):
    body = b""
    try:
        r = httpx.get(config.VAULT_URL + path, headers=internal_headers(keyring, body), timeout=10)
    except httpx.HTTPError:
        raise HTTPException(503, "The card vault is not reachable.")
    r.raise_for_status()
    return r.json()
