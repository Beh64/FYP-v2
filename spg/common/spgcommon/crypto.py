"""Shared crypto helpers: HMAC request signing, sealing (AES-GCM) and ECDSA reply signatures."""
import base64, hashlib, hmac, json, os, secrets, threading, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

WINDOW = 300  # seconds a signed request stays valid


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


def hmac_hex(key: bytes, msg: bytes) -> str:
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def sha256_hex(data: bytes | str) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def sign_body(key: bytes, ts: int, body: bytes) -> str:
    return hmac_hex(key, str(ts).encode() + b"." + body)


def check_signature(key: bytes, ts: str, body: bytes, sig: str, window: int = WINDOW) -> bool:
    try:
        t = int(ts)
    except (TypeError, ValueError):
        return False
    if abs(time.time() - t) > window:
        return False
    return hmac.compare_digest(sign_body(key, t, body), sig or "")


# ---------------------------------------------------------------- sealing (stands in for a cloud KMS or HSM)
def _seal_key(sealing_secret: str) -> bytes:
    return hashlib.sha256(b"spg-seal:" + sealing_secret.encode()).digest()


def seal(sealing_secret: str, plaintext: bytes) -> str:
    nonce = os.urandom(12)
    return b64(nonce + AESGCM(_seal_key(sealing_secret)).encrypt(nonce, plaintext, b"spg"))


def unseal(sealing_secret: str, sealed: str) -> bytes:
    raw = unb64(sealed)
    return AESGCM(_seal_key(sealing_secret)).decrypt(raw[:12], raw[12:], b"spg")


# ---------------------------------------------------------------- service key (signs calls from spg-api to spg-vault)
SERVICE_KID = "svc"


def service_key(secret: str) -> bytes:
    """The one internal signing key, derived from SERVICE_KEY. It is a deployment secret: spg-api, spg-worker and spg-vault get
    the same value, and it is changed by setting a new value on both machines and restarting them."""
    return hashlib.sha256(b"spg-service:" + secret.encode()).digest()


def request_message(nonce: str, method: str, path: str, body: bytes) -> bytes:
    """What a signed call covers, besides the timestamp: a random nonce (so two identical calls in the same second still
    differ), the method and path (so a signature for one endpoint cannot be used on another) and the exact body."""
    return f"{nonce}.{method.upper()}.{path}.".encode() + body


def signed_headers(kid: str, key: bytes, method: str, path: str, body: bytes) -> dict:
    ts, nonce = int(time.time()), secrets.token_hex(12)
    return {"SPG-Key-Id": kid, "SPG-Timestamp": str(ts), "SPG-Nonce": nonce,
            "SPG-Signature": sign_body(key, ts, request_message(nonce, method, path, body)), "Content-Type": "application/json"}


_seen: dict[str, float] = {}
_seen_lock = threading.Lock()
# The list of seen signatures is kept in memory and is empty after a restart. So a process also refuses every request
# signed before it started: a request captured before a restart cannot be replayed after it. The sender simply signs again.
PROCESS_START = int(time.time())


def signed_after_start(ts) -> bool:
    try:
        return int(ts) >= PROCESS_START
    except (TypeError, ValueError):
        return False


def first_use(signature: str, window: int = WINDOW) -> bool:
    """True the first time a signature is seen. A copied request is refused for as long as its timestamp is valid.
    Kept in memory, so it protects one process: spg-vault and the acquirer each run as one process."""
    now = time.time()
    with _seen_lock:
        for s in [s for s, exp in _seen.items() if exp < now]:
            del _seen[s]
        if signature in _seen:
            return False
        _seen[signature] = now + 2 * window + 5  # longer than any timestamp the window still accepts
        return True


def verify_signed(get_key, headers, method: str, path: str, body: bytes) -> bool:
    """Checks key id, timestamp window, signature over nonce + method + path + body, and that this exact request is new."""
    key = get_key(headers.get("spg-key-id", ""))
    sig, nonce = headers.get("spg-signature", ""), headers.get("spg-nonce", "")
    return bool(key and len(nonce) >= 16) and check_signature(key, headers.get("spg-timestamp", ""), request_message(nonce, method, path, body), sig) \
        and signed_after_start(headers.get("spg-timestamp")) and first_use(sig)



# ---------------------------------------------------------------- ECDSA P-256 reply signatures (acquirer and bank)
def new_ec_key():
    return ec.generate_private_key(ec.SECP256R1())


def ec_private_to_pem(k) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def ec_public_pem(k) -> str:
    return k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def ec_sign(k, payload: dict) -> str:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return b64(k.sign(data, ec.ECDSA(hashes.SHA256())))


def ec_verify(public_pem: str, payload: dict, signature: str) -> bool:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    try:
        serialization.load_pem_public_key(public_pem.encode()).verify(unb64(signature), data, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def load_or_create_ec(path: str):
    if os.path.exists(path):
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), None)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    k = new_ec_key()
    with open(path, "wb") as f:
        f.write(ec_private_to_pem(k))
    return k


class PinnedKey:
    """A public key read from a file that was put in place when the system was set up (never fetched over the network,
    so nobody in the middle can swap it). Read lazily, so the service that publishes it may start a moment later."""

    def __init__(self, path: str):
        self.path, self._pem = path, None

    def pem(self) -> str:
        if self._pem is None:
            if not os.path.exists(self.path):
                raise RuntimeError(f"pinned public key file {self.path} is missing")
            with open(self.path) as f:
                self._pem = f.read()
        return self._pem


def json_object(raw: bytes) -> dict | None:
    """The request body as a JSON object, or None if it is not valid JSON or not an object (the caller answers 400)."""
    try:
        body = json.loads(raw or b"{}")
    except ValueError:
        return None
    return body if isinstance(body, dict) else None
