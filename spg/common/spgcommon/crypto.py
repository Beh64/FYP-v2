"""Shared crypto helpers: HMAC signing, sealing (AES-GCM), keyring file and ECDSA reply signatures."""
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


# ---------------------------------------------------------------- service HMAC keyring (shared secrets volume)
class Keyring:
    """Versioned service HMAC keys kept in a sealed JSON file that every service can read."""

    def __init__(self, path: str, sealing_secret: str):
        self.path, self.secret, self._lock = path, sealing_secret, threading.Lock()
        self._cache, self._mtime = [], 0.0
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if not os.path.exists(path):
            self._create_first()

    def _load(self):
        m = os.path.getmtime(self.path)
        if m != self._mtime:
            with open(self.path) as f:
                self._cache = json.load(f)["versions"]
            self._mtime = m
        return self._cache

    def versions(self):
        return [{k: v for k, v in x.items() if k != "sealed"} for x in self._load()]

    def active(self):
        for v in reversed(self._load()):
            if v["status"] == "ACTIVE":
                return v["id"], unseal(self.secret, v["sealed"])
        raise RuntimeError("no active service key")

    def get(self, kid: str):
        for v in self._load():
            if v["id"] == kid and v["status"] != "REVOKED":
                return unseal(self.secret, v["sealed"])
        return None

    def rotate(self):
        with self._lock:
            versions = []
            if os.path.exists(self.path):
                with open(self.path) as f:
                    versions = json.load(f)["versions"]
            for v in versions:
                if v["status"] == "ACTIVE":
                    v["status"] = "RETIRED"
            kid = f"hmac-v{len(versions) + 1}"
            versions.append({"id": kid, "status": "ACTIVE", "created_at": int(time.time()),
                             "sealed": seal(self.secret, secrets.token_bytes(32))})
            self._write(versions)
            return kid

    def revoke(self, kid: str):
        with self._lock:
            with open(self.path) as f:
                versions = json.load(f)["versions"]
            for v in versions:
                if v["id"] == kid:
                    v["status"] = "REVOKED"
            if not any(v["status"] == "ACTIVE" for v in versions):
                versions.append({"id": f"hmac-v{len(versions) + 1}", "status": "ACTIVE", "created_at": int(time.time()),
                                 "sealed": seal(self.secret, secrets.token_bytes(32))})
            self._write(versions)

    def _create_first(self):
        """Several services start at the same moment and all want the first key file. Exactly one of them wins:
        each writes its own temporary file, then hard-links it into place, which fails if the file already exists."""
        tmp = f"{self.path}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        first = [{"id": "hmac-v1", "status": "ACTIVE", "created_at": int(time.time()), "sealed": seal(self.secret, secrets.token_bytes(32))}]
        with open(tmp, "w") as f:
            json.dump({"versions": first}, f)
        try:
            os.link(tmp, self.path)
        except FileExistsError:
            pass  # another service created it first; use theirs
        finally:
            os.remove(tmp)

    def _write(self, versions):
        tmp = f"{self.path}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        with open(tmp, "w") as f:
            json.dump({"versions": versions}, f)
        os.replace(tmp, self.path)


def internal_headers(keyring: Keyring, body: bytes) -> dict:
    kid, key = keyring.active()
    ts = int(time.time())
    return {"SPG-Key-Id": kid, "SPG-Timestamp": str(ts), "SPG-Signature": sign_body(key, ts, body),
            "Content-Type": "application/json"}


def verify_internal(keyring: Keyring, headers, body: bytes) -> bool:
    key = keyring.get(headers.get("spg-key-id", ""))
    return bool(key) and check_signature(key, headers.get("spg-timestamp", ""), body, headers.get("spg-signature", ""))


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
