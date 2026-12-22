"""Encrypted vault: scrypt -> AES-256-GCM. Holds hosts, secrets, memory, pending actions."""
import base64, hashlib, json, os, secrets, tempfile, threading, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

N, R, P = 2**15, 8, 1


class VaultError(Exception):
    pass


def _key(pw: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=N, r=R, p=P).derive(pw.encode())


class Vault:
    def __init__(self, path):
        self.path, self.data, self._pw = path, None, None
        self.lock = threading.RLock()

    @staticmethod
    def empty():
        return {"hosts": {}, "memory": [], "pending": {}, "audit": [], "agents": {}, "alerts": []}

    def create(self, pw: str):
        if os.path.exists(self.path):
            raise VaultError("vault already exists")
        if len(pw) < 12:
            raise VaultError("master passphrase must be at least 12 characters")
        self._pw, self.data = pw, self.empty()
        self.save()

    def unlock(self, pw: str):
        try:
            blob = json.load(open(self.path))
            salt = base64.b64decode(blob["salt"])
            plain = AESGCM(_key(pw, salt)).decrypt(
                base64.b64decode(blob["nonce"]), base64.b64decode(blob["ct"]), b"patchpilot-v1")
        except Exception:
            raise VaultError("wrong passphrase or corrupt vault") from None
        self._pw, self.data = pw, json.loads(plain)
        self.data.setdefault("agents", {}); self.data.setdefault("alerts", [])

    def save(self):
        with self.lock:
            self._save()

    def _save(self):
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        ct = AESGCM(_key(self._pw, salt)).encrypt(nonce, json.dumps(self.data).encode(), b"patchpilot-v1")
        blob = {"v": 1, "salt": base64.b64encode(salt).decode(),
                "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode()}
        d = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(dir=d)
        with os.fdopen(fd, "w") as f:
            json.dump(blob, f)
        os.replace(tmp, self.path)  # atomic
        try: os.chmod(self.path, 0o600)
        except OSError: pass

    # hosts: meta (safe to show AI) + secret (never leaves vault)
    def add_host(self, name, address, kind, user, port=22, password=None, key_pem=None, notes="", extra=None):
        if kind not in ("debian", "proxmox", "openwrt", "docker", "portainer"):
            raise VaultError("kind must be debian|proxmox|openwrt|docker|portainer")
        with self.lock:
          self.data["hosts"][name] = {"address": address, "kind": kind, "user": user, "port": port,
                                    "notes": notes, "password": password, "key_pem": key_pem,
                                    "fingerprint": None, "last_scan": None, "extra": extra or {}}
        self.save()

    def host(self, name):
        try: return self.data["hosts"][name]
        except KeyError: raise VaultError(f"unknown host {name}") from None

    def public_host(self, name):
        h = self.host(name)
        return {k: v for k, v in h.items() if k not in ("password", "key_pem")} | {"name": name}

    def log(self, event):
        with self.lock:
            self.data["audit"].append({"t": int(time.time()), "e": event})
            self.data["audit"] = self.data["audit"][-1000:]
            self.save()

    def alert(self, host, level, msg):
        with self.lock:
            self.data["alerts"].append({"t": int(time.time()), "host": host, "level": level, "msg": msg, "ack": False})
            self.data["alerts"] = self.data["alerts"][-500:]

    # ---- per-agent API tokens (only a hash is stored; shown once at creation)
    def create_agent(self, name, hosts="*", days=30):
        tok = "pp_" + secrets.token_urlsafe(32)
        with self.lock:
            self.data["agents"][hashlib.sha256(tok.encode()).hexdigest()] = {
                "name": name, "hosts": hosts, "expires": int(time.time() + days * 86400)}
        self.log(f"agent token created: {name}")
        return tok

    def agent_for(self, tok):
        a = self.data["agents"].get(hashlib.sha256(tok.encode()).hexdigest())
        return a if a and a["expires"] > time.time() else None

    def revoke_agent(self, name):
        with self.lock:
            for h in [h for h, a in self.data["agents"].items() if a["name"] == name]:
                del self.data["agents"][h]
        self.log(f"agent revoked: {name}")
