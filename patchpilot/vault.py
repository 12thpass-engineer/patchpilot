"""Encrypted vault: scrypt (128 MiB) -> AES-256-GCM. Holds hosts, secrets, memory, pending actions.
File format v2: {"v":2,"kdf":{...,"salt"},"nonce","ct"}; the kdf block is authenticated (AAD) so it cannot be downgraded.
v1 files (lighter scrypt) are still readable and are upgraded on first unlock."""
import base64, hashlib, hmac, json, os, secrets, shutil, subprocess, threading, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from .jobs import Jobs
from .pairing import Pairing
from .scan import KINDS

KDF_N, KDF_R, KDF_P = 2**17, 8, 1          # ~128 MiB, a few tenths of a second
LEGACY_N = 2**15


class VaultError(Exception):
    pass


def _derive(pw: str, salt: bytes, n=KDF_N, r=KDF_R, p=KDF_P) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(pw.encode())


def _aad(kdf: dict) -> bytes:
    return b"patchpilot-v2|" + json.dumps({k: kdf[k] for k in ("name", "n", "r", "p", "salt")}, sort_keys=True).encode()


def put(tmp, path):
    """Let a finished file take the place of the old one, in one step. A virus scanner or a cloud program may be reading the old one for a moment."""
    for wait in (0.05, 0.1, 0.2, 0.4, 0.8, 0):
        try: return os.replace(tmp, path)
        except PermissionError:
            if not wait: raise
            time.sleep(wait)


def _icacls(path, grant):
    me = os.environ.get("USERNAME")
    if me:
        subprocess.run(["icacls", path, "/inheritance:r", "/grant:r", f"{me}:{grant}"], capture_output=True, timeout=15,
                       creationflags=0x08000000)


def harden_file(path):
    """Owner-only access: chmod 600 on POSIX; on Windows drop inherited ACEs and grant only the current user."""
    try:
        _icacls(path, "F") if os.name == "nt" else os.chmod(path, 0o600)
    except Exception:
        pass


def harden_dir(path):
    """Same for the vault folder, with the grant inherited by files created later (so each save needs no extra work)."""
    try:
        _icacls(path, "(OI)(CI)F") if os.name == "nt" else os.chmod(path, 0o700)
    except Exception:
        pass


class Vault:
    def __init__(self, path):
        self.path, self.data, self._key, self._kdf = os.fspath(path), None, None, None
        self.private = False                         # True in PatchPilot's own folder: only there may it change access rights (folders.py)
        self.lock = threading.RLock()
        self.jobs = Jobs()                           # running and recent work, for the activity window
        self.pairing = Pairing()                     # AI apps that are being connected
        self.apps_closed = False                     # True: the vault is only open for planned updates, AI apps are locked out
        self._at = {}                                # machine -> lock, see at()
        self.listeners = []                          # callables(host, level, text): live log feed for the UI (never persisted)

    def emit(self, host, text, level="info"):
        for cb in list(self.listeners):
            try: cb(host, level, text)
            except Exception: pass

    def at(self, name):
        """`with v.at(name):` one scan or update at a time on the same machine; package managers do not share."""
        with self.lock: return self._at.setdefault(name, threading.RLock())

    @property
    def locked(self):
        return self.data is None

    @staticmethod
    def empty():
        return {"hosts": {}, "memory": [], "pending": {}, "audit": [], "agents": {}, "alerts": [], "chat": [], "groups": [],
                "sorted": {}, "schedules": {}, "runs": []}       # what updates are for (sorting.py), planned updates and what they did (schedule.py)

    def _new_kdf(self):
        return {"name": "scrypt", "n": KDF_N, "r": KDF_R, "p": KDF_P, "salt": base64.b64encode(secrets.token_bytes(16)).decode()}

    def create(self, pw: str):
        if os.path.exists(self.path):
            raise VaultError(f"There is already a vault in {os.path.dirname(os.path.abspath(self.path))}")
        if len(pw) < 12:
            raise VaultError("master passphrase must be at least 12 characters")
        d = os.path.dirname(os.path.abspath(self.path))
        try: os.makedirs(d, exist_ok=True)
        except OSError as e: raise VaultError(f"The folder {d} cannot be used: {e.strerror or e}") from None
        self._kdf = self._new_kdf()
        self._key = _derive(pw, base64.b64decode(self._kdf["salt"]))
        self.data = self.empty()
        try: self.save()
        except VaultError: self.data, self._key = None, None; raise
        self._protect()

    def _protect(self):
        """Owner-only access to the vault and its folder, if that folder is PatchPilot's own."""
        if self.private: harden_dir(os.path.dirname(os.path.abspath(self.path))); harden_file(self.path)

    def unlock(self, pw: str):
        if not os.path.exists(self.path): raise VaultError(f"The vault file is not there: {self.path}")
        try:
            with open(self.path) as f: blob = json.load(f)
            nonce, ct = base64.b64decode(blob["nonce"]), base64.b64decode(blob["ct"])
            if blob.get("v") == 2:
                kdf = blob["kdf"]; salt = base64.b64decode(kdf["salt"])
                key = _derive(pw, salt, kdf["n"], kdf["r"], kdf["p"])
                plain = AESGCM(key).decrypt(nonce, ct, _aad(kdf)); legacy = False
            else:                                    # v1
                salt = base64.b64decode(blob["salt"])
                key = _derive(pw, salt, LEGACY_N, 8, 1)
                plain = AESGCM(key).decrypt(nonce, ct, b"patchpilot-v1"); legacy = True
        except Exception:
            raise VaultError("wrong passphrase or corrupt vault") from None
        self.data = {**self.empty(), **json.loads(plain)}        # vaults from older versions miss the newer parts
        if legacy or (blob["kdf"]["n"], blob["kdf"]["r"], blob["kdf"]["p"]) != (KDF_N, KDF_R, KDF_P):
            self._kdf = self._new_kdf(); self._key = _derive(pw, base64.b64decode(self._kdf["salt"]))
            shutil.copy2(self.path, self.path + ".v1.bak") if legacy else None
            self.save()                              # upgrade to the stronger KDF
        else:
            self._kdf, self._key = blob["kdf"], key
        self._protect()

    def check(self, pw: str):
        """Is this the passphrase of the open vault?"""
        with self.lock: kdf, key = self._kdf, self._key
        return key is not None and hmac.compare_digest(key, _derive(pw, base64.b64decode(kdf["salt"]), kdf["n"], kdf["r"], kdf["p"]))

    def lock_now(self):
        """Forget the key and the decrypted data (auto-lock). Python cannot wipe memory, but nothing references it afterwards."""
        with self.lock:
            self.data, self._key = None, None
        self.apps_closed = False
        self.pairing.clear()

    def save(self):
        with self.lock:
            if self.data is None:
                raise VaultError("vault is locked")
            self._save()

    def _save(self):
        nonce = secrets.token_bytes(12)
        ct = AESGCM(self._key).encrypt(nonce, json.dumps(self.data).encode(), _aad(self._kdf))
        blob = {"v": 2, "kdf": self._kdf, "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode()}
        tmp = f"{self.path}.{secrets.token_hex(4)}.tmp"
        try:
            with os.fdopen(os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600), "w") as f:
                json.dump(blob, f)
                if not self.private: f.flush(); os.fsync(f.fileno())    # a USB drive may be pulled out at any time
            if os.path.exists(self.path):
                try: shutil.copy2(self.path, self.path + ".bak")   # one rolling backup of the last good file
                except OSError: pass
            put(tmp, self.path)                                    # the file inherits the rights of its folder
        except OSError as e:
            try: os.remove(tmp)
            except OSError: pass
            d = os.path.dirname(os.path.abspath(self.path))
            raise VaultError(f"The vault could not be saved in {d}: {e.strerror or e}" + ("" if os.path.isdir(d) else ". Is the drive connected?")) from None

    def move(self, path, private):
        """Write the open vault to another place and read it back before anything relies on it. The old file stays; the caller removes it."""
        with self.lock:
            if self.data is None: raise VaultError("vault is locked")
            if os.path.exists(path): raise VaultError(f"There is already a vault in {os.path.dirname(path)}")
            old = self.path, self.private
            self.path, self.private = path, private
            try:
                self._save()
                with open(path) as f: blob = json.load(f)
                AESGCM(self._key).decrypt(base64.b64decode(blob["nonce"]), base64.b64decode(blob["ct"]), _aad(blob["kdf"]))   # also proves that nothing was altered
            except Exception as e:
                self.path, self.private = old
                try: os.remove(path)
                except OSError: pass
                raise e if isinstance(e, VaultError) else VaultError("The vault could not be read back from the new folder, so it stays where it was") from None
            self._protect()

    # hosts: meta (safe to show AI) + secret (never leaves vault)
    _UNSET = object()

    def add_host(self, name, address, kind, user, port=22, password=None, key_pem=None, notes="", extra=None):
        if kind not in KINDS:
            raise VaultError("kind must be " + "|".join(KINDS))
        with self.lock:
          self.data["hosts"][name] = {"address": address, "kind": kind, "user": user, "port": port,
                                    "notes": notes, "password": password, "key_pem": key_pem,
                                    "fingerprint": None, "last_scan": None, "extra": extra or {}}
        self.save()

    def update_host(self, name, address=None, user=None, port=None, password=_UNSET, key_pem=_UNSET, notes=None, extra=None):
        with self.lock:
            h = self.host(name)
            endpoint_changed = False
            if address is not None and address != h["address"]:
                h["address"] = address
                endpoint_changed = True
            if port is not None and int(port) != h["port"]:
                h["port"] = int(port)
                endpoint_changed = True
            if endpoint_changed:
                h["fingerprint"] = None
            if user is not None:
                h["user"] = user
            if notes is not None:
                h["notes"] = notes
            if password is not self._UNSET:
                h["password"] = password
            if key_pem is not self._UNSET:
                h["key_pem"] = key_pem
            if extra:
                h.setdefault("extra", {}).update(extra)
        self.log(f"host updated: {name}")

    # folders: an ordered list of names; a machine remembers the name of its folder in extra["group"]
    def _group_name(self, name):
        name = " ".join(str(name or "").split())
        if not name or len(name) > 40: raise VaultError("Give the folder a name of up to 40 characters")
        return name

    def add_group(self, name):
        name = self._group_name(name)
        with self.lock:
            if name.lower() in (g.lower() for g in self.data["groups"]): raise VaultError(f"There is already a folder named '{name}'")
            self.data["groups"].append(name)
        self.log(f"folder added: {name}"); return name

    def rename_group(self, old, new):
        new = self._group_name(new)
        with self.lock:
            if old not in self.data["groups"]: raise VaultError("Unknown folder")
            if new.lower() in (g.lower() for g in self.data["groups"] if g != old): raise VaultError(f"There is already a folder named '{new}'")
            self.data["groups"][self.data["groups"].index(old)] = new
            for h in self.data["hosts"].values():
                if h.get("extra", {}).get("group") == old: h["extra"]["group"] = new
            for s in self.data["schedules"].values(): s["groups"] = [new if g == old else g for g in s["groups"]]
        self.log(f"folder renamed: {old} -> {new}")

    def delete_group(self, name):
        """The folder goes, its machines stay."""
        with self.lock:
            if name not in self.data["groups"]: raise VaultError("Unknown folder")
            self.data["groups"].remove(name)
            for h in self.data["hosts"].values():
                if h.get("extra", {}).get("group") == name: h["extra"].pop("group")
            for s in self.data["schedules"].values(): s["groups"] = [g for g in s["groups"] if g != name]
        self.log(f"folder removed: {name}")

    def move_group(self, name, step):
        with self.lock:
            g = self.data["groups"]
            if name not in g: raise VaultError("Unknown folder")
            i = g.index(name); g.insert(max(0, min(len(g) - 1, i + (1 if step > 0 else -1))), g.pop(i))
            self.save()

    def move_hosts(self, names, group):
        with self.lock:
            if group and group not in self.data["groups"]: raise VaultError("Unknown folder")
            for n in names:
                ex = self.host(n).setdefault("extra", {})
                if group: ex["group"] = group
                else: ex.pop("group", None)
        self.log(f"moved to {group or 'no folder'}: {', '.join(names)[:200]}")

    def add_memory(self, note: str):
        text = (note or "").strip()
        if not text:
            raise VaultError("note cannot be empty")
        with self.lock:
            self.data["memory"].append(text)
        self.log("memory note added")

    def delete_memory(self, index: int):
        with self.lock:
            if not (0 <= index < len(self.data["memory"])):
                raise VaultError("invalid memory note index")
            self.data["memory"].pop(index)
        self.log("memory note removed")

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
        self.emit("*", event)

    def alert(self, host, level, msg, about=""):
        """about: for an alert that is not about a machine (host "*"), what it is about: "token", "schedule", or "" for a refused request."""
        with self.lock:
            self.data["alerts"].append({"t": int(time.time()), "host": host, "level": level, "msg": msg, "ack": False, **({"about": about} if about else {})})
            self.data["alerts"] = self.data["alerts"][-500:]
        self.emit(host, f"ALERT [{level}] {msg}", "bad" if level == "high" else "warn")

    # ---- per-agent API tokens (only a hash is stored; shown once at creation)
    # Each action is "off", "ask" (waits for the owner) or "auto" (runs at once). A policy is a named preset of these.
    LEVELS = ("off", "ask", "auto")
    PRESETS = {"readonly": {"patch": "off", "reboot": "off", "command": "off"},
               "approve": {"patch": "ask", "reboot": "ask", "command": "off"},
               "auto": {"patch": "auto", "reboot": "auto", "command": "off"}}
    POLICIES = tuple(PRESETS)
    # admin = commands may use root/sudo; approve = may decide waiting requests; network = works from other devices; sort = may say what updates are for
    FLAGS = ("admin", "approve", "network", "sort")

    @classmethod
    def perms_of(cls, a):
        """Full permission set of an app. Tokens from before v0.9 only have a policy: they never gain the newer powers by themselves."""
        p = dict(cls.PRESETS["readonly"], **{f: False for f in cls.FLAGS})
        p.update(cls.PRESETS.get(a.get("policy", "approve"), {}))
        p.update(a.get("perms") or {})
        return p

    @classmethod
    def clean_perms(cls, given, base=None):
        """Validate a (partial) permission set on top of `base`. Anything unknown is an error, never a guess."""
        p = dict(base or cls.perms_of({"policy": "readonly"}))
        for k, x in (given or {}).items():
            if (k in cls.PRESETS["auto"] and x in cls.LEVELS) or (k in cls.FLAGS and isinstance(x, bool)):
                p[k] = x
            else:
                raise VaultError(f"invalid permission: {k}={x!r}")
        if p["command"] == "off":
            p["admin"] = False
        return p

    @classmethod
    def policy_name(cls, p):
        if not (p["admin"] or p["approve"]):
            for name, preset in cls.PRESETS.items():
                if all(p[k] == x for k, x in preset.items()): return name
        return "custom"

    @staticmethod
    def perms_text(p):
        return ", ".join([f"{k} {p[k]}" for k in ("patch", "reboot", "command")] + [f for f in Vault.FLAGS if p[f]])

    def create_agent(self, name, hosts="*", days=30, policy="approve", perms=None):
        if perms is None and policy not in self.POLICIES:
            raise VaultError("policy must be readonly, approve or auto")
        tok = self.new_token()
        self.add_agent(self.token_key(tok), name, hosts, days, self.perms_of({"policy": policy}) if perms is None else self.clean_perms(perms))
        return tok

    @staticmethod
    def new_token():
        return "pp_" + secrets.token_urlsafe(32)

    def add_agent(self, key, name, hosts, days, perms, lock=None):
        """key: hash of its token. lock: the only app that may use the token (pairing.py); None: whoever has it."""
        with self.lock:
            self.data["agents"][key] = {"name": name, "hosts": hosts, "expires": int(time.time() + days * 86400), "policy": self.policy_name(perms),
                                        "perms": perms, "since": int(time.time()), **({"lock": lock} if lock else {})}
        self.log(f"agent token created: {name} ({self.perms_text(perms)})")

    def set_policy(self, key, policy):
        """key = the stored token hash (as listed in the app)."""
        if policy not in self.POLICIES:
            raise VaultError("policy must be readonly, approve or auto")
        self.set_perms(key, dict(self.PRESETS[policy], admin=False, approve=False))

    def set_perms(self, key, given):
        with self.lock:
            a = self.data["agents"].get(key)
            if a is None: raise VaultError("Unknown AI app token")
            p = self.clean_perms(given, self.perms_of(a))
            a["perms"], a["policy"] = p, self.policy_name(p)
        self.log(f"agent {a['name']} permissions set: {self.perms_text(p)}")
        return p

    @staticmethod
    def token_key(tok):
        return hashlib.sha256(tok.encode()).hexdigest()

    def agent_by_key(self, key):
        """The app as it is now, or None if it was revoked, has expired or the vault is locked."""
        with self.lock:
            a = self.data["agents"].get(key) if self.data and key else None
            if a: a.setdefault("policy", "approve")
            return a if a and a["expires"] > time.time() else None

    def agent_for(self, tok):
        return self.agent_by_key(self.token_key(tok))

    def revoke_agent(self, name):
        with self.lock:
            for h in [h for h, a in self.data["agents"].items() if a["name"] == name]:
                del self.data["agents"][h]
        self.log(f"agent revoked: {name}")
