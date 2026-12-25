"""Encrypted backup files (.ppbackup): PatchPilot's own format, for keeping a copy or moving to another PC. There is no unencrypted export.

File: "PPBACKUP" | format (1 byte) | salt (16) | nonce (12) | AES-256-GCM ciphertext of zlib-packed JSON.
The key comes from the backup password through scrypt (128 MiB per guess). The header is authenticated, so any change to the file is noticed.
The strength is in the password, not in a secret inside the program: such a secret could be read out of the .exe by anybody."""
import json, os, secrets, shutil, time, zlib
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .scan import KINDS
from .vault import Vault, VaultError, _derive

MAGIC, FORMAT, HEAD = b"PPBACKUP", 1, 8 + 1 + 16 + 12
PARTS = ("hosts", "groups", "memory", "agents", "alerts", "audit", "tls", "sorted", "schedules")
SETTINGS = ("theme", "group_by", "autolock", "mcp_keep", "sidebar_mini", "split_view", "work_view", "allow")
INTERNAL = ("chat", "selftest", "ci")
MAX_FILE, MAX_DATA = 30_000_000, 300_000_000


def pack(v, settings, pw, pc="", version=""):
    if len(pw) < 12: raise VaultError("The backup password must be at least 12 characters")
    with v.lock:
        if v.locked: raise VaultError("Vault is locked")
        data = {k: v.data[k] for k in PARTS if k in v.data}
        data["agents"] = {k: a for k, a in data["agents"].items() if a["name"] not in INTERNAL}
        plain = json.dumps({"made": int(time.time()), "pc": pc, "version": version, "data": data,
                            "settings": {k: settings[k] for k in SETTINGS if k in settings}}).encode()
    head = MAGIC + bytes([FORMAT]) + secrets.token_bytes(16) + secrets.token_bytes(12)
    return head + AESGCM(_derive(pw, head[9:25])).encrypt(head[25:], zlib.compress(plain, 6), head)


def unpack(blob, pw):
    if len(blob) <= HEAD or blob[:8] != MAGIC: raise VaultError("This is not a PatchPilot backup file")
    if blob[8] != FORMAT: raise VaultError("This backup was made by a newer PatchPilot. Update PatchPilot first.")
    head = blob[:HEAD]
    try: packed = AESGCM(_derive(pw, head[9:25])).decrypt(head[25:], blob[HEAD:], head)
    except InvalidTag: raise VaultError("Wrong backup password, or the file is damaged") from None
    z = zlib.decompressobj(); plain = z.decompress(packed, MAX_DATA)
    if z.unconsumed_tail: raise VaultError("This backup is too large")
    b = json.loads(plain)
    for n, h in b["data"]["hosts"].items():
        if h.get("kind") not in KINDS or not all(k in h for k in ("address", "user", "port")):
            raise VaultError(f"The backup holds a machine this version does not know: {n}")
    return b


def summary(b):
    """What the owner sees before importing. No secrets."""
    d = b["data"]
    return {"made": b["made"], "pc": b.get("pc", ""), "version": b.get("version", ""), "hosts": sorted(d["hosts"]), "folders": len(d.get("groups", [])),
            "notes": len(d.get("memory", [])), "apps": [a["name"] for a in d.get("agents", {}).values() if a["expires"] > time.time()], "schedules": len(d.get("schedules", {}))}


def replace(v, b):
    """The backup takes the place of everything in the vault. The passphrase stays, and the vault file before the import is kept beside it."""
    with v.lock:
        if os.path.exists(v.path): shutil.copy2(v.path, v.path + ".before-import.bak")
        new = Vault.empty(); new.update({k: x for k, x in b["data"].items() if k in PARTS})
        for s in new["schedules"].values(): s.update(on=False, next=None)         # two PCs must never patch the same machines without anybody knowing
        v.data = new
    v.log(f"backup imported (replaced everything): {len(new['hosts'])} machines")
    return {"added": len(new["hosts"]), "skipped": []}


def merge(v, b):
    """Only add what is missing: machines, folders and notes. Whatever has the same name here stays as it is; app tokens are not taken over."""
    d = b["data"]
    with v.lock:
        have = v.data["hosts"]
        skipped = [n for n in d["hosts"] if n in have]
        new = {n: h for n, h in d["hosts"].items() if n not in have}
        for h in new.values():                   # a container needs its Proxmox host
            if (parent := h.get("extra", {}).get("parent")) and parent not in have and parent not in new:
                raise VaultError(f"The backup misses the Proxmox host {parent}")
        folders = {g.lower(): g for g in v.data["groups"]}
        for g in d.get("groups", []):
            if g.lower() not in folders: folders[g.lower()] = g; v.data["groups"].append(g)
        for h in new.values():
            if g := h.get("extra", {}).get("group"): h["extra"]["group"] = folders.get(g.lower(), g)
        have.update(new)
        v.data["memory"] += [m for m in d.get("memory", []) if m not in v.data["memory"]]
    v.log(f"backup imported (added what was missing): {len(new)} machines")
    return {"added": len(new), "skipped": sorted(skipped)}
