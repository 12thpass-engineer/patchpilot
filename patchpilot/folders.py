"""Where PatchPilot keeps its files.
Settings, the certificate and the address for AI apps always stay in PatchPilot's own folder, because other programs look for them there.
The vault, the backups and the log file may live in folders the owner chooses. In those folders PatchPilot leaves all access rights alone:
they can hold other files, be a network share, or be a drive that is also used on another PC."""
import ctypes, json, logging, logging.handlers, os, re, secrets, shutil
from .vault import VaultError

VAULT, LOG = "vault.pp", "patchpilot.log"
COPIES = (".bak", ".before-import.bak", ".v1.bak")           # older copies PatchPilot keeps beside the vault
LONGEST = 180                                                # Windows stops at 260 characters, and the file names come on top
CLOUD = ("onedrive", "dropbox", "google drive", "googledrive", "my drive", "iclouddrive", "icloud drive", "nextcloud", "owncloud", "pcloud drive")


def clean(text):
    """The folder somebody typed, pasted or picked, as a full path. VaultError says what is wrong with it."""
    p = os.path.expandvars(str(text or "").strip().strip('"').strip())
    if os.name != "nt": p = os.path.expanduser(p)
    if not p: raise VaultError("Enter a folder")
    if os.name == "nt":
        p = p.replace("/", "\\")
        drive, rest = os.path.splitdrive(p)
        share = drive.startswith("\\\\")
        if p.startswith(("\\\\?\\", "\\\\.\\")) or not drive or not (rest.startswith("\\") or share and not rest):
            raise VaultError(r"Write the whole path, for example D:\PatchPilot")
        if re.search(r'[<>"|?*:\x00-\x1f]', rest): raise VaultError('A folder name cannot contain < > " | ? * or :')
    elif not os.path.isabs(p): raise VaultError("Write the whole path. It starts with /")
    p = os.path.abspath(p)
    if p.startswith("\\\\.\\"): raise VaultError("Windows does not allow this folder name")
    if len(p) > (LONGEST if os.name == "nt" else 900): raise VaultError("This path is too long for Windows. Choose a shorter one." if os.name == "nt" else "This path is too long. Choose a shorter one.")
    return p


def same(a, b):
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def kind(path):
    """What the owner should know about this place: "cloud", "network", "removable", or "" for a normal folder on this PC."""
    if any(part == c or part.startswith(c + " -") for part in re.split(r"[\\/]", path.lower()) for c in CLOUD): return "cloud"
    if os.name != "nt":
        from . import unix
        return "cloud" if re.search(r"/Library/(CloudStorage|Mobile Documents)(/|$)", path) else unix.kind(path)
    if path.startswith("\\\\"): return "network"
    return {2: "removable", 4: "network"}.get(ctypes.windll.kernel32.GetDriveTypeW(os.path.splitdrive(path)[0] + "\\"), "")


def look(text, what="vault"):
    """Check a folder before it is used. Nothing is created yet."""
    p = clean(text); place = kind(p)
    if what == "log" and place == "network": raise VaultError("Keep the log on this PC, so it also works without the network")
    top = p
    while not os.path.isdir(top):
        if os.path.exists(top): raise VaultError(f"{top} is a file. Choose a folder.")
        up = os.path.dirname(top)
        if up == top: raise VaultError(f"{top} is not there. Is the drive connected?")
        top = up
    return {"path": p, "new": top != p, "kind": place, "taken": what == "vault" and os.path.isfile(os.path.join(p, VAULT))}


def prepare(p):
    """Create the folder if needed, and make sure PatchPilot can write there."""
    probe = os.path.join(p, f"patchpilot-{secrets.token_hex(6)}.tmp")
    try:
        os.makedirs(p, exist_ok=True)
        with open(probe, "xb") as f: f.write(b"test")
        os.remove(probe)
    except OSError as e:
        raise VaultError(f"PatchPilot cannot write in {p} ({e.strerror or e}). Choose another folder.") from None
    return p


def find_vault(p):
    """The folder with the vault: this one, or the PatchPilot folder in it. "" if there is none. VaultError if the file is something else."""
    for d in (p, os.path.join(p, "PatchPilot")):
        file = os.path.join(d, VAULT)
        if not os.path.isfile(file): continue
        try:
            with open(file, encoding="utf-8") as f: blob = json.load(f)
            good = isinstance(blob, dict) and "ct" in blob and "nonce" in blob
        except ValueError: good = False
        except OSError as e: raise VaultError(f"{file} cannot be read ({e.strerror or e})") from None
        if not good: raise VaultError(f"{file} is not a PatchPilot vault, or it is damaged")
        return d
    return ""


def follow(old, new):
    """After the vault was moved and checked: take its older copies along and remove the old files. Returns what could not be removed."""
    left = []
    for end in (*COPIES, ""):
        if not os.path.exists(old + end): continue
        try:
            if end and not os.path.exists(new + end): shutil.copy2(old + end, new + end)
            os.remove(old + end)
        except OSError: left.append(old + end)
    return left


# ---- the log file
def _handlers():
    return [h for h in logging.getLogger().handlers if isinstance(h, logging.handlers.RotatingFileHandler)]


def log_file():
    """The log file in use, "" if there is none."""
    return next((h.baseFilename for h in _handlers()), "")


def log_to(folder, fallback):
    """Write the log in this folder from now on. If that is impossible, for example because the drive is not connected, use the fallback."""
    for d in dict.fromkeys((folder, fallback)):
        file = os.path.join(d, LOG)
        if _handlers() and same(log_file(), file): return file
        try: new = logging.handlers.RotatingFileHandler(file, maxBytes=500_000, backupCount=2, encoding="utf-8")
        except OSError: continue
        new.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root = logging.getLogger()
        for h in _handlers(): root.removeHandler(h); h.close()
        root.addHandler(new)
        return file
    return ""
