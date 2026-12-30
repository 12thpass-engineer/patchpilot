"""Authenticated local HTTP UI server (pure ASGI + uvicorn) and AppController for the PatchPilot desktop UI.

Security guarantees:
- Binds strictly to 127.0.0.1 on an ephemeral port (separate from the MCP server).
- Per-launch 256-bit cryptographic UI session token required for `/` (?token=...) and every `/api/*` call (X-PP-Token).
- Host and Origin headers are strictly validated against 127.0.0.1:<port> to block DNS rebinding and CSRF.
- Host passwords and SSH private keys are write-only and NEVER serialized in any API response.
"""
import asyncio, base64, concurrent.futures, json, logging, mimetypes, os, re, secrets, socket, subprocess, sys, threading, time
import urllib.parse
from .vault import Vault, VaultError
from . import __version__, backup, certs, engine, firewall, folders, link, mcp_server, pairing, scan, schedule, sorting, ssh, theme, words

log = logging.getLogger("patchpilot.ui")

APPDIR = link.folder()
MCP_KEEP = (0, 30, 60, 240, 480, 1440, 10080, -1)     # minutes the MCP server stays after the app locks; 0 = locks with it, -1 = until closed
APPROVAL_TTL = 900
AUTO_SCAN_HOURS = 6

CATEGORIES = [
    {"id": "linux", "title": "Linux", "desc": "Servers, PCs, virtual machines and single-board computers"},
    {"id": "windows", "title": "Windows", "desc": "Windows PCs and servers"},
    {"id": "network", "title": "Routers", "desc": "Routers, firewalls and access points"},
    {"id": "virtual", "title": "Virtualization and containers", "desc": "Proxmox, Docker and Portainer"},
]
TYPES = [
    {"id": "linux", "kind": "linux", "cat": "linux", "icon": "server", "title": "Detect automatically", "desc": "Not sure which one? PatchPilot finds out on the first scan."},
    {"id": "debian", "kind": "debian", "cat": "linux", "icon": "server", "title": "Debian", "desc": "Also Linux Mint and others based on Debian (apt)"},
    {"id": "ubuntu", "kind": "debian", "cat": "linux", "icon": "server", "title": "Ubuntu", "desc": "Server or desktop (apt)"},
    {"id": "raspbian", "kind": "debian", "cat": "linux", "icon": "board", "title": "Raspberry Pi OS", "desc": "Raspberry Pi and similar boards (apt)"},
    {"id": "fedora", "kind": "fedora", "cat": "linux", "icon": "server", "title": "Fedora", "desc": "Server or workstation (dnf)"},
    {"id": "rhel", "kind": "fedora", "cat": "linux", "icon": "server", "title": "RHEL, Rocky or AlmaLinux", "desc": "Also CentOS Stream and Oracle Linux (dnf)"},
    {"id": "arch", "kind": "arch", "cat": "linux", "icon": "server", "title": "Arch Linux", "desc": "Also Manjaro and EndeavourOS (pacman)"},
    {"id": "opensuse", "kind": "suse", "cat": "linux", "icon": "server", "title": "openSUSE", "desc": "Leap or Tumbleweed (zypper)"},
    {"id": "alpine", "kind": "alpine", "cat": "linux", "icon": "server", "title": "Alpine Linux", "desc": "Small servers and containers (apk)"},
    {"id": "windows-pc", "kind": "windows", "cat": "windows", "icon": "desktop", "title": "Windows 10 or 11", "desc": "Windows Update and winget apps, over SSH or WinRM"},
    {"id": "windows-server", "kind": "windows", "cat": "windows", "icon": "server", "title": "Windows Server", "desc": "2019 or newer, over SSH or WinRM"},
    {"id": "openwrt", "kind": "openwrt", "cat": "network", "icon": "router", "title": "OpenWrt router", "desc": "Packages (apk or opkg) and new OpenWrt releases"},
    {"id": "opnsense", "kind": "opnsense", "cat": "network", "icon": "shield", "title": "OPNsense", "desc": "Firewall. Checks and installs its updates"},
    {"id": "mikrotik", "kind": "mikrotik", "cat": "network", "icon": "router", "title": "MikroTik RouterOS", "desc": "Version 7. Checks and installs RouterOS"},
    {"id": "pfsense", "kind": "pfsense", "cat": "network", "icon": "shield", "title": "pfSense", "desc": "Firewall. Checks for new versions only (new, please report problems)"},
    {"id": "unifi", "kind": "unifi", "cat": "network", "icon": "router", "title": "UniFi gateway", "desc": "Dream Machine, Cloud Gateway. Checks for new firmware only (new, please report problems)"},
    {"id": "openwrt-ap", "kind": "openwrt", "cat": "network", "icon": "wifi", "title": "OpenWrt access point", "desc": "Also GL.iNet devices, which run OpenWrt"},
    {"id": "proxmox", "kind": "proxmox", "cat": "virtual", "icon": "hypervisor", "title": "Proxmox host", "desc": "Finds its containers and patches them through the host"},
    {"id": "docker", "kind": "docker", "cat": "virtual", "icon": "container", "title": "Docker host", "desc": "The system plus newer images for its containers"},
    {"id": "portainer", "kind": "portainer", "cat": "virtual", "icon": "container", "title": "Portainer", "desc": "Shows containers through the Portainer API, read-only"},
]
KIND_ICON = {"proxmox": "hypervisor", "openwrt": "router", "docker": "container", "portainer": "container", "windows": "desktop", "opnsense": "shield", "pfsense": "shield", "mikrotik": "router", "unifi": "router"}
UPDATE_CATS = [{"id": c, "title": x[0], "text": x[1], "one": x[2], "many": x[3], "choice": c in sorting.CHOICES} for c, x in sorting.CATS.items()]

def web_dir():
    """Locate bundled web UI assets in both dev/editable installs and PyInstaller --onefile builds."""
    candidates = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(os.path.join(meipass, "patchpilot", "web"))
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "web"))
    for p in candidates:
        if os.path.isdir(p):
            return p
    return candidates[-1]


def link_command():
    """How an AI app on this PC starts the link (link.py)."""
    if os.name != "nt":
        from . import unix
        unix.program_place()
    return (sys.executable, ["--link"]) if getattr(sys, "frozen", False) else (sys.executable, ["-m", "patchpilot.link"])


def _env(tok):
    return {"PATCHPILOT_TOKEN": tok, **{k: os.environ[k] for k in ("PATCHPILOT_DIR",) if os.environ.get(k)}}


def _claude_code(tok, name="patchpilot"):
    """The command that adds the link to Claude Code, for all projects."""
    exe, args = link_command()
    env = [f'-e "{k}={x}"' if " " in x else f"-e {k}={x}" for k, x in _env(tok).items()]
    return " ".join(["claude mcp add --scope user", name, *env, "--", f'"{exe}"', *args])


def client_configs(url, tok, name="patchpilot", remote=False, trusted=False):
    """What the owner pastes into an app that cannot set itself up. remote: the app runs on another device."""
    say = words.say
    hdr = f"Bearer {tok}"
    exe, args = link_command()
    link = json.dumps({"mcpServers": {name: {"command": exe, "args": args, "env": _env(tok)}}}, indent=2)
    keep = f" It starts {'PatchPilot.exe' if os.name == 'nt' else 'PatchPilot'} from where it is now, so do not move or rename that file."
    antigravity = "Paste into ~/.gemini/config/mcp_config.json (IDE: agent panel '...' > MCP Servers > Manage MCP Servers > View raw config), then refresh MCP servers."
    cert = f"First copy {certs.CA_FILE} to that device and let it trust the file (AI Access > Certificate > Show file). " if remote else ""
    out = {
        "Claude Code": {
            "hint": cert + "Run this in a terminal, then start a new Claude Code session. If it says that patchpilot already exists, run this first: claude mcp remove --scope user patchpilot",
            "text": f'claude mcp add --scope user --transport http {name} {url} --header "Authorization: {hdr}"' if remote else _claude_code(tok, name),
        },
        "Antigravity": {
            "hint": cert + antigravity if remote else antigravity + keep,
            "text": json.dumps({"mcpServers": {name: {"serverUrl": url, "headers": {"Authorization": hdr}}}}, indent=2) if remote else link,
        },
        "Other / generic": {
            "hint": cert + "Any client that supports Streamable HTTP MCP servers:" if remote else
                    say("Most apps can start a program as their MCP server; use the first part then. An app that only takes an address needs the second part, and this PC must trust ")
                    + ("PatchPilot's certificate (it does)." if trusted else "PatchPilot's certificate (AI Access > Certificate)."),
            "text": ("" if remote else f"{link}\n\n") + f"URL:      {url}\nHeader:   Authorization: {hdr}",
        },
    }
    if not remote:
        out["Claude desktop app"] = {
            "hint": "In the Claude app open Settings > Developer > Edit Config and paste this into claude_desktop_config.json (if there is already an "
                    "\"mcpServers\" part, add only the patchpilot entry to it). Then quit Claude completely and open it again." + keep,
            "text": link,
        }
    return out


def invitation(url, tok, until, remote=False, ca=""):
    """The text the owner gives to an AI app that can set itself up."""
    exe, args = link_command()
    env = "\n".join(f"   environment variable: {k}={x}" for k, x in _env(tok).items())
    last = ("Tell me to confirm you in the PatchPilot window. Then call its tool \"capabilities\" and tell me what you may do.\n\n"
            f"The token is an invitation for one app. It works once and only until {until}; after that it belongs to you alone. Do not save it anywhere else.")
    restart = "If I have to restart you or refresh something for that, tell me exactly what to do."
    if not remote:
        return (words.say("Please connect yourself to PatchPilot. It runs on this PC") + ", looks after the updates of my machines, and is an MCP server.\n\n"
                f"1. Add it to your own MCP servers, for all projects (if there is one named patchpilot already, replace it):\n   name: patchpilot\n   command: {exe}\n   arguments: {' '.join(args)}\n{env}\n"
                f"   In Claude Code that is: {_claude_code(tok)}\n"
                f"2. Start it once, so that it says hello to PatchPilot. In Claude Code: claude mcp list\n   {restart}\n3. {last}")
    return (f"Please connect yourself to PatchPilot. It runs on another PC in my network ({certs.pc_name()}), looks after the updates of my machines, and is an MCP server.\n\n"
            f"1. Make a key of your own: 40 random letters and digits. Use a command for it, for example \"openssl rand -hex 20\", and do not show it in this chat.\n"
            f"2. PatchPilot uses a certificate of its own. Save the one below as a file and let your app trust it (Claude Code: set NODE_EXTRA_CA_CERTS to that file). "
            f"Ask me before you change anything for the whole device.\n"
            f"3. Add PatchPilot to your own MCP servers, for all projects (if there is one named patchpilot already, replace it):\n   name: patchpilot\n   type: Streamable HTTP\n   address: {url}\n"
            f"   header: Authorization: Bearer {tok}.<your own key>\n   Your key follows directly after the token and a dot.\n"
            f"4. Connect once, so that you say hello to PatchPilot. {restart}\n5. {last}\n\n{ca.strip()}")


def downloads_dir():
    """The user's Downloads folder, also when it was moved to another drive."""
    if os.name == "nt":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
                return os.path.expandvars(winreg.QueryValueEx(k, "{374DE290-123F-4565-9164-39C4925E467B}")[0])
        except OSError: pass
    if os.name != "nt":
        from . import unix
        return unix.downloads()
    return os.path.join(os.path.expanduser("~"), "Downloads")


def _free_local_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class AppController:
    """Owns vault lifecycle, MCP server handle, background jobs, live logs, and UI state."""

    def __init__(self, vault_path=None, appdir=None, smoke=False, enable_timers=True):
        self.smoke = smoke
        self.appdir = appdir or APPDIR
        self.settings = {"theme": "dark", "onboarded": True} if smoke else theme.load_settings(self.appdir)
        self.vault_path = vault_path or os.path.join(self.settings.get("vault_dir") or self.appdir, folders.VAULT)
        self.v = Vault(self.vault_path)
        self.v.private = folders.same(os.path.dirname(self.vault_path), self.appdir)
        self._seen = [0, False]                  # (when looked up, whether the vault file is there), for a vault in a chosen folder
        self.pick_folder = None                  # set by the desktop window: Windows' own folder dialog
        self.srv = None                          # the MCP server (HTTPS)
        self.http = None                         # the same over plain HTTP, this PC only, for apps connected before v0.13
        self._fw = (0, "")                       # (when looked up, state of the Windows Firewall rules)
        self.app_locked = False                  # the window asks for the passphrase while the MCP server goes on (vault still open)
        self.app_locked_at = 0
        self.last_backup = ""
        self._trust = (0, False)                 # (when looked up, whether Windows trusts our certificate)
        self._lock = threading.RLock()
        self._lh = False
        self._log_seq = 0
        self.logbuf = []
        self.snaprows = []
        self.snap_status = ""
        self.scanning = set()                    # machine names being scanned right now
        self.scan_errors = {}                    # machine name -> {"t", "msg"} of a failed scan, until the next good one
        self.rescanning = set()                  # machines being rescanned because their patch just finished
        self.plans = schedule.Planner(self.v)    # planned updates and restarts
        self._work_seen = 0                      # last time the auto-lock check saw a patch running
        self._lock_waiting = False
        self.on_quit = None                      # set by the desktop window: closes it without asking again
        self._net_lock = threading.Lock()        # one network on/off switch at a time
        self._addresses = (0, [])                # (when looked up, this PC's local network addresses)
        self.last_active = time.time()
        self._stop = threading.Event()
        self._auto_started = False
        self._attach_log_listener()

        if enable_timers and not smoke:
            threading.Thread(target=self._watchdog_loop, daemon=True).start()
            threading.Thread(target=self._plan_loop, daemon=True).start()

    def _attach_log_listener(self):
        if not self._lh:
            self.v.listeners.append(self.add_log)
            self._lh = True

    # ---------- Folders (see folders.py)
    @property
    def log_path(self):
        return folders.log_file() or os.path.join(self.settings.get("log_dir") or self.appdir, folders.LOG)

    def backup_dir(self):
        return self.settings.get("backup_dir") or downloads_dir()

    def standard_folders(self):
        return {"vault": self.appdir, "backups": downloads_dir(), "log": self.appdir}

    def vault_there(self):
        """Is the vault file where it should be? A network folder that is gone can take half a minute to say so, therefore a chosen folder is
        looked at in a thread and the last answer is used meanwhile. Only the very first look is waited for, and not for long."""
        if not self.v.locked: return True
        if not self.settings.get("vault_dir"): return os.path.exists(self.vault_path)
        when, _ = self._seen
        if time.time() - when > 2:
            self._seen[0] = time.time()

            def find(path=self.vault_path):
                there = os.path.exists(path)
                if path == self.vault_path: self._seen[1] = there
            t = threading.Thread(target=find, daemon=True); t.start()
            if not when: t.join(3)
        return self._seen[1]

    def _vault_at(self, folder):
        """Look for the vault in this folder from now on. "" is PatchPilot's own folder."""
        if folder: self.settings["vault_dir"] = folder
        else: self.settings.pop("vault_dir", None)
        self.vault_path = self.v.path = os.path.join(folder or self.appdir, folders.VAULT)
        self.v.private = not folder
        self._seen = [0, False]

    def _chosen(self, given):
        """Folders the owner entered, checked and created: {"vault", "backups", "log"} -> path, or "" for the standard one."""
        out = {}
        for key, standard in self.standard_folders().items():
            if key not in given: continue
            text = str(given[key] or "").strip()
            p = folders.look(text, key)["path"] if text else standard
            out[key] = "" if folders.same(p, standard) else folders.prepare(p)
        return out

    def _remember(self):
        try: self.save_settings()
        except OSError as e: raise VaultError(f"PatchPilot could not save its settings in {self.appdir} ({e.strerror or e})") from None

    def _use(self, chosen):
        for key, name in (("backups", "backup_dir"), ("log", "log_dir")):
            if key not in chosen: continue
            if chosen[key]: self.settings[name] = chosen[key]
            else: self.settings.pop(name, None)
        if "log" in chosen and not self.smoke: folders.log_to(chosen["log"] or self.appdir, self.appdir)

    def set_folders(self, given):
        """Use other folders from now on. The vault moves along: the old file is removed only when the new one is in use."""
        self.require_unlocked()
        chosen, left = self._chosen(given), []
        with self.v.lock:
            new = chosen.get("vault")
            if new is not None and not folders.same(new or self.appdir, os.path.dirname(self.vault_path)):
                old, was = self.vault_path, self.settings.get("vault_dir", "")
                self.v.move(os.path.join(new or self.appdir, folders.VAULT), private=not new)
                moved = self.v.path
                self._vault_at(new)
                try: self._remember()
                except VaultError as e:
                    self._vault_at(was); self.vault_path = self.v.path = old
                    try: os.remove(moved)
                    except OSError: pass
                    raise VaultError(f"{e}, so the vault stays where it was") from None
                left = folders.follow(old, moved)
                self._seen = [time.time(), True]
        self._use(chosen)
        self._remember()
        self.v.log(f"folders: vault in {os.path.dirname(self.vault_path)}, backups in {self.backup_dir()}, log in {os.path.dirname(self.log_path)}")
        for f in left: self.add_log("*", "warn", f"the old vault file could not be removed, delete it yourself: {f}")
        return left

    def open_vault(self, text):
        """Use a vault that already exists in another folder. Only while there is none here: nobody may swap the vault of a locked app."""
        if self.vault_there(): raise VaultError("This PC already has a vault")
        p = folders.clean(text)
        d = folders.find_vault(p)
        if not d: raise VaultError(f"There is no vault ({folders.VAULT}) in {p}")
        self._vault_at("" if folders.same(d, self.appdir) else d)
        self._seen = [time.time(), True]
        self._remember()

    def may_choose_folders(self):
        """Somebody who has opened the vault may look at folders, and so may somebody who has none yet."""
        if self.v.locked and self.vault_there(): raise VaultError("PatchPilot is locked")

    def look_at_folder(self, text, what):
        self.may_choose_folders()
        if what not in self.standard_folders(): raise VaultError("Unknown kind of folder")
        r = folders.look(text, what)
        if not self.v.locked and folders.same(r["path"], os.path.dirname(self.vault_path)): r["taken"] = False       # its own vault
        return r

    def browse(self, start):
        """Windows' folder dialog. Returns "" when it was cancelled."""
        self.may_choose_folders()
        if self.pick_folder is None: raise VaultError("Type the folder instead")
        start = os.path.expandvars(str(start or "").strip().strip('"'))
        while start and not os.path.isdir(start) and os.path.dirname(start) != start: start = os.path.dirname(start)
        return self.pick_folder(start if os.path.isdir(start) else os.path.expanduser("~")) or ""

    def touch(self):
        self.last_active = time.time()

    def save_settings(self):
        if not self.smoke and "PATCHPILOT_SMOKE_OUT" not in os.environ:
            theme.save_settings(self.appdir, self.settings)

    def add_log(self, host, level, text):
        tag = level if level in ("info", "dim", "warn", "bad") else "info"
        job = self.v.jobs.for_host(host)
        with self._lock:
            self._log_seq += 1
            self.logbuf.append({
                "seq": self._log_seq,
                "ts": time.strftime("%H:%M:%S"),
                "host": "app" if host == "*" else str(host),
                "level": tag,
                "job": job.id if job else 0,
                "text": words.say(str(text)),
            })
            if len(self.logbuf) > 500:
                self.logbuf = self.logbuf[-500:]

    def clear_logs(self):
        with self._lock:
            self.logbuf = []

    def _run_bg(self, label, fn, action="", hosts=(), by="You", detail=""):
        """Run fn(job) in the background, visible in the activity window."""
        started = threading.Event()

        def worker():
            try:
                with self.v.jobs.run(by, action or label, hosts, label, detail) as job:
                    started.set()
                    fn(job)
            except Exception as e:
                log.exception("background task '%s' failed", label)
                self.add_log("*", "bad", f"{label} failed: {e}")

        threading.Thread(target=worker, daemon=True).start()
        started.wait(2)                          # so that the answer to this very click already shows the work

    def start_mcp(self):
        self._attach_log_listener()
        if "http" not in self.settings:          # first start of v0.13 or newer
            self.settings["http"] = bool(self.v.data["agents"])
            if self.settings.get("lan"):         # other devices would now need the certificate, so the owner decides again
                self.settings["lan"] = False
                self.add_log("*", "warn", "use from other devices was turned off: it now needs HTTPS and PatchPilot's certificate on those devices")
            self.save_settings()
        if self.settings.get("lan") and not self.settings.get("allow"):       # switched on before there was a list
            self.settings["lan"] = False
            self.add_log("*", "warn", "use from other devices was turned off: choose which addresses may connect, then turn it on again")
            self.save_settings()
        self._tidy_keys()
        if self.srv is None and self.settings.get("mcp", True):
            self._serve()
            threading.Thread(target=self._wait_servers, daemon=True).start()
        if not self._auto_started and not self.smoke:
            self._auto_started = True
            threading.Thread(target=self._auto_scan_loop, daemon=True).start()

    def _tidy_keys(self):
        """Keys the link made for apps that are not connected any more."""
        folder = os.path.dirname(link.key_file(self.appdir, ""))
        try: files = os.listdir(folder)
        except OSError: return
        for f in set(files) - {os.path.basename(link.key_file(self.appdir, k)) for k in self.v.data["agents"]}:
            path = os.path.join(folder, f)
            try:
                if f.endswith(".key") and time.time() - os.path.getmtime(path) > 86400: os.remove(path)      # younger ones may belong to an open invitation
            except OSError: pass

    def _serve(self, port=mcp_server.TLS_PORT):
        self.srv = mcp_server.serve_in_thread(self.v, port=port, lan=bool(self.settings.get("lan", False)), tls=True, allow=self.settings.get("allow", []))
        if not self.srv.error:
            try: certs.publish(self.appdir, self.srv.url, self.srv.ca)
            except OSError: log.exception("could not write the certificate file")
        if self.http is None and self.settings.get("http"):
            self.http = mcp_server.serve_in_thread(self.v)

    def _wait_servers(self):
        for s in (self.srv, self.http):
            if s is not None: mcp_server.wait_ready(s)

    def set_http(self, on: bool):
        """The plain HTTP address on this PC, for apps that were connected before v0.13. Never open to other devices."""
        with self._net_lock:
            self.settings["http"] = bool(on)
            self.save_settings()
            if on and self.srv is not None and (self.http is None or self.http.error):
                self.http = mcp_server.serve_in_thread(self.v)
                mcp_server.wait_ready(self.http)
            elif not on and self.http is not None:
                old, self.http = self.http, None
                mcp_server.stop(old)
        if on and self.http is not None and self.http.error:
            raise VaultError(f"The HTTP address did not start: {self.http.error}")
        self.add_log("*", "info", "plain HTTP address on this PC turned on" if on else "plain HTTP address turned off: HTTPS only")

    def trusted(self):
        """Does Windows trust our certificate? Looked up at most every 30 seconds."""
        when, yes = self._trust
        if time.time() - when > 30:
            yes = certs.is_trusted(getattr(self.srv, "ca", None))
            self._trust = (time.time(), yes)
        return yes

    def set_trust(self, on: bool):
        """Ask Windows to trust our certificate, or to stop. Windows shows its own question; the owner answers it."""
        ca = getattr(self.srv, "ca", None)
        if not ca: raise VaultError("Turn on the MCP server first")
        try: certs.trust(ca, os.path.join(self.appdir, certs.CA_FILE)) if on else certs.untrust(ca)
        finally: self._trust = (0, False)
        self.add_log("*", "info", "this PC now trusts PatchPilot's certificate" if on else "this PC no longer trusts PatchPilot's certificate")

    def show_cert_file(self):
        path = os.path.join(self.appdir, certs.CA_FILE)
        if not os.path.exists(path): raise VaultError("Turn on the MCP server first")
        if os.name == "nt": subprocess.Popen(f'explorer /select,"{path}"')
        else:
            from . import unix
            unix.show_file(path)
        return path

    def firewall_state(self):
        when, state = self._fw
        if time.time() - when > 5:
            state = firewall.status(getattr(self.srv, "port", mcp_server.TLS_PORT), self.settings.get("allow", []))
            self._fw = (time.time(), state)
        return state

    def set_network(self, on: bool, allow=None, silent=False):
        """Open the MCP server to the addresses in allow, or close it to this PC only. Restarts just that server, on the same port.
        silent: first make Windows Firewall ignore everybody else; if that fails, nothing is opened."""
        with self._net_lock:
            allow = firewall.parse(self.settings.get("allow", []) if allow is None else allow)
            if on and not allow:
                raise VaultError("Enter at least one address that may connect")
            if on and silent:
                try: firewall.apply(getattr(self.srv, "port", mcp_server.TLS_PORT), allow)
                finally: self._fw = (0, "")
            same = allow == self.settings.get("allow", []) or not on
            self.settings["allow"], self.settings["lan"] = allow, bool(on)
            self.save_settings()
            self._fw = (0, "")
            if self.srv is None or getattr(self.srv, "lan", False) == bool(on) and same and not self.srv.error:
                return
            port = getattr(self.srv, "port", mcp_server.TLS_PORT)
            mcp_server.stop(self.srv)
            self._serve(port)
            self._wait_servers()
            self._addresses = (0, [])
        if self.srv.error:
            raise VaultError(f"The MCP server did not restart: {self.srv.error}")
        self.add_log("*", "warn" if on else "info",
                     f"MCP server is open to {', '.join(allow)}" if on else "MCP server is reachable from this PC only")

    def set_mcp(self, on: bool):
        """Turn the whole MCP server on or off. Off means no app can connect at all, not even from this PC. Tokens are kept."""
        with self._net_lock:
            self.settings["mcp"] = bool(on)
            self.save_settings()
            if on and (self.srv is None or self.srv.error):
                self._serve()
                self._wait_servers()
            elif not on and self.srv is not None:
                old, self.srv, self.http = (self.srv, self.http), None, None
                for s in old: mcp_server.stop(s)
        if on and self.srv.error:
            raise VaultError(f"The MCP server did not start: {self.srv.error}")
        self.add_log("*", "info" if on else "warn", "MCP server turned on" if on else "MCP server turned off: no AI app can connect")

    def lan_urls(self):
        """Addresses other devices can use, or [] while the server is closed to the network."""
        srv = self.srv
        if srv is None or not getattr(srv, "lan", False):
            return []
        when, ips = self._addresses
        if time.time() - when > 30:
            ips = mcp_server.lan_addresses()
            self._addresses = (time.time(), ips)
        return [f"https://{h}:{srv.port}/mcp" for h in ([*ips, f"{certs.pc_name()}.local"] if ips else [])]

    def _watchdog_loop(self):
        while not self._stop.wait(15):
            try:
                self._lock_check(time.time())
            except Exception:
                log.exception("auto-lock check failed")
            try:
                if mcp_server.renew(self.srv, self.v): self.add_log("*", "info", "new certificate for this PC's network address")
            except Exception:
                log.exception("could not renew the certificate")

    def _plan_loop(self):
        while not self._stop.wait(15):
            try: self.plans.tick()
            except Exception: log.exception("could not look for planned work")

    def _planned_hosts(self):
        """Machines a schedule is working on right now."""
        run = self.plans.current
        return {r["name"] for r in run["hosts"] if r["status"] == "running"} if run else set()

    def running_requests(self):
        """Names of the machines on which an approved patch, reboot or command (from the app or an AI tool), or a schedule, is at work right now."""
        with self.v.lock:
            if self.v.locked:
                return []
            return sorted({p["host"] for p in self.v.data["pending"].values() if p["status"] == "running"} | self._planned_hosts())

    def _patch_running(self):
        """True while an approved patch, reboot or command, the rescan right after a patch, or a schedule is running."""
        with self._lock:
            if self.rescanning:
                return True
        return self.plans.current is not None or bool(self.running_requests())

    def _autolock_due(self, now):
        """Idle long enough to lock? Locking closes every SSH connection, so a running patch is finished first."""
        if self.v.locked:
            self._lock_waiting = False
            return False
        working = self._patch_running()
        if working:
            self._work_seen = now
        mins = int(self.settings.get("autolock", 30))
        if mins <= 0 or now - self.last_active <= mins * 60:
            self._lock_waiting = False
            return False
        if working:
            if not self._lock_waiting:
                self._lock_waiting = True
                self.add_log("*", "warn", "auto-lock is waiting for running work to finish")
            return False
        return now - self._work_seen >= 10       # one more check, so the rescan after a patch has time to start

    @property
    def locked(self):
        """Is the window locked? The MCP server may still be available."""
        return self.v.locked or self.app_locked

    def _keep(self):
        """Minutes the MCP server outlives the app's lock; 0 = not at all, -1 = until PatchPilot is closed."""
        return int(self.settings.get("mcp_keep", 0)) if self.settings.get("mcp", True) else 0

    def _plans_open(self):
        """Does the vault have to stay open behind the locked window, because planned work is going on or due later?"""
        return not self.v.locked and (self.plans.current is not None or schedule.next_locked(self.v) is not None)

    def _lock_check(self, now):
        if self.app_locked:
            keep = self._keep()
            if not self.v.apps_closed and keep >= 0 and now - self.app_locked_at >= keep * 60:      # the time of the AI apps is over
                if not self._patch_running(): self.v.apps_closed = True
                elif not self._lock_waiting:
                    self._lock_waiting = True
                    self.add_log("*", "warn", "locking the MCP server is waiting for running work to finish")
            if self.v.apps_closed and not self._plans_open() and not self._patch_running(): self.lock(everything=True)
        elif not self.v.locked and (self._keep() or self._plans_open()):     # connections stay open, so running work is no reason to wait
            mins = int(self.settings.get("autolock", 30))
            if mins > 0 and now - self.last_active > mins * 60: self.lock()
        elif self._autolock_due(now): self.lock()

    def _auto_scan_loop(self):
        if self._stop.wait(60):
            return
        while not self._stop.is_set():
            if not self.v.locked:
                names = list(self.v.data["hosts"])
                if names:
                    self.scan_hosts(names, by="Automatic scan")
            if self._stop.wait(AUTO_SCAN_HOURS * 3600):
                break

    def shutdown(self):
        self._stop.set()
        ssh.close_all()
        for s in (self.srv, self.http):
            if s is not None and getattr(s, "server", None) is not None:
                try:
                    s.should_exit = True
                except Exception:
                    pass

    # ---------- Vault lifecycle
    def create_vault(self, pw: str, given=None, mcp=True):
        """given: folders to use, as in _chosen(). mcp=False: the MCP server stays off until the owner says that AI apps should use PatchPilot.
        Never while there is a vault: a locked app must not get another one behind its owner's back."""
        if self.vault_there(): raise VaultError("This PC already has a vault")
        chosen, made = self._chosen(given or {}), False
        before, path, private = dict(self.settings), self.vault_path, self.v.private
        if "vault" in chosen: self._vault_at(chosen["vault"])
        try:
            self.v.create(pw); made = True
            self._use(chosen)
            if not mcp: self.settings["mcp"] = False
            if given or not mcp: self._remember()
        except BaseException:                    # nothing half done: no vault whose place is forgotten, and no place without a vault
            if made:
                self.v.lock_now()
                try: os.remove(self.v.path)
                except OSError: pass
            self.settings.clear(); self.settings.update(before)
            self.vault_path = self.v.path = path; self.v.private = private; self._seen = [0, False]
            raise
        self._seen = [time.time(), True]
        self.touch()
        self.start_mcp()
        self.add_log("*", "info", "vault created and unlocked")

    def unlock_vault(self, pw: str):
        if self.app_locked and not self.v.locked:
            if not self.v.check(pw): raise VaultError("wrong passphrase or corrupt vault")
            self.touch()
            self.app_locked = self.v.apps_closed = self.plans.window_locked = False
            self.plans.window_since = time.time()
            self.add_log("*", "info", "app unlocked")
            return
        self.v.unlock(pw)
        self._seen = [time.time(), True]
        engine.fail_interrupted(self.v); schedule.fail_interrupted(self.v)
        self.touch()
        self.plans.window_since = time.time()
        self.start_mcp()
        self.add_log("*", "info", "vault unlocked")

    def lock(self, everything=False):
        """Lock the window. The vault closes with it, and with that the MCP server, unless the owner lets the MCP server stay longer or
        planned updates are due: then it stays open in memory, and only for them."""
        if not everything and not self.v.locked and (self._keep() or self._plans_open()):
            if not self.app_locked:
                self.app_locked, self.app_locked_at = True, time.time()
                self.v.apps_closed, self.plans.window_locked = not self._keep(), True
                self._lock_waiting = False
                self.add_log("*", "info", "app locked; planned updates still run, AI apps are locked out" if self.v.apps_closed else "app locked; the MCP server stays available")
            return
        self.app_locked = self._lock_waiting = self.plans.window_locked = False
        if not self.v.locked:
            self.v.lock_now()
            ssh.close_all()
            with self._lock:
                self.snaprows = []
                self.snap_status = ""
                self.scan_errors = {}
            log.info("vault locked")
            self.add_log("*", "warn", "vault locked; MCP requests now return HTTP 503")

    # ---------- Backup
    def export_backup(self, master, pw, folder):
        """Write an encrypted backup. It holds every stored login, so the master passphrase is asked for again."""
        self.require_unlocked()
        if not self.v.check(master): raise VaultError("That is not your master passphrase")
        folder = folders.clean((folder or "").strip() or self.backup_dir())
        if not os.path.isdir(folder): raise VaultError(f"There is no folder {folder}")
        blob = backup.pack(self.v, self.settings, pw, certs.pc_name(), __version__)
        path = os.path.join(folder, f"PatchPilot-{certs.pc_name()}-{time.strftime('%Y-%m-%d-%H%M%S')}.ppbackup")
        try:
            with open(path, "xb") as f: f.write(blob)
        except OSError as e: raise VaultError(f"The backup could not be written: {e.strerror}") from None
        self.last_backup = path
        self.v.log("encrypted backup exported")
        return path

    def show_backup(self):
        if self.last_backup and os.name == "nt": subprocess.Popen(f'explorer /select,"{self.last_backup}"')
        elif self.last_backup:
            from . import unix
            unix.show_file(self.last_backup)

    def import_backup(self, blob, pw, mode, new_master="", given=None):
        """mode "replace" or "add". Without a vault (a new PC) this creates one in the folders given, protected by new_master."""
        b = backup.unpack(blob, pw)
        fresh = not self.vault_there()
        if fresh: self.create_vault(new_master, given, mcp=bool(b["data"].get("agents"))); mode = "replace"
        self.require_unlocked()
        if self.running_requests(): raise VaultError("Wait until the running patch, reboot or command has finished")
        if mode not in ("replace", "add"): raise VaultError("Choose how to import")
        ssh.close_all()
        res = backup.replace(self.v, b) if mode == "replace" else backup.merge(self.v, b)
        if mode == "replace":
            self.update_settings(b.get("settings", {}))
            try: self.settings["allow"] = firewall.parse(b.get("settings", {}).get("allow", []))
            except VaultError: self.settings["allow"] = []
            self.settings["onboarded"] = True
            if fresh: self.settings["lan"] = False
            if not self.settings["allow"]: self.settings["lan"] = False
            self.save_settings()
            with self._lock: self.snaprows, self.snap_status, self.scan_errors = [], "", {}
            with self._net_lock:
                if self.srv is not None:         # the certificate and the list may be different ones now
                    port = getattr(self.srv, "port", mcp_server.TLS_PORT)
                    mcp_server.stop(self.srv); self._serve(port); self._wait_servers()
                self._trust = self._fw = (0, "")
        return res

    def require_unlocked(self):
        if self.v.locked:
            raise VaultError("Vault is locked")

    # ---------- Ordered hosts & secret-free state serialization
    def _ordered_host_names(self):
        hosts = self.v.data["hosts"]
        out = []
        for n, h in hosts.items():
            if not h.get("extra", {}).get("parent"):
                out.append(n)
                out.extend(engine.guests_of(self.v, n))
        for n in hosts:
            if n not in out:
                out.append(n)
        return out

    @staticmethod
    def _auth_type(h):
        ex = h.get("extra", {})
        if ex.get("via") == "pct":
            return "pct"
        if h["kind"] == "portainer":
            return "apikey"
        if h.get("key_pem"):
            return "key"
        return "password"

    def get_state(self, since_log_seq=0):
        enabled = bool(self.settings.get("mcp", True))
        mcp_info = {"enabled": enabled, "running": False, "url": "", "error": None, "lan": bool(self.settings.get("lan", False)), "lan_urls": [],
                    "allow": [], "firewall": "", "trusted": False, "http": bool(self.settings.get("http", False)), "http_url": "", "http_error": None}
        if self.srv is not None:
            mcp_info = {
                "enabled": enabled,
                "running": bool(self.srv.running),
                "url": getattr(self.srv, "url", ""),
                "error": self.srv.error,
                "lan": bool(self.settings.get("lan", False)),
                "lan_urls": self.lan_urls(),
                "allow": [] if self.locked else self.settings.get("allow", []),
                "firewall": self.firewall_state() if self.settings.get("lan") else "",
                "trusted": self.trusted(),
                "http": bool(self.settings.get("http", False)),
                "http_url": getattr(self.http, "url", ""),
                "http_error": getattr(self.http, "error", None),
            }

        with self._lock:
            logs = [x for x in self.logbuf if x["seq"] > since_log_seq] if since_log_seq else list(self.logbuf)
            log_seq = self._log_seq
            busy_list = [j.label for j in self.v.jobs.active()]
            work_seq = self.v.jobs.seq
            snaps = list(self.snaprows)
            snap_status = self.snap_status
            scanning = set(self.scanning)
            scan_errors = dict(self.scan_errors)
        if self.locked:                          # nothing about machines or work for somebody without the passphrase; it follows after unlocking
            logs, log_seq, busy_list = [], since_log_seq, []

        there = self.vault_there()
        with self.v.lock: plans_next = (schedule.next_locked(self.v) or 0) if not self.v.locked else 0
        base = {
            "version": __version__,
            "locked": self.locked,
            "mcp_open": self.app_locked and not self.v.apps_closed,      # locked window, MCP server still available
            "mcp_until": (self.app_locked_at + self._keep() * 60 if self._keep() > 0 else 0) if self.app_locked else 0,
            "plans_next": plans_next,            # the next planned run that also works while the window is locked
            "plans_now": self.plans.current is not None,
            "mcp_keep": int(self.settings.get("mcp_keep", 0)),
            "backup_dir": self.backup_dir(),
            "vault_exists": there,
            "vault_missing": not there and bool(self.settings.get("vault_dir")),       # it was in a chosen folder, which is not there now
            "folders": {"vault": os.path.dirname(self.vault_path), "backups": self.backup_dir(), "log": os.path.dirname(self.log_path)},
            "standard_folders": self.standard_folders(),
            "can_browse": self.pick_folder is not None,
            "onboarded": bool(self.settings.get("onboarded", False)),
            "theme": self.settings.get("theme", "dark"),
            "group_by": self.settings.get("group_by", "folder"),
            "autolock": int(self.settings.get("autolock", 30)),
            "vault_path": self.vault_path,
            "log_path": self.log_path,
            "mcp": mcp_info,
            "types": TYPES,
            "categories": CATEGORIES,
            "update_cats": UPDATE_CATS,
            "sort_request": mcp_server.SORT_PROMPT,
            "busy": busy_list,
            "work_seq": work_seq,
            "jobs": [] if self.locked else self.v.jobs.public(),
            "work_view": self.settings.get("work_view", "hacker"),
            "sidebar_mini": bool(self.settings.get("sidebar_mini", False)),
            "split_view": bool(self.settings.get("split_view", True)),
            "log_seq": log_seq,
            "logs": logs,
        }
        if self.locked:
            return base

        now, planned = time.time(), self._planned_hosts()
        seen = lambda w: {"t": w.get("t"), "place": pairing.place(w), "key": bool(w.get("key"))} if w else None
        with self.v.lock:
            hosts_out = []
            for n in self._ordered_host_names():
                h = self.v.data["hosts"][n]
                ex = h.get("extra", {})
                err = scan_errors.get(n)
                if err and (h.get("last_scan") or {}).get("t", 0) >= err["t"]:
                    err = None                   # a later scan (for example one started by an AI tool) worked
                hosts_out.append({
                    "name": n,
                    "address": h["address"],
                    "kind": h["kind"],
                    "label": ex.get("label") or h["kind"],
                    "user": h["user"],
                    "port": h["port"],
                    "notes": h.get("notes", ""),
                    "fingerprint": h.get("fingerprint"),
                    "auth_type": self._auth_type(h),
                    "parent": ex.get("parent"),
                    "vmid": ex.get("vmid"),
                    "via": ex.get("via"),
                    "conn": ex.get("conn") or "ssh",
                    "snapshot": bool(ex.get("snapshot", True)) if ex.get("parent") else False,
                    "tls_insecure": bool(ex.get("tls_insecure", False)),
                    "last_scan": h.get("last_scan"),
                    "access": h.get("access"),
                    "job": "Scanning" if n in scanning else "Planned work" if n in planned else "",
                    "scan_error": err,
                    "group": ex.get("group") or "",
                    "icon": ex.get("icon") or "",
                    "auto_icon": next((t["icon"] for t in TYPES if t["id"] == ex.get("type")), None) or ("container" if ex.get("via") == "pct" else KIND_ICON.get(h["kind"], "server")),
                    "checks": self._checks(h),
                    "patch_parts": engine.patch_parts(h),
                    "whole": engine.whole(h),    # can only be updated all at once
                    "last_patch": h.get("last_patch"),
                })

            pending_out = []
            for pid, p in reversed(list(self.v.data["pending"].items())):
                h = self.v.data["hosts"].get(p["host"], {})
                ex = h.get("extra", {})
                status = p["status"]
                rem = max(0, APPROVAL_TTL - int(now - p["t"])) if status == "pending" else 0
                if status == "pending" and rem == 0:
                    status = "expired"
                pending_out.append({
                    "id": pid,
                    "host": p["host"],
                    "action": p.get("action", "patch"),
                    "by": p.get("by") or "you",
                    "cmd": p["cmd"],
                    "warn": p.get("warn", ""),
                    "status": status,
                    "t": p["t"],
                    "expires_in": rem,
                    "snapshot": p.get("snapshot", ""),
                    "tail": p.get("tail", ""),
                    "will_snapshot": bool(ex.get("parent") and ex.get("snapshot", True) and p.get("action", "patch") == "patch"),
                    "what": p.get("what", ""),
                    "items": p.get("items", []),
                    "chosen": bool(p.get("chosen")),
                    "reason": p.get("reason", ""),
                    "run_as": p.get("run_as", ""),
                    "admin": bool(p.get("admin")),
                    "rc": p.get("rc"),
                    "parent": ex.get("parent"),
                })

            agents_out = []
            for key, a in self.v.data["agents"].items():
                if a["name"] in ("chat", "selftest", "ci"):
                    continue
                agents_out.append({
                    "id": key,
                    "name": a["name"],
                    "policy": self.v.policy_name(self.v.perms_of(a)),
                    "perms": self.v.perms_of(a),
                    "hosts": a["hosts"],
                    "expires": a["expires"],
                    "expired": a["expires"] <= now,
                    "lock": seen(a.get("lock")),
                    "used": seen(a.get("used")),
                    "blocked": seen(a.get("blocked")),
                })

            alerts_out = [
                {"idx": i, "t": a["t"], "host": a["host"], "level": a["level"], "msg": a["msg"], "ack": bool(a.get("ack")), "about": a.get("about", "")}
                for i, a in enumerate(self.v.data["alerts"])
            ]
            alerts_out.reverse()

            memory_out = [{"idx": i, "text": m} for i, m in enumerate(self.v.data["memory"])]
            audit_out = list(reversed(self.v.data["audit"][-150:]))
            schedules, runs = schedule.public(self.v), [json.loads(json.dumps(r)) for r in reversed(self.v.data["runs"][-30:])]

        base.update({
            "schedules": schedules,
            "runs": runs,
            "invites": self.v.pairing.public(),
            "groups": list(self.v.data["groups"]),
            "hosts": hosts_out,
            "pending": pending_out,
            "agents": agents_out,
            "alerts": alerts_out,
            "memory": memory_out,
            "audit": audit_out,
            "snapshots": snaps,
            "snap_status": snap_status,
        })
        return base

    @staticmethod
    def _checks(h):
        """The optional checks for this machine: what each is, whether it is there, and whether it is on."""
        tools = (h.get("last_scan") or {}).get("tools")
        chosen = (h.get("extra") or {}).get("checks") or {}
        out = []
        for k, there in scan.available_checks(h["kind"], tools).items():
            cat, label, desc, _, default, _ = scan.CHECKS[k]
            out.append({"id": k, "category": cat, "label": label, "desc": desc, "there": there, "on": bool(chosen.get(k, default))})
        return out

    # ---------- Domain actions
    def update_settings(self, data: dict):
        changed = False
        if "theme" in data and data["theme"] in theme.PALETTES:
            self.settings["theme"] = data["theme"]
            changed = True
        for k in ("sidebar_mini", "split_view"):
            if isinstance(data.get(k), bool):
                self.settings[k] = data[k]
                changed = True
        if data.get("work_view") in ("simple", "hacker", "both"):
            self.settings["work_view"] = data["work_view"]
            changed = True
        if data.get("group_by") in ("folder", "type", "none"):
            self.settings["group_by"] = data["group_by"]
            changed = True
        if "autolock" in data:
            self.settings["autolock"] = max(0, min(240, int(data["autolock"])))
            changed = True
        if data.get("mcp_keep") in MCP_KEEP and not isinstance(data["mcp_keep"], bool):
            self.settings["mcp_keep"] = data["mcp_keep"]
            changed = True
        if "onboarded" in data:
            self.settings["onboarded"] = bool(data["onboarded"])
            changed = True
        if changed:
            self.save_settings()

    def add_host(self, data: dict):
        self.require_unlocked()
        tid = (data.get("type_id") or data.get("kind") or "").strip()
        type_meta = next((t for t in TYPES if t["id"] == tid), None)
        kind = type_meta["kind"] if type_meta else tid
        name = (data.get("name") or "").strip()
        addr = (data.get("address") or "").strip()
        if not name or not addr:
            raise VaultError("Name and address are required")
        if name in self.v.data["hosts"]:
            raise VaultError(f"A machine named '{name}' already exists")
        password = data.get("password") or None
        key_pem = data.get("key_pem") or None
        if not password and not key_pem:
            raise VaultError("Enter a password / API key, or choose an SSH key file")
        user = (data.get("user") or "root").strip() or "root"
        port = int(data.get("port") or 22)
        notes = (data.get("notes") or "").strip()
        extra = {"label": tid} if (type_meta and tid != kind) else {}
        if type_meta: extra["type"] = tid
        if data.get("conn") == "winrm" and kind == "windows":
            if not password: raise VaultError("WinRM needs the Windows password")
            extra["conn"], key_pem = "winrm", None
        if data.get("group"):
            if data["group"] not in self.v.data["groups"]: raise VaultError("Unknown folder")
            extra["group"] = data["group"]
        if kind == "portainer":
            extra["tls_insecure"] = bool(data.get("tls_insecure"))
        self.v.add_host(name, addr, kind, user, port, password, key_pem, notes, extra=extra)
        self.v.log(f"host added: {name} ({kind})")
        if data.get("scan_now", True):
            adopt = bool(data.get("adopt_key")) and not key_pem and extra.get("conn") != "winrm" and kind != "portainer" and kind not in engine.routers.NO_KEY_SWITCH
            self.scan_hosts([name], adopt_key=adopt)
        return name

    def edit_host(self, name: str, data: dict):
        self.require_unlocked()
        kw = {}
        for f in ("address", "user", "notes"):
            if f in data and data[f] is not None:
                kw[f] = str(data[f]).strip()
        if "port" in data and data["port"] not in (None, ""):
            kw["port"] = int(data["port"])
        if data.get("password"):
            kw["password"] = data["password"]
        if data.get("key_pem"):
            kw["key_pem"] = data["key_pem"]
            if data.get("clear_password"):
                kw["password"] = None
        extra = {}
        if data.get("conn") in ("ssh", "winrm") and self.v.host(name)["kind"] == "windows":
            h = self.v.host(name)
            if data["conn"] == "winrm" and not (data.get("password") or h.get("password")): raise VaultError("WinRM needs the Windows password")
            if data["conn"] != (h["extra"].get("conn") or "ssh"): h["fingerprint"] = None      # another service shows another identity
            extra["conn"] = data["conn"]
        if "tls_insecure" in data:
            extra["tls_insecure"] = bool(data["tls_insecure"])
        if "icon" in data:
            icon = str(data["icon"] or "")
            if not re.fullmatch(r"[a-z-]{0,20}", icon): raise VaultError("Unknown icon")
            extra["icon"] = icon
        if "checks" in data:
            wanted = data["checks"] or {}
            if any(k not in scan.CHECKS or not isinstance(x, bool) for k, x in wanted.items()): raise VaultError("Unknown check")
            extra["checks"] = {**(self.v.host(name).get("extra", {}).get("checks") or {}), **wanted}
        if "snapshot" in data and self.v.host(name).get("extra", {}).get("parent"):
            extra["snapshot"] = bool(data["snapshot"])
        if extra:
            kw["extra"] = extra
        self.v.update_host(name, **kw)

    def remove_hosts(self, names: list):
        self.require_unlocked()
        removed = []
        with self.v.lock:
            for n in names:
                if n in self.v.data["hosts"]:
                    del self.v.data["hosts"][n]
                    removed.append(n)
            for s in self.v.data["schedules"].values(): s["hosts"] = [n for n in s["hosts"] if n not in removed]
            for a in self.v.data["agents"].values():       # another machine may get the same name later; apps must not be let onto that one unasked
                if a["hosts"] != "*": a["hosts"] = [n for n in a["hosts"] if n not in removed]
        if removed:
            with self._lock:
                for n in removed:
                    self.scan_errors.pop(n, None)
            self.v.log(f"removed host(s): {', '.join(removed)}")
        return removed

    def scan_hosts(self, names: list, adopt_key=False, after_patch=False, by="You"):
        self.require_unlocked()
        valid = [n for n in names if n in self.v.data["hosts"]]
        if not valid:
            return
        with self._lock:
            self.scanning.update(valid)
            if after_patch:                      # only machines whose scan really starts; one() always clears them again
                self.rescanning.update(valid)

        def task(job):
            def one(n):
                try:
                    with job.step(n): engine.scan_host(self.v, n)
                    with self._lock:
                        self.scan_errors.pop(n, None)
                    if adopt_key:
                        try:
                            engine.adopt_key(self.v, n)
                            self.v.emit(n, "switched to PatchPilot SSH key; password forgotten", "info")
                        except Exception as e:
                            self.v.emit(n, f"kept password (SSH key adopt skipped: {e})", "warn")
                except engine.Off as e:          # somebody turned it off on purpose; that is no failure
                    with self._lock:
                        self.scan_errors[n] = {"t": int(time.time()), "msg": str(e), "off": True}
                    self.v.emit(n, "turned off, so it was not scanned", "warn")
                except Exception as e:
                    log.warning("scan %s failed: %s", n, e)
                    with self._lock:
                        self.scan_errors[n] = {"t": int(time.time()), "msg": f"{type(e).__name__}: {e}"[:300]}
                    self.v.emit(n, f"scan failed: {e}", "bad")
                finally:
                    with self._lock:
                        self.scanning.discard(n)
                        self.rescanning.discard(n)

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                list(ex.map(one, valid))

        label = f"Scanning {valid[0]}" if len(valid) == 1 else f"Scanning {len(valid)} machines..."
        self._run_bg(label, task, "Scanning", valid, by)

    def discover_lxc(self, names: list):
        self.require_unlocked()
        parents = [n for n in names if n in self.v.data["hosts"] and self.v.host(n)["kind"] == "proxmox"]
        if not parents:
            raise VaultError("Select a Proxmox host first")

        def task(job):
            for n in parents:
                try:
                    with job.step(n): res = engine.discover_lxc(self.v, n)
                    added = sum(r["result"] == "added" for r in res)
                    self.v.emit(n, f"LXC discovery: {len(res)} checked, {added} added", "info")
                except Exception as e:
                    self.v.emit(n, f"LXC discovery failed: {e}", "bad")

        self._run_bg(f"Discovering LXCs on {', '.join(parents)}...", task, "Finding containers", parents)

    def set_snapshot_policy(self, names: list, on: bool):
        self.require_unlocked()
        guests = [n for n in names if n in self.v.data["hosts"] and self.v.host(n).get("extra", {}).get("parent")]
        if not guests:
            raise VaultError("Select one or more Proxmox LXC containers")
        engine.set_snapshots(self.v, guests, bool(on))
        return guests

    def adopt_keys(self, names: list):
        self.require_unlocked()
        valid = [n for n in names if n in self.v.data["hosts"]]
        if not valid:
            raise VaultError("Select a machine first")

        def task(job):
            for n in valid:
                try:
                    with job.step(n): engine.adopt_key(self.v, n)
                    self.v.emit(n, "now using a PatchPilot Ed25519 SSH key; password forgotten", "info")
                except Exception as e:
                    self.v.emit(n, f"SSH key switch failed: {e}", "bad")

        self._run_bg(f"Installing SSH key on {', '.join(valid)}...", task, "Installing an SSH key", valid)

    def request_patch(self, names: list, parts=None, cats=None):
        self.require_unlocked()
        queued, errors = [], []
        for n in names:
            try:
                queued.append(engine.request_patch(self.v, n, "you", parts, cats))
            except VaultError as e:
                errors.append(f"{n}: {e}")
        self.v.save()
        return {"queued": queued, "errors": errors}

    def request_patch_all_guests(self, parent_name: str, cats=None):
        self.require_unlocked()
        res = engine.request_patch_all(self.v, parent_name, "you", cats=cats)
        self.v.save()
        return res

    def sort_updates(self, items: list):
        """The owner says what an update is for, where the system does not."""
        self.require_unlocked()
        res = sorting.sort(self.v, items, "you", list(self.v.data["hosts"]))
        if res["not_sorted"]: raise VaultError(next(iter(res["not_sorted"].values())).capitalize())
        return res

    # ---------- Planned updates and restarts
    def run_schedule(self, sid: str):
        """Run now, in the background."""
        self.require_unlocked()
        if sid not in self.v.data["schedules"]: raise VaultError("This schedule is not there any more")
        if self.plans.current is not None: raise VaultError("Another schedule is running. Try again when it is finished.")

        def work():
            try: self.plans.run(sid)
            except Exception as e: self.add_log("*", "bad", f"the schedule did not run: {e}")
        t = threading.Thread(target=work, daemon=True); t.start()
        end = time.time() + 2                    # so that the answer to this very click already shows the run
        while t.is_alive() and self.plans.current is None and time.time() < end: time.sleep(0.02)

    def request_reboot(self, names: list):
        self.require_unlocked()
        queued, errors = [], []
        for n in names:
            try:
                queued.append(engine.request_reboot(self.v, n, "you"))
            except VaultError as e:
                errors.append(f"{n}: {e}")
        self.v.save()
        return {"queued": queued, "errors": errors}

    def _run_request(self, job, aid, host):
        with job.step(host):
            p = engine.approve(self.v, aid)
            if p["status"] == "failed": job.set(host, "failed")
        self._rescan_patched(p, job.by)

    def _rescan_patched(self, p, by="You"):
        """A finished patch makes the last scan out of date, so refresh it instead of still listing the old updates."""
        if p and p.get("status") == "done" and p.get("action", "patch") == "patch" and not self.v.locked:
            self.scan_hosts([p["host"]], after_patch=True, by=by)

    def groups(self, action: str, body: dict):
        """Folders on the Machines page."""
        self.require_unlocked()
        name = str(body.get("name") or "")
        if action == "add":
            name = self.v.add_group(name)
            if body.get("names"): self.v.move_hosts(body["names"], name)
        elif action == "rename": self.v.rename_group(name, body.get("new"))
        elif action == "delete": self.v.delete_group(name)
        elif action == "order": self.v.move_group(name, int(body.get("step") or 1))
        elif action == "move": self.v.move_hosts([str(n) for n in body.get("names") or []], name)
        else: raise VaultError("Unknown folder action")

    def patch_now(self, names: list, parts=None, cats=None):
        self.require_unlocked()
        valid = [n for n in names if n in self.v.data["hosts"]]
        if not valid:
            raise VaultError("Select a machine first")

        def task(job):
            for n in valid:
                try:
                    self._run_request(job, engine.request_patch(self.v, n, "you", parts, cats), n)
                except Exception as e:
                    self.v.emit(n, f"patch failed: {e}", "bad")

        self._run_bg(f"Patching {', '.join(valid)}...", task, "Patching", valid)

    def approve_ids(self, ids: list):
        self.require_unlocked()
        valid = [k for k in ids if k in self.v.data["pending"] and self.v.data["pending"][k]["status"] == "pending"]
        if not valid:
            raise VaultError("No pending requests selected")

        groups = {}                              # one entry per executor and kind of work, its machines below it
        for k in valid:
            p = self.v.data["pending"][k]
            by = "You" if (p.get("by") or "you") == "you" else p["by"]
            groups.setdefault((by, p.get("action", "patch")), []).append((k, p["host"], p["cmd"]))

        for (by, action), items in groups.items():
            def task(job, items=items):
                for k, host, _ in items:
                    try:
                        self._run_request(job, k, host)
                    except Exception as e:
                        self.v.emit(host, f"approval {k} failed: {e}", "bad")

            hosts = list(dict.fromkeys(h for _, h, _ in items))
            word = engine.ACTION.get(action, "Working")
            self._run_bg(f"{word}: {', '.join(hosts)}", task, word, hosts, by, items[0][2][:200] if len(items) == 1 else "")

    def reject_ids(self, ids: list):
        self.require_unlocked()
        removed = 0
        with self.v.lock:
            for k in ids:
                if self.v.data["pending"].get(k, {}).get("status") == "pending":   # a running patch cannot be rejected
                    del self.v.data["pending"][k]
                    removed += 1
        if removed:
            self.v.log(f"{removed} pending action(s) rejected")
        return removed

    def clear_finished_approvals(self):
        self.require_unlocked()
        now = time.time()
        with self.v.lock:
            done_keys = [
                k for k, p in self.v.data["pending"].items()
                if p["status"] not in ("pending", "running") or (p["status"] == "pending" and now - p["t"] > APPROVAL_TTL)
            ]
            for k in done_keys:
                del self.v.data["pending"][k]
        self.v.save()
        return len(done_keys)

    def find_snapshots(self):
        self.require_unlocked()
        parents = [n for n, h in self.v.data["hosts"].items() if h["kind"] == "proxmox"]
        if not parents:
            raise VaultError("No Proxmox host added yet")

        def task(job):
            for n in parents: job.set(n, "running")
            try:
                rows = engine.list_snapshots(self.v, parents)
                status = f"{len(rows)} found on the containers you added"
                # the rest: VMs, and containers PatchPilot does not manage. Shown for the overview, never deletable here.
                view = engine.snapshot_overview(self.v, parents)
                known = {(self.v.host(n)["extra"]["parent"], int(self.v.host(n)["extra"]["vmid"])) for p in parents for n in engine.guests_of(self.v, p)}
                listed = {(r["vmid"], r["snap"], r["guest"]) for r in rows}
                for g in view["guests_with_snapshots"]:
                    if g["type"] == "container" and ((g["host"], g["vmid"]) in known
                                                     or any(vm == g["vmid"] and sn == g["snapshots"][0]["name"] and gn.startswith(g["name"] or "?")
                                                            for vm, sn, gn in listed)):      # same guest, seen through another host of its cluster
                        continue
                    label = f"{g['name'] or 'unnamed'} ({'VM' if g['type'] == 'vm' else 'CT'} {g['vmid']})"
                    rows += [{"parent": g["host"], "guest": label, "vmid": g["vmid"], "snap": s["name"], "ours": False, "t": s["t"], "info": ""}
                             for s in g["snapshots"]]
                if view["not_checked"]:
                    for n, why in view["not_checked"].items():
                        self.v.emit(n, f"could not look up all snapshots: {why}", "warn")
                else:
                    t = view["summary"]
                    status = (f"{t['with_snapshots']} of {t['vms_and_containers']} VMs and containers have snapshots, "
                              f"on {t['nodes_with_snapshots']} of {t['nodes']} node{'' if t['nodes'] == 1 else 's'}")
                with self._lock:
                    self.snaprows = rows
                    self.snap_status = status
            except Exception as e:
                with self._lock:
                    self.snap_status = f"Could not list snapshots: {e}"
                self.v.emit("*", f"snapshot scan failed: {e}", "bad")

        self._run_bg("Finding Proxmox snapshots...", task, "Looking up snapshots", parents)

    def delete_snapshots(self, items: list):
        self.require_unlocked()
        pairs = [(str(g), str(s)) for g, s in items]
        if not pairs:
            raise VaultError("Select snapshots to delete first")

        def task(job):
            res = engine.delete_snapshots(self.v, pairs)
            deleted_keys = {k for k, v in res.items() if v == "deleted"}
            with self._lock:
                self.snaprows = [r for r in self.snaprows if f"{r['guest']}/{r['snap']}" not in deleted_keys]
                ok = len(deleted_keys)
                self.snap_status = f"Deleted {ok} of {len(res)} snapshot(s)"

        self._run_bg(f"Deleting {len(pairs)} snapshot(s)...", task, "Deleting snapshots", list(dict.fromkeys(g for g, _ in pairs)))

    # ---------- Connecting an AI app (see pairing.py)
    def invite_agent(self, network=False):
        """An invitation for one app: the text to give it, and what to paste into an app that cannot set itself up. The token is shown here only."""
        self.require_unlocked()
        if self.srv is None: raise VaultError("Turn on the MCP server first")
        if self.srv.error: raise VaultError(f"The MCP server did not start: {self.srv.error}")
        tok = self.v.new_token(); key = self.v.token_key(tok)
        test = self.mcp_self_test()
        inv, url = self.v.pairing.invite(key, network), self.srv.url
        if network and (ips := mcp_server.lan_addresses()):      # this PC's network address, also while the switch is still off
            url = f"https://{ips[0]}:{self.srv.port}/mcp"
        until = time.strftime("%H:%M", time.localtime(inv["expires"]))
        self.v.log("invitation for an AI app made")
        return {"id": key, "expires": inv["expires"], "prompt": invitation(url, tok, until, network, self.srv.ca),
                "configs": client_configs(url, tok, remote=bool(network), trusted=self.trusted()), "self_test": test}

    def _scope(self, given):
        """The machines an app may use. An empty or mistyped choice must never turn into "all machines"."""
        if given == "*": return "*"
        if not isinstance(given, list) or not given: raise VaultError("Choose at least one machine")
        if odd := [str(h) for h in given if h not in self.v.data["hosts"]]: raise VaultError(f"No machine named {', '.join(odd)}")
        return list(dict.fromkeys(given))

    def confirm_agent(self, data: dict):
        """The owner lets the app in that said hello: its name, what it may do, and from now on the token belongs to this app alone."""
        self.require_unlocked()
        key = str(data.get("id") or ""); inv = self.v.pairing.get(key)
        if inv is None or not inv["hello"]: raise VaultError("This app is not waiting any more. Make a new invitation.")
        name = " ".join(str(data.get("name") or "").split())
        if not name or len(name) > 40: raise VaultError("Give the app a name of up to 40 characters")
        if name.lower() in ("you", "chat", "selftest", "ci", *(a["name"].lower() for a in self.v.data["agents"].values())): raise VaultError(f"There is already an app named '{name}'. Choose another name.")
        hosts, days = self._scope(data.get("hosts", "*")), max(1, min(365, int(data.get("days") or 90)))
        perms = dict(self.v.clean_perms(data.get("perms") or {}), network=inv["network"])
        self.v.add_agent(key, name, hosts, days, perms, {k: inv["hello"][k] for k in ("where", "program", "key")})
        self.v.pairing.drop(key)
        return key

    def decline_agent(self, key: str):
        self.require_unlocked()
        inv = self.v.pairing.drop(key)
        if inv and inv["hello"]: self.v.log(f"app declined: {pairing.place(inv['hello'])}")

    def lock_agent(self, key: str, to: str):
        """Tie a token to the app that used it last ("used"), or to the one that was refused last ("blocked"), for example after an update of the app."""
        self.require_unlocked()
        with self.v.lock:
            a = self.v.data["agents"].get(key)
            who = (a or {}).get(to) if to in ("used", "blocked") else None
            if not who: raise VaultError("PatchPilot has not seen this app yet. Use it once, then try again.")
            a["lock"] = {k: who[k] for k in ("where", "program", "key")}
            a["perms"] = dict(self.v.perms_of(a), network=who["where"] != "here")
            a.pop("blocked", None)
        self.v.log(f"{a['name']} now belongs to {pairing.place(who)}")

    def set_agent_policy(self, key: str, policy: str):
        self.require_unlocked()
        if key not in self.v.data["agents"]:
            raise VaultError("Unknown AI app token")
        self.v.set_policy(key, policy)

    def set_agent_perms(self, key: str, perms: dict, hosts=None):
        """What an app may do and, if hosts is given, on which machines ("*" or a list of names). Either both are changed or nothing."""
        self.require_unlocked()
        with self.v.lock:
            scope = None if hosts is None else self._scope(hosts)
            p = self.v.set_perms(key, perms); a = self.v.data["agents"][key]
            if scope is not None and scope != a["hosts"]:
                a["hosts"] = scope
                self.v.log(f"agent {a['name']} may use: {'all machines' if scope == '*' else ', '.join(scope)}")
        return p

    def check_access(self, name: str):
        self.require_unlocked()
        a = engine.check_access(self.v, name)
        self.v.save()
        if a is None:
            raise VaultError(f"{name} did not say which rights this login has")
        return a

    def revoke_agent(self, key: str):
        self.require_unlocked()
        with self.v.lock:
            a = self.v.data["agents"].pop(key, None)
        if a:
            try: os.remove(link.key_file(self.appdir, key))      # the key the link kept for this app
            except OSError: pass
            self.v.log(f"agent revoked: {a['name']}")

    def mcp_self_test(self):
        self.require_unlocked()
        if self.srv is None or not self.srv.running:
            return {"ok": False, "detail": self.srv.error if self.srv and self.srv.error else "the MCP server is turned off" if not self.settings.get("mcp", True) else "MCP server not running"}
        tok = self.v.create_agent("selftest", [], 1, "readonly")
        try:
            ok, detail = mcp_server.self_test(self.srv.url, tok, ca=self.srv.ca)
            return {"ok": ok, "detail": detail, "url": self.srv.url}
        finally:
            self.v.revoke_agent("selftest")

    def ack_alerts(self, idx=None):
        self.require_unlocked()
        with self.v.lock:
            if idx is None:
                for a in self.v.data["alerts"]:
                    a["ack"] = True
            elif 0 <= int(idx) < len(self.v.data["alerts"]):
                self.v.data["alerts"][int(idx)]["ack"] = True
        self.v.save()


# ---------- Pure ASGI Local UI Server ----------
def build_asgi(ctrl: AppController, ui_token: str, port: int):
    expected_host = f"127.0.0.1:{port}"
    expected_origin = f"http://127.0.0.1:{port}"
    assets_root = web_dir()
    csp = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )

    async def send_bytes(send, status: int, body: bytes, content_type: str):
        headers = [
            (b"content-type", content_type.encode()),
            (b"cache-control", b"no-store"),
            (b"x-content-type-options", b"nosniff"),
            (b"content-security-policy", csp.encode()),
        ]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def send_json(send, status: int, obj: dict):
        await send_bytes(send, status, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8")

    async def read_json(receive, limit=2_000_000):
        chunks = []
        total = 0
        while True:
            msg = await receive()
            chunk = msg.get("body", b"")
            total += len(chunk)
            if total > limit:
                raise VaultError("Request payload too large")
            chunks.append(chunk)
            if not msg.get("more_body", False):
                break
        raw = b"".join(chunks).strip()
        if not raw:
            return {}
        return json.loads(raw.decode("utf-8"))

    async def asgi(scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
            return
        if scope["type"] != "http":
            return

        hdrs = {k.lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        host_hdr = hdrs.get(b"host", "").lower()
        if host_hdr != expected_host:
            await send_json(send, 403, {"ok": False, "error": "Invalid Host header"})
            return
        origin_hdr = hdrs.get(b"origin", "")
        if origin_hdr and origin_hdr.lower() != expected_origin:
            await send_json(send, 403, {"ok": False, "error": "Cross-origin request rejected"})
            return

        method = scope.get("method", "GET").upper()
        path = scope.get("path", "/")
        qs = urllib.parse.parse_qs(scope.get("query_string", b"").decode("utf-8"))

        # Static index & assets
        if method == "GET" and path == "/":
            tok = (qs.get("token") or [""])[0]
            if not secrets.compare_digest(tok, ui_token):
                await send_json(send, 403, {"ok": False, "error": "Missing or invalid UI session token"})
                return
            idx_path = os.path.join(assets_root, "index.html")
            html = open(idx_path, "r", encoding="utf-8").read()
            if os.name != "nt": html = words.adapt("index.html", html)
            html = html.replace("__PP_TOKEN__", ui_token)
            await send_bytes(send, 200, html.encode("utf-8"), "text/html; charset=utf-8")
            return

        if method == "GET" and path.startswith("/assets/"):
            rel = os.path.normpath(path[len("/assets/"):]).replace("\\", "/")
            if rel.startswith("..") or "/" in rel:
                await send_json(send, 404, {"ok": False, "error": "Not found"})
                return
            fpath = os.path.join(assets_root, rel)
            if not os.path.isfile(fpath):
                await send_json(send, 404, {"ok": False, "error": "Asset not found"})
                return
            ext = os.path.splitext(fpath)[1].lower()
            explicit = {
                ".js": "application/javascript; charset=utf-8",
                ".css": "text/css; charset=utf-8",
                ".html": "text/html; charset=utf-8",
                ".svg": "image/svg+xml",
                ".json": "application/json; charset=utf-8",
            }
            ctype = explicit.get(ext) or ((mimetypes.guess_type(fpath)[0] or "application/octet-stream") + "; charset=utf-8")
            data = open(fpath, "rb").read()
            if os.name != "nt" and rel in words.FILES: data = words.adapt(rel, data.decode("utf-8")).encode("utf-8")
            await send_bytes(send, 200, data, ctype)
            return

        # Authenticated API
        if not path.startswith("/api/"):
            await send_json(send, 404, {"ok": False, "error": "Not found"})
            return

        req_tok = hdrs.get(b"x-pp-token", "")
        if not secrets.compare_digest(req_tok, ui_token):
            await send_json(send, 403, {"ok": False, "error": "Unauthorized UI request"})
            return

        try:
            if method != "GET":
                ctrl.touch()
            # Always read the request first, also when it is refused: Windows can throw away an answer that was sent before the rest had arrived
            big = path in ("/api/backup/inspect", "/api/backup/import")
            body = await read_json(receive, backup.MAX_FILE * 3 // 2 if big else 2_000_000) if method in ("POST", "PUT", "PATCH") else {}

            if method == "GET" and path == "/api/state":
                since = int((qs.get("since") or ["0"])[0] or 0)
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state(since_log_seq=since)})
                return

            if method == "POST" and path == "/api/activity":
                await send_json(send, 200, {"ok": True})
                return

            if ctrl.app_locked and path not in ("/api/vault/unlock", "/api/vault/lock", "/api/settings", "/api/system/quit"):
                raise VaultError("PatchPilot is locked")

            # Backup. Import also works before there is a vault: that is how one moves to a new PC
            if method == "POST" and path == "/api/backup/export":
                p = await asyncio.to_thread(ctrl.export_backup, str(body.get("master") or ""), str(body.get("password") or ""), str(body.get("folder") or ""))
                await send_json(send, 200, {"ok": True, "path": p, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/backup/show":
                ctrl.show_backup()
                await send_json(send, 200, {"ok": True})
                return
            if method == "POST" and big:
                try: blob = base64.b64decode(str(body.get("file") or ""), validate=True)
                except ValueError: raise VaultError("The file could not be read") from None
                pw = str(body.get("password") or "")
                if path.endswith("inspect"):
                    res = backup.summary(await asyncio.to_thread(backup.unpack, blob, pw))
                else:
                    given = body.get("folders") if isinstance(body.get("folders"), dict) else None
                    res = await asyncio.to_thread(ctrl.import_backup, blob, pw, str(body.get("mode") or ""), str(body.get("new_master") or ""), given)
                await send_json(send, 200, {"ok": True, "result": res, "state": ctrl.get_state()})
                return

            # Folders. Looking and browsing also works before there is a vault, never on a locked screen
            if method == "POST" and path == "/api/folders/look":
                res = await asyncio.to_thread(ctrl.look_at_folder, str(body.get("path") or ""), str(body.get("what") or "vault"))
                await send_json(send, 200, {"ok": True, "result": res})
                return
            if method == "POST" and path == "/api/folders/browse":
                await send_json(send, 200, {"ok": True, "path": await asyncio.to_thread(ctrl.browse, str(body.get("start") or ""))})
                return
            if method == "POST" and path == "/api/folders":
                left = await asyncio.to_thread(ctrl.set_folders, {k: body[k] for k in ("vault", "backups", "log") if k in body})
                await send_json(send, 200, {"ok": True, "left": left, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/vault/open":
                await asyncio.to_thread(ctrl.open_vault, str(body.get("folder") or ""))
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return

            if method == "POST" and path == "/api/vault/create":
                given = body.get("folders") if isinstance(body.get("folders"), dict) else None
                await asyncio.to_thread(ctrl.create_vault, str(body.get("passphrase", "")), given, body.get("mcp") is not False)
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/vault/unlock":
                await asyncio.to_thread(ctrl.unlock_vault, str(body.get("passphrase", "")))
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/vault/lock":
                ctrl.lock(everything=body.get("everything") is True)
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/settings":
                ctrl.update_settings({k: x for k, x in body.items() if k == "theme"} if ctrl.locked else body)
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return

            # Hosts
            if method == "POST" and path == "/api/hosts/test":
                ctrl.require_unlocked()
                tid = (body.get("type_id") or body.get("kind") or "debian").strip()
                tmeta = next((t for t in TYPES if t["id"] == tid), None)
                kind = tmeta["kind"] if tmeta else tid
                res = await asyncio.to_thread(
                    engine.test_connection,
                    (body.get("address") or "").strip(),
                    kind,
                    (body.get("user") or "root").strip() or "root",
                    int(body.get("port") or 22),
                    body.get("password") or None,
                    body.get("key_pem") or None,
                    bool(body.get("tls_insecure")),
                    str(body.get("conn") or ""),
                )
                await send_json(send, 200, {"ok": True, "result": res})
                return
            if method == "POST" and path == "/api/hosts":
                name = ctrl.add_host(body)
                await send_json(send, 200, {"ok": True, "name": name, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/hosts/scan":
                ctrl.scan_hosts(body.get("names") or [])
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/hosts/discover":
                ctrl.discover_lxc(body.get("names") or [])
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/hosts/snapshot-policy":
                guests = ctrl.set_snapshot_policy(body.get("names") or [], bool(body.get("enabled", True)))
                await send_json(send, 200, {"ok": True, "guests": guests, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/hosts/adopt-key":
                ctrl.adopt_keys(body.get("names") or [])
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/hosts/patch-now":
                ctrl.patch_now(body.get("names") or [], body.get("parts") or None, body.get("cats") or None)
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/hosts/patch-all-guests":
                res = ctrl.request_patch_all_guests(str(body.get("name") or ""), body.get("cats") or None)
                await send_json(send, 200, {"ok": True, "result": res, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/hosts/remove":
                removed = ctrl.remove_hosts(body.get("names") or [])
                await send_json(send, 200, {"ok": True, "removed": removed, "state": ctrl.get_state()})
                return
            if method == "POST" and path.startswith("/api/groups/"):
                ctrl.groups(path[len("/api/groups/"):], body)
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/hosts/check-access":
                res = await asyncio.to_thread(ctrl.check_access, str(body.get("name") or ""))
                await send_json(send, 200, {"ok": True, "result": res, "state": ctrl.get_state()})
                return
            if path.startswith("/api/hosts/"):
                hname = urllib.parse.unquote(path[len("/api/hosts/"):])
                if method == "PUT":
                    ctrl.edit_host(hname, body)
                    await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                    return
                if method == "DELETE":
                    ctrl.remove_hosts([hname])
                    await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                    return

            # Approvals
            if method == "POST" and path == "/api/approvals/request-patch":
                res = ctrl.request_patch(body.get("names") or [], body.get("parts") or None, body.get("cats") or None)
                await send_json(send, 200, {"ok": True, "result": res, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/updates/sort":
                res = ctrl.sort_updates([x for x in body.get("items") or [] if isinstance(x, dict)])
                await send_json(send, 200, {"ok": True, "result": res, "state": ctrl.get_state()})
                return

            # Planned updates and restarts
            if method == "POST" and path == "/api/schedules":
                ctrl.require_unlocked()
                sid = schedule.save(ctrl.v, body, sid=str(body["id"]) if body.get("id") else None)
                await send_json(send, 200, {"ok": True, "id": sid, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/schedules/stop":
                ctrl.require_unlocked()
                ctrl.plans.stop()
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if path.startswith("/api/schedules/"):
                ctrl.require_unlocked()
                sid, _, what = urllib.parse.unquote(path[len("/api/schedules/"):]).partition("/")
                if method == "POST" and what in ("on", "off"): schedule.switch(ctrl.v, sid, what == "on")
                elif method == "POST" and what == "run": await asyncio.to_thread(ctrl.run_schedule, sid)
                elif method == "DELETE" and not what: schedule.delete(ctrl.v, sid)
                else: raise VaultError("Unknown action")
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/approvals/request-reboot":
                res = ctrl.request_reboot(body.get("names") or [])
                await send_json(send, 200, {"ok": True, "result": res, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/approvals/approve":
                ctrl.approve_ids(body.get("ids") or [])
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/approvals/reject":
                n = ctrl.reject_ids(body.get("ids") or [])
                await send_json(send, 200, {"ok": True, "rejected": n, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/approvals/clear-finished":
                n = ctrl.clear_finished_approvals()
                await send_json(send, 200, {"ok": True, "cleared": n, "state": ctrl.get_state()})
                return

            # Snapshots
            if method == "POST" and path == "/api/snapshots/find":
                ctrl.find_snapshots()
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/snapshots/delete":
                ctrl.delete_snapshots(body.get("items") or [])
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return

            # AI Agents & MCP
            if method == "POST" and path == "/api/agents/invite":
                res = await asyncio.to_thread(ctrl.invite_agent, body.get("network") is True)
                await send_json(send, 200, {"ok": True, "result": res, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/agents/confirm":
                key = ctrl.confirm_agent(body)
                await send_json(send, 200, {"ok": True, "id": key, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/agents/decline":
                ctrl.decline_agent(str(body.get("id") or ""))
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if path.startswith("/api/agents/"):
                rest = path[len("/api/agents/"):]
                if method == "PUT" and rest.endswith("/lock"):
                    ctrl.lock_agent(urllib.parse.unquote(rest[:-len("/lock")]), str(body.get("to") or ""))
                    await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                    return
                if method == "PUT" and rest.endswith("/policy"):
                    key = urllib.parse.unquote(rest[:-len("/policy")])
                    ctrl.set_agent_policy(key, str(body.get("policy") or "approve"))
                    await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                    return
                if method == "PUT" and rest.endswith("/perms"):
                    key = urllib.parse.unquote(rest[:-len("/perms")])
                    ctrl.set_agent_perms(key, body.get("perms") or {}, body.get("hosts"))
                    await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                    return
                if method == "DELETE":
                    key = urllib.parse.unquote(rest)
                    ctrl.revoke_agent(key)
                    await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                    return
            if method == "POST" and path == "/api/mcp/enabled":
                ctrl.require_unlocked()
                await asyncio.to_thread(ctrl.set_mcp, body.get("enabled") is True)
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/mcp/network":
                ctrl.require_unlocked()
                await asyncio.to_thread(ctrl.set_network, body.get("enabled") is True, body.get("allow"), body.get("silent") is True)
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path in ("/api/mcp/http", "/api/mcp/trust"):
                ctrl.require_unlocked()
                await asyncio.to_thread(ctrl.set_http if path.endswith("http") else ctrl.set_trust, body.get("enabled") is True)
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/mcp/firewall-remove":
                ctrl.require_unlocked()
                await asyncio.to_thread(firewall.remove)
                ctrl._fw = (0, "")
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/mcp/show-certificate":
                await send_json(send, 200, {"ok": True, "path": ctrl.show_cert_file()})
                return
            if method == "POST" and path == "/api/mcp/self-test":
                res = await asyncio.to_thread(ctrl.mcp_self_test)
                await send_json(send, 200, {"ok": True, "result": res})
                return

            # Alerts, Memory, Logs, System
            if method == "POST" and path == "/api/alerts/ack":
                ctrl.ack_alerts(body.get("idx"))
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/memory":
                ctrl.require_unlocked()
                ctrl.v.add_memory(str(body.get("text") or ""))
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "DELETE" and path.startswith("/api/memory/"):
                ctrl.require_unlocked()
                idx = int(path[len("/api/memory/"):])
                ctrl.v.delete_memory(idx)
                await send_json(send, 200, {"ok": True, "state": ctrl.get_state()})
                return
            if method == "POST" and path == "/api/logs/clear":
                ctrl.clear_logs()
                await send_json(send, 200, {"ok": True})
                return
            if method == "POST" and path == "/api/system/open-log":
                opened = hasattr(os, "startfile") and os.path.exists(ctrl.log_path)
                if opened:
                    os.startfile(ctrl.log_path)
                elif os.name != "nt" and os.path.exists(ctrl.log_path):
                    from . import unix
                    opened = unix.open_file(ctrl.log_path)
                await send_json(send, 200, {"ok": True, "opened": opened})
                return

            if method == "POST" and path == "/api/system/quit":
                quit_app = ctrl.on_quit
                await send_json(send, 200, {"ok": True, "quitting": quit_app is not None})
                if quit_app is not None:
                    threading.Thread(target=quit_app, daemon=True).start()
                return

            await send_json(send, 404, {"ok": False, "error": f"Unknown endpoint: {method} {path}"})
        except VaultError as e:
            status = 423 if "locked" in str(e).lower() else 400
            await send_json(send, status, {"ok": False, "error": words.say(str(e))})
        except Exception as e:
            log.exception("UI API error on %s %s", method, path)
            await send_json(send, 500, {"ok": False, "error": f"{type(e).__name__}: {e}"})

    return asgi


def serve_ui_in_thread(ctrl: AppController, port=None):
    """Start the local authenticated UI HTTP server on 127.0.0.1."""
    import uvicorn

    class UIHandle:
        error = None
        running = False
        server = None
        should_exit = property(
            lambda self: self.server.should_exit if self.server else True,
            lambda self, val: setattr(self.server, "should_exit", val) if self.server else None,
        )

    h = UIHandle()
    h.token = secrets.token_urlsafe(32)
    try:
        h.port = port or _free_local_port()
        asgi = build_asgi(ctrl, h.token, h.port)
        h.server = uvicorn.Server(
            uvicorn.Config(asgi, host="127.0.0.1", port=h.port, log_config=None, access_log=False)
        )
    except Exception as e:
        h.error = f"{type(e).__name__}: {e}"
        log.exception("UI server setup failed")
        return h

    def run():
        try:
            h.server.run()
        except BaseException as e:
            h.error = f"{type(e).__name__}: {e}"
            log.exception("UI server crashed")
        h.running = False

    threading.Thread(target=run, daemon=True).start()
    h.base_url = f"http://127.0.0.1:{h.port}"
    h.url = f"{h.base_url}/?token={h.token}"
    return h


def wait_ui_ready(h, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline and not h.error:
        if getattr(h, "server", None) is not None and h.server.started:
            h.running = True
            return True
        time.sleep(0.05)
    return False
