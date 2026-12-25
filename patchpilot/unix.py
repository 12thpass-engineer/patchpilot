"""What PatchPilot needs from macOS and Linux. On Windows nothing here is used: the other modules ask for it only where os.name is not "nt"."""
import contextlib, ctypes, json, logging, os, re, shutil, socket, ssl, subprocess, sys, tempfile, threading, time

MAC = sys.platform == "darwin"
HOME = os.path.expanduser("~")
BUNDLES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/var/lib/ca-certificates/ca-bundle.pem", "/etc/ssl/cert.pem")
SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh", "tcsh", "csh", "env", "login"}      # they only start others


def folder():
    """PatchPilot's own folder. A fixed place, because apps in a sandbox change the variables that would name another one."""
    return os.path.join(HOME, "Library/Application Support/PatchPilot" if MAC else ".local/share/PatchPilot")


# ---------- starting other programs
def clean_env():
    """The environment as it was before the packed app added its own libraries. Other programs must not load those."""
    env = dict(os.environ)
    for k in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"):
        if getattr(sys, "frozen", False): env.pop(k, None)
        if k + "_ORIG" in env: env[k] = env.pop(k + "_ORIG")
    for k in ("SSL_CERT_FILE",):
        if env.get(k) == _own.get(k): env.pop(k, None)
    return env


_own = {}                                                        # variables PatchPilot has set for itself


def _start(*cmd):
    try: subprocess.Popen(cmd, env=clean_env(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError: return False
    return True


def open_file(path):
    return _start("open" if MAC else "xdg-open", path)


def show_file(path):
    """The folder with this file, in Finder with the file selected."""
    return _start("open", "-R", path) if MAC else _start("xdg-open", os.path.dirname(path))


def open_window(url):
    """Without a window of its own: a browser window, if possible one without address bar."""
    names = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable", "brave-browser")
    found = [shutil.which(n) for n in names] if not MAC else ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
    return any(_start(exe, f"--app={url}") for exe in found if exe and os.path.isfile(exe)) or open_file(url)


def downloads():
    """The Downloads folder. On Linux it can have a translated name, or be somewhere else."""
    try:
        with open(os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config"), "user-dirs.dirs"), encoding="utf-8") as f:
            if m := re.search(r'^XDG_DOWNLOAD_DIR="(.+)"', f.read(), re.M):
                path = m[1].replace("$HOME", HOME)
                if os.path.isabs(path): return path.rstrip("/") or HOME
    except (OSError, ValueError): pass
    return os.path.join(HOME, "Downloads")


# ---------- before the window opens
def _sandbox_works():
    """Can this account make the closed rooms in which the window's page is drawn? Some systems (Ubuntu since 23.10, containers) forbid it."""
    if os.geteuid() == 0: return False
    pid = os.fork()
    if pid == 0:
        try:
            unshare = ctypes.CDLL(None, use_errno=True).unshare
            os._exit(0 if unshare(0x10000000) == 0 and unshare(0x20000000 | 0x40000000) == 0 else 1)      # a user space of its own, and in it processes and network
        finally: os._exit(1)
    return os.waitpid(pid, 0)[1] == 0


def prepare():
    """Called once at the start of the app."""
    if not os.environ.get("SSL_CERT_FILE"):                     # the packed Python looks for certificates where they were on the PC that packed it
        file = next((b for b in BUNDLES if not MAC and os.path.isfile(b)), "")
        if not file:
            import certifi
            file = certifi.where()
        os.environ["SSL_CERT_FILE"] = _own["SSL_CERT_FILE"] = file
    if MAC: return
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")): raise SystemExit("PatchPilot has a window, so it needs a desktop. There is none here.")
    # The window only ever shows PatchPilot's own page from this PC, so it is better without that sandbox than not at all
    if "QTWEBENGINE_DISABLE_SANDBOX" not in os.environ and not _sandbox_works(): os.environ["QTWEBENGINE_DISABLE_SANDBOX"] = "1"


def window_options():
    if MAC: return {}
    from . import ui_server
    return {"gui": "qt", "icon": os.path.join(ui_server.web_dir(), "icon.png")}


def program_place():
    """macOS runs an app that was not moved out of Downloads or its disk image from a changing place, where AI apps would not find it again."""
    if MAC and re.search(r"/AppTranslocation/|^/Volumes/", sys.executable) and getattr(sys, "frozen", False):
        from .vault import VaultError
        raise VaultError("First move PatchPilot into the Applications folder, close it, and open it from there. macOS runs it from a temporary place now, and AI apps could not find it there again.")


def ask(win, text):
    """A question from the window itself. True: yes."""
    return bool(win.create_confirmation_dialog("PatchPilot", text))


def wait_in_browser(url, ctrl):
    """No window at all is possible: show the page in the browser and stay until somebody ends PatchPilot."""
    open_window(url); print(f"PatchPilot is open in your browser. Press Ctrl+C here to close it.\n{url}", flush=True)
    done = []; ctrl.on_quit = lambda: done.append(1)
    with contextlib.suppress(KeyboardInterrupt):
        while not done: time.sleep(0.5)


# ---------- this PC
_name = []


def pc_name():
    """The name of this PC. A Mac's host name can change with the network it is in, so the name from its sharing settings is used."""
    if not _name:
        name = ""
        if MAC:
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                name = subprocess.run(["/usr/sbin/scutil", "--get", "LocalHostName"], capture_output=True, text=True, timeout=5).stdout.strip()
        _name.append((name or socket.gethostname()).lower().split(".")[0] or "localhost")
    return _name[0]


def addresses():
    """This PC's IPv4 addresses, without those of networks that only exist inside it (containers, virtual machines)."""
    try: import psutil
    except ImportError: return []
    return [a.address for name, all in psutil.net_if_addrs().items() if not re.match(r"docker|br-|veth|virbr|vmnet|bridge|lxc|cni|podman", name) for a in all if a.family == socket.AF_INET]


def _listeners(port):
    """User ids of the programs that wait for connections at this port."""
    out = set()
    for file in ("/proc/net/tcp", "/proc/net/tcp6"):
        with contextlib.suppress(OSError):
            with open(file) as f:
                for row in map(str.split, list(f)[1:]):
                    if row[3] == "0A" and int(row[1].rsplit(":", 1)[1], 16) == port: out.add(int(row[7]))
    return out


def own_ssh(address, port):
    """Does this address lead to the PC PatchPilot runs on? A virtual machine or container can answer at an address of this PC too; if an
    ordinary user runs it, that shows. Otherwise it is taken for this PC, which is never restarted."""
    if MAC: return False
    from . import certs
    a = str(address).lower()
    if not (a.startswith("127.") or a in ("::1", *certs.own_names())):
        try:
            import psutil
            if a not in {x.address.split("%")[0] for l in psutil.net_if_addrs().values() for x in l}: return False
        except ImportError: return False
    return 0 in _listeners(int(port or 22))


@contextlib.contextmanager
def awake():
    """Keeps this PC from falling asleep meanwhile."""
    cmd = ["caffeinate", "-i", "-w", str(os.getpid())] if MAC else ["systemd-inhibit", "--what=sleep:idle", "--who=PatchPilot", "--why=Planned updates are running", "cat"]
    try: p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=clean_env())
    except OSError: p = None
    try: yield
    finally:
        if p:
            p.stdin.close(); p.terminate()                       # "cat" ends with its input, also if PatchPilot is killed
            with contextlib.suppress(subprocess.TimeoutExpired): p.wait(5)


def kind(path):
    """"network", "removable" or "" for a folder, by the drive it is on."""
    top = os.path.abspath(path)
    while not os.path.exists(top) and os.path.dirname(top) != top: top = os.path.dirname(top)
    best = ("", "")
    try: rows = subprocess.run(["/sbin/mount"], capture_output=True, text=True, timeout=5).stdout if MAC else open("/proc/self/mounts", encoding="utf-8", errors="replace").read()
    except (OSError, subprocess.SubprocessError): return ""
    for row in rows.splitlines():
        if MAC: m = re.match(r".* on (/.*?) \((\w+)", row); at, fs = m.groups() if m else ("", "")
        else: at, fs = row.split(" ")[1:3]; at = at.replace("\\040", " ")
        if at and (top == at or top.startswith(at.rstrip("/") + "/")) and len(at) >= len(best[0]): best = (at, fs)
    if best[1] in ("nfs", "nfs4", "cifs", "smb3", "smbfs", "afpfs", "webdav", "davfs", "9p", "fuse.sshfs", "fuse.rclone"): return "network"
    return "removable" if best[0].startswith(("/Volumes/", "/media/", "/run/media/")) else ""


# ---------- which program is calling (see peer.py)
def program_name(p):
    """A name that stays the same after an update: 'claude' for .../Claude.app/... and for .../claude/versions/2.1.358"""
    import psutil
    try: path = p.exe()
    except (psutil.Error, OSError): path = ""
    if not path: return p.name().lower()
    if MAC and (m := re.match(r"(?:.*?/)?([^/]+)\.app/", path)): return m[1].lower()
    parts = [x for x in path.split("/") if x]
    while len(parts) > 1 and (parts[-1] == "versions" or re.fullmatch(r"v?\d+(\.\d+)+\S*", parts[-1])): parts.pop()
    return parts[-1].lower().removesuffix(".exe")


def chain(port, server):
    """The program whose connection goes from `port` to `server` on this PC, the one that started it, and so on."""
    import psutil
    for pid in reversed(psutil.pids()):
        try:
            p = psutil.Process(pid)
            if any(c.laddr and c.raddr and c.laddr.port == port and c.raddr.port == server for c in p.net_connections("tcp")): break
        except (psutil.Error, OSError): continue                 # it has just ended, or belongs to somebody else
    else: return []
    out = []
    while p is not None and p.pid > 1:
        try: out.append(program_name(p)); p = p.parent()
        except (psutil.Error, OSError): break
    return out


# ---------- asking for an administrator (Linux)
ADMIN = ["pkexec"]                                               # shows the desktop's question for an administrator's password


def _run(cmd):
    from .vault import VaultError
    try: return subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=clean_env(), stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired: raise VaultError("The system got no answer to its question. Try again.") from None
    except OSError: raise VaultError(f"This system has no {cmd[0]}, so PatchPilot cannot ask for an administrator.") from None


def _as_admin(script, **env):
    return _run([*ADMIN, "/usr/bin/env", *(f"{k}={x}" for k, x in env.items()), "/bin/sh", "-c", "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n" + script])


# ---------- strangers in the network get no answer (Linux). A rule of its own beside whatever firewall there is; it only ever closes
# PatchPilot's port to others and opens nothing. macOS has no such rules that a program could set without changing the whole system.
RULES, SERVICE = "/etc/patchpilot.nft", "patchpilot-firewall"
_SET_RULES = f"""set -e
nft=$(command -v nft) && command -v systemctl > /dev/null || exit 3
printf '%s\\n' "$RULES" > {RULES}.new; chmod 644 {RULES}.new; "$nft" -c -f {RULES}.new; mv {RULES}.new {RULES}
cat > /etc/systemd/system/{SERVICE}.service <<EOF
[Unit]
Description=PatchPilot: its port is silent for everybody who is not on the list
After=nftables.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nft -f {RULES}
ExecStop=$nft delete table inet patchpilot
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload; systemctl enable -q {SERVICE}; systemctl restart {SERVICE}"""
_REMOVE_RULES = f"systemctl disable -q --now {SERVICE} 2> /dev/null; rm -f {RULES} /etc/systemd/system/{SERVICE}.service; systemctl daemon-reload"


def _rules(port, allow):
    import ipaddress
    nets = ", ".join(map(str, ipaddress.collapse_addresses(ipaddress.ip_network(a) for a in allow)))
    return f"""# Made by PatchPilot for port {int(port)} and {nets}
table inet patchpilot
delete table inet patchpilot
table inet patchpilot {{
  chain input {{
    type filter hook input priority -5; policy accept;
    iifname "lo" accept
    tcp dport {int(port)} ip saddr != {{ {nets} }} drop
    tcp dport {int(port)} meta nfproto ipv6 drop
  }}
}}"""


def firewall_status(port, allow):
    """As in firewall.py: "on", "old" or "missing"."""
    if MAC or not allow: return "missing"
    try:
        with open(RULES, encoding="utf-8") as f: now = f.read().strip()
        if subprocess.run(["systemctl", "is-active", "-q", SERVICE], env=clean_env(), timeout=10).returncode: return "missing"
    except (OSError, subprocess.SubprocessError): return "missing"
    return "on" if now == _rules(port, allow) else "old"


def firewall_apply(port, allow):
    from .vault import VaultError
    if MAC or firewall_status(port, allow) == "on": return
    r = _as_admin(_SET_RULES, RULES=_rules(port, allow))
    if firewall_status(port, allow) == "on": return
    if r.returncode == 3: raise VaultError("PatchPilot needs nftables and systemd for this. Turn on the access without the silent part, or block the port in your own firewall.")
    raise VaultError("The firewall was not changed: the question for the password was cancelled, or the system refused it.")


def firewall_remove():
    if not MAC: _as_admin(_REMOVE_RULES)

# ---------- trusting PatchPilot's certificate
_LINUX_TRUST = """set -e
for x in "/usr/local/share/ca-certificates update-ca-certificates" "/etc/pki/ca-trust/source/anchors update-ca-trust" "/etc/pki/trust/anchors update-ca-certificates" "/etc/ca-certificates/trust-source/anchors update-ca-trust"; do
  set -- $x; if [ -d "$1" ] && command -v "$2" >/dev/null; then
    if [ -n "$CERT" ]; then printf '%s\\n' "$CERT" > "$1/patchpilot.crt"; chmod 644 "$1/patchpilot.crt"; else rm -f "$1/patchpilot.crt"; fi
    "$2" >/dev/null 2>&1; exit 0; fi
done
exit 3"""


def is_trusted(ca):
    if MAC:
        with tempfile.NamedTemporaryFile("w", suffix=".crt") as f:
            f.write(ca); f.flush()
            try: return subprocess.run(["/usr/bin/security", "verify-cert", "-c", f.name, "-l", "-L", "-q"], capture_output=True, timeout=15).returncode == 0
            except (OSError, subprocess.SubprocessError): return False
    body = "".join(l for l in ca.split() if l and not l.startswith("-") and not l.endswith("-----") and l not in ("BEGIN", "END"))
    for file in BUNDLES:
        with contextlib.suppress(OSError):
            with open(file, encoding="utf-8", errors="replace") as f: return body in "".join(f.read().split())
    return False


def _linux_trust(ca):
    return _as_admin(_LINUX_TRUST, CERT=ca)


def trust(ca, path):
    from .vault import VaultError
    if is_trusted(ca): return
    r = _run(["/usr/bin/security", "add-trusted-cert", "-r", "trustRoot", "-k", os.path.join(HOME, "Library/Keychains/login.keychain-db"), path]) if MAC else _linux_trust(ca)
    if is_trusted(ca): return
    raise VaultError("This Linux keeps its certificates in a place PatchPilot does not know. Add the certificate yourself (Show file)." if r.returncode == 3 and not MAC else
                     "The certificate is not trusted: the question for the password was cancelled, or the system refused it.")


def untrust(ca):
    from .vault import VaultError
    if not is_trusted(ca): return
    if MAC:
        import hashlib
        with tempfile.NamedTemporaryFile("w", suffix=".crt") as f:
            f.write(ca); f.flush(); _run(["/usr/bin/security", "remove-trusted-cert", f.name])
        _run(["/usr/bin/security", "delete-certificate", "-Z", hashlib.sha1(ssl.PEM_cert_to_DER_cert(ca)).hexdigest().upper()])
    else: _linux_trust("")
    if is_trusted(ca): raise VaultError("The certificate is still trusted: the question for the password was cancelled, or an administrator installed it.")


# ---------- the window
def on_window_thread(win, fn):
    end = time.time() + 20
    while win.native is None and time.time() < end: time.sleep(0.05)      # it is just being made
    if MAC:
        from PyObjCTools import AppHelper
        AppHelper.callAfter(fn)
    else: win.native.create_window_trigger.emit(fn)


def evaluate(win, js, timeout=15):
    """The value of a JavaScript expression in the window. The window library does this with eval(), which PatchPilot's page forbids."""
    got, done = [], threading.Event()
    text = "(function () { try { return JSON.stringify([(" + js + ")]); } catch (e) { return JSON.stringify({ error: String(e) }); } })()"

    def answer(value, error=None): got.append(value); done.set()

    def run():
        try:
            if MAC:
                from webview.platforms.cocoa import BrowserView
                BrowserView.instances[win.uid].webview.evaluateJavaScript_completionHandler_(text, answer)
            else: win.native.webview.page().runJavaScript(text, 0, answer)
        except Exception as e: got.append(json.dumps({"error": repr(e)})); done.set()
    win.events.loaded.wait(20); on_window_thread(win, run)      # a question asked before the page is there would get lost
    if not done.wait(timeout): raise TimeoutError("the window does not answer")
    r = json.loads(got[0]) if got[0] else [None]                 # nothing: the page is just being loaded
    if isinstance(r, dict): raise RuntimeError(r["error"])
    return r[0]


def adopt(win):
    win.evaluate_js = lambda js: evaluate(win, js)
    return win


# ---------- for the check of the built app (gui.smoke)
def me():
    import psutil
    return psutil.Process()


def picture(win, path):
    """A picture of the window, to look at after the check."""
    if MAC: return
    done = []; on_window_thread(win, lambda: done.append(win.native.grab().save(path)))
    while not done: time.sleep(0.1)


def press_close(win):
    """What happens when somebody clicks the button that closes the window."""
    on_window_thread(win, (lambda: win.native.performClose_(None)) if MAC else win.native.close)


def answer_dialog(win):
    """Press the main button of the folder dialog if it is open. Returns whether it was."""
    seen = []

    def look():
        if MAC:
            import AppKit
            w = AppKit.NSApp.modalWindow()
            if w is not None:                                    # macOS lets no program press the button, so the dialog is ended from outside
                seen.append(1); AppKit.NSApp.stopModalWithCode_(1); w.orderOut_(None)
                AppKit.NSApp.postEvent_atStart_(AppKit.NSEvent.otherEventWithType_location_modifierFlags_timestamp_windowNumber_context_subtype_data1_data2_(
                    AppKit.NSEventTypeApplicationDefined, (0, 0), 0, 0, 0, None, 0, 0, 0), True)      # it looks only when something happens
        else:
            from qtpy.QtWidgets import QApplication
            w = QApplication.activeModalWidget()
            if w is not None: seen.append(1); w.accept()
    on_window_thread(win, look); time.sleep(0.7)
    return bool(seen)


# Texts that do not fit, and words that only make sense on Windows. The window is small here, as on a small laptop.
LOOK_CHECK = """(function () {
  var bad = [];
  function look(name) {
    var e = document.documentElement, t = document.body.innerText;
    if (e.scrollWidth > innerWidth + 1) bad.push(name + ": wider than the window");
    document.querySelectorAll("button, .row-title, .nav-label, h1, h2").forEach(function (b) {
      if (b.offsetParent && b.clientWidth && b.scrollWidth > b.clientWidth + 2 && getComputedStyle(b).textOverflow !== "ellipsis") bad.push(name + ": cut off '" + b.textContent.trim().slice(0, 40) + "'");
    });
    var w = t.match(/.{0,30}(Windows (Firewall|account|asks|then)|new Windows|\\.exe).{0,20}/); if (w) bad.push(name + ": says '" + w[0] + "'");
  }
  ["home", "updates", "machines", "approvals", "ai", "schedule", "snapshots", "settings"].forEach(function (v) { PP.go(v); look(v); });
  [["allowed devices", function () { PP.setNetwork(true); }], ["folders", function () { PP.changeFolders(); }], ["add machine", function () { PP.openAddMachine(); }],
   ["schedule", function () { PP.newSchedule(); }], ["trust", function () { PP.setTrust(true); }]].forEach(function (x) { x[1](); look(x[0]); PP.closeModal(); });
  return bad.length ? bad.join("; ") : "ok";
})()"""
