"""Tests for PatchPilot on macOS and Linux (unix.py, words.py). Run by name: python -m pytest tests/check_unix.py"""
import os, re, shutil, socket, subprocess, sys, time
import pytest
from patchpilot import certs, firewall, folders, link, peer, schedule, ui_server, unix, words
from patchpilot.vault import VaultError
from test_v16 import ASK, KEY, ctrl, rpc, token, tool  # noqa: F401  (ctrl is a fixture)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="macOS and Linux")
LINUX = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux")
ME = unix.program_name(unix.me()) if os.name != "nt" else ""


# ---------- texts
def test_every_text_that_is_exchanged_still_exists():
    for name, pairs in words.FILES.items():
        text = open(os.path.join(ui_server.web_dir(), name), encoding="utf-8").read()
        for old, *_ in pairs: assert old in text, (name, old)


@pytest.mark.parametrize("mac", [False, True])
def test_no_advice_for_windows_is_left(mac):
    text = open(os.path.join(ui_server.web_dir(), "app.js"), encoding="utf-8").read(); new = words.adapt("app.js", text, mac)
    left = [l.strip() for l in new.splitlines() if re.search(r"Windows (account|asks|then|Firewall rules;)|new Windows|If Windows|Answer Windows", l) and not l.strip().startswith("//")]
    assert not left, left
    assert not mac or not re.search(r"\b([Tt]his|another|other) PC\b", new)
    assert new.count("`") == text.count("`") and new.count("{") == text.count("{") and (new.count('"') - text.count('"')) % 2 == 0


def test_the_window_gets_the_right_texts(ctrl):
    import urllib.request
    s = ui_server.serve_ui_in_thread(ctrl); assert ui_server.wait_ui_ready(s)
    js = urllib.request.urlopen(s.base_url + "/assets/app.js").read().decode(); s.should_exit = True
    assert "Windows Firewall rules; Windows asks" not in js and ("this Mac" in js) == unix.MAC


# ---------- folders
def test_folders(tmp_path, monkeypatch):
    assert folders.clean("~/x") == os.path.join(unix.HOME, "x") and folders.clean(f' "{tmp_path}/a/../b/" ') == f"{tmp_path}/b"
    for bad in ("", "PatchPilot", "./x", "/" + "x" * 1000):
        with pytest.raises(VaultError): folders.clean(bad)
    assert folders.kind(str(tmp_path)) == "" and folders.kind("/home/me/Dropbox/x") == "cloud" == folders.kind("/Users/me/Library/CloudStorage/OneDrive-Personal/x")
    with pytest.raises(VaultError, match="cannot write"): folders.prepare("/etc/hosts/x")
    monkeypatch.delenv("PATCHPILOT_DIR", raising=False); assert link.folder() == unix.folder() and link.folder().startswith(unix.HOME)


@LINUX
def test_downloads_with_another_name(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path)); assert unix.downloads() == os.path.join(unix.HOME, "Downloads")
    (tmp_path / "user-dirs.dirs").write_text('# x\nXDG_DESKTOP_DIR="$HOME/Bureau"\nXDG_DOWNLOAD_DIR="$HOME/Téléchargements"\n', "utf-8"); assert unix.downloads() == unix.HOME + "/Téléchargements"


def test_only_the_owner_can_read_the_vault_and_the_keys(ctrl, tmp_path):
    ctrl.v.private = True; ctrl.v._protect(); link.own_key("pp_x", str(tmp_path))
    assert os.stat(ctrl.v.path).st_mode & 0o777 == 0o600 and os.stat(tmp_path).st_mode & 0o777 == 0o700
    assert os.stat(link.key_file(str(tmp_path), ctrl.v.token_key("pp_x"))).st_mode & 0o777 == 0o600


# ---------- which program is calling
class P:
    def __init__(self, path): self.path = path
    def exe(self): return self.path
    def name(self): return "Name"


def test_names_survive_an_update():
    for path, want in (("/home/me/.local/share/claude/versions/2.1.358", "claude"), ("/usr/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe", "claude"),
                       ("/usr/bin/python3.12", "python3.12"), ("/usr/share/code/code", "code"), ("", "name")): assert unix.program_name(P(path)) == want
    if unix.MAC: assert unix.program_name(P("/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper")) == "claude"


def test_program_behind_a_connection(ctrl):
    with socket.create_connection(("127.0.0.1", ctrl.srv.port), timeout=5) as s:
        time.sleep(0.2); names = unix.chain(s.getsockname()[1], ctrl.srv.port); print(names); assert names[0] == ME and len(names) > 1
        t = time.perf_counter(); assert {peer.program(s.getsockname()[1], ctrl.srv.port) for _ in range(5)} == {ME}
        each = (time.perf_counter() - t) / 5; print(f"{each * 1000:.0f} ms"); assert each < 0.5
    assert peer.program(1, 2) == ""


def test_another_program_cannot_use_the_token(ctrl):
    inv = ctrl.invite_agent(); mine = f"{token(inv)}.{KEY}"; rpc(ctrl, mine); ctrl.confirm_agent({"id": inv["id"], **ASK})
    curl = lambda: subprocess.run(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "-H", f"Authorization: Bearer {mine}", "-H", "Content-Type: application/json", "-H", "Accept: application/json, text/event-stream",
                                   "-d", '{"jsonrpc":"2.0","id":1,"method":"ping"}', ctrl.srv.url], capture_output=True, text=True, timeout=30).stdout
    assert curl() == "403"; a = ctrl.get_state()["agents"][0]
    assert a["blocked"]["place"] == words.say("curl on this PC") and a["lock"]["place"] == words.say(f"{ME} on this PC")
    ctrl.lock_agent(inv["id"], "blocked"); assert curl() == "200" and tool(ctrl, mine) == 403


# ---------- this PC
def test_this_pc_is_never_restarted(ctrl, monkeypatch):
    add = lambda n, a, kind="debian", port=22: ctrl.v.add_host(n, a, kind, "root", port, password="x")
    add("me", "127.0.0.1"); add("name", certs.pc_name()); add("vm", "localhost", port=2222); add("far", "10.99.99.9"); add("mt", "127.0.0.1", "mikrotik"); add("win", "127.0.0.1", "windows")
    monkeypatch.setattr(unix, "_listeners", lambda port: {22: {0}, 2222: {1000}}.get(port, set()))
    got = {n for n in ("me", "name", "vm", "far", "mt", "win") if schedule.this_pc(ctrl.v.host(n))}
    assert got == (set() if unix.MAC else {"me", "name"})      # PatchPilot does not patch Macs, so there it is always a virtual machine


@LINUX
def test_who_listens():
    with socket.create_server(("127.0.0.1", 0)) as s: assert unix._listeners(s.getsockname()[1]) == {os.getuid()}


def test_the_pc_stays_awake_only_meanwhile(monkeypatch):
    if not shutil.which("caffeinate" if unix.MAC else "systemd-inhibit"): pytest.skip("not here")
    started = []; real = subprocess.Popen; monkeypatch.setattr(unix.subprocess, "Popen", lambda *a, **k: started.append(real(*a, **k)) or started[-1])
    with schedule.awake(): time.sleep(0.3); print("still running:", started[0].poll())
    assert started[0].poll() is not None


def test_certificates_and_clean_environment(monkeypatch):
    monkeypatch.delenv("SSL_CERT_FILE", raising=False); monkeypatch.setenv("DISPLAY", ":9"); monkeypatch.delenv("QTWEBENGINE_DISABLE_SANDBOX", raising=False)
    unix.prepare(); assert os.path.isfile(os.environ["SSL_CERT_FILE"]) and "SSL_CERT_FILE" not in unix.clean_env()
    monkeypatch.setenv("LD_LIBRARY_PATH", "/bundle"); monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/before"); assert unix.clean_env()["LD_LIBRARY_PATH"] == "/before"


# ---------- the certificate
@LINUX
def test_trust(ctrl, monkeypatch):
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode: pytest.skip("needs sudo")
    monkeypatch.setattr(unix, "ADMIN", ["sudo", "-n"]); ca = ctrl.srv.ca; assert not certs.is_trusted(ca)
    try: ctrl.set_trust(True); assert certs.is_trusted(ca) and subprocess.run(["curl", "-s", "-o", "/dev/null", ctrl.srv.url], env=unix.clean_env()).returncode == 0
    finally: ctrl.set_trust(False)
    assert not certs.is_trusted(ca)
    monkeypatch.setattr(unix, "ADMIN", ["false"])
    with pytest.raises(VaultError, match="cancelled"): ctrl.set_trust(True)


# ---------- strangers in the network (tried out with a second machine in check_silence.py)
def test_the_firewall_rule(monkeypatch):
    text = unix._rules(8780, ["10.0.0.8", "10.0.0.0/24", "192.168.1.7"]); assert "ip saddr != { 10.0.0.0/24, 192.168.1.7/32 } drop" in text and text.count("dport 8780") == 2
    assert firewall.status(8780, ["10.0.0.8"]) == "missing"; monkeypatch.setattr(unix, "ADMIN", ["false"])
    if unix.MAC: firewall.apply(8780, ["10.0.0.8"]); return      # there is none; the window does not offer it
    with pytest.raises(VaultError, match="cancelled"): firewall.apply(8780, ["10.0.0.8"])
    monkeypatch.setattr(unix, "ADMIN", ["no-such-program"])
    with pytest.raises(VaultError, match="no-such-program"): firewall.apply(8780, ["10.0.0.8"])


def test_the_port_is_free_again_at_once(ctrl):
    port = ctrl.srv.port
    for i in range(4): ctrl.set_network(True, [f"10.0.0.{i + 8}"]); assert ctrl.srv.port == port