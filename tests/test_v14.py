"""Tests for v0.14: encrypted backups, separate locks for the app and the MCP server, and the list of allowed addresses."""
import base64, json, os, socket, time, types, urllib.error, urllib.request
import pytest
from patchpilot import backup, engine, firewall, gui, mcp_server, ui_server
from patchpilot.vault import Vault, VaultError
from test_v13 import PW, controller

BPW = "backup password 1"


@pytest.fixture
def ctrl(tmp_path):
    c = controller(tmp_path); c.create_vault(PW); assert mcp_server.wait_ready(c.srv), c.srv.error
    c.v.add_group("Home"); c.v.add_host("pve", "10.0.0.2", "proxmox", "root", password="S3CRET-LOGIN", extra={"group": "Home"})
    c.v.add_host("web", "via pve", "debian", "root", extra={"parent": "pve", "vmid": 101, "guest_type": "ct", "via": "pct"})
    c.v.add_memory("patch at night")
    yield c
    c.shutdown()


@pytest.fixture
def api(ctrl):
    s = ui_server.serve_ui_in_thread(ctrl); assert ui_server.wait_ui_ready(s)
    def call(method, path, body=None):
        r = urllib.request.Request(s.base_url + path, json.dumps(body or {}).encode() if method != "GET" else None,
                                   {"X-PP-Token": s.token, "Content-Type": "application/json"}, method=method)
        try: x = urllib.request.urlopen(r, timeout=30); return x.status, json.loads(x.read())
        except urllib.error.HTTPError as e: return e.code, json.loads(e.read())
    yield call
    s.should_exit = True


# ---------- backup
def test_backup_file_is_encrypted_and_tamper_proof(ctrl):
    blob = backup.pack(ctrl.v, {}, BPW)
    assert blob[:8] == b"PPBACKUP" and not any(x in blob for x in (b"S3CRET-LOGIN", b"pve", b"hosts", b"10.0.0.2"))
    assert backup.pack(ctrl.v, {}, BPW)[9:] != blob[9:]                                       # new salt and nonce every time
    assert backup.unpack(blob, BPW)["data"]["hosts"]["pve"]["password"] == "S3CRET-LOGIN"
    with pytest.raises(VaultError, match="Wrong backup password"): backup.unpack(blob, BPW + "x")
    for i in (10, 30, 60, len(blob) - 1):
        with pytest.raises(VaultError): backup.unpack(blob[:i] + bytes([blob[i] ^ 1]) + blob[i + 1:], BPW)
    for bad in (b"", b"PK\x03\x04" + b"0" * 100, blob[:20]):
        with pytest.raises(VaultError, match="not a PatchPilot backup"): backup.unpack(bad, BPW)
    with pytest.raises(VaultError, match="newer"): backup.unpack(blob[:8] + b"\x02" + blob[9:], BPW)
    with pytest.raises(VaultError, match="12 characters"): backup.pack(ctrl.v, {}, "short")


def test_move_to_another_pc(ctrl, api, tmp_path):
    tok = ctrl.v.create_agent("claude", "*", 30, perms={"command": "ask"}); ctrl.settings.update(theme="light", allow=["10.0.0.8"], lan=True)
    out = tmp_path / "out"; out.mkdir()
    code, r = api("POST", "/api/backup/export", {"master": "not my passphrase", "password": BPW, "folder": str(out)}); assert code == 400 and not list(out.iterdir())
    code, r = api("POST", "/api/backup/export", {"master": PW, "password": BPW, "folder": str(out)}); assert code == 200, r
    blob = open(r["path"], "rb").read(); assert r["path"].endswith(".ppbackup") and b"S3CRET" not in blob
    new = tmp_path / "new-pc"; new.mkdir(); c = controller(new)
    s = ui_server.serve_ui_in_thread(c); assert ui_server.wait_ui_ready(s)
    def post(path, body):
        q = urllib.request.Request(s.base_url + path, json.dumps(body).encode(), {"X-PP-Token": s.token})
        try: return json.loads(urllib.request.urlopen(q, timeout=30).read())
        except urllib.error.HTTPError as e: return json.loads(e.read())
    try:
        f = {"file": base64.b64encode(blob).decode(), "password": BPW}
        seen = post("/api/backup/inspect", f); assert seen["result"]["hosts"] == ["pve", "web"] and seen["result"]["apps"] == ["claude"] and "S3CRET" not in str(seen)
        assert not post("/api/backup/import", {**f, "password": "wrong password", "new_master": "another passphrase"})["ok"] and not c.v.data
        assert not post("/api/backup/import", {**f, "new_master": "short"})["ok"]
        got = post("/api/backup/import", {**f, "new_master": "another passphrase"}); assert got["ok"], got
        st = got["state"]
        assert not st["locked"] and st["onboarded"] and st["theme"] == "light" and [h["name"] for h in st["hosts"]] == ["pve", "web"] and "S3CRET" not in str(got)
        assert c.v.host("pve")["password"] == "S3CRET-LOGIN" and not st["mcp"]["lan"]           # a new PC never starts open to the network
        assert mcp_server.self_test(c.srv.url, tok, ca=c.srv.ca)[0]
        w = Vault(c.vault_path); w.unlock("another passphrase"); assert w.data["memory"] == ["patch at night"]
    finally: s.should_exit = True; c.shutdown()


def test_import_add_and_replace(ctrl, tmp_path):
    blob = backup.pack(ctrl.v, {}, BPW)
    ctrl.v.host("pve")["password"] = "newer"; ctrl.v.add_host("extra", "10.0.0.9", "debian", "root", password="x")
    del ctrl.v.data["hosts"]["web"]; ctrl.v.rename_group("Home", "HOME")
    assert ctrl.import_backup(blob, BPW, "add") == {"added": 1, "skipped": ["pve"]}
    assert ctrl.v.host("pve")["password"] == "newer" and set(ctrl.v.data["hosts"]) == {"pve", "web", "extra"} and ctrl.v.data["groups"] == ["HOME"]
    aid = engine.request_patch(ctrl.v, "extra"); ctrl.v.data["pending"][aid]["status"] = "running"
    with pytest.raises(VaultError, match="Wait"): ctrl.import_backup(blob, BPW, "replace")
    ctrl.v.data["pending"][aid]["status"] = "done"
    ctrl.import_backup(blob, BPW, "replace")
    assert set(ctrl.v.data["hosts"]) == {"pve", "web"} and ctrl.v.host("pve")["password"] == "S3CRET-LOGIN" and ctrl.v.data["pending"] == {}
    old = Vault(ctrl.vault_path + ".before-import.bak"); old.unlock(PW); assert "extra" in old.data["hosts"]
    ctrl.lock(); ctrl.unlock_vault(PW); assert mcp_server.wait_ready(ctrl.srv)


# ---------- two locks
def test_mcp_server_outlives_the_app_lock(ctrl, api):
    tok = ctrl.v.create_agent("claude", "*", 1); works = lambda: mcp_server.self_test(ctrl.srv.url, tok, ca=ctrl.srv.ca)[0]
    assert api("POST", "/api/settings", {"mcp_keep": 60})[1]["state"]["mcp_keep"] == 60
    api("POST", "/api/settings", {"mcp_keep": 61}); assert ctrl.settings["mcp_keep"] == 60
    now = time.time(); ctrl.last_active = now - 31 * 60; ctrl._lock_check(now)
    assert ctrl.app_locked and not ctrl.v.locked and works()
    ctrl.add_log("pve", "info", "secret work")
    st = api("GET", "/api/state")[1]["state"]
    assert st["locked"] and st["mcp_open"] and st["mcp_until"] > now + 3500
    assert not any(k in st for k in ("hosts", "agents", "audit", "pending")) and st["logs"] == [] and st["jobs"] == [] and "pve" not in json.dumps(st)
    for method, path, body in (("POST", "/api/hosts/scan", {"names": ["pve"]}), ("POST", "/api/approvals/approve", {"ids": []}), ("POST", "/api/agents", {}),
                               ("POST", "/api/backup/export", {"master": PW, "password": BPW}), ("POST", "/api/mcp/network", {"enabled": True, "allow": ["10.0.0.8"]}),
                               ("DELETE", "/api/hosts/pve", {}), ("POST", "/api/logs/clear", {}), ("GET", "/api/anything", None)):
        assert api(method, path, body)[0] == 423, path
    api("POST", "/api/settings", {"mcp_keep": -1, "autolock": 0, "theme": "light"})
    assert ctrl.settings["mcp_keep"] == 60 and ctrl.settings["theme"] == "light"                # nobody loosens the locks from the locked screen
    assert api("POST", "/api/vault/unlock", {"passphrase": "wrong wrong wrong"})[0] == 400 and ctrl.app_locked
    st = api("POST", "/api/vault/unlock", {"passphrase": PW})[1]["state"]
    assert not st["locked"] and any("secret work" in l["text"] for l in st["logs"])
    api("POST", "/api/vault/lock"); at = ctrl.app_locked_at
    ctrl._lock_check(at + 3599); assert works()
    aid = engine.request_patch(ctrl.v, "pve"); ctrl.v.data["pending"][aid]["status"] = "running"
    ctrl._lock_check(at + 3601); assert works()                                                # running work is finished first
    ctrl.v.data["pending"][aid]["status"] = "done"
    ctrl._lock_check(at + 3602); assert ctrl.v.locked and not ctrl.app_locked and not works()
    assert api("POST", "/api/vault/unlock", {"passphrase": PW})[0] == 200 and works()


def test_lock_choices(ctrl, api):
    ctrl.lock(); assert ctrl.v.locked; ctrl.unlock_vault(PW)                                    # as before, unless the owner chooses otherwise
    ctrl.settings["mcp_keep"] = -1; ctrl.lock(); ctrl._lock_check(time.time() + 10**8); assert ctrl.app_locked and not ctrl.v.locked
    api("POST", "/api/vault/lock", {"everything": True}); assert ctrl.v.locked and not ctrl.app_locked
    ctrl.unlock_vault(PW); ctrl.set_mcp(False); ctrl.lock(); assert ctrl.v.locked                # no MCP server, nothing to keep open


def test_closing_question_names_no_machine_on_a_locked_screen(ctrl, monkeypatch):
    aid = engine.request_patch(ctrl.v, "pve"); ctrl.v.data["pending"][aid]["status"] = "running"
    ctrl.settings["mcp_keep"] = 60; ctrl.lock(); asked = []
    class Closing:
        def __iadd__(self, f): return self
    win = types.SimpleNamespace(events=types.SimpleNamespace(closing=Closing()), evaluate_js=lambda js: (asked.append(js), "shown")[1])
    assert gui.CloseGuard(ctrl, win).on_closing() is False
    end = time.time() + 5
    while not asked and time.time() < end: time.sleep(0.02)
    assert "one of your machines" in asked[0] and "pve" not in asked[0]


# ---------- WinRM (the real thing is in test_real_systems.py)
def test_winrm_machines(ctrl, monkeypatch):
    from patchpilot import ssh, winrm
    assert winrm.self_check(); monkeypatch.setattr(ctrl, "scan_hosts", lambda *a, **k: None)
    with pytest.raises(VaultError, match="password"): ctrl.add_host({"type_id": "windows-pc", "name": "a", "address": "10.0.0.7", "key_pem": "k", "conn": "winrm"})
    ctrl.add_host({"type_id": "windows-pc", "name": "win", "address": "10.0.0.7", "user": "me", "port": 5986, "password": "pw", "conn": "winrm"})
    ctrl.add_host({"type_id": "debian", "name": "lin", "address": "10.0.0.6", "password": "pw", "conn": "winrm"})
    st = {h["name"]: h for h in ctrl.get_state()["hosts"]}; assert st["win"]["conn"] == "winrm" and st["lin"]["conn"] == "ssh"
    monkeypatch.setattr(winrm, "_run", lambda h, c, t, l: (0, "over winrm", "")); h = ctrl.v.host("win")
    assert ssh.run(h, "x")[1] == ssh.run_limited(h, "x")[1] == "over winrm"
    h["fingerprint"] = "SHA256:old"; ctrl.edit_host("win", {"conn": "ssh", "port": 22}); assert not winrm.uses(h) and h["fingerprint"] is None
    h["password"] = None
    with pytest.raises(VaultError, match="password"): ctrl.edit_host("win", {"conn": "winrm"})


# ---------- who may connect
def test_address_list():
    assert firewall.parse(" 10.0.0.8, 192.168.1.77/24\n10.0.0.8;100.101.1.2 ") == ["10.0.0.8", "192.168.1.0/24", "100.101.1.2"]
    for bad in ("8.8.8.8", "0.0.0.0/0", "10.0.0.0/7", "127.0.0.1", "nas.lan", "10.0.0", "fe80::1", "10.0.0.8'; calc"):
        with pytest.raises(VaultError): firewall.parse(bad)
    assert firewall.everyone_else(["10.0.0.8"]) == ["0.0.0.1-10.0.0.7", "10.0.0.9-126.255.255.255", "128.0.0.0-255.255.255.254"]


def test_gate_welcomes_only_the_list():
    g = mcp_server.Gate(None, "127.0.0.1", 0, ["10.0.0.8", "192.168.1.0/24"]); g.close()
    conn = types.SimpleNamespace(getsockname=lambda: ("10.0.0.5", 1))
    assert [g.welcome(conn, ip) for ip in ("127.0.0.1", "10.0.0.5", "10.0.0.8", "192.168.1.200")] == [True] * 4
    assert [g.welcome(conn, ip) for ip in ("10.0.0.9", "192.168.2.1", "8.8.8.8")] == [False] * 3


def test_dropped_without_a_byte(ctrl, monkeypatch):
    ctrl.set_network(True, ["10.0.0.8"])
    monkeypatch.setattr(ctrl.srv.gate, "welcome", lambda conn, ip: False)
    for _ in range(3):
        try:
            with socket.create_connection(("127.0.0.1", ctrl.srv.port), timeout=5) as s: got = s.recv(100)
        except ConnectionError: got = b""      # on Linux it can already happen while connecting
        assert got == b""
    assert sum("ignored a connection from 127.0.0.1" in l["text"] for l in ctrl.logbuf) == 1


def test_network_needs_a_list(ctrl, tmp_path):
    with pytest.raises(VaultError, match="at least one"): ctrl.set_network(True)
    assert not ctrl.settings.get("lan")
    ctrl.set_network(True, "10.0.0.8"); first = ctrl.srv
    assert ctrl.get_state()["mcp"]["allow"] == ["10.0.0.8"] and str(first.gate.allow[0]) == "10.0.0.8/32"
    ctrl.set_network(True, ["10.0.0.9"]); assert ctrl.srv is not first and ctrl.srv.port == first.port and str(ctrl.srv.gate.allow[0]) == "10.0.0.9/32"
    ctrl.set_network(False); assert ctrl.settings["allow"] == ["10.0.0.9"] and not ctrl.srv.lan   # remembered for the next time


def test_firewall_refused_means_not_opened(ctrl, monkeypatch):
    def no(port, allow): raise VaultError("answered with No")
    monkeypatch.setattr(firewall, "apply", no)
    with pytest.raises(VaultError, match="No"): ctrl.set_network(True, ["10.0.0.8"], silent=True)
    assert not ctrl.settings.get("lan") and not ctrl.srv.lan


def test_v13_network_without_a_list_is_closed(tmp_path):
    c = controller(tmp_path, lan=True, http=False); c.create_vault(PW)
    try: assert c.settings["lan"] is False and mcp_server.wait_ready(c.srv) and not c.srv.lan
    finally: c.shutdown()
