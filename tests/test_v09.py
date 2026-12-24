"""Tests for v0.9: permissions per app, commands, admin rights, approvals by apps, snapshot overview and network access."""
import asyncio, json, os, shutil, socket, ssl, subprocess, sys, threading, time, urllib.error, urllib.request
import paramiko, pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from patchpilot import engine, mcp_server, ssh, ui_server
from patchpilot.vault import Vault, VaultError

ALL = {"patch": "auto", "reboot": "auto", "command": "auto", "admin": True, "approve": True, "network": True}


@pytest.fixture
def v(tmp_path):
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    for n, level in (("root-box", "root"), ("pi-box", "sudo"), ("plain-box", "user")):
        v.add_host(n, "10.0.0.5", "debian", "root" if level == "root" else "pi", password="pw")
        v.host(n)["access"] = {"level": level, "user": "root" if level == "root" else "pi", "t": 1}
    return v


@pytest.fixture
def ran(monkeypatch):
    log = []
    monkeypatch.setattr(ssh, "run", lambda h, c, timeout=0: (log.append(c), (0, "ok", ""))[1])
    monkeypatch.setattr(ssh, "run_limited", lambda h, c, timeout=0: (log.append(c), (0, "hello", ""))[1])
    return log


@pytest.fixture
def serve(v):
    started = []
    def go(**kw):
        h = mcp_server.serve_in_thread(v, port=18800, **kw); started.append(h)
        assert mcp_server.wait_ready(h), h.error
        return h
    yield go
    for h in started: mcp_server.stop(h)


def session(url, tok, work):
    async def go():
        async with streamablehttp_client(url, headers={"Authorization": f"Bearer {tok}"}) as (r, w, _):
            async with ClientSession(r, w) as s:
                await s.initialize()
                async def call(tool, **args):
                    res = await s.call_tool(tool, args)
                    text = "\n".join(c.text for c in res.content)
                    if res.isError: return "ERROR " + text
                    data = res.structuredContent
                    if data is not None: return data["result"] if set(data) == {"result"} else data
                    try: items = [json.loads(c.text) for c in res.content]         # a list comes back as one block per item
                    except ValueError: return text
                    return items[0] if len(items) == 1 else items
                return await work(call)
    return asyncio.run(go())


# ---------- permissions
def test_old_tokens_never_gain_new_powers(v):
    for policy, patch in (("readonly", "off"), ("approve", "ask"), ("auto", "auto")):
        p = v.perms_of({"name": "old", "policy": policy})
        assert p == {"patch": patch, "reboot": patch, "command": "off", "admin": False, "approve": False, "network": False}
    assert v.perms_of({"name": "ancient"})["patch"] == "ask"


def test_permissions_are_validated(v):
    for bad in ({"command": "yes"}, {"admin": "true"}, {"admin": 1}, {"root": True}, {"patch": True}):
        with pytest.raises(VaultError): v.clean_perms(bad)
    assert v.clean_perms({"admin": True})["admin"] is False                      # admin rights mean nothing without commands
    tok = v.create_agent("a", "*", 1, perms=dict(ALL)); key = v.token_key(tok)
    v.set_policy(key, "readonly")
    p = v.perms_of(v.agent_for(tok))
    assert p["command"] == "off" and not p["admin"] and not p["approve"] and v.agent_for(tok)["policy"] == "readonly"


def test_commands_follow_the_permission_and_changes_apply_at_once(v, ran, serve):
    url = serve().url
    tok = v.create_agent("bot", ["root-box", "pi-box"], 1); key = v.token_key(tok)

    async def work(call):
        out = await call("run_command", name="root-box", command="id")
        assert out.startswith("ERROR") and "Run commands" in out and not v.data["pending"] and not ran
        assert any("Refused" in a["msg"] and a["host"] == "*" for a in v.data["alerts"])

        v.set_perms(key, {"command": "ask"})                                     # same open connection, new permission
        out = await call("run_command", name="root-box", command="id", reason="who am I")
        assert "waiting for owner" in out["status"] and not ran
        p = v.data["pending"][out["id"]]
        assert p["cmd"] == "id" and p["reason"] == "who am I" and p["by"] == "bot" and p["run_as"].startswith("nobody")
        assert (await call("action_status", id=out["id"]))["status"] == "pending"
        assert (await call("run_command", name="root-box", command="id", admin=True)).startswith("ERROR")

        v.set_perms(key, {"command": "auto", "admin": True})
        out = await call("run_command", name="pi-box", command="qm list", admin=True)
        assert out["status"] == "done" and out["output"] == "hello" and out["exit_code"] == 0 and out["runs_as"] == "pi with sudo"
        assert ran == ["sudo -n sh -c 'qm list'"]
        assert (await call("run_command", name="plain-box", command="id")).startswith("ERROR")      # not in its list
        caps = await call("capabilities")
        assert caps["permissions"]["run_commands"] == "auto" and caps["machines"]["pi-box"]["login_rights"] == "sudo"
    session(url, tok, work)
    assert post(url, tok) == 200
    v.data["agents"].pop(key)                                                    # revoked
    assert post(url, tok) == 401


def test_apps_approve_only_with_permission_and_only_what_they_may_do(v, ran, serve):
    url = serve().url
    patch = engine.request_patch(v, "root-box", "someone")
    cmd = engine.request_command(v, "root-box", "rm x", "someone", admin=True)
    tok = v.create_agent("phone", "*", 1); key = v.token_key(tok)

    async def work(call):
        assert (await call("approve_request", id=patch)).startswith("ERROR") and not ran
        v.set_perms(key, {"approve": True})
        waiting = {r["id"]: r for r in await call("list_requests")}
        assert set(waiting) == {patch, cmd} and waiting[cmd]["command"] == "rm x" and waiting[cmd]["runs_as"] == "root"
        assert (await call("approve_request", id=cmd)).startswith("ERROR")       # it may not run commands itself
        v.set_perms(key, {"command": "ask"})
        assert "admin" in await call("approve_request", id=cmd)                  # and not with admin rights
        out = await call("approve_request", id=patch)
        assert out["status"] == "done" and len(ran) == 1 and "upgrade" in ran[0]
        assert (await call("approve_request", id=patch)).startswith("ERROR")     # never twice
        v.set_perms(key, {"admin": True})
        assert await call("reject_request", id=cmd) == "rejected" and cmd not in v.data["pending"]
    session(url, tok, work)
    assert len(ran) == 1


def test_limited_app_cannot_queue_other_guests(v, ran, serve):
    url = serve().url
    v.add_host("pve", "10.0.0.2", "proxmox", "root", password="pw")
    for n, vmid in (("mine", 101), ("other", 102)):
        v.add_host(n, "via pve", "debian", "root", extra={"parent": "pve", "vmid": vmid, "via": "pct"})
        v.host(n)["last_scan"] = {"t": 1, "updates": [{"pkg": "x"}], "security_updates": 0}
    tok = v.create_agent("bot", ["pve", "mine"], 1)
    out = session(url, tok, lambda call: call("request_patch_all_guests", name="pve"))
    assert "waiting for owner" in out["mine"] and "may not use" in out["other"]
    assert [p["host"] for p in v.data["pending"].values()] == ["mine"]


# ---------- commands
def test_command_requests_are_checked(v):
    with pytest.raises(VaultError): engine.request_command(v, "root-box", "   ")
    with pytest.raises(VaultError): engine.request_command(v, "root-box", "x" * 8001)
    with pytest.raises(VaultError, match="no admin rights"): engine.request_command(v, "plain-box", "id", admin=True)
    v.add_host("p", "https://x", "portainer", "root", password="key")
    with pytest.raises(VaultError): engine.request_command(v, "p", "id")


def test_command_result_and_history_limit(v, monkeypatch):
    monkeypatch.setattr(ssh, "run_limited", lambda h, c, timeout=0: (3, "out\n" + "y" * 50000, "bad thing"))
    p = engine.approve(v, engine.request_command(v, "root-box", "false", admin=True))
    assert p["status"] == "failed" and p["rc"] == 3 and p["tail"].endswith("[errors]\nbad thing") and len(p["tail"]) <= engine.MAX_OUT
    for i in range(130): v.data["pending"][f"old{i}"] = {"host": "root-box", "cmd": "x", "t": i, "status": "done"}
    keep = engine.request_patch(v, "root-box")
    engine.prune_finished(v)
    assert keep in v.data["pending"] and len(v.data["pending"]) == engine.KEEP_FINISHED + 1 and "old0" not in v.data["pending"]


def test_access_is_read_from_the_machine(v, monkeypatch):
    assert engine.parse_access("uid=0 user=root\n") == {"level": "root", "user": "root"}
    assert engine.parse_access("uid=1000 user=pi\nsudo=yes")["level"] == "sudo"
    assert engine.parse_access("uid=1000 user=pi\nsudo=no")["level"] == "user"
    assert engine.parse_access("welcome!") is None
    monkeypatch.setattr(ssh, "run", lambda h, c, timeout=0: (0, "uid=1000 user=pi\nsudo=yes\n", ""))
    assert engine.check_access(v, "root-box")["level"] == "sudo" and engine.as_admin(v.host("root-box"), "x") == "sudo -n sh -c x"


class Machine(paramiko.ServerInterface):
    """A tiny SSH server. `script(channel, command)` plays the machine."""
    def __init__(self, script): self.script = script
    def check_auth_password(self, u, p): return paramiko.AUTH_SUCCESSFUL
    def get_allowed_auths(self, u): return "password"
    def check_channel_request(self, kind, cid): return paramiko.OPEN_SUCCEEDED
    def check_channel_exec_request(self, ch, cmd):
        threading.Thread(target=self.script, args=(ch, cmd.decode()), daemon=True).start(); return True


@pytest.fixture
def machine():
    key, opened = paramiko.RSAKey.generate(2048), []
    def start(script):
        ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(5); opened.append(ls)
        def accept():
            while True:
                try: c, _ = ls.accept()
                except OSError: return
                t = paramiko.Transport(c); t.add_server_key(key); opened.append(t); t.start_server(server=Machine(script))
        threading.Thread(target=accept, daemon=True).start()
        return {"address": "127.0.0.1", "port": ls.getsockname()[1], "user": "u", "password": "p", "key_pem": None, "fingerprint": None}
    yield start
    ssh.close_all()
    for x in opened: x.close()


def test_limited_runner(machine):
    seen = []
    def script(ch, cmd):
        seen.append(cmd); time.sleep(0.05)
        if cmd == "big": ch.sendall(b"a" * 300_000 + b"THE END")
        if cmd == "hang": ch.sendall(b"working"); time.sleep(4); return
        if cmd == "drop": ch.get_transport().close(); return
        ch.sendall_stderr(b"warned"); ch.send_exit_status(2); ch.shutdown_write(); ch.close()
    h = machine(script)
    assert ssh.run_limited(h, "x") == (2, "", "warned")
    rc, out, _ = ssh.run_limited(h, "big", limit=1000)
    assert out.endswith("THE END") and len(out) < 1100 and "left out" in out
    t = time.time()
    with pytest.raises(TimeoutError, match="still be running.*working"): ssh.run_limited(h, "hang", timeout=1)
    assert time.time() - t < 3
    with pytest.raises(Exception): ssh.run_limited(h, "drop")
    assert seen.count("drop") == 1 and seen.count("hang") == 1


def test_a_patch_is_not_repeated_when_the_connection_drops(machine):
    seen = []
    def script(ch, cmd):
        seen.append(cmd); time.sleep(0.05); ch.get_transport().close()
    h = machine(script)
    try: assert ssh.run(h, "apt-get upgrade", timeout=5)[0] != 0
    except Exception: pass
    assert seen == ["apt-get upgrade"]


# ---------- the generated shell lines, on a real Linux (the "linux-checks" job in CI)
linux = pytest.mark.skipif(not sys.platform.startswith("linux") or not shutil.which("setpriv"), reason="needs Linux")


def sh(cmd, root=False):
    r = subprocess.run((["sudo", "-n"] if root else []) + ["sh", "-c", cmd], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    return r.returncode, r.stdout, r.stderr


@linux
def test_real_shell_access_and_rights():
    here = engine.parse_access(sh(engine.ACCESS_CMD)[1]); root = engine.parse_access(sh(engine.ACCESS_CMD, root=True)[1])
    assert root == {"level": "root", "user": "root"} and here["level"] == "sudo"          # GitHub's runner may use sudo without a password
    login, rootlogin = {"access": here}, {"access": root}
    assert sh(engine.as_admin(login, "id -u; echo \"it's $HOME\""))[1].startswith("0\n")
    # without admin rights: root becomes nobody, and sudo no longer helps
    rc, out, err = sh(engine.as_plain(rootlogin, "id -u; id -G; pwd; sudo -n id -u; cat /etc/shadow; echo end"), root=True)
    assert out.split() == ["65534", "65534", "/", "end"], (out, err)
    rc, out, err = sh(engine.as_plain(login, "id -u; sudo -n id -u; echo end"))
    assert out.split() == [str(os.getuid()), "end"], (out, err)
    assert sh(engine.as_plain(login, "exit 7"))[0] == 7


CT = "arch: amd64\nhostname: web\ncipassword: SECRET\n\n[pp-20261201-101500]\narch: amd64\nhostname: old-name\nsnaptime: 1796120100\n\n[before-upgrade]\nhostname: web\nsnaptime: 1796000000\n"
VM = "name: win11\ncipassword: SECRET\n[PENDING]\nname: x\n[special:cloudinit]\nname: y\n[clean]\nname: win11\nsnaptime: 1795000000\n"


@linux
def test_real_shell_snapshot_lookup(tmp_path):
    for node, kind, vmid, text in (("pve1", "lxc", 101, CT), ("pve1", "qemu-server", 200, VM), ("pve2", "lxc", 102, "hostname: db\n"), ("empty", "lxc", None, "")):
        d = tmp_path / "nodes" / node / kind; d.mkdir(parents=True)
        if vmid: (d / f"{vmid}.conf").write_text(text)
    cmd = engine.PVE_SNAP_CMD.replace("/etc/pve", str(tmp_path))
    rc, out, err = sh(cmd)
    assert "SECRET" not in out and "END" in out.splitlines() and out.count("NODE ") == 3, (out, err)
    assert [(g["node"], g["vmid"], len(g["snapshots"])) for g in engine.parse_pve_snapshots(out)] == [("pve1", 101, 2), ("pve2", 102, 0), ("pve1", 200, 1)]
    (tmp_path / "nodes/pve1/lxc/101.conf").chmod(0)
    assert "DENIED" in sh(cmd)[1].splitlines()


# ---------- snapshots
LISTING = """NODE /etc/pve/nodes/pve1/
NODE /etc/pve/nodes/pve2/
NODE /etc/pve/nodes/spare/
FILE /etc/pve/nodes/pve1/lxc/101.conf
hostname: web
[pp-20261201-101500]
hostname: old-name
snaptime: 1796120100
[before-upgrade]
snaptime: 1796000000
FILE /etc/pve/nodes/pve2/lxc/102.conf
hostname: db
FILE /etc/pve/nodes/pve1/qemu-server/200.conf
name: win11
[PENDING]
[special:cloudinit]
[clean]
snaptime: 1795000000
END
"""


def test_snapshot_overview_counts_nodes_vms_and_containers(v, monkeypatch):
    for n in ("pve", "pve-b", "locked-out"): v.add_host(n, "10.0.0.2", "proxmox", "root", password="pw")
    v.host("locked-out")["address"] = "10.0.0.9"
    monkeypatch.setattr(ssh, "run", lambda h, c, timeout=0: (0, "NODE /etc/pve/nodes/x/\nDENIED\nEND\n" if h["address"].endswith("9") else LISTING, ""))
    r = engine.snapshot_overview(v, ["pve", "pve-b", "locked-out"])
    assert r["summary"] == {"nodes": 3, "nodes_with_snapshots": 1, "vms_and_containers": 3, "with_snapshots": 2, "snapshots": 3, "made_by_patchpilot": 1}
    assert {(g["name"], g["type"], g["node"]) for g in r["guests_with_snapshots"]} == {("web", "container", "pve1"), ("win11", "vm", "pve1")}
    assert "locked-out" in r["not_checked"] and "may not read" in r["not_checked"]["locked-out"]      # never reported as "no snapshots"
    assert [n["node"] for n in r["nodes"]] == ["pve1", "pve2", "spare"]


def test_snapshot_page_lists_vms_as_protected(tmp_path, monkeypatch):
    c = ui_server.AppController(vault_path=str(tmp_path / "vault.pp"), appdir=str(tmp_path), smoke=True, enable_timers=False)
    c.v.create("correct horse battery"); c.v.add_host("pve", "10.0.0.2", "proxmox", "root", password="pw")
    c.v.add_host("web", "via pve", "debian", "root", extra={"parent": "pve", "vmid": 101, "guest_type": "ct", "via": "pct"})
    monkeypatch.setattr(ssh, "run", lambda h, cmd, timeout=0: (0, " `-> pp-20261201-101500 x\n `-> current\n" if "listsnapshot" in cmd else LISTING, ""))
    c.find_snapshots(); end = time.time() + 8
    while time.time() < end and not c.snaprows: time.sleep(0.03)
    rows = {(r["guest"], r["snap"]): r["ours"] for r in c.get_state()["snapshots"]}
    assert rows == {("web", "pp-20261201-101500"): True, ("win11 (VM 200)", "clean"): False}
    assert c.snap_status == "2 of 3 VMs and containers have snapshots, on 1 of 3 nodes"
    c.shutdown()


# ---------- network access
def post(url, tok=None, host=None, extra=None, ca=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}).encode()
    hdr = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **(extra or {})}
    if tok: hdr["Authorization"] = f"Bearer {tok}"
    if host: hdr["Host"] = host
    try: return urllib.request.urlopen(urllib.request.Request(url, body, hdr), timeout=8, context=ssl.create_default_context(cadata=ca) if ca else None).status
    except urllib.error.HTTPError as e: return e.code
    except OSError: return "unreachable"


def test_network_access_needs_the_switch_and_the_permission(v, serve):
    ips = mcp_server.lan_addresses()
    if not ips: pytest.skip("no local network address on this machine")
    here, away = v.create_agent("here", "*", 1), v.create_agent("away", "*", 1, perms={"network": True})
    h = serve()
    assert post(h.url, here) == 200 and post(f"http://{ips[0]}:{h.port}/mcp", away) == "unreachable"      # off: this PC only
    mcp_server.stop(h)
    h = serve(lan=True, tls=True); lan = f"https://{ips[0]}:{h.port}/mcp"; tls = {"ca": h.ca}
    assert post(h.url, here, **tls) == 200 and post(lan, away, **tls) == 200
    assert post(lan, here, **tls) == 403 and post(lan, **tls) == 401 and post(lan, "pp_wrong", **tls) == 401
    assert post(lan, away, host="evil.example", **tls) == 403 and post(h.url, here, host="evil.example", **tls) == 403  # DNS rebinding
    assert post(h.url, here, extra={"X-Forwarded-For": "1.2.3.4"}, **tls) == 403                          # a tunnel is not "this PC"
    v.lock_now()
    assert post(lan, away, **tls) == 503


def test_internet_addresses_are_turned_away(v):
    tok, hits = v.create_agent("away", "*", 1, perms=dict(ALL)), []
    class Inner:
        def streamable_http_app(self):
            async def ok(scope, receive, send): hits.append(scope["client"][0])
            return ok
    a = mcp_server.app(v, Inner())
    def ask(ip):
        sent = []
        async def send(m): sent.append(m)
        n = len(hits)
        asyncio.run(a({"type": "http", "method": "POST", "path": "/mcp", "client": (ip, 1),
                       "headers": [(b"host", b"192.168.1.5:8765"), (b"authorization", f"Bearer {tok}".encode())]}, None, send))
        return "in" if len(hits) > n else sent[0]["status"]
    assert [ask(ip) for ip in ("127.0.0.1", "::1", "192.168.1.9", "10.1.2.3", "::ffff:192.168.1.9", "100.100.1.1")] == ["in"] * 6
    assert [ask(ip) for ip in ("8.8.8.8", "::ffff:8.8.8.8", "2606:4700::1111")] == [403] * 3


def test_network_switch_keeps_the_address_and_survives_restart(tmp_path):
    c = ui_server.AppController(vault_path=str(tmp_path / "vault.pp"), appdir=str(tmp_path), smoke=True, enable_timers=False)
    c.create_vault("correct horse battery"); assert mcp_server.wait_ready(c.srv), c.srv.error
    tok = c.v.create_agent("here", "*", 1); url = c.srv.url
    try:
        c.set_network(True, ["10.0.0.8"])
        assert c.srv.url == url and post(url, tok, ca=c.srv.ca) == 200 and c.settings["lan"] is True
        m = c.get_state()["mcp"]
        assert m["lan"] and all(u.endswith(f":{c.srv.port}/mcp") for u in m["lan_urls"])
        r = c.create_agent({"tool": "Claude Code", "hosts": "*", "perms": {"network": True, "command": "ask"}})
        if m["lan_urls"]: assert m["lan_urls"][0] in r["configs"]["Claude Code"]["text"]
        assert r["self_test"]["ok"]
        c.set_network(False)
        r = c.create_agent({"tool": "Claude Code", "hosts": "*", "perms": {"network": True}})     # made for later use on another device
        if m["lan_urls"]: assert m["lan_urls"][0] in r["configs"]["Claude Code"]["text"]
        assert r["self_test"]["ok"]
        assert c.srv.url == url and post(url, tok, ca=c.srv.ca) == 200 and c.get_state()["mcp"]["lan_urls"] == []
    finally: c.shutdown()
