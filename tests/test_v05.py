import asyncio, time, pytest
from patchpilot.vault import Vault, VaultError
from patchpilot import mcp_server
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client


def test_token_permissions(tmp_path, monkeypatch):
    """readonly refuses requests, approve queues them for the owner, auto runs them at once (still only patch/reboot)."""
    from patchpilot import ssh
    ran = []
    monkeypatch.setattr(ssh, "run", lambda h, c, timeout=0: (ran.append(c) or (0, "ok", "")))
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    v.add_host("r", "10.0.0.1", "openwrt", "root", password="pw")
    v.host("r")["last_scan"] = {"t": 1, "updates": [{"pkg": "x", "old": "1", "new": "2"}], "security_updates": 0, "containers": []}
    toks = {p: v.create_agent("t-" + p, "*", 1, p) for p in ("readonly", "approve", "auto")}
    srv = mcp_server.serve_in_thread(v, port=18790); assert mcp_server.wait_ready(srv), srv.error

    async def call(token, tool, args):
        async with streamablehttp_client("http://127.0.0.1:18790/mcp", headers={"Authorization": f"Bearer {token}"}) as (r, w, _):
            async with ClientSession(r, w) as s:
                await s.initialize(); return await s.call_tool(tool, args)
    ro = asyncio.run(call(toks["readonly"], "request_patch", {"name": "r"}))
    assert ro.isError and not v.data["pending"] and any("read-only" in a["msg"] or "refused" in a["msg"].lower() for a in v.data["alerts"])
    ap = asyncio.run(call(toks["approve"], "request_patch", {"name": "r"}))
    assert "waiting for owner approval" in str(ap) and len(v.data["pending"]) == 1 and not ran
    assert list(v.data["pending"].values())[0]["by"] == "t-approve"
    au = asyncio.run(call(toks["auto"], "request_reboot", {"name": "r"}))
    for _ in range(50):
        if ran: break
        time.sleep(0.1)
    assert "started now" in str(au) and [c for c in ran if "/proc/uptime" not in c] == ["reboot"]      # it asks first whether the machine is there
    assert v.agent_for(toks["readonly"])["policy"] == "readonly"
    srv.should_exit = True


def test_snapshots_list_and_delete_only_ours(tmp_path, monkeypatch):
    import time
    from patchpilot import ssh, engine
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    v.add_host("pve", "10.0.0.2", "proxmox", "root", password="pw")
    v.add_host("nc", "via pve (CT 101)", "debian", "root", extra={"parent": "pve", "vmid": 101, "guest_type": "ct", "via": "pct"})
    mine = "pp-" + time.strftime("%Y%m%d-%H%M%S", time.localtime(time.time() - 3 * 86400))
    listing = f"`-> before-upgrade   2026-01-01 10:00:00  my own\n `-> {mine}   2026-12-20 10:00:00  \n  `-> current   You are here!\n"
    assert engine.parse_snapshots(listing)[0][0] == "before-upgrade"
    cmds = []
    monkeypatch.setattr(ssh, "run", lambda h, c, timeout=0: (cmds.append(c) or (0, listing if "listsnapshot" in c else "", "")))
    rows = engine.list_snapshots(v, ["pve"])
    assert {r["snap"]: r["ours"] for r in rows} == {"before-upgrade": False, mine: True}
    assert 2.9 < (time.time() - [r for r in rows if r["ours"]][0]["t"]) / 86400 < 3.1
    res = engine.delete_snapshots(v, [("nc", "before-upgrade"), ("nc", mine)])
    assert res["nc/before-upgrade"].startswith("refused") and res[f"nc/{mine}"] == "deleted"
    assert cmds[-1] == f"pct delsnapshot 101 {mine}" and not any("before-upgrade" in c for c in cmds if "delsnapshot" in c)
    engine.set_snapshots(v, ["nc"], False); assert v.host("nc")["extra"]["snapshot"] is False


def test_ssh_reuses_one_connection_per_machine():
    """Several commands to one machine share one login (a login per command made scans slow)."""
    import socket, threading, paramiko
    from patchpilot import ssh
    key = paramiko.RSAKey.generate(2048); logins = []

    class Srv(paramiko.ServerInterface):
        def check_auth_password(self, u, p): logins.append(u); return paramiko.AUTH_SUCCESSFUL
        def get_allowed_auths(self, u): return "password"
        def check_channel_request(self, kind, cid): return paramiko.OPEN_SUCCEEDED
        def check_channel_exec_request(self, ch, cmd):
            def go():
                time.sleep(0.05); ch.send(b"out:" + cmd); ch.send_exit_status(0); ch.shutdown_write(); ch.close()
            threading.Thread(target=go, daemon=True).start(); return True
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(5); port = ls.getsockname()[1]; transports = []
    def accept():
        while True:
            try: c, _ = ls.accept()
            except OSError: return
            t = paramiko.Transport(c); t.add_server_key(key); transports.append(t); t.start_server(server=Srv())
    threading.Thread(target=accept, daemon=True).start()
    host = {"address": "127.0.0.1", "port": port, "user": "u", "password": "p", "key_pem": None, "fingerprint": None}
    try:
        for i in range(4):
            rc, out, err = ssh.run(host, f"echo {i}")
            assert rc == 0 and out == f"out:echo {i}"
        assert len(logins) == 1
        transports[0].close(); time.sleep(0.2)             # server drops the connection: next call reconnects cleanly
        assert ssh.run(host, "again")[1] == "out:again" and len(logins) == 2
    finally:
        ssh.close_all(); ls.close()
