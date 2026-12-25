"""Tests for the v0.7 authenticated local UI server, vault helpers, and minimalist UI workflows."""
import json, urllib.error, urllib.request
from patchpilot import mcp_server, ui_server


def _req(url, method="GET", headers=None, body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        resp = urllib.request.urlopen(r, timeout=10)
        return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read().decode("utf-8")


def test_ui_server_security_and_workflows(tmp_path):
    ctrl = ui_server.AppController(
        vault_path=str(tmp_path / "vault.pp"),
        appdir=str(tmp_path),
        smoke=True,
        enable_timers=False,
    )
    srv = ui_server.serve_ui_in_thread(ctrl)
    assert ui_server.wait_ui_ready(srv), srv.error
    hdr = {"X-PP-Token": srv.token}
    try:
        # 1. Auth & origin/host enforcement
        code, _, _ = _req(f"{srv.base_url}/api/state")
        assert code == 403
        code, _, _ = _req(f"{srv.base_url}/api/state", headers={"X-PP-Token": "wrong"})
        assert code == 403
        code, _, _ = _req(f"{srv.base_url}/api/state", headers={**hdr, "Origin": "https://evil.example"})
        assert code == 403
        code, _, _ = _req(f"{srv.base_url}/")
        assert code == 403

        # 2. Index and assets served with explicit MIME types
        code, ct, html = _req(srv.url)
        assert code == 200 and "text/html" in ct and srv.token in html
        code, ct, css = _req(f"{srv.base_url}/assets/style.css")
        assert code == 200 and "text/css" in ct and "--bg:" in css
        code, ct, js = _req(f"{srv.base_url}/assets/app.js")
        assert code == 200 and "javascript" in ct and "window.PP" in js

        # 3. Create vault & unlock via API
        code, _, raw = _req(f"{srv.base_url}/api/vault/create", "POST", hdr, {"passphrase": "short"})
        assert code == 400
        code, _, raw = _req(f"{srv.base_url}/api/vault/create", "POST", hdr, {"passphrase": "correct horse battery staple"})
        assert code == 200 and not json.loads(raw)["state"]["locked"]
        assert mcp_server.wait_ready(ctrl.srv, timeout=10)

        # 4. Add host (no scan), ensure secret never leaks in /api/state
        code, _, raw = _req(
            f"{srv.base_url}/api/hosts", "POST", hdr,
            {"type_id": "proxmox", "name": "pve", "address": "10.0.0.10", "user": "root",
             "port": 22, "password": "ULTRA-SECRET-PASSWORD", "notes": "main", "scan_now": False},
        )
        assert code == 200 and "ULTRA-SECRET-PASSWORD" not in raw
        host_obj = json.loads(raw)["state"]["hosts"][0]
        assert host_obj["name"] == "pve" and host_obj["auth_type"] == "password"
        assert "password" not in host_obj and "key_pem" not in host_obj

        # 5. Edit host preserves password when omitted, updates notes, resets fingerprint on address change
        ctrl.v.host("pve")["fingerprint"] = "SHA256:oldfp"
        code, _, raw = _req(f"{srv.base_url}/api/hosts/pve", "PUT", hdr, {"notes": "updated note"})
        assert code == 200 and json.loads(raw)["state"]["hosts"][0]["notes"] == "updated note"
        assert ctrl.v.host("pve")["password"] == "ULTRA-SECRET-PASSWORD"
        assert ctrl.v.host("pve")["fingerprint"] == "SHA256:oldfp"

        code, _, _ = _req(f"{srv.base_url}/api/hosts/pve", "PUT", hdr, {"address": "10.0.0.11"})
        assert code == 200 and ctrl.v.host("pve")["fingerprint"] is None

        # 6. LXC guest ordering + snapshot policy toggle
        ctrl.v.add_host(
            "ct-web", "via pve (CT 101)", "debian", "root",
            extra={"parent": "pve", "vmid": 101, "guest_type": "ct", "via": "pct"},
        )
        code, _, raw = _req(f"{srv.base_url}/api/hosts/snapshot-policy", "POST", hdr, {"names": ["ct-web"], "enabled": False})
        assert code == 200
        hosts = json.loads(raw)["state"]["hosts"]
        assert [h["name"] for h in hosts] == ["pve", "ct-web"]
        assert hosts[1]["snapshot"] is False and hosts[1]["auth_type"] == "pct"

        # 7. Approvals queue, expiry countdown, reject, clear
        code, _, raw = _req(f"{srv.base_url}/api/approvals/request-patch", "POST", hdr, {"names": ["pve"]})
        assert code == 200
        pend = json.loads(raw)["state"]["pending"]
        assert len(pend) == 1 and pend[0]["host"] == "pve" and pend[0]["expires_in"] > 0
        pid = pend[0]["id"]
        code, _, raw = _req(f"{srv.base_url}/api/approvals/reject", "POST", hdr, {"ids": [pid]})
        assert code == 200 and json.loads(raw)["state"]["pending"] == []

        # 8. AI Memory add/delete + Audit log + Alerts ack
        code, _, raw = _req(f"{srv.base_url}/api/memory", "POST", hdr, {"text": "Patch after midnight"})
        assert code == 200 and len(json.loads(raw)["state"]["memory"]) == 1
        code, _, raw = _req(f"{srv.base_url}/api/memory/0", "DELETE", hdr)
        assert code == 200 and json.loads(raw)["state"]["memory"] == []

        ctrl.v.alert("pve", "high", "test alert")
        code, _, raw = _req(f"{srv.base_url}/api/alerts/ack", "POST", hdr, {"idx": 0})
        assert code == 200 and all(a["ack"] for a in json.loads(raw)["state"]["alerts"])
        assert len(json.loads(raw)["state"]["audit"]) > 0

        # 9. AI app: invitation, hello, confirmation, policy change, revoke
        code, _, raw = _req(f"{srv.base_url}/api/agents/invite", "POST", hdr, {})
        assert code == 200
        res = json.loads(raw)
        assert res["result"]["self_test"]["ok"] is True and res["state"]["agents"] == [] and res["state"]["invites"][0]["hello"] is None
        tok = json.loads(res["result"]["configs"]["Antigravity"]["text"])["mcpServers"]["patchpilot"]["env"]["PATCHPILOT_TOKEN"]
        assert tok in res["result"]["prompt"] and tok not in json.dumps(res["state"])
        assert mcp_server.self_test(ctrl.srv.url, tok, ca=ctrl.srv.ca)[0]
        confirm = {"id": res["result"]["id"], "name": "Antigravity", "hosts": "*", "days": 30, "perms": {"patch": "ask", "reboot": "ask"}}
        code, _, raw = _req(f"{srv.base_url}/api/agents/confirm", "POST", hdr, confirm)
        assert code == 200, raw
        agent_id = json.loads(raw)["state"]["agents"][0]["id"]
        assert json.loads(raw)["state"]["agents"][0]["lock"]["place"].endswith("on this PC")
        code, _, raw = _req(f"{srv.base_url}/api/agents/{agent_id}/policy", "PUT", hdr, {"policy": "readonly"})
        assert code == 200 and json.loads(raw)["state"]["agents"][0]["policy"] == "readonly"
        code, _, raw = _req(f"{srv.base_url}/api/agents/{agent_id}", "DELETE", hdr)
        assert code == 200 and json.loads(raw)["state"]["agents"] == []

        # 10. Lock & unlock
        code, _, raw = _req(f"{srv.base_url}/api/vault/lock", "POST", hdr)
        assert code == 200 and json.loads(raw)["state"]["locked"] is True
        code, _, _ = _req(f"{srv.base_url}/api/memory", "POST", hdr, {"text": "blocked"})
        assert code == 423
        code, _, raw = _req(f"{srv.base_url}/api/vault/unlock", "POST", hdr, {"passphrase": "correct horse battery staple"})
        assert code == 200 and json.loads(raw)["state"]["locked"] is False
    finally:
        srv.should_exit = True
        ctrl.shutdown()
