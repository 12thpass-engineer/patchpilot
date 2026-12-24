import json, pytest
from patchpilot.vault import Vault, VaultError
from patchpilot import scan

def test_vault_roundtrip_and_no_plaintext(tmp_path):
    p = tmp_path / "v.pp"; v = Vault(p); v.create("correct horse battery")
    v.add_host("pve", "10.0.0.2", "proxmox", "root", password="S3CRET-PW")
    assert b"S3CRET" not in p.read_bytes() and b"10.0.0.2" not in p.read_bytes()
    v2 = Vault(p); v2.unlock("correct horse battery")
    assert v2.host("pve")["password"] == "S3CRET-PW"
    assert "password" not in v2.public_host("pve")

def test_wrong_pass(tmp_path):
    p = tmp_path / "v.pp"; Vault(p).create("correct horse battery")
    with pytest.raises(VaultError): Vault(p).unlock("nope nope nope nope")

def test_parsers():
    a = scan.parse_apt("openssl/jammy-security 3.0.2-0ubuntu1.20 amd64 [upgradable from: 3.0.2-0ubuntu1.19]\nvim/jammy-updates 2 amd64 [upgradable from: 1]")
    assert [x["security"] for x in a] == [True, False]
    assert scan.parse_opkg("busybox - 1.35-1 - 1.35-2")[0]["new"] == "1.35-2"
    assert scan.parse_docker("nc|nextcloud:29|Up 2 days")[0]["name"] == "nc"

def test_docker_digests_and_compose(monkeypatch):
    from patchpilot import online
    online._cache.clear(); monkeypatch.setattr(online, "remote_digest", lambda ref: "sha256:bbbb"); monkeypatch.setattr(online, "image_date", lambda ref: None)
    ups, failed = online.image_updates([("nextcloud:29", ["nextcloud@sha256:aaaa"]), ("immich", ["immich@sha256:bbbb"]), ("local", [])])
    assert [u["pkg"] for u in ups] == ["nextcloud:29"] and not failed
    cs = scan.parse_docker("nc|nextcloud:29|Up|/srv/nc/docker-compose.yml\nredis|redis|Up|/srv/nc/docker-compose.yml\nw|wp|Up|/srv/it's/c.yml")
    cmd = scan.compose_patch_cmd(cs)
    assert cmd.count("/srv/nc/docker-compose.yml") == 2 and "'\"'\"'" in cmd

def test_alert_on_new_security_update(tmp_path, monkeypatch):
    from patchpilot import engine, ssh
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    v.add_host("ct", "1.2.3.4", "debian", "root", password="x")
    state = {"n": 0}
    def fake(host, cmd, timeout=120):
        if "apt list" in cmd:
            return 0, "bash/jammy-updates 2 amd64 [upgradable from: 1]\n" + ("openssl/jammy-security 3 amd64 [upgradable from: 2]\n" if state["n"] else ""), ""
        return 0, "REBOOT" if "reboot-required" in cmd and state["n"] else "PRETTY_NAME=x\nok", ""
    monkeypatch.setattr(ssh, "run", fake)
    engine.scan_host(v, "ct"); assert v.data["alerts"] == []
    state["n"] = 1; engine.scan_host(v, "ct")
    assert any(a["level"] == "high" and "openssl" in a["msg"] for a in v.data["alerts"])
    assert any(a["level"] == "medium" for a in v.data["alerts"])
    aid = engine.request_patch(v, "ct"); assert v.data["pending"][aid]["status"] == "pending"

def test_osv_and_snapshot(tmp_path, monkeypatch):
    from patchpilot import vulns, engine, ssh
    assert vulns.ecosystem('ID=debian\nVERSION_ID="12"') == "Debian:12"
    assert vulns.ecosystem('ID=ubuntu\nVERSION_ID="22.04"') == "Ubuntu:22.04:LTS"
    assert vulns.ecosystem('ID=alpine') is None
    ups = [{"pkg": "openssl", "old": "1"}, {"pkg": "vim", "old": "2"}]
    r = vulns.lookup(ups, "Debian:12", post=lambda b: {"results": [{"vulns": [{"id": "DSA-1"}]}, {}]})
    assert r == {"openssl": ["DSA-1"]}
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    v.add_host("pve", "1.1.1.1", "proxmox", "root", password="x")
    v.add_host("ct", "1.1.1.2", "debian", "root", password="x", extra={"parent": "pve", "vmid": 101, "guest_type": "ct"})
    calls = []
    monkeypatch.setattr(ssh, "run", lambda h, c, timeout=0: (calls.append((h["address"], c)) or (0, "ok", "")))
    aid = engine.request_patch(v, "ct"); p = engine.approve(v, aid)
    assert calls[0][0] == "1.1.1.1" and calls[0][1].startswith("pct snapshot 101 pp-") and calls[1][0] == "1.1.1.2"
    assert p["status"] == "done" and p["snapshot"].startswith("pct rollback 101")
    calls.clear(); monkeypatch.setattr(ssh, "run", lambda h, c, timeout=0: (calls.append(c) or (1, "", "no space")))
    p = engine.approve(v, engine.request_patch(v, "ct"))
    assert p["status"] == "failed" and len(calls) == 1 and "NOT run" in p["tail"]


def test_lxc_discovery_and_exec_via_host(tmp_path, monkeypatch):
    from patchpilot import engine, ssh
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    v.add_host("pve", "1.1.1.1", "proxmox", "root", password="x")
    PCT = "VMID       Status     Lock         Name\n101        running                 nextcloud\n102        stopped                 old-ct\n103        running    backup       alpine-ct\n104        running                 web\n"
    log = []
    def fake(host, cmd, timeout=0):
        log.append((host["address"], cmd))
        if cmd == "pct list": return 0, PCT, ""
        if "cat /etc/os-release" in cmd and "pct exec 103" in cmd: return 0, "ID=nixos\n", ""
        if "cat /etc/os-release" in cmd and "pct exec" in cmd: return 0, 'ID=debian\nVERSION_ID="12"\n', ""
        if "apt list" in cmd: return 0, "bash/stable 2 amd64 [upgradable from: 1]\n", ""
        return 0, "ok", ""
    monkeypatch.setattr(ssh, "run", fake)
    assert engine.parse_pct_list(PCT) == [(101, "running", "nextcloud"), (102, "stopped", "old-ct"), (103, "running", "alpine-ct"), (104, "running", "web")]
    r = {x["vmid"]: x["result"] for x in engine.discover_lxc(v, "pve")}
    assert r[101] == "added" and r[102] == "added" and r[104] == "added" and "unsupported" in r[103]
    assert "alpine-ct" not in v.data["hosts"] and "nextcloud" in v.data["hosts"]
    assert all(x["result"] == "already added" for x in engine.discover_lxc(v, "pve") if x["vmid"] != 103)
    log.clear(); engine.scan_host(v, "nextcloud")
    assert log and all(a == "1.1.1.1" and c.startswith("pct exec 101 -- sh -c ") for a, c in log)   # never SSHes to the container
    assert v.host("nextcloud")["password"] is None
    assert list(engine.request_patch_all(v, "pve").values())[0] and sum(x.startswith("skipped") for x in engine.request_patch_all(v, "pve").values()) == 2
    log.clear(); aid = [k for k, p in v.data["pending"].items() if p["host"] == "nextcloud"][0]
    p = engine.approve(v, aid)
    assert p["status"] == "done" and log[0][1].startswith("pct snapshot 101") and "pct exec 101" in log[1][1]
    v.host("web")["extra"]["snapshot"] = False; v.host("web")["last_scan"] = {"updates": [{"pkg": "bash"}], "t": 0}
    log.clear(); engine.approve(v, engine.request_patch(v, "web"))
    assert len(log) == 1 and "pct exec 104" in log[0][1]
