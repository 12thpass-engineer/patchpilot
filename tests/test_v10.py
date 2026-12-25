"""Tests for v0.10: honest scans, more systems, optional checks, folders, icons, dates and the MCP switch."""
import json, time
import pytest
from patchpilot import engine, mcp_server, online, scan, ssh, ui_server, vulns, windows
from patchpilot.vault import Vault, VaultError


@pytest.fixture
def ctrl(tmp_path):
    c = ui_server.AppController(vault_path=str(tmp_path / "vault.pp"), appdir=str(tmp_path), smoke=True, enable_timers=False)
    c.v.create("correct horse battery")
    c.v.add_host("box", "10.0.0.5", "linux", "root", password="pw")
    yield c
    c.shutdown()


def facts(os_lines, tools="", extra=""):
    return f"@@os\n{os_lines}\n@@kernel\n6.1\n@@cpus\n4\n@@mem\nMemTotal: 2048000 kB\n@@disk\n/dev/sda 10G 4G 6G 41% /\n@@uptime\n100\n@@tools\n{tools}\n{extra}\n@@end\n"


def machine(monkeypatch, answers):
    """answers: [(text in the command, output)]; the first match wins."""
    def run(h, cmd, timeout=120):
        for part, out in answers:
            if part in cmd: return (0, out, "") if isinstance(out, str) else out
        return 0, "", ""
    monkeypatch.setattr(ssh, "run", run)


# ---------- the OpenWrt fault: a missing tool or a failed refresh must never look like "up to date"
def test_openwrt_without_opkg_is_not_up_to_date(ctrl, monkeypatch):
    machine(monkeypatch, [("uid=", "uid=0 user=root"), ("@@tools", facts("ID=openwrt", "apk", "@@owrt\nDISTRIB_RELEASE='25.12.0'\nDISTRIB_DESCRIPTION='OpenWrt 25.12.0'")),
                          ("opkg", "@@tool\napk\n@@refresh\nrc=0\n@@updates\nbusybox-1.37.0-r8 x86_64 {x} (GPL) [upgradable from: busybox-1.37.0-r6]\n@@end\n")])
    monkeypatch.setattr(online, "openwrt_firmware", lambda r, t: scan.openwrt_firmware(r, {"stable_version": "25.12.7", "oldstable_version": "24.10.8", "versions_list": ["25.12.7", "24.10.8"]}))
    s = engine.scan_host(ctrl.v, "box")
    assert ctrl.v.host("box")["kind"] == "openwrt"
    assert [(u["pkg"], u["old"], u["new"], u["src"]) for u in s["updates"]] == [("OpenWrt firmware", "25.12.0", "25.12.7", "firmware"), ("busybox", "1.37.0-r6", "1.37.0-r8", "system")]
    machine(monkeypatch, [("uid=", "uid=0 user=root"), ("@@tools", facts("ID=openwrt", "", "@@owrt\nDISTRIB_RELEASE='SNAPSHOT'")), ("opkg", "@@refresh\nrc=127\nthis router has neither apk nor opkg\n@@end\n")])
    s = engine.scan_host(ctrl.v, "box")
    assert not s["updates"] and s["problems"][0]["src"] == "system" and "neither" in s["problems"][0]["msg"]


def test_check_that_dies_halfway_is_reported(ctrl, monkeypatch):
    machine(monkeypatch, [("uid=", "uid=0 user=root"), ("@@tools", facts("ID=debian", "apt-get")), ("apt list", (137, "@@refresh\nrc=0\n@@updates\n", "Killed"))])
    s = engine.scan_host(ctrl.v, "box")
    assert "stopped early" in s["problems"][0]["msg"] and "Killed" in s["problems"][0]["msg"]


def test_refresh_problems():
    assert scan.refresh_problem("rc=0") == ""
    assert "Could not resolve" in scan.refresh_problem("rc=0\nW: Failed to fetch http://x  Could not resolve 'x'")      # apt still says 0 then
    assert "code 7" in scan.refresh_problem("rc=7")
    assert "rc=" not in scan.refresh_problem("rc=1\nerror: failed to synchronize all databases")


def test_openwrt_release_check():
    now = {"stable_version": "25.12.7", "oldstable_version": "24.10.8", "versions_list": ["25.12.7", "25.12.0-rc5", "24.10.8", "24.10.2", "23.05.6", "23.05.4"]}
    assert scan.openwrt_firmware("25.12.7", now) is None and scan.openwrt_firmware("SNAPSHOT", now) is None
    a = scan.openwrt_firmware("24.10.2", now); assert a["new"] == "24.10.8" and "25.12.7" in a["note"]
    b = scan.openwrt_firmware("23.05.4", now); assert b["new"] == "25.12.7" and "no longer" in b["note"]
    assert scan.openwrt_firmware("24.10.8", now)["new"] == "25.12.7"


# ---------- parsers, with lines copied from real systems
def test_parsers():
    apk = scan.parse_apk("cgi-io-2026.07.21~31cb3c89-r1 x86_64 {f} (GPL) [upgradable from: cgi-io-2025.12.11~658b14bd-r1]\nattendedsysupgrade-common-10 noarch {f} (GPL) [upgradable from: attendedsysupgrade-common-9]\nx")
    assert [(u["pkg"], u["old"], u["new"]) for u in apk] == [("cgi-io", "2025.12.11~658b14bd-r1", "2026.07.21~31cb3c89-r1"), ("attendedsysupgrade-common", "9", "10")]
    dnf5 = "dnf5.x86_64  5.2.18.0-7.fc43 updates\nxz.x86_64 1:5.8.1-4.fc41 updates\nxz.i686 1:5.8.1-4.fc41 updates"
    sec5 = "Name Type Severity Package Issued\nFEDORA-1 security Important dnf5-5.2.18.0-7.fc43.x86_64 2026-11-16 00:51:31"
    assert [(u["pkg"], u["security"]) for u in scan.parse_dnf(dnf5, sec5)] == [("dnf5", True), ("xz", False)]
    # dnf 4: an earlier fix in the advisory, and the epoch only on one side
    assert scan.parse_dnf("openssl-libs.x86_64 1:3.0.7-28.el9 baseos", "RLSA-1 Moderate/Sec. openssl-libs-3.0.7-25.el9.x86_64")[0]["security"]
    assert scan.parse_pacman("acl 2.3.2-2 -> 2.4.0-1") == [{"pkg": "acl", "old": "2.3.2-2", "new": "2.4.0-1", "security": False}]
    z = scan.parse_zypper('<update-list><update kind="package" name="bash" edition="5.2" arch="x" edition-old="5.1"><summary>s</summary></update><update kind="package" name="xz" edition="2" edition-old="1"/></update-list>',
                          '<update-list><update kind="patch" name="P-1" category="security" severity="important"><issue-date time_t="1782908085" text="x"/></update><update kind="patch" name="P-2" category="recommended"><issue-date time_t="1"/></update></update-list>')
    assert [(u["pkg"], u["security"], u.get("released")) for u in z] == [("P-1", True, 1782908085), ("P-2", False, 1), ("bash", False, None), ("xz", False, None)]


def test_dates():
    assert scan.when("Thu, 07 May 2026 20:41:03 GMT") == 1778186463 and scan.when("1794584278") == 1794584278
    assert scan.when("Fri Dec  4 11:48:19 2026") == 1796384899 and scan.when("2026-04-30 11:29") == 1777548540
    assert scan.when("2026-12-21T14:03:28Z") == 1797861808 and scan.when("soon") is None and scan.when("") is None


def test_facts_and_families():
    f = scan.parse_facts(facts('ID=ubuntu\nPRETTY_NAME="Ubuntu 24.04"', "apt-get\nsnap", "@@patched\n1790000000\n@@reboot\nREBOOT"))
    assert f["family"] == "debian" and f["os"] == "Ubuntu 24.04" and f["mem_mb"] == 2000 and f["disk_used"] == 41 and f["patched"] == 1790000000 and f["reboot_required"]
    assert scan.parse_facts(facts("ID=debian", "", "@@pve\npve-manager/8.2.7/3e0176e6 (running kernel: 6.8)"))["os"] == "Proxmox VE 8.2.7"
    assert scan.family('ID="rocky"\nID_LIKE="rhel centos fedora"') == "fedora" and scan.family("ID=mystery\nID_LIKE=arch") == "arch" and scan.family("ID=nixos") is None


def test_unknown_system_is_an_error(ctrl, monkeypatch):
    machine(monkeypatch, [("uid=", "uid=0 user=root"), ("@@tools", facts('ID=nixos\nPRETTY_NAME="NixOS"'))])
    with pytest.raises(VaultError, match="NixOS"): engine.scan_host(ctrl.v, "box")


def test_cves_are_looked_up_by_source_package():
    asked = []
    ups = [{"pkg": "libssl3", "old": "3.0.11-1+b1", "source": "openssl", "source_old": "3.0.11-1"}, {"pkg": "bash", "old": "5"}]
    r = vulns.lookup(ups, "Debian:12", post=lambda b: asked.extend(b["queries"]) or {"results": [{"vulns": [{"id": "CVE-1"}]}, {}]})
    assert r == {"libssl3": ["CVE-1"]} and asked[0] == {"package": {"name": "openssl", "ecosystem": "Debian:12"}, "version": "3.0.11-1"}


# ---------- optional checks
def test_checks_follow_the_toggles(ctrl, monkeypatch):
    docker = "@@ps\nweb|nginx:latest|Up 2 days|/srv/web/compose.yml\n@@images\nnginx:latest|nginx@sha256:aaaa|2026\n"
    machine(monkeypatch, [("uid=", "uid=0 user=root"), ("@@tools", facts("ID=debian", "apt-get\ndocker\nnpm\nsystemctl")), ("apt list", "@@refresh\nrc=0\n@@updates\n@@end\n"),
                          ("docker ps", docker), ("npm outdated", '@@updates\n{"npm": {"current": "11.0", "latest": "12.0"}}'), ("@@apps", "@@apps\nadguardhome|no|AdGuard Home, version v0.107.40\nnginx|no|nginx version: nginx/1.22.1\n@@end")])
    monkeypatch.setattr(online, "remote_digest", lambda ref: "sha256:bbbb"); monkeypatch.setattr(online, "image_date", lambda ref: 1790000000)
    monkeypatch.setattr(online, "latest_release", lambda repo: ("0.108.1", 1795000000)); online._cache.clear()
    s = engine.scan_host(ctrl.v, "box")
    assert {u["src"] for u in s["updates"]} == {"docker", "apps"} and s["containers"][0]["name"] == "web"       # npm is off by default
    assert [(a["id"], a.get("latest")) for a in s["apps"]] == [("adguardhome", "0.108.1"), ("nginx", None)]
    st = next(h for h in ctrl.get_state()["hosts"] if h["name"] == "box")
    on = {c["id"]: (c["there"], c["on"]) for c in st["checks"]}
    assert on["docker"] == (True, True) and on["npm"] == (True, False) and on["snap"][0] is False and "winget" not in on
    ctrl.edit_host("box", {"checks": {"docker": False, "npm": True}})
    ctrl.edit_host("box", {"checks": {"apps": False}})
    assert {u["src"] for u in engine.scan_host(ctrl.v, "box")["updates"]} == {"npm"}
    for bad in ({"nope": True}, {"docker": "yes"}):
        with pytest.raises(VaultError): ctrl.edit_host("box", {"checks": bad})


def test_one_failing_check_does_not_hide_the_rest(ctrl, monkeypatch):
    machine(monkeypatch, [("uid=", "uid=0 user=root"), ("@@tools", facts("ID=debian", "apt-get\ndocker")), ("docker ps", "@@ps\npermission denied while trying to connect\n@@failed\n"),
                          ("apt list", "@@refresh\nrc=0\n@@updates\nbash/stable 2 amd64 [upgradable from: 1]\n@@dates\nbash|Thu, 07 May 2026 20:41:03 GMT\n@@end\n")])
    s = engine.scan_host(ctrl.v, "box")
    assert s["updates"][0]["pkg"] == "bash" and s["updates"][0]["released"] == 1778186463
    assert [p["src"] for p in s["problems"]] == ["docker"] and "permission denied" in s["problems"][0]["msg"]


def test_patch_parts(ctrl, monkeypatch):
    h = ctrl.v.host("box")
    with pytest.raises(VaultError, match="scan"): engine.request_patch(ctrl.v, "box")
    h["kind"] = "debian"
    h["last_scan"] = {"t": 1, "updates": [{"pkg": "core", "src": "snap"}, {"pkg": "x", "src": "npm"}], "containers": [{"name": "w", "compose": "/srv/a b.yml"}]}
    assert engine.patch_parts(h) == ["system", "docker", "snap"]
    get = lambda i: ctrl.v.data["pending"][i]
    assert get(engine.request_patch(ctrl.v, "box"))["cmd"] == scan.PATCH["debian"]                 # only the system unless more is chosen
    p = get(engine.request_patch(ctrl.v, "box", parts=["snap", "docker"]))
    assert "snap refresh" in p["cmd"] and "'/srv/a b.yml'" in p["cmd"] and "apt-get" not in p["cmd"] and p["cmd"].endswith("exit $r")
    for bad in (["npm"], ["rm -rf /"]):
        with pytest.raises(VaultError): engine.request_patch(ctrl.v, "box", parts=bad)
    machine(monkeypatch, [("", "ok")])
    engine.approve(ctrl.v, engine.request_patch(ctrl.v, "box", "bot"))
    assert h["last_patch"]["by"] == "bot" and h["last_patch"]["parts"] == ["system"]
    h["kind"] = "openwrt"; assert "OpenWrt advises" in get(engine.request_patch(ctrl.v, "box"))["warn"]


def test_images():
    assert online.image_ref("nginx") == ("docker.io", "library/nginx", "latest") and online.image_ref("ghcr.io/a/b:1") == ("ghcr.io", "a/b", "1")
    assert online.image_ref("linuxserver/plex:latest") == ("docker.io", "linuxserver/plex", "latest")
    for local in ("nginx@sha256:aa", "localhost/own:1", "192.168.1.5/own:1", "nas.lan:5000/own:1", "sha256:abcd"): assert online.image_ref(local) is None


def test_only_public_https_lookups():
    with pytest.raises(ValueError): online._get("http://192.168.1.1/")
    assert online.openwrt_dates({"evil": "https://evil.example/x", "e2": "file:///etc/passwd"}) == {}


# ---------- Windows
def test_windows_answers():
    f = windows.parse_facts('noise\n{"os":"Microsoft Windows 11 Pro","version":"24H2","build":"26100","cpus":8,"mem":16000,"disk":55,"model":"X1","uptime":5,"user":"PC\\\\sam","admin":true,"reboot":true,"patched":1790000000,"winget":true}')
    assert f["os"] == "Windows 11 Pro 24H2" and f["access"] == {"level": "root", "user": "sam"} and f["reboot_required"] and "winget" in f["tools"]
    up, cves, problem = windows.parse_updates(json.dumps({"code": 2, "updates": [
        {"title": "2026-12 Cumulative Update for Windows 11 (KB5071234)", "kb": ["5071234"], "severity": "", "date": 1796000000, "cats": [windows._SECURITY.upper()], "cve": ["CVE-2026-1"], "optional": False},
        {"title": "Preview", "kb": [], "severity": "", "date": None, "cats": [], "cve": [], "optional": True}]}))
    assert up[0]["security"] and up[0]["new"] == "KB5071234" and "KB" not in up[0]["pkg"] and up[0]["released"] == 1796000000 and "Optional" in up[1]["note"] and not problem
    assert list(cves.values()) == [["CVE-2026-1"]] and "incomplete" in windows.parse_updates('{"code": 3, "updates": []}')[2]
    with pytest.raises(ValueError, match="Zugriff"): windows.data('#< CLIXML\n<Objs><S S="Error">Zugriff verweigert_x000D__x000A_</S></Objs>')
    table = "Name            ID              Version Verfügbar\n--------------------------------------------------\nMozilla Firefox Mozilla.Firefox 130.0   133.0.3\n1 Aktualisierungen verfügbar.\n@@exit 0"
    assert [(u["pkg"], u["old"], u["new"], u["note"]) for u in windows.parse_winget(table)] == [("Mozilla Firefox", "130.0", "133.0.3", "Mozilla.Firefox")]
    assert windows.parse_winget("No installed package found\n@@exit -1978335189") == []
    with pytest.raises(ValueError): windows.parse_winget("boom\n@@exit 1")


def test_windows_commands_fit_and_need_admin(ctrl):
    for s in (windows.FACTS, windows.SEARCH, windows.INSTALL, windows.WINGET, windows.SERVICES): assert len(windows.ps(s)) <= windows.MAX_LINE
    ctrl.v.add_host("pc", "10.0.0.7", "windows", "sam", password="pw"); h = ctrl.v.host("pc"); h["access"] = {"level": "root", "user": "sam"}
    with pytest.raises(VaultError, match="administrator"): engine.request_command(ctrl.v, "pc", "dir")
    with pytest.raises(VaultError, match="too long"): engine.request_command(ctrl.v, "pc", "x" * 4000, admin=True)
    assert engine.patch_parts(h) == ["system"] and "Windows Update" in ctrl.v.data["pending"][engine.request_patch(ctrl.v, "pc")]["cmd"]
    assert ctrl.v.data["pending"][engine.request_reboot(ctrl.v, "pc")]["cmd"].startswith("shutdown /r")


# ---------- folders, icons, machine types
def test_folders(ctrl):
    v = ctrl.v
    ctrl.groups("add", {"name": "  Living   room ", "names": ["box"]}); ctrl.groups("add", {"name": "Lab"})
    st = ctrl.get_state(); assert st["groups"] == ["Living room", "Lab"] and st["hosts"][0]["group"] == "Living room"
    for bad in ("", "x" * 41, "lab"):
        with pytest.raises(VaultError): ctrl.groups("add", {"name": bad})
    ctrl.groups("rename", {"name": "Living room", "new": "Home"}); ctrl.groups("order", {"name": "Lab", "step": -1})
    assert v.data["groups"] == ["Lab", "Home"] and v.host("box")["extra"]["group"] == "Home"
    with pytest.raises(VaultError): ctrl.groups("move", {"names": ["box"], "name": "Nope"})
    ctrl.groups("delete", {"name": "Home"})
    assert "group" not in v.host("box")["extra"] and "box" in v.data["hosts"]                       # the machine stays


def test_icons_and_types(ctrl):
    st = ctrl.get_state(); cats = {c["id"] for c in st["categories"]}
    assert cats == {"linux", "windows", "network", "virtual"} == {t["cat"] for t in st["types"]} and all(t["kind"] in scan.KINDS for t in st["types"])
    for t in st["types"]:
        ctrl.add_host({"type_id": t["id"], "name": t["id"], "address": "10.0.0.9", "password": "x", "scan_now": False})
    hosts = {h["name"]: h for h in ctrl.get_state()["hosts"]}
    assert hosts["openwrt-ap"]["auto_icon"] == "wifi" and hosts["windows-pc"]["auto_icon"] == "desktop" and hosts["raspbian"]["kind"] == "debian"
    ctrl.edit_host("box", {"icon": "camera"}); assert next(h for h in ctrl.get_state()["hosts"] if h["name"] == "box")["icon"] == "camera"
    with pytest.raises(VaultError): ctrl.edit_host("box", {"icon": "<img src=x>"})


def test_old_vaults_open(tmp_path):
    p = tmp_path / "v.pp"; v = Vault(p); v.create("correct horse battery"); v.data.pop("groups"); v.save()
    w = Vault(p); w.unlock("correct horse battery"); assert w.data["groups"] == []


# ---------- MCP on/off
def test_mcp_switch(tmp_path):
    c = ui_server.AppController(vault_path=str(tmp_path / "vault.pp"), appdir=str(tmp_path), smoke=True, enable_timers=False)
    c.create_vault("correct horse battery"); assert mcp_server.wait_ready(c.srv)
    tok = c.v.create_agent("bot", "*", 1); url, ca = c.srv.url, c.srv.ca
    try:
        assert mcp_server.self_test(url, tok, ca=ca)[0]
        c.set_mcp(False)
        assert not mcp_server.self_test(url, tok, timeout=3, ca=ca)[0] and c.get_state()["mcp"]["enabled"] is False
        c.set_network(True, ["10.0.0.8"]); assert c.srv is None                                                   # the network switch does not bring it back
        c.lock(); c.unlock_vault("correct horse battery"); assert c.srv is None                     # nor does unlocking
        c.set_network(False); c.set_mcp(True)
        assert c.srv.url == url and mcp_server.self_test(url, tok, ca=ca)[0] and c.get_state()["mcp"]["enabled"]
    finally: c.shutdown()
