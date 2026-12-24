"""Tests for v0.12: routers and the activity window (executor => machines)."""
import json, threading, time
import pytest
from patchpilot import engine, jobs, online, routers, scan, ssh, ui_server
from patchpilot.vault import VaultError


@pytest.fixture
def ctrl(tmp_path):
    c = ui_server.AppController(vault_path=str(tmp_path / "vault.pp"), appdir=str(tmp_path), smoke=True, enable_timers=False)
    c.v.create("correct horse battery")
    for n in ("a", "b", "c"): c.v.add_host(n, "10.0.0.5", "debian", "root", password="pw")
    yield c
    c.shutdown()


def wait(cond, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        if cond(): return True
        time.sleep(0.02)
    return False


def test_scan_is_one_job_with_its_machines(ctrl, monkeypatch):
    gate = threading.Event()
    def fake(v, n):
        v.emit(n, f"looking at {n}"); gate.wait(5)
        if n == "b": raise OSError("no route")
    monkeypatch.setattr(engine, "scan_host", fake)
    ctrl.scan_hosts(["a", "b"])
    assert wait(lambda: [h["status"] for h in ctrl.get_state()["jobs"][-1]["hosts"]] == ["running", "running"])
    st = ctrl.get_state(); j = st["jobs"][-1]
    assert (j["by"], j["action"], j["end"]) == ("You", "Scanning", None) and st["busy"] == ["Scanning 2 machines..."]
    gate.set(); assert wait(lambda: ctrl.get_state()["jobs"][-1]["end"])
    assert {h["name"]: h["status"] for h in ctrl.get_state()["jobs"][-1]["hosts"]} == {"a": "done", "b": "failed"}
    assert all(l["job"] == j["id"] for l in ctrl.get_state()["logs"] if l["host"] in "ab")


def test_approved_requests_show_who_asked(ctrl, monkeypatch):
    monkeypatch.setattr(ssh, "run", lambda h, c, timeout=0: (1 if c == scan.PATCH["debian"] and h is ctrl.v.host("b") else 0, "ok", ""))
    ids = [engine.request_patch(ctrl.v, "a", "claude-code"), engine.request_patch(ctrl.v, "b", "claude-code"), engine.request_reboot(ctrl.v, "c", "you")]
    ctrl.approve_ids(ids)
    done = lambda: [j for j in ctrl.get_state()["jobs"] if j["action"] in ("Patching", "Rebooting")]
    assert wait(lambda: len(done()) == 2 and all(j["end"] for j in done()))
    by = {j["by"]: j for j in done()}
    assert [(h["name"], h["status"]) for h in by["claude-code"]["hosts"]] == [("a", "done"), ("b", "failed")]
    assert by["You"]["action"] == "Rebooting" and by["You"]["detail"] == "reboot"


def test_jobs_never_stay_open():
    js = jobs.Jobs()
    with pytest.raises(ValueError):
        with js.run("x", "Working", ["h", "i"]) as j:
            with j.step("h"): raise ValueError
    assert js.active() == [] and j.hosts == {"h": "failed", "i": "failed"}
    for _ in range(100):
        with js.run("x", "Working", ["h"]): pass
    assert len(js.public()) <= jobs.KEEP + 1 and js.seq == 101


def test_view_setting(ctrl):
    assert ctrl.get_state()["work_view"] == "hacker"
    ctrl.update_settings({"work_view": "both"}); ctrl.update_settings({"work_view": "x"}); assert ctrl.get_state()["work_view"] == "both"


# ---------- routers
BASE = "@@kernel\n15.1\n@@cpus\n4\n@@mem\n4294967296\n@@disk\nx 10G 1G 9G 12% /\n@@boot\n100\n@@now\n500\n@@patched\n1783955530\n@@version\n26.7\n"


def test_opnsense_answers():
    d = {"connection": "ok", "repository": "ok", "upgrade_sets": [{"name": "base", "current_version": "26.7", "new_version": "26.7.3"}], "upgrade_major_version": "27.1",
         "upgrade_packages": [{"name": "curl", "current_version": "1", "new_version": "2"}, {"name": "opnsense", "current_version": "26.7", "new_version": "26.7.9_1"}]}
    info, ups, problem = routers.parse_opnsense(BASE + "@@json\n" + json.dumps(d, indent=1) + "\n@@dates\nJuly 21, 2026\n@@end")
    assert info["os"] == "OPNsense 26.7" and info["mem_mb"] == 4096 and info["uptime"] == 400 and not problem
    assert [(u["pkg"], u["src"]) for u in ups] == [("OPNsense, new series", "firmware"), ("OPNsense", "system"), ("base", "system"), ("curl", "system")]
    assert ups[1]["released"] == scan.when("2026-07-21")
    assert "could not reach" in routers.parse_opnsense(BASE + '@@json\n{"connection":"ok","repository":"error"}\n@@end')[2]
    assert "no result" in routers.parse_opnsense(BASE + "@@json\n@@end")[2]
    with pytest.raises(ValueError): routers.parse_opnsense("Command not found")


def test_pfsense_answers():
    ask = lambda said: routers.parse_pfsense(BASE.replace("26.7", "2.8.0-RELEASE") + f"@@check\n{said}\nrc=2\n@@end")
    assert ask(">>> Updating repositories metadata...\n2.8.1 version of pfSense is available")[1][0]["new"] == "2.8.1"
    assert ask("Your system is up to date")[1:] == ([], "") and "did not say" in ask("ERROR: Unable to compare version of pfSense-repo")[2]


def test_mikrotik_answers():
    out = "version=7.18.2 (stable)\r\nboard-name=hAP ax3\r\ncpu-count=4\r\ntotal-memory=1024.0MiB\r\nuptime=1w2d03:04:05\r\ntotal-hdd-space=128.0MiB\r\nfree-hdd-space=96.0MiB\r\npkg-channel=stable\r\npkg-installed-version=7.18.2\r\n"
    info, ups, problem = routers.parse_mikrotik(out + "pkg-latest-version=7.25.3\r\npkg-status=New version is available\r\nfw-current=7.10\r\nfw-upgrade=7.18.2\r\nend=1\r\n")
    assert info["uptime"] == 9 * 86400 + 3 * 3600 + 245 and info["disk_used"] == 25 and info["mem_mb"] == 1024 and not problem
    assert [(u["pkg"], u["new"], u["src"]) for u in ups] == [("RouterOS", "7.25.3", "system"), ("RouterBOARD firmware", "7.18.2", "firmware")]
    assert "ERROR: could not resolve" in routers.parse_mikrotik(out + "pkg-status=ERROR: could not resolve dns name\r\nend=1")[2]


def test_unifi_is_never_touched_by_apt(ctrl, monkeypatch):
    assert routers.parse_unifi("@@id\nshortname=UDMPRO\n@@version\n4.1.13\n@@end") == ("UDMPRO", "4.1.13")
    assert routers.parse_unifi("@@id\n@@lib\nUDMPRO.al324.v3.2.12.abc\n@@version\n@@end") == ("UDMPRO", "3.2.12")
    facts = "@@os\nID=debian\n@@tools\napt-get\nubnt-device-info\n@@end\n"; ran = []
    def run(h, cmd, timeout=0):
        ran.append(cmd); return 0, "uid=0 user=root" if "uid=" in cmd else "@@id\nshortname=UDMPRO\n@@version\n4.1.13\n@@end" if "ubnthal" in cmd else facts, ""
    monkeypatch.setattr(ssh, "run", run); monkeypatch.setattr(online, "unifi_latest", lambda p: ("6.0.19", 1795000000))
    s = engine.scan_host(ctrl.v, "a")                             # added as Debian by mistake
    assert ctrl.v.host("a")["kind"] == "unifi" and s["updates"][0]["new"] == "6.0.19" and not any("apt-get update" in c for c in ran)
    with pytest.raises(VaultError): engine.request_patch(ctrl.v, "a")
    assert scan.family("ID=vyos\nID_LIKE=debian", ["apt-get"]) is None


def test_router_requests(ctrl):
    v = ctrl.v
    for kind in ("opnsense", "mikrotik", "pfsense"):
        v.add_host(kind, "10.0.0.1", kind, "root", password="x"); v.host(kind)["access"] = {"level": "root", "user": "root"}
        with pytest.raises(VaultError, match="admin"): engine.request_command(v, kind, "id")
        with pytest.raises(VaultError, match="own settings"): engine.adopt_key(v, kind)
    assert "restarts by itself" in v.data["pending"][engine.request_patch(v, "mikrotik")]["warn"]
    assert "backup" in v.data["pending"][engine.request_patch(v, "opnsense")]["warn"]
    with pytest.raises(VaultError): engine.request_patch(v, "pfsense")