"""Tests for v0.8: honest scan and patch status, no double runs, safe AI app scoping."""
import threading, time
import pytest
from patchpilot import engine, gui, ssh, ui_server
from patchpilot.vault import Vault, VaultError

APT = "openssl/bookworm-security 3 amd64 [upgradable from: 2]\n"


@pytest.fixture
def ctrl(tmp_path):
    c = ui_server.AppController(vault_path=str(tmp_path / "vault.pp"), appdir=str(tmp_path), smoke=True, enable_timers=False)
    c.v.create("correct horse battery")
    c.v.add_host("box", "10.0.0.5", "debian", "root", password="pw")
    yield c
    c.shutdown()


def host(c, name="box"):
    return next(h for h in c.get_state()["hosts"] if h["name"] == name)


def wait(cond, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        if cond(): return True
        time.sleep(0.03)
    return False


def test_failed_scan_is_reported_until_a_scan_works(ctrl, monkeypatch):
    gate = threading.Event()
    def down(h, cmd, timeout=120):
        gate.wait(5); raise OSError("timed out")
    monkeypatch.setattr(ssh, "run", down)
    ctrl.scan_hosts(["box"])
    assert host(ctrl)["job"] == "Scanning"
    gate.set()
    assert wait(lambda: host(ctrl)["job"] == "")
    assert "timed out" in host(ctrl)["scan_error"]["msg"] and host(ctrl)["last_scan"] is None
    monkeypatch.setattr(ssh, "run", lambda h, cmd, timeout=120: (0, "ok", ""))
    ctrl.scan_hosts(["box"])
    assert wait(lambda: host(ctrl)["last_scan"] and not host(ctrl)["job"])
    assert host(ctrl)["scan_error"] is None


def test_approved_patch_runs_once_shows_running_and_rescans(ctrl, monkeypatch):
    gate, patched, runs = threading.Event(), [], []
    def fake(h, cmd, timeout=120):
        if "upgrade" in cmd and "apt list" not in cmd:
            runs.append(cmd); gate.wait(5); patched.append(1); return 0, "done", ""
        if "apt list" in cmd: return 0, "" if patched else APT, ""
        return 0, "ok", ""
    monkeypatch.setattr(ssh, "run", fake)
    monkeypatch.setattr(engine.vulns, "lookup", lambda *a, **k: {})
    engine.scan_host(ctrl.v, "box")
    assert host(ctrl)["last_scan"]["security_updates"] == 1
    aid = ctrl.request_patch(["box"])["queued"][0]
    ctrl.approve_ids([aid])
    status = lambda: next(p["status"] for p in ctrl.get_state()["pending"] if p["id"] == aid)
    assert wait(lambda: status() == "running")
    with pytest.raises(VaultError): ctrl.approve_ids([aid])            # a second click
    with pytest.raises(VaultError): engine.approve(ctrl.v, aid)        # a second tool
    assert ctrl.reject_ids([aid]) == 0 and ctrl.clear_finished_approvals() == 0
    ctrl.v.data["pending"][aid]["t"] -= 2000                           # a long patch is still running, not expired
    assert status() == "running"
    gate.set()
    assert wait(lambda: status() == "done") and len(runs) == 1
    assert wait(lambda: host(ctrl)["last_scan"]["security_updates"] == 0)   # the list refreshes by itself


def test_patch_that_cannot_connect_is_failed_not_pending(ctrl, monkeypatch):
    monkeypatch.setattr(ssh, "run", lambda *a, **k: (_ for _ in ()).throw(OSError("no route to host")))
    aid = engine.request_patch(ctrl.v, "box")
    with pytest.raises(OSError): engine.approve(ctrl.v, aid)
    p = ctrl.v.data["pending"][aid]
    assert p["status"] == "failed" and "no route to host" in p["tail"]


def test_interrupted_patch_is_failed_after_unlock(tmp_path):
    path = tmp_path / "v.pp"
    v = Vault(path); v.create("correct horse battery"); v.add_host("box", "10.0.0.5", "debian", "root", password="pw")
    aid = engine.request_patch(v, "box"); v.data["pending"][aid]["status"] = "running"; v.save()
    v2 = Vault(path); v2.unlock("correct horse battery")
    assert engine.fail_interrupted(v2) == 1 and engine.fail_interrupted(v2) == 0
    assert v2.data["pending"][aid]["status"] == "failed" and "Interrupted" in v2.data["pending"][aid]["tail"]


def test_ai_app_scope_never_widens_by_mistake(ctrl):
    for hosts in ([], ["nope"], "box, nope", ","):
        with pytest.raises(VaultError): ctrl.create_agent({"tool": "Antigravity", "hosts": hosts})
    assert not ctrl.v.data["agents"]
    ctrl.create_agent({"tool": "Antigravity", "hosts": ["box"]})
    assert [a["hosts"] for a in ctrl.v.data["agents"].values()] == [["box"]]


def test_autolock_waits_for_a_running_patch(ctrl):
    now = time.time()
    ctrl.settings["autolock"] = 30
    ctrl.last_active = now - 60
    assert not ctrl._autolock_due(now)                                 # used a minute ago
    ctrl.last_active = now - 31 * 60
    assert ctrl._autolock_due(now)                                     # idle and nothing running: locks as before
    aid = engine.request_patch(ctrl.v, "box")
    assert ctrl._autolock_due(now)                                     # a request that only waits for approval holds nothing up
    ctrl.v.data["pending"][aid]["status"] = "running"
    assert not ctrl._autolock_due(now) and not ctrl._autolock_due(now + 15)
    assert sum("auto-lock is waiting" in l["text"] for l in ctrl.logbuf) == 1
    ctrl.v.data["pending"][aid]["status"] = "done"
    ctrl.rescanning.add("box")                                         # the rescan after the patch counts as part of it
    assert not ctrl._autolock_due(now + 30)
    ctrl.rescanning.clear()
    assert not ctrl._autolock_due(now + 35) and ctrl._autolock_due(now + 45)
    ctrl.settings["autolock"] = 0
    assert not ctrl._autolock_due(now + 45)                            # "Never" still means never


def test_rescan_after_a_patch_always_releases_the_lock(ctrl, monkeypatch):
    aid = engine.request_patch(ctrl.v, "box")
    monkeypatch.setattr(ssh, "run", lambda h, cmd, timeout=120: (0, "ok", ""))
    seen = []
    def lost(v, n):
        seen.append((set(ctrl.rescanning), ctrl._patch_running())); raise OSError("connection lost")
    monkeypatch.setattr(engine, "scan_host", lost)
    ctrl.approve_ids([aid])
    assert wait(lambda: seen) and seen == [({"box"}, True)]
    assert wait(lambda: not ctrl.rescanning) and not ctrl._patch_running()      # a failed rescan must not keep the vault open
    ctrl.scan_hosts(["removed-meanwhile"], after_patch=True)
    ctrl.scan_hosts(["box"])                                                    # an ordinary scan does not hold the lock
    assert not ctrl.rescanning


class FakeWindow:
    """Stands in for the pywebview window; the real one is exercised by the smoke test in CI."""
    def __init__(self, answer):
        self.answer, self.asked, self.handlers, self.destroyed = answer, [], [], threading.Event()
        self.events = type("Events", (), {})()
        outer = self
        class Closing:
            def __iadd__(self, handler): outer.handlers.append(handler); return self
        self.events.closing = Closing()

    def evaluate_js(self, js):
        self.asked.append(js)
        return self.answer() if callable(self.answer) else self.answer

    def destroy(self): self.destroyed.set()

    def press_x(self): return all(h() is not False for h in self.handlers)      # True = the window closes


def running_patch(c):
    aid = engine.request_patch(c.v, "box"); c.v.data["pending"][aid]["status"] = "running"
    return c.v.data["pending"][aid]


def test_closing_asks_only_while_a_patch_runs(ctrl):
    win = FakeWindow("shown"); gui.CloseGuard(ctrl, win)
    engine.request_patch(ctrl.v, "box")
    assert win.press_x() and not win.asked                             # waiting for approval: closes without a question
    p = running_patch(ctrl)
    assert not win.press_x() and wait(lambda: win.asked) and "PP.confirmClose([\"box\"])" in win.asked[0]
    assert not win.destroyed.is_set()                                  # stays open until the user decides
    p["status"] = "done"
    assert win.press_x()
    p["status"] = "running"
    ctrl.on_quit()                                                     # "Close anyway"
    assert win.destroyed.is_set() and win.press_x()
    ctrl.lock()
    assert ctrl.running_requests() == []


def test_windows_asks_when_the_page_cannot(ctrl, monkeypatch):
    running_patch(ctrl)
    win, prompts, answer = FakeWindow("busy"), [], [False]
    guard = gui.CloseGuard(ctrl, win)
    monkeypatch.setattr(guard, "_system_prompt", lambda names: (prompts.append(names), answer[0])[1])
    assert not win.press_x() and wait(lambda: prompts == [["box"]]) and not win.destroyed.is_set()
    answer[0] = True
    assert not win.press_x() and win.destroyed.wait(5)


def test_a_stuck_page_cannot_block_closing(ctrl, monkeypatch):
    running_patch(ctrl)
    hang, prompts = threading.Event(), []
    win = FakeWindow(lambda: hang.wait(10) and "shown")
    guard = gui.CloseGuard(ctrl, win)
    monkeypatch.setattr(guard, "_system_prompt", lambda names: prompts.append(names) or True)
    try:
        assert not win.press_x() and wait(lambda: win.asked)
        guard._ask(["box"])
        assert not prompts                                             # a quick second click does not stack questions
        guard._asked -= 5                                              # the page has not answered for a while
        assert not win.press_x() and win.destroyed.wait(5) and prompts == [["box"]]
    finally:
        hang.set()


def test_state_reports_version(ctrl):
    from patchpilot import __version__
    assert ctrl.get_state()["version"] == __version__