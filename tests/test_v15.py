"""Tests for v0.15: the first start on a new PC, folders the owner chooses, moving the vault, and a vault whose drive is not there."""
import base64, json, logging, os, re, select, shutil, socket, sys, threading, time, urllib.error, urllib.parse, urllib.request
import pytest
from patchpilot import backup, folders, link, mcp_server, theme, ui_server, vault
from patchpilot.vault import Vault, VaultError

PW = "correct horse battery"
WIN = pytest.mark.skipif(os.name != "nt", reason="Windows paths")


def app(path):
    """Like the real app: with settings that are saved."""
    return ui_server.AppController(appdir=str(path / "app"), enable_timers=False)


@pytest.fixture
def new(tmp_path):
    os.environ.pop("PATCHPILOT_SMOKE_OUT", None)
    c = app(tmp_path); s = ui_server.serve_ui_in_thread(c); assert ui_server.wait_ui_ready(s)
    def call(path, body=None):
        r = urllib.request.Request(s.base_url + path, None if body is None else json.dumps(body).encode(), {"X-PP-Token": s.token})
        try: x = urllib.request.urlopen(r, timeout=40); return x.status, json.loads(x.read())
        except urllib.error.HTTPError as e: return e.code, json.loads(e.read())
    c.call, c.web = call, s
    yield c
    s.should_exit = True; c.shutdown()
    for h in folders._handlers(): logging.getLogger().removeHandler(h); h.close()


def saved(c):
    return theme.load_settings(c.appdir)


# ---------- what a new PC sees
def test_first_start(new, tmp_path):
    st = new.call("/api/state")[1]["state"]
    assert st["locked"] and not st["vault_exists"] and not st["vault_missing"] and not st["onboarded"] and not st["can_browse"]
    assert st["folders"] == st["standard_folders"] and st["folders"]["vault"] == new.appdir
    own, bak, lg = (str(tmp_path / x) for x in ("My vault", "Backups", "logs"))
    look = lambda path, what="vault": new.call("/api/folders/look", {"path": path, "what": what})
    assert look(own)[1]["result"] == {"path": own, "new": True, "kind": "", "taken": False} and not os.path.exists(own)          # looking creates nothing
    code, r = new.call("/api/vault/create", {"passphrase": "short", "folders": {"vault": own}}); assert code == 400
    assert "vault_dir" not in new.settings and new.call("/api/state")[1]["state"]["folders"]["vault"] == new.appdir            # a failed try leaves no trace
    code, r = new.call("/api/vault/create", {"passphrase": PW, "folders": {"vault": own, "backups": bak, "log": lg}}); assert code == 200, r
    st = r["state"]
    assert not st["locked"] and st["vault_exists"] and st["vault_path"] == os.path.join(own, "vault.pp") and os.path.isfile(st["vault_path"])
    assert st["folders"] == {"vault": own, "backups": bak, "log": lg} and os.path.isdir(bak)
    assert not os.path.exists(os.path.join(new.appdir, "vault.pp"))
    assert {k: saved(new)[k] for k in ("vault_dir", "backup_dir", "log_dir")} == {"vault_dir": own, "backup_dir": bak, "log_dir": lg}
    assert mcp_server.wait_ready(new.srv) and os.path.exists(os.path.join(new.appdir, "link.json"))                              # AI apps look for it there
    code, r = new.call("/api/backup/export", {"master": PW, "password": "backup password 1"}); assert code == 200 and os.path.dirname(r["path"]) == bak
    again = app(tmp_path)
    assert again.vault_path == st["vault_path"] and again.get_state()["vault_exists"] and again.log_path == os.path.join(lg, "patchpilot.log")
    again.unlock_vault(PW); again.shutdown()


def test_no_vault_without_its_place_being_remembered(new, tmp_path, monkeypatch):
    def full(*a): raise OSError(28, "No space left on device")
    monkeypatch.setattr(theme, "save_settings", full); own = tmp_path / "own"
    code, r = new.call("/api/vault/create", {"passphrase": PW, "folders": {"vault": str(own), "backups": str(tmp_path / "b")}})
    assert code == 400 and "could not save its settings" in r["error"] and not os.listdir(own) and new.v.locked and new.settings == {}
    monkeypatch.undo(); assert new.call("/api/vault/create", {"passphrase": PW, "folders": {"vault": str(own)}})[0] == 200 and saved(new)["vault_dir"] == str(own)


def test_standard_setup_is_unchanged(new):
    code, r = new.call("/api/vault/create", {"passphrase": PW, "folders": {"vault": "", "backups": "", "log": ""}}); assert code == 200
    assert r["state"]["vault_path"] == os.path.join(new.appdir, "vault.pp") and new.v.private
    assert not {"vault_dir", "backup_dir", "log_dir"} & set(new.settings)


def test_import_on_a_new_pc_into_a_chosen_folder(new, tmp_path):
    old = Vault(tmp_path / "old.pp"); old.create(PW); old.add_host("pve", "10.0.0.2", "proxmox", "root", password="S3CRET")
    own = str(tmp_path / "Vault"); blob = base64.b64encode(backup.pack(old, {"theme": "light"}, "backup password 1", "old-pc")).decode()
    code, r = new.call("/api/backup/import", {"file": blob, "password": "backup password 1", "new_master": PW, "folders": {"vault": own}}); assert code == 200, r
    st = r["state"]; assert st["vault_path"].startswith(own) and [h["name"] for h in st["hosts"]] == ["pve"] and st["theme"] == "light" and "S3CRET" not in str(r)
    assert saved(new)["vault_dir"] == own and saved(new)["onboarded"]


def test_open_a_vault_that_is_already_there(new, tmp_path):
    usb = tmp_path / "usb" / "PatchPilot"; usb.mkdir(parents=True); v = Vault(usb / "vault.pp"); v.create(PW); v.add_memory("hello")
    assert "no vault" in new.call("/api/vault/open", {"folder": str(tmp_path)})[1]["error"]
    bad = tmp_path / "bad"; bad.mkdir(); (bad / "vault.pp").write_text("not a vault")
    assert "not a PatchPilot vault" in new.call("/api/vault/open", {"folder": str(bad)})[1]["error"]
    assert new.call("/api/folders/look", {"path": str(usb), "what": "vault"})[1]["result"]["taken"]                                # never overwritten by a new one
    assert "already a vault" in new.call("/api/vault/create", {"passphrase": PW, "folders": {"vault": str(usb)}})[1]["error"] and "vault_dir" not in new.settings
    code, r = new.call("/api/vault/open", {"folder": str(usb.parent)}); assert code == 200                                         # the folder above it is fine too
    assert r["state"]["vault_exists"] and r["state"]["locked"] and r["state"]["vault_path"] == str(usb / "vault.pp") and saved(new)["vault_dir"] == str(usb)
    assert new.call("/api/vault/unlock", {"passphrase": PW})[1]["state"]["memory"][0]["text"] == "hello"


# ---------- a vault that is not where it was
def test_missing_drive_is_never_a_first_start(new, tmp_path):
    own = tmp_path / "usb"; new.call("/api/vault/create", {"passphrase": PW, "folders": {"vault": str(own)}}); new.lock()
    away = tmp_path / "unplugged"; shutil.move(own, away)
    c = app(tmp_path); st = c.get_state()
    assert st["vault_missing"] and not st["vault_exists"] and st["locked"]
    with pytest.raises(VaultError, match="not there"): c.unlock_vault(PW)
    shutil.move(away, own); end = time.time() + 8                                                                                   # plugged in again: noticed by itself
    while time.time() < end and not c.get_state()["vault_exists"]: time.sleep(0.2)
    assert c.get_state()["vault_exists"] and not c.get_state()["vault_missing"]; c.unlock_vault(PW); c.lock(); c.shutdown()
    shutil.move(own, away); c = app(tmp_path); assert c.get_state()["vault_missing"]
    c.create_vault(PW, {"vault": ""}); assert c.vault_path == os.path.join(c.appdir, "vault.pp") and "vault_dir" not in saved(c)     # "Set up as new"
    assert (away / "vault.pp").exists(); c.shutdown()


def test_slow_network_folder_does_not_freeze_the_window(new, tmp_path, monkeypatch):
    new.call("/api/vault/create", {"passphrase": PW, "folders": {"vault": str(tmp_path / "nas")}}); c = app(tmp_path)
    real, slow = os.path.exists, threading.Event()
    monkeypatch.setattr(ui_server.os.path, "exists", lambda p: (slow.wait(20), real(p))[1] if "nas" in str(p) else real(p))
    t = time.time(); assert c.get_state()["vault_missing"]; first = time.time() - t
    t = time.time(); [c.get_state() for _ in range(5)]; assert first < 4 and time.time() - t < 1, (first, time.time() - t)
    slow.set(); end = time.time() + 5
    while time.time() < end and not c.get_state()["vault_exists"]: time.sleep(0.05)
    assert c.get_state()["vault_exists"]; c.shutdown()


# ---------- moving later, from Settings
def test_move_and_back(new, tmp_path):
    new.call("/api/vault/create", {"passphrase": PW}); new.v.add_host("pve", "10.0.0.2", "proxmox", "root", password="S3CRET"); old = new.vault_path
    open(old + ".before-import.bak", "w").write("older copy"); own = str(tmp_path / "Safe")
    code, r = new.call("/api/folders", {"vault": own}); assert code == 200 and r["left"] == [], r
    assert sorted(f for f in os.listdir(own)) == ["vault.pp", "vault.pp.bak", "vault.pp.before-import.bak"] and not [f for f in os.listdir(new.appdir) if f.startswith("vault.pp")]
    assert not new.v.private and saved(new)["vault_dir"] == own
    new.v.add_memory("after the move"); w = Vault(os.path.join(own, "vault.pp")); w.unlock(PW); assert w.data["memory"] == ["after the move"] and w.host("pve")["password"] == "S3CRET"
    new.call("/api/vault/lock", {}); assert new.call("/api/vault/unlock", {"passphrase": PW})[0] == 200
    assert new.call("/api/folders", {"vault": new.appdir})[0] == 200 and new.vault_path == old and new.v.private and "vault_dir" not in saved(new)
    assert new.call("/api/folders/look", {"path": new.appdir, "what": "vault"})[1]["result"]["taken"] is False                      # where it is already


def test_move_that_fails_changes_nothing(new, tmp_path, monkeypatch):
    new.call("/api/vault/create", {"passphrase": PW}); old = new.vault_path; full = tmp_path / "full"; full.mkdir(); (full / "vault.pp").write_text("somebody else's")
    assert "already a vault" in new.call("/api/folders", {"vault": str(full)})[1]["error"] and (full / "vault.pp").read_text() == "somebody else's"
    def no(*a): raise OSError(28, "No space left on device")
    monkeypatch.setattr(theme, "save_settings", no); own = tmp_path / "own"
    assert "stays where it was" in new.call("/api/folders", {"vault": str(own)})[1]["error"]
    monkeypatch.undo()
    assert new.vault_path == new.v.path == old and not os.listdir(own) and "vault_dir" not in new.settings and new.v.private
    class Broken(object):                                                                                                           # what was written cannot be read back
        def __init__(self, key, real=vault.AESGCM): self.encrypt = real(key).encrypt
        def decrypt(self, *a): raise ValueError("damaged")
    monkeypatch.setattr(vault, "AESGCM", Broken)
    assert "stays where it was" in new.call("/api/folders", {"vault": str(own)})[1]["error"]
    monkeypatch.undo(); assert not os.listdir(own); new.v.add_memory("still works"); w = Vault(old); w.unlock(PW); assert w.data["memory"] == ["still works"]


def test_a_refusal_never_gets_lost(new):
    """Answered before the whole request was there, the refusal of a locked window sometimes ended as a broken connection."""
    new.call("/api/vault/create", {"passphrase": PW}); new.settings["mcp_keep"] = 60; new.lock(); assert new.app_locked; u, body = urllib.parse.urlsplit(new.web.base_url), b'{"path": "x"}'
    for path, code in (("/api/folders/look", 423), ("/api/activity", 200)):
        with socket.create_connection((u.hostname, u.port), timeout=10) as c:
            c.sendall(f"POST {path} HTTP/1.1\r\nHost: {u.netloc}\r\nX-PP-Token: {new.web.token}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode())
            assert not select.select([c], [], [], 0.4)[0], path              # no answer yet, because the rest is still missing
            c.sendall(body); got = b""
            while chunk := c.recv(65536): got += chunk
            assert got.startswith(f"HTTP/1.1 {code}".encode()), got[:200]


def test_locked_app_keeps_its_vault(new, tmp_path):
    """Somebody at a locked screen must not look around, move the vault or put another one in its place."""
    new.call("/api/vault/create", {"passphrase": PW}); path = new.vault_path; other = tmp_path / "theirs"; other.mkdir(); Vault(other / "vault.pp").create("their passphrase"); new.pick_folder = lambda s: "x"
    tries = (("/api/folders/look", {"path": str(tmp_path)}), ("/api/folders/browse", {}), ("/api/folders", {"vault": str(other / "new")}), ("/api/vault/open", {"folder": str(other)}),
             ("/api/vault/create", {"passphrase": "their passphrase", "folders": {"vault": str(other / "new")}}))
    for keep in (0, 60):
        new.settings["mcp_keep"] = keep; new.lock(); assert new.locked
        for p, body in tries: assert new.call(p, body)[0] in (400, 423), p
        assert new.vault_path == path and "vault_dir" not in new.settings; new.unlock_vault(PW)


# ---------- access rights
def test_rights_change_only_in_the_own_folder(new, tmp_path, monkeypatch):
    """Taking everybody else's rights away from Documents, a network share or a USB drive could lock people out of their own files."""
    done = []; monkeypatch.setattr(vault, "harden_dir", done.append); monkeypatch.setattr(vault, "harden_file", done.append)
    docs = str(tmp_path / "Documents"); new.call("/api/vault/create", {"passphrase": PW, "folders": {"vault": docs}}); new.lock(); new.unlock_vault(PW); assert done == []
    new.set_folders({"vault": ""}); assert set(done) == {new.appdir, new.vault_path}
    done.clear(); Vault(tmp_path / "x.pp").create(PW); assert done == []


# ---------- saving
def test_save_waits_for_a_program_that_reads_the_file(tmp_path, monkeypatch):
    v = Vault(tmp_path / "v.pp"); v.create(PW); real, busy = os.replace, [3]
    def replace(a, b):
        if busy[0]: busy[0] -= 1; raise PermissionError(13, "in use")
        real(a, b)
    monkeypatch.setattr(vault.os, "replace", replace); v.add_memory("kept"); assert busy == [0]
    busy[0] = 99
    with pytest.raises(VaultError, match="could not be saved"): v.add_memory("lost")
    monkeypatch.undo(); w = Vault(tmp_path / "v.pp"); w.unlock(PW); assert w.data["memory"] == ["kept"] and not list(tmp_path.glob("*.tmp"))
    v.path = str(tmp_path / "gone" / "v.pp")
    with pytest.raises(VaultError, match="drive connected"): v.save()


def test_settings_survive_a_crash_while_saving(tmp_path, monkeypatch):
    theme.save_settings(str(tmp_path), {"vault_dir": "D:\\x"})
    def crash(*a, **k): raise RuntimeError("power cut")
    monkeypatch.setattr(theme.json, "dump", crash)
    with pytest.raises(RuntimeError): theme.save_settings(str(tmp_path), {"vault_dir": "E:\\y"})
    monkeypatch.undo(); assert theme.load_settings(str(tmp_path)) == {"vault_dir": "D:\\x"}
    (tmp_path / "settings.json").write_text("[1]"); assert theme.load_settings(str(tmp_path)) == {}


# ---------- what people type
@WIN
def test_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("PPX", str(tmp_path)); here = str(tmp_path)
    assert folders.clean(f' "{here}\\a\\..\\b\\" ') == here + "\\b" and folders.clean("%PPX%/c") == here + "\\c" and folders.clean(r"\\nas\share\x") == r"\\nas\share\x"
    for bad in ("", "PatchPilot", r"\PatchPilot", "D:PatchPilot", "D:", r"D:\a|b", r"D:\a:b", r"\\?\D:\x", r"\\.\pipe\x", "D:\\" + "x" * 200):
        with pytest.raises(VaultError): folders.clean(bad)
    assert folders.kind(r"\\nas\share\x") == "network" and folders.kind(r"C:\Users\me\OneDrive - Firm\x") == folders.kind(r"D:\Dropbox\x") == "cloud"
    assert folders.kind(here) == "" and folders.kind(r"C:\Users\me\OneDriveBackup\x") == ""
    gone = next(f"{c}:\\" for c in "QXYZ" if not os.path.exists(f"{c}:\\"))
    with pytest.raises(VaultError, match="drive connected"): folders.look(gone + "PatchPilot")
    (tmp_path / "file").write_text("x")
    with pytest.raises(VaultError, match="is a file"): folders.look(str(tmp_path / "file" / "sub"))
    with pytest.raises(VaultError, match="on this PC"): folders.look(r"\\nas\share\logs", "log")
    with pytest.raises(VaultError, match="cannot write"): folders.prepare(os.path.join(os.environ["SystemRoot"], "System32", "drivers", "etc", "hosts", "x"))


def test_log_moves_and_falls_back(tmp_path):
    root = logging.getLogger(); before = root.handlers[:]; a, b = tmp_path / "a", tmp_path / "b"; a.mkdir(); b.mkdir()
    try:
        assert folders.log_to(str(a), str(a)) == str(a / "patchpilot.log") == folders.log_file(); logging.warning("one")
        folders.log_to(str(b), str(a)); logging.warning("two")
        assert "one" in (a / "patchpilot.log").read_text() and "two" not in (a / "patchpilot.log").read_text() and "two" in (b / "patchpilot.log").read_text()
        assert folders.log_to(str(tmp_path / "gone" / "x"), str(a)) == str(a / "patchpilot.log") and len(folders._handlers()) == 1
    finally:
        for h in folders._handlers(): root.removeHandler(h); h.close()
        assert root.handlers == before


def test_browse(new, tmp_path):
    assert new.call("/api/folders/browse", {})[0] == 400                                                                            # no window, no dialog
    asked = []; new.pick_folder = lambda start: (asked.append(start), "")[1]
    assert new.call("/api/state")[1]["state"]["can_browse"] and new.call("/api/folders/browse", {"start": str(tmp_path / "not" / "yet")})[1]["path"] == ""
    assert asked == [str(tmp_path)]
    new.pick_folder = lambda start: "D:\\Chosen"; assert new.call("/api/folders/browse", {"start": ""})[1]["path"] == "D:\\Chosen"


def test_a_second_setup_beside_the_real_one(monkeypatch, tmp_path):
    monkeypatch.setenv("PATCHPILOT_DIR", str(tmp_path / "try")); assert link.folder() == str(tmp_path / "try")
    env = json.loads(ui_server.client_configs("https://x/mcp", "pp_t")["Claude desktop app"]["text"])["mcpServers"]["patchpilot"]["env"]
    assert env == {"PATCHPILOT_TOKEN": "pp_t", "PATCHPILOT_DIR": str(tmp_path / "try")}
    monkeypatch.delenv("PATCHPILOT_DIR"); assert "PATCHPILOT_DIR" not in ui_server.client_configs("https://x/mcp", "pp_t")["Claude desktop app"]["text"]


# ---------- the guide's texts
def test_guide_promises_only_what_exists():
    js = open(os.path.join(ui_server.web_dir(), "app.js"), encoding="utf-8").read(); g = js[js.index("const GUIDE_PAGES"):js.index("const finishGuide")]
    apps = set(re.findall(r'\["([^"]+)", "(?:Paste|Give)', g)); offered = {k if k != "Other / generic" else "Another MCP client" for k in ui_server.client_configs("u", "t")}
    assert apps == offered, (apps, offered)
    assert all(x in g for x in ("Look only", "Ask me", "Automatic updates"))
