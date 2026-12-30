"""Tests for v0.16: what updates are for, updating by category, tokens that belong to one app, planned updates and restarts."""
import datetime, json, os, re, shlex, ssl, subprocess, threading, time, urllib.error, urllib.request
import pytest
from patchpilot import backup, engine, link, mcp_server, pairing, peer, scan, schedule, sorting, ssh, ui_server, vulns, windows, words
from patchpilot.vault import Vault, VaultError
from test_v09 import ran, serve, session, v                                   # noqa: F401 (fixtures)
from test_v13 import PW, App, controller
from test_v14 import BPW, api, ctrl                                           # noqa: F401 (fixtures)

WIN = pytest.mark.skipif(os.name != "nt", reason="Windows only")
KEY = "0123456789abcdef0123456789abcdef"


def cats(updates): return {u["pkg"]: sorting.cat_of(u) for u in updates}


# ---------- what the systems say about their updates (lines copied from real systems)
def test_debian_and_ubuntu():
    a = scan.parse_system("debian", "@@refresh\nrc=0\n@@updates\napt/oldstable-security 2.6.2 amd64 [upgradable from: 2.6.1]\nbash/oldstable 5.2.15-2+b13 amd64 [upgradable from: 5.2.15-2+b2]\n"
                          "docker-ce/bookworm 5:28 amd64 [upgradable from: 5:27]\npve-manager/stable 8.4 amd64 [upgradable from: 8.3]\ncurl/noble-updates,noble-security 8 amd64 [upgradable from: 7]\n"
                          "vim/noble-updates 9 amd64 [upgradable from: 8]\ncockpit/bookworm-backports 330 all [upgradable from: 320]\n@@from\n"
                          "bash http://deb.debian.org/debian/pool/main/b/bash/bash_5.2.15-2%2bb13_amd64.deb\npve-manager http://download.proxmox.com/debian/pve/dists/bookworm/pve-no-subscription/binary-amd64/pve-manager_8.4.deb\n@@end\n")[0]
    assert cats(a) == {"apt": "security", "bash": "fix", "docker-ce": "unsorted", "pve-manager": "unsorted", "curl": "security", "vim": "fix", "cockpit": "feature"}
    assert sorting.apt("stable", "https://ppa.launchpadcontent.net/x/ubuntu/pool/main/p/php8.2/php_1.deb") == "unsorted"
    b = scan.parse_system("debian", "@@refresh\nrc=0\n@@updates\nlinux-image-virtual/noble-updates 6.8.0-100.100 amd64 [upgradable from: 6.8.0-57.59]\nvim/noble-updates 9 amd64 [upgradable from: 8]\n@@secure\nlinux-image-virtual\n@@end\n")[0]
    assert cats(b) == {"linux-image-virtual": "security", "vim": "fix"}      # an older security update that was never installed is part of the newer version


def test_fedora_and_its_family():
    dnf5 = """Name                   Type        Severity                                          Package              Issued
FEDORA-2026-061aff8796 unspecified None                        openldap-2.6.16-1.fc43.x86_64 2026-11-12 03:14:26
FEDORA-2026-17e10ede99 enhancement None                    elfutils-libs-0.197-1.fc43.x86_64 2026-11-02 01:45:35
FEDORA-2026-5b05307c5f security    Important                     dnf5-5.2.18.0-7.fc43.x86_64 2026-11-16 00:51:31
FEDORA-2026-5b05307c5e bugfix      None                          dnf5-5.2.17.0-7.fc43.x86_64 2026-11-16 00:51:31"""
    ups = "dnf5.x86_64  5.2.18.0-7.fc43 updates\nelfutils-libs.x86_64 0.197-1.fc43 updates\nopenldap.x86_64 2.6.16-1.fc43 updates\ntzdata.noarch 2026f-1.fc43 updates"
    assert cats(scan.parse_dnf(ups, dnf5)) == {"dnf5": "security", "elfutils-libs": "feature", "openldap": "unsorted", "tzdata": "unsorted"}
    dnf4 = "RLBA-2024:2519   bugfix         bash-5.1.8-9.el9.x86_64\nRLSA-2025:23343  Moderate/Sec.  binutils-2.35.2-67.el9_7.1.x86_64\nRLBA-2022:3985   bugfix         binutils-2.35.2-72.el9.x86_64"
    assert cats(scan.parse_dnf("bash.x86_64 5.1.8-9.el9 baseos\nbinutils.x86_64 2.35.2-72.el9 baseos", dnf4)) == {"bash": "fix", "binutils": "security"}


def test_opensuse_patches_say_what_a_package_update_is_for():
    ups = '<update-list><update kind="package" name="curl" edition="8.2" edition-old="8.1"/><update kind="package" name="vim" edition="9.2" edition-old="9.1"/><update kind="package" name="own" edition="2" edition-old="1"/></update-list>'
    patches = ('<update-list><update kind="patch" name="S-1" category="security" severity="important"><issue-date time_t="1782908085" text="x"/></update>'
               '<update kind="patch" name="S-2" category="recommended" severity="low"/><update kind="patch" name="S-3" category="security" severity="low"/></update-list>')
    info = "Name        : S-1\n    curl.x86_64 < 8.2\n    libcurl4.x86_64 < 8.2\nName        : S-2\n    curl.x86_64 < 8.2\n    vim.x86_64 < 9.2\nName        : S-3\n    other.noarch < 1"
    out = scan.parse_zypper(ups, patches, info)
    assert cats(out) == {"S-3": "security", "curl": "security", "vim": "fix", "own": "unsorted"}      # a patch no update belongs to is never lost
    assert next(u for u in out if u["pkg"] == "curl")["released"] == 1782908085


def test_windows_classes():
    ask = lambda **u: windows.parse_updates(json.dumps({"code": 2, "updates": [{"title": "x (KB1)", "kb": ["1"], "severity": "", "date": 1, "cats": [], "cve": [], "optional": False, "id": "8c3fcc84-7410-4a95-8b89-a166a0190486", **u}]}))[0][0]
    by = {c: k for k, c in {**sorting.WINDOWS}.items()}
    assert ask(cats=[by["security"].upper()])["cat"] == "security" and ask(severity="Critical")["cat"] == "security" and ask(cats=["e6cf1350-c01b-414d-a61f-263d14d133b4"])["cat"] == "fix"
    assert ask(cats=[by["definitions"]])["cat"] == "definitions" and ask(driver=True)["cat"] == "driver" and ask(cats=[by["release"]])["cat"] == "release" and ask()["cat"] == "unsorted"
    o = ask(optional=True); assert o["cat"] == "optional" and o["optional"] and ask()["uid"] == "8c3fcc84"


def test_known_holes_make_a_security_update():
    ups = [{"pkg": "openssl", "old": "3.0.13-0ubuntu3", "new": "3.0.13-0ubuntu3.6"}, {"pkg": "vim", "old": "1", "new": "2"},
           {"pkg": "bsdutils", "source": "util-linux", "source_old": "2.38.1-5", "old": "1:2.38.1-5+b1", "new": "1:2.38.1-5+deb12u4"}]
    db = {("openssl", "3.0.13-0ubuntu3"): ["CVE-1", "CVE-2"], ("openssl", "3.0.13-0ubuntu3.6"): ["CVE-2"], ("vim", "1"): ["CVE-3"], ("vim", "2"): ["CVE-3"], ("util-linux", "2.38.1-5"): ["CVE-4"]}
    asked = []
    def post(b): asked.append(b["queries"]); return {"results": [{"vulns": [{"id": i} for i in db.get((q["package"]["name"], q["version"]), [])]} for q in b["queries"]]}
    found = vulns.lookup(ups, "Ubuntu:24.04:LTS", post); assert set(found) == {"openssl", "vim", "bsdutils"}
    assert vulns.closed(ups, found, "Ubuntu:24.04:LTS", post) == {"openssl": ["CVE-1"]}
    assert "util-linux" not in str(asked[1])                                  # "1:2.38" says nothing about version 2.38 of the source: no claim is made
    ups.append({"pkg": "mount", "source": "util-linux", "source_old": "2.38.1-5", "old": "2.38.1-5+b1", "new": "2.38.1-5+deb12u4"})
    assert vulns.closed(ups, vulns.lookup(ups, "x", post), "x", post)["bsdutils"] == ["CVE-4"]
    assert vulns.ecosystem("ID=alpine\nVERSION_ID=3.19.0") == "Alpine:v3.19" and vulns.ecosystem("ID=alpine\nVERSION_ID=3.23_alpha20261201") is None


APK = "busybox-1.36.1-r21 x86_64 {busybox} (GPL) [upgradable from: busybox-1.36.1-r15]\nssl_client-1.36.1-r21 x86_64 {busybox} (GPL) [upgradable from: ssl_client-1.36.1-r15]\nzlib-1.3.1-r0 x86_64 {zlib} (Zlib) [upgradable from: zlib-1.3-r2]\n"


def test_alpine_is_sorted_by_its_known_holes(v, monkeypatch):
    v.add_host("alp", "10.0.0.6", "alpine", "root", password="x")
    facts = "@@os\nID=alpine\nVERSION_ID=3.19.0\n@@kernel\n6\n@@tools\napk\n@@end\n"
    monkeypatch.setattr(ssh, "run", lambda h, c, timeout=0: (0, "uid=0 user=root" if "uid=" in c else facts if "@@tools" in c else f"@@refresh\nrc=0\n@@updates\n{APK}@@end\n" if "apk list -u" in c else "", ""))
    monkeypatch.setattr(vulns, "_post", lambda b: {"results": [{"vulns": [{"id": "CVE-9"}] if q["package"]["name"] == "busybox" and q["version"].endswith("r15") else []} for q in b["queries"]]})
    s = engine.scan_host(v, "alp")
    assert cats(s["updates"]) == {"busybox": "security", "ssl_client": "security", "zlib": "fix"} and s["security_updates"] == 2 and s["updates"][0]["closes"] == ["CVE-9"]
    def down(b): raise OSError("offline")
    monkeypatch.setattr(vulns, "_post", down); s = engine.scan_host(v, "alp")
    assert set(cats(s["updates"]).values()) == {"unsorted"} and s["vuln_lookup_error"]                 # not known is never "just a fix"


# ---------- sorting by an AI app or the owner
def give(v, name, updates, **scan_):
    v.host(name)["last_scan"] = {"t": int(time.time()), "os": "Debian", "updates": updates, "security_updates": 0, **scan_}


def U(pkg, cat="", src="system", **kw): return {"pkg": pkg, "old": "1", "new": "2", "src": src, "security": cat == "security", **({"cat": cat} if cat else {}), **kw}


def test_sorting(v):
    give(v, "root-box", [U("bash", "fix"), U("pve-manager"), U("nginx:1", src="docker")]); give(v, "pi-box", [U("pve-manager")])
    todo = {x["name"]: x for x in sorting.to_sort(v, list(v.data["hosts"]))}
    assert set(todo) == {"pve-manager", "nginx:1"} and todo["pve-manager"]["machines"] == ["root-box", "pi-box"]
    say = lambda name, cat, by="bot", names=("root-box", "pi-box"): sorting.sort(v, [{"id": todo[name]["id"] if name in todo else name, "category": cat, "reason": "see  notes"}], by, list(names))
    assert say("pve-manager", "security") == {"sorted": 1, "not_sorted": {}}
    for n in ("root-box", "pi-box"):
        u = next(u for u in v.host(n)["last_scan"]["updates"] if u["pkg"] == "pve-manager"); assert u["security"] and u["cat_by"] == "bot" and u["why"] == "see notes" and v.host(n)["last_scan"]["security_updates"] == 1
    for bad in (("debian|bash|2", "security"), ("pve-manager", "optional"), ("nope", "fix")): assert say(*bad)["sorted"] == 0      # what the system says stays
    assert say("nginx:1", "fix", names=["pi-box"])["sorted"] == 0                                                             # not one of its machines
    assert say("pve-manager", "fix", "you")["sorted"] == 1 and say("pve-manager", "security")["sorted"] == 0                   # the owner has the last word
    fresh = [U("pve-manager"), U("bash", "fix")]; sorting.settle(v, "debian", fresh); assert cats(fresh) == {"pve-manager": "fix", "bash": "fix"}      # remembered at the next scan
    assert say("pve-manager", "unsorted", "you")["sorted"] == 1 and not v.data["sorted"] and "cat_by" not in v.host("pi-box")["last_scan"]["updates"][0]
    assert sorting.text([U("a", "security"), U("b", "security"), U("c", "fix"), U("d")]) == "2 security updates, 1 fix, 1 unsorted update"


# ---------- updating only some kinds
def cmd(v, *a, **kw): return v.data["pending"][engine.request_patch(v, *a, **kw)]


def test_patch_by_category(v, ran):
    day = 86400; now = int(time.time())
    give(v, "root-box", [U("openssl", "security", source="openssl"), U("libssl3", source="openssl"), U("bash", "fix", released=now - 20 * day), U("tzdata", "fix", released=now - day), U("nginx:1", "security", "docker"), U("own:1", "security", "docker"), U("core", "", "snap")],
         containers=[{"name": "w", "image": "nginx:1", "compose": "/srv/w.yml"}, {"name": "x", "image": "redis", "compose": "/srv/x.yml"}, {"name": "y", "image": "own:1"}])
    p = cmd(v, "root-box", cats=["security"])
    assert "--only-upgrade openssl libssl3;" in p["cmd"] and "/srv/w.yml" in p["cmd"] and "/srv/x.yml" not in p["cmd"] and p["parts"] == ["system", "docker"]     # one source, one update
    assert p["what"] == "2 security updates, 1 unsorted update" and p["chosen"] and "openssl 2" in p["items"]
    assert "bash" in cmd(v, "root-box", parts=["system"], cats=["fix"], min_age=7)["cmd"] and "tzdata" not in cmd(v, "root-box", parts=["system"], cats=["fix"], min_age=7)["cmd"]
    assert cmd(v, "root-box", cats=["unsorted"], parts=["snap"])["cmd"] == "snap refresh core"
    with pytest.raises(engine.NothingToDo): engine.request_patch(v, "root-box", cats=["driver"])
    with pytest.raises(VaultError, match="unknown category"): engine.request_patch(v, "root-box", cats=["optional"])
    assert cmd(v, "root-box")["cmd"] == scan.PATCH["debian"]                                         # without a choice it stays the full update
    give(v, "root-box", [U("a;reboot", "security")])
    with pytest.raises(VaultError, match="unexpected"): engine.request_patch(v, "root-box", cats=["security"])
    for kind, want in (("fedora", "dnf -y upgrade curl"), ("alpine", "apk update && apk upgrade curl"), ("suse", "zypper -n update curl;"), ("openwrt", "opkg upgrade curl")):
        v.host("root-box")["kind"] = kind; give(v, "root-box", [U("curl", "security"), U("vim", "fix")]); assert want in cmd(v, "root-box", cats=["security"])["cmd"]


def test_held_packages_stay_as_they_are(v):
    """apt refuses the whole update if a held package is asked for by name."""
    ups = scan.parse_system("debian", "@@refresh\nrc=0\n@@updates\nbash/stable-security 2 amd64 [upgradable from: 1]\nnginx/stable-security 2 amd64 [upgradable from: 1]\n@@held\nnginx\n@@end\n")[0]
    give(v, "root-box", ups); p = cmd(v, "root-box", cats=["security"]); assert "--only-upgrade bash;" in p["cmd"] and "nginx" not in p["cmd"] and p["what"] == "1 security update" and "Held" in ups[1]["note"]


def test_systems_that_are_updated_as_a_whole(v):
    for kind, os_ in (("arch", "Arch"), ("opnsense", "OPNsense 26"), ("suse", "openSUSE Tumbleweed")):
        v.host("root-box")["kind"] = kind; give(v, "root-box", [U("curl", "security"), U("vim", "fix")], os=os_)
        with pytest.raises(engine.WholeOnly, match="as a whole"): engine.request_patch(v, "root-box", cats=["security"])
        assert cmd(v, "root-box", cats=["security", "fix"])["cmd"] == engine.PATCH[kind]


def test_windows_installs_only_what_was_chosen(v, monkeypatch):
    v.add_host("pc", "10.0.0.7", "windows", "sam", password="pw"); v.host("pc")["access"] = {"level": "root", "user": "sam"}
    give(v, "pc", [U("Cumulative", "security", uid="8c3fcc84"), U("Driver", "driver", uid="1234abcd"), U("Preview", "optional", uid="ffffffff", optional=True), U("Firefox", "", "winget", note="Mozilla.Firefox")])
    p = cmd(v, "pc", cats=["security"]); assert p["ids"] == {"system": ["8c3fcc84"]} and "- Cumulative" in p["cmd"] and "Driver" not in p["cmd"]
    ran_ = []; monkeypatch.setattr(engine, "run_on", lambda v, h, c, *a, **k: (ran_.append(c), (0, "ok", ""))[1])
    engine.approve(v, next(k for k, x in v.data["pending"].items() if x is p)); assert "$w='8c3fcc84'" in ran_[0] and "1234abcd" not in ran_[0]
    q = cmd(v, "pc", parts=["winget"], cats=["unsorted"]); engine.approve(v, next(k for k, x in v.data["pending"].items() if x is q)); assert "foreach($i in 'Mozilla.Firefox')" in ran_[-1]
    engine.approve(v, engine.request_patch(v, "pc")); assert "$w=''" in ran_[-1]                       # everything
    assert len(windows.ps(windows.install(["8c3fcc84"] * windows.MAX_PICK))) <= windows.MAX_LINE
    for bad in (["x"], ["8c3fcc84'"]):
        with pytest.raises(ValueError): windows.install(bad)
    with pytest.raises(ValueError): windows.winget_some(["a'b"])


def test_first_seen_is_remembered(v, monkeypatch):
    monkeypatch.setattr(engine, "_scan", lambda v, h, name: {"updates": [U("bash", "fix")]}); engine.scan_host(v, "root-box")
    v.host("root-box")["last_scan"]["updates"][0]["seen"] = 1000; assert engine.scan_host(v, "root-box")["updates"][0]["seen"] == 1000


def test_one_scan_or_update_at_a_time(v, monkeypatch):
    busy, most = [], []
    def slow(*a): busy.append(1); most.append(len(busy)); time.sleep(0.05); busy.pop(); return {"updates": []}
    monkeypatch.setattr(engine, "_scan", slow); ts = [threading.Thread(target=engine.scan_host, args=(v, "root-box")) for _ in range(4)]
    [t.start() for t in ts]; [t.join() for t in ts]; assert most == [1, 1, 1, 1]


# ---------- the tools for AI apps
def test_ai_tools(v, ran, serve):
    give(v, "root-box", [U("bash", "security"), U("pve-manager")]); give(v, "pi-box", [U("vim", "fix")]); url = serve().url
    tok = v.create_agent("bot", ["root-box"], 1); key = v.token_key(tok)

    async def work(call):
        assert (await call("list_updates"))["counts"] == {"security": 1, "unsorted": 1} and "pi-box" not in str(await call("list_updates"))
        assert (await call("list_updates", category="security"))["machines"]["root-box"]["updates"][0]["name"] == "bash"
        assert (await call("request_patch", name="root-box", categories=["security"])).startswith("queued") and "--only-upgrade bash" in next(iter(v.data["pending"].values()))["cmd"]
        assert "Sort updates" in await call("updates_to_sort") and "Sort updates" in await call("sort_updates", items=[])       # off until the owner allows it
        v.set_perms(key, {"sort": True}); todo = await call("updates_to_sort"); assert [x["name"] for x in todo["updates"]] == ["pve-manager"]
        assert (await call("sort_updates", items=[{"id": todo["updates"][0]["id"], "category": "security", "reason": "PSA-1"}]))["sorted"] == 1
        out = await call("propose_schedule", name="Nightly", every="week", time="3:00", weekdays=["sun", "Wednesday"], categories=["security"])
        assert "only after the owner" in out
        s = next(iter(v.data["schedules"].values()))
        assert not s["on"] and s["proposed"] and s["by"] == "bot" and s["hosts"] == ["root-box"] and not s["all"] and s["when"] == {"every": "week", "time": "03:00", "days": [2, 6]}
        got = await call("list_schedules"); assert "waiting for the owner" in str(got) and "every Wednesday and Sunday at 03:00" in str(got)
        assert "ERROR" in await call("propose_schedule", name="x", every="day", time="03:00", machines=["pi-box"])                # not one of its machines
        v.set_perms(key, {"reboot": "off"}); assert "Reboot machines" in await call("propose_schedule", name="y", every="day", time="03:00")
    session(url, tok, work)


# ---------- a token belongs to one app
def token(inv): return json.loads(inv["configs"]["Claude desktop app"]["text"])["mcpServers"]["patchpilot"]["env"]["PATCHPILOT_TOKEN"]


def rpc(c, bearer, method="initialize", **params):
    params = params or ({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "claude-code", "version": "2.1"}} if method == "initialize" else {})
    r = urllib.request.Request(c.srv.url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                               {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Authorization": f"Bearer {bearer}"})
    try:
        with urllib.request.urlopen(r, timeout=60, context=ssl.create_default_context(cadata=c.srv.ca)) as x: text = x.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
    return 200, json.loads(next((l[5:] for l in text.splitlines() if l.startswith("data:")), text))


def tool(c, bearer, name="capabilities"):
    code, r = rpc(c, bearer, "tools/call", name=name, arguments={})
    return r["result"]["content"][0]["text"] if code == 200 else code


ASK = {"name": "Claude Code", "hosts": "*", "days": 30, "perms": {"patch": "ask", "reboot": "ask"}}


def test_an_app_says_hello_and_gets_its_token(ctrl):
    inv = ctrl.invite_agent(); tok = token(inv); mine = f"{tok}.{KEY}"
    assert inv["self_test"]["ok"] and tok in inv["prompt"] and ctrl.get_state()["invites"][0]["hello"] is None
    with pytest.raises(VaultError, match="not waiting"): ctrl.confirm_agent({"id": inv["id"], **ASK})                          # nobody said hello yet
    assert rpc(ctrl, tok + ".short") [0] == 403 and rpc(ctrl, mine)[0] == 200
    hello = ctrl.get_state()["invites"][0]["hello"]
    assert hello["app"] == "Claude Code" and hello["version"] == "2.1" and hello["key"] and hello["where"] == "here" and (os.name != "nt" or hello["place"] == "python.exe on this PC")
    assert "list_hosts" in str(rpc(ctrl, mine, "tools/list")) and not ctrl.v.data["agents"]
    got = []; t = threading.Thread(target=lambda: got.append(tool(ctrl, mine))); t.start(); time.sleep(0.5); assert not got    # its first question waits for the owner
    ctrl.confirm_agent({"id": inv["id"], **ASK}); t.join(20); assert "install_updates" in got[0]
    st = ctrl.get_state(); assert st["invites"] == [] and st["agents"][0]["lock"]["key"] and "install_updates" in tool(ctrl, mine) and KEY not in json.dumps(st) + json.dumps(ctrl.v.data)
    assert ctrl.get_state()["agents"][0]["used"]["place"].endswith(words.say("on this PC"))

    for leaked in (tok, f"{tok}.{'x' * 32}"): assert tool(ctrl, leaked) == 403                                                 # found in the chat: useless
    a = [x for x in ctrl.get_state()["alerts"] if x["about"] == "token"]; assert len(a) >= 1 and "The token of Claude Code was used" in a[0]["msg"] and "without the app's own key" in a[0]["msg"]
    n = len(ctrl.v.data["alerts"]); assert tool(ctrl, tok) == 403 and len(ctrl.v.data["alerts"]) == n                          # told once, not every time
    assert ctrl.get_state()["agents"][0]["blocked"]["key"] in (True, False) and "install_updates" in tool(ctrl, mine)


def test_a_second_app_cannot_take_the_invitation(ctrl, monkeypatch):
    inv = ctrl.invite_agent(); tok = token(inv); assert rpc(ctrl, f"{tok}.{KEY}")[0] == 200
    code, why = rpc(ctrl, f"{tok}.{'y' * 32}"); assert code == 403 and "another app" in why and any("second app" in a["msg"] for a in ctrl.v.data["alerts"])
    monkeypatch.setattr(mcp_server, "WAIT", 5); assert "confirm it in the PatchPilot window" in tool(ctrl, f"{tok}.{KEY}", "list_hosts")
    ctrl.decline_agent(inv["id"]); assert rpc(ctrl, f"{tok}.{KEY}")[0] == 401 and not ctrl.v.data["agents"]
    old = token(ctrl.invite_agent()); new = token(ctrl.invite_agent()); assert rpc(ctrl, old)[0] == 401 and rpc(ctrl, new)[0] == 200      # a newer invitation ends an unused one
    monkeypatch.setattr(pairing, "TTL", -1); assert rpc(ctrl, token(ctrl.invite_agent()))[0] == 401
    ctrl.lock(); assert ctrl.v.pairing.public() == []


def test_confirming_checks_what_was_entered(ctrl):
    ctrl.v.create_agent("Codex", "*", 1); inv = ctrl.invite_agent(); rpc(ctrl, token(inv))
    for bad in ({"name": ""}, {"name": "codex"}, {"name": "you"}, {"hosts": []}, {"hosts": ["nope"]}, {"perms": {"root": True}}):
        with pytest.raises(VaultError): ctrl.confirm_agent({"id": inv["id"], **ASK, **bad})
    ctrl.confirm_agent({"id": inv["id"], **ASK, "perms": {"network": True}, "hosts": ["pve"]})
    a = ctrl.v.data["agents"][inv["id"]]; assert a["hosts"] == ["pve"] and a["perms"]["network"] is False and a["lock"]["key"] == ""     # an app on this PC stays on this PC


def test_the_machines_of_an_app_can_be_changed_later(ctrl):
    ctrl.v.add_host("nas", "10.0.0.9", "debian", "root", password="x"); inv = ctrl.invite_agent(); mine = f"{token(inv)}.{KEY}"; rpc(ctrl, mine)
    ctrl.confirm_agent({"id": inv["id"], **ASK, "hosts": ["pve"]}); a = ctrl.v.data["agents"][inv["id"]]; seen = lambda: json.dumps(rpc(ctrl, mine, "tools/call", name="list_hosts", arguments={}))
    assert "pve" in seen() and "nas" not in seen()
    s = ui_server.serve_ui_in_thread(ctrl); assert ui_server.wait_ui_ready(s)
    def put(**body):
        r = urllib.request.Request(f"{s.base_url}/api/agents/{inv['id']}/perms", json.dumps(body).encode(), {"X-PP-Token": s.token}, method="PUT")
        try: return urllib.request.urlopen(r, timeout=20).status
        except urllib.error.HTTPError as e: return e.code
    try:
        assert put(perms={"patch": "auto"}, hosts=["nas"]) == 200 and "nas" in seen() and "pve" not in seen() and a["perms"]["patch"] == "auto"      # at once, with the same token
        assert put(perms={}, hosts=["pve", "nas"]) == 200 and "nas" in seen() and "pve" in seen()
        for bad in ([], ["gone"], "nas", {}): assert put(perms={"patch": "off"}, hosts=bad) == 400
        assert put(perms={"patch": "bad"}, hosts="*") == 400 and a["hosts"] == ["pve", "nas"] and a["perms"]["patch"] == "auto"                    # all or nothing
        assert put(perms={"patch": "ask"}) == 200 and a["hosts"] == ["pve", "nas"]                                                                    # not mentioned: unchanged
        ctrl.remove_hosts(["nas"]); ctrl.v.add_host("nas", "10.0.0.99", "debian", "root", password="x"); assert a["hosts"] == ["pve"] and "nas" not in seen()
        ctrl.remove_hosts(["pve"]); assert a["hosts"] == [] and "nas" not in seen()                                                               # none left is not "all"
        assert put(perms={}, hosts="*") == 200 and "nas" in seen()
    finally: s.should_exit = True


def test_who_is_who():
    here = {"where": "here", "program": "claude.exe", "key": pairing.digest(KEY)}; away = {"where": "10.0.0.8", "program": "", "key": ""}
    assert not pairing.differs(here, dict(here)) and words.say("belongs to claude.exe on this PC") in pairing.differs(here, dict(here, program="python.exe")) and "without the app's own key" in pairing.differs(here, dict(here, key=""))
    assert "the device 10.0.0.9" in pairing.differs(away, dict(away, where="10.0.0.9")) and pairing.differs(here, dict(here, where="proxy")) and not pairing.differs(away, dict(away, key="x"))
    p = pairing.Pairing(); p.invite("k", True); assert "another device" in p.hello("k", here, {}) and p.hello("k", away, {"app": "x", "version": ""}) == "" and p.hello("k", dict(away, where="10.0.0.9"), {})
    m = {"params": {"_meta": {"io.modelcontextprotocol/clientInfo": {"name": "codex-mcp-client", "version": "<b>1"}}}}
    assert pairing.introduce(m) == {"app": "Codex", "version": "b1"} and pairing.introduce({"params": {"clientInfo": {"name": "x", "title": "<img src=x>"}}})["app"] == "img srcx" and pairing.introduce([1]) == {}


@WIN
def test_another_program_cannot_use_the_token(ctrl):
    """The whole secret, token and own key, used by another program on this PC."""
    inv = ctrl.invite_agent(); mine = f"{token(inv)}.{KEY}"; rpc(ctrl, mine); ctrl.confirm_agent({"id": inv["id"], **ASK})
    def curl():
        r = subprocess.run([os.path.join(os.environ["SystemRoot"], "System32", "curl.exe"), "-sk", "-o", "NUL", "-w", "%{http_code}", "-H", f"Authorization: Bearer {mine}", "-H", "Content-Type: application/json",
                            "-H", "Accept: application/json, text/event-stream", "-d", '{"jsonrpc":"2.0","id":1,"method":"ping"}', ctrl.srv.url], capture_output=True, text=True, timeout=30); return r.stdout
    assert curl() == "403"; a = ctrl.get_state()["agents"][0]; assert a["blocked"]["place"] == "curl.exe on this PC" and a["lock"]["place"] == "python.exe on this PC"
    ctrl.lock_agent(inv["id"], "blocked"); assert curl() == "200" and tool(ctrl, mine) == 403 and "blocked" in ctrl.v.data["agents"][inv["id"]]      # "it was me": now it belongs to curl
    with pytest.raises(VaultError): ctrl.lock_agent(inv["id"], "nobody")


def test_an_old_token_can_be_locked_later(ctrl):
    tok = ctrl.v.create_agent("old", "*", 1); key = ctrl.v.token_key(tok); assert ctrl.get_state()["agents"][0]["lock"] is None
    with pytest.raises(VaultError, match="not seen"): ctrl.lock_agent(key, "used")
    assert "install_updates" in tool(ctrl, f"{tok}.{KEY}") and "install_updates" in tool(ctrl, tok)                            # as before: whoever has it
    ctrl.v.data["agents"][key].pop("used"); tool(ctrl, f"{tok}.{KEY}"); ctrl.lock_agent(key, "used"); assert tool(ctrl, tok) == 403 and "install_updates" in tool(ctrl, f"{tok}.{KEY}")


def test_the_link_brings_its_own_key(ctrl, tmp_path):
    inv = ctrl.invite_agent(); tok = token(inv); app = App(tmp_path, tok)
    try:
        assert "result" in app.start() and app.ask("tools/list")["result"]["tools"]                                          # says hello by itself
        h = ctrl.get_state()["invites"][0]["hello"]; assert h["key"] and h["app"] == "t"
        ctrl.confirm_agent({"id": inv["id"], **ASK}); assert "pve" in json.dumps(app.ask("tools/call", name="list_hosts", arguments={}))
    finally: app.close()
    app = App(tmp_path, tok)                                                                                                  # the app was restarted: same key, no new question
    try: app.start(); assert "pve" in json.dumps(app.ask("tools/call", name="list_hosts", arguments={}))
    finally: app.close()
    file = link.key_file(str(tmp_path), inv["id"]); own = link.own_key(tok, str(tmp_path)); data = open(file, "rb").read()
    assert len(own) >= 40 and (os.name != "nt" or own.encode() not in data) and tool(ctrl, tok) == 403
    if os.name == "nt": assert link.own_key(tok + "x", str(tmp_path)) != own
    ctrl.revoke_agent(inv["id"]); assert not os.path.exists(file) and rpc(ctrl, f"{tok}.{own}")[0] == 401


def test_old_keys_are_tidied_up(ctrl, tmp_path):
    link.own_key("pp_gone", str(tmp_path)); link.own_key("pp_new", str(tmp_path)); tok = ctrl.v.create_agent("a", "*", 1); link.own_key(tok, str(tmp_path)); folder = tmp_path / "apps"
    for f in folder.iterdir():
        if f.name != os.path.basename(link.key_file(str(tmp_path), ctrl.v.token_key("pp_new"))): os.utime(f, (1, 1))
    ctrl._tidy_keys(); assert {f.name for f in folder.iterdir()} == {os.path.basename(link.key_file("", ctrl.v.token_key(t))) for t in ("pp_new", tok)}


def test_links_that_start_together_share_the_key(tmp_path):
    got = []; ts = [threading.Thread(target=lambda: got.append(link.own_key("pp_x", str(tmp_path)))) for _ in range(12)]
    [t.start() for t in ts]; [t.join() for t in ts]; assert len(got) == 12 and len(set(got)) == 1 and len(got[0]) >= 40


@WIN
def test_program_behind_a_connection(ctrl):
    import socket
    with socket.create_connection(("127.0.0.1", ctrl.srv.port), timeout=5) as s:
        time.sleep(0.2); names = peer.chain(s.getsockname()[1], ctrl.srv.port); print(names); assert names[0] == "python.exe" and len(names) > 1
        t = time.perf_counter(); [peer.program(s.getsockname()[1], ctrl.srv.port) for _ in range(10)]; assert (time.perf_counter() - t) / 10 < 0.1
    assert peer.program(1, 2) == ""


# ---------- when a schedule runs
def ts(*a): return datetime.datetime(*a).timestamp()


def test_next_run():
    n = lambda w, *after: datetime.datetime.fromtimestamp(schedule.next_run(schedule._when(w), ts(*after))) if schedule.next_run(schedule._when(w), ts(*after)) else None
    D = datetime.datetime
    assert n({"every": "day", "time": "3:00"}, 2026, 12, 25, 2, 59) == D(2026, 12, 25, 3) and n({"every": "day", "time": "03:00"}, 2026, 12, 25, 3, 0) == D(2026, 12, 26, 3)
    assert n({"every": "week", "time": "03:30", "days": [6, 2]}, 2026, 12, 25, 12) == D(2026, 12, 27, 3, 30) and n({"every": "week", "time": "03:30", "days": [4]}, 2026, 12, 25, 12) == D(2027, 1, 1, 3, 30)
    assert n({"every": "month", "time": "04:00", "nth": 2, "day": 1}, 2026, 12, 25) == D(2027, 1, 12, 4)                       # second Tuesday, across the new year
    assert n({"every": "month", "time": "04:00", "nth": -1, "day": 6}, 2026, 12, 1) == D(2026, 12, 27, 4) and n({"every": "month", "time": "04:00", "nth": -1, "day": 6}, 2026, 12, 27, 5) == D(2027, 1, 31, 4)
    assert n({"every": "once", "time": "23:15", "date": "2027-06-30"}, 2026, 12, 25) == D(2027, 6, 30, 23, 15) and n({"every": "once", "time": "23:15", "date": "2026-12-01"}, 2026, 12, 25) is None
    for bad in ({}, {"every": "day", "time": "25:00"}, {"every": "week", "time": "03:00", "days": []}, {"every": "week", "time": "03:00", "days": [7]}, {"every": "month", "time": "03:00", "nth": 5, "day": 1}, {"every": "once", "time": "03:00", "date": "31.12.2026"}):
        with pytest.raises(VaultError): schedule._when(bad)
    say = lambda **w: schedule.when_text(schedule._when({"time": "03:00", **w}))
    assert say(every="week", days=[0, 1, 2, 3, 4]) == "Monday to Friday at 03:00" and say(every="month", nth=-1, day=6) == "on the last Sunday of the month at 03:00" and say(every="once", date="2026-12-31") == "once on 31 December 2026 at 03:00"
    assert [schedule.day_number(x) for x in ("Sunday", "tu", "THU")] == [6, 1, 3]


NIGHT = {"name": "Nightly", "all": True, "when": {"every": "day", "time": "03:00"}, "restart": "no"}


def test_what_can_be_saved(v):
    v.add_group("Home"); sid = schedule.save(v, NIGHT); assert v.data["schedules"][sid]["next"] > time.time()
    for bad in ({"name": ""}, {"name": "nightly"}, {"name": "x", "all": False}, {"name": "x", "all": False, "hosts": ["nope"]}, {"name": "x", "groups": ["Nope"]}, {"name": "x", "patch": False}, {"name": "x", "cats": ["optional"]},
                {"name": "x", "age": "soon"}, {"name": "x", "when": {"every": "once", "time": "03:00", "date": "2020-01-01"}}, {"name": "x", "types": ["cars"]}):
        with pytest.raises(VaultError): schedule.save(v, {**NIGHT, **bad})
    with pytest.raises(VaultError): schedule.save(v, NIGHT, sid="gone")
    schedule.save(v, {**NIGHT, "name": "Nightly 2", "on": False}, sid=sid); assert len(v.data["schedules"]) == 1 and v.data["schedules"][sid]["next"] is None
    schedule.switch(v, sid, True); assert v.data["schedules"][sid]["next"]; schedule.delete(v, sid); assert not v.data["schedules"]


def test_which_machines_and_in_which_order(v):
    v.add_group("Home"); v.add_host("pve", "10.0.0.2", "proxmox", "root", password="x", extra={"group": "Home"}); v.add_host("gw", "10.0.0.1", "openwrt", "root", password="x")
    v.add_host("ct", "via pve", "debian", "root", extra={"parent": "pve", "vmid": 101, "via": "pct"}); v.add_host("me", "127.0.0.1", "windows", "sam", password="x"); v.add_host("port", "https://x", "portainer", "root", password="x")
    got = lambda **s: schedule.members(v, {"all": False, "hosts": [], "groups": [], "types": [], **s})
    assert got(groups=["Home"]) == ["pve", "ct"] and got(types=["network"]) == ["gw"] and got(hosts=["gw", "gone"]) == ["gw"] and "port" not in got(all=True)
    if os.name != "nt": return                   # which machine is this PC is told apart in another way there: check_unix.py
    assert schedule.waves(v, got(all=True)) == [["ct"], ["root-box", "pi-box", "plain-box"], ["pve"], ["gw"], ["me"]]
    v.add_host("vm", "127.0.0.1", "debian", "root", 2222, password="x"); assert schedule.this_pc(v.host("me")) and not schedule.this_pc(v.host("vm"))      # a virtual machine on this PC may be restarted
    v.add_host("chr", "localhost", "mikrotik", "admin", 2202, password="x"); assert schedule.waves(v, ["me", "chr", "vm"]) == [["vm"], ["chr"], ["me"]]
    sid = schedule.save(v, {**NIGHT, "all": False, "groups": ["Home"]}); v.rename_group("Home", "Lab"); assert v.data["schedules"][sid]["groups"] == ["Lab"]
    v.delete_group("Lab"); assert v.data["schedules"][sid]["groups"] == []


class Fleet:
    """Machines that answer like Debian: updates until they are installed, an uptime that starts again after a restart."""
    def __init__(self, v, monkeypatch):
        self.v, self.log, self.patched, self.boot, self.broken, self.needs, self.bad, self.off = v, [], set(), {}, set(), set(), set(), set()
        self.stuck, self.busy = set(), 0                                          # machines that refuse to restart; how often apt is in use by another program
        monkeypatch.setattr(ssh, "run", self.run); monkeypatch.setattr(vulns, "_post", lambda b: {"results": [{} for _ in b["queries"]]})
        monkeypatch.setattr(schedule, "WAIT", 0); monkeypatch.setattr(schedule, "PAUSE", 0.01); monkeypatch.setattr(schedule, "this_pc", lambda h: False)

    def run(self, h, cmd, timeout=120):
        n = next(k for k, x in self.v.data["hosts"].items() if x is h)
        if m := re.match(r"pct exec (\d+) -- sh -c (.*)$", cmd, re.S):
            n, cmd = next(k for k, x in self.v.data["hosts"].items() if x["extra"].get("vmid") == int(m[1])), shlex.split(m[2])[0]
        if n in self.broken: raise OSError("no route to host")
        if n in self.off: return 255, "", "container '101' not running!"
        if "@@tools" in cmd:
            restart = n in self.needs and n in self.patched and n not in self.boot
            pve = "@@pve\npve-manager/8.2.7/x\n" if self.v.host(n)["kind"] == "proxmox" else ""
            return 0, f"@@os\nID=debian\nVERSION_ID=12\nPRETTY_NAME=Debian 12\n{pve}@@kernel\n6\n@@uptime\n{self.up(n)}\n@@tools\napt-get\n@@reboot\n{'REBOOT' if restart else ''}\n@@end\n", ""
        if "uid=" in cmd: return 0, "uid=0 user=root", ""
        if "apt list" in cmd: return 0, "@@refresh\nrc=0\n@@updates\n" + ("" if n in self.patched else "openssl/oldstable-security 3 amd64 [upgradable from: 2]\nbash/oldstable 2 amd64 [upgradable from: 1]\nnano/other 2 amd64 [upgradable from: 1]\n") + "@@end\n", ""
        if "apt-get" in cmd and n in self.bad: return 100, "", "E: dpkg was interrupted"
        if "apt-get" in cmd and self.busy: self.busy -= 1; return 100, "", "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 812 (unattended-upgr)"
        if "apt-get" in cmd: self.log.append((n, cmd.split("force-confold ")[1])); self.patched.add(n); return 0, "done", ""
        restart = re.fullmatch(r"(sudo .*)?reboot'?", cmd)
        if restart and n in self.stuck: return 1, "", "sudo: a password is required"
        if restart: self.log.append((n, "reboot")); self.boot[n] = time.time(); return 0, "", ""
        if "/proc/uptime" in cmd: return 0, str(self.up(n)), ""
        return 0, "", ""

    def up(self, n): return int(time.time() - self.boot.get(n, 1_000_000))


@pytest.fixture
def fleet(v, monkeypatch): return Fleet(v, monkeypatch)


def rows(v): return {r["name"]: (r["status"], r["text"]) for r in v.data["runs"][-1]["hosts"]}


def test_updates_and_restarts_as_planned(v, fleet):
    v.add_host("pve", "10.0.0.2", "proxmox", "root", password="x"); v.add_host("ct", "via pve", "debian", "root", extra={"parent": "pve", "vmid": 101, "via": "pct"})
    fleet.needs = {"root-box", "ct"}; sid = schedule.save(v, {**NIGHT, "restart": "needed"}); p = schedule.Planner(v); p.run(sid)
    r = rows(v); print(r)
    assert v.data["runs"][-1]["result"] == "ok" and r["root-box"] == ("done", "1 security update, 1 fix, 1 unsorted update installed, restarted") and r["pi-box"][1].endswith("no restart needed")
    order = [n for n, what in fleet.log if what != "reboot"]; assert order[0] == "ct" and order[-1] == "pve" and ("ct", "reboot") in fleet.log and ("pve", "reboot") not in fleet.log
    assert v.host("ct")["last_patch"]["by"] == "Schedule Nightly" and v.host("root-box")["last_scan"]["updates"] == [] and all(x["status"] == "done" for x in v.data["pending"].values())
    fleet.log.clear(); p.run(sid); assert not fleet.log and rows(v)["pi-box"][1] == "nothing to install, no restart needed"


def test_only_security(v, fleet):
    sid = schedule.save(v, {**NIGHT, "cats": ["security"]}); schedule.Planner(v).run(sid)
    assert len(fleet.log) == 3 and all(c.startswith("install --only-upgrade openssl;") for _, c in fleet.log)
    fleet.patched.clear(); v.host("root-box")["kind"] = "debian"; give(v, "root-box", [])
    monkey = schedule.save(v, {**NIGHT, "name": "Arch", "all": False, "hosts": ["root-box"], "cats": ["security"]})
    old = engine.scan_host; engine.scan_host = lambda v, n: (v.host(n).update(kind="arch"), give(v, n, [U("linux")]))
    try: schedule.Planner(v).run(monkey); assert rows(v)["root-box"] == ("done", "nothing to install, 1 unsorted update left out")
    finally: engine.scan_host = old


def test_one_failure_stops_the_rest_if_wanted(v, fleet):
    fleet.bad = {"root-box"}; sid = schedule.save(v, NIGHT); schedule.Planner(v).run(sid); r = rows(v)
    assert r["root-box"][0] == "failed" and "dpkg was interrupted" in r["root-box"][1] and r["pi-box"] == ("skipped", "not started, because root-box failed") and v.data["runs"][-1]["result"] == "failed" and not fleet.log
    assert any(a["about"] == "schedule" and "1 of 3 machines failed" in a["msg"] for a in v.data["alerts"] if a.get("about"))
    assert v.jobs.public()[-1]["hosts"][1]["status"] == "skipped"
    schedule.save(v, {**NIGHT, "stop": False}, sid=sid); schedule.Planner(v).run(sid); assert rows(v)["pi-box"][0] == "done" and rows(v)["root-box"][0] == "failed"


def test_machines_that_are_off_do_not_hold_up_the_others(v, fleet):
    v.add_host("pve", "10.0.0.2", "proxmox", "root", password="x"); v.add_host("ct", "via pve", "debian", "root", extra={"parent": "pve", "vmid": 101, "via": "pct"}); fleet.broken, fleet.off = {"root-box"}, {"ct"}
    sid = schedule.save(v, NIGHT); schedule.Planner(v).run(sid); r = rows(v)
    assert r["ct"] == ("skipped", "turned off") and r["root-box"][0] == "failed" and "no route" in r["root-box"][1] and r["pi-box"][0] == r["pve"][0] == "done" and v.data["runs"][-1]["result"] == "failed"
    assert v.host("ct")["last_scan"] is None                                                                                  # no answer is never "up to date"
    with pytest.raises(engine.Off, match="ct is turned off"): engine.scan_host(v, "ct")
    fleet.off = {"pi-box"}
    with pytest.raises(VaultError, match="did not answer"): engine.scan_host(v, "pi-box")


def test_a_restart_only_schedule_and_machines_that_are_not_there(v, fleet):
    v.add_host("pve", "10.0.0.2", "proxmox", "root", password="x"); v.add_host("ct", "via pve", "debian", "root", extra={"parent": "pve", "vmid": 101, "via": "pct"}); fleet.broken, fleet.off = {"root-box"}, {"ct"}
    sid = schedule.save(v, {**NIGHT, "all": False, "hosts": ["ct", "root-box", "pi-box", "pve"], "patch": False, "restart": "always"}); schedule.Planner(v).run(sid); r = rows(v)
    assert r["ct"] == ("skipped", "turned off") and r["root-box"][0] == "failed" and "could not be checked" in r["root-box"][1] and r["pi-box"] == r["pve"] == ("done", "restarted")
    aid = engine.request_reboot(v, "root-box")                                                                                # also when the owner asks for it by hand
    with pytest.raises(OSError): engine.approve(v, aid)
    assert v.data["pending"][aid]["status"] == "failed"


def test_a_restart_that_does_not_even_start(v, fleet):
    fleet.needs = fleet.stuck = {"root-box"}; sid = schedule.save(v, {**NIGHT, "restart": "needed"}); schedule.Planner(v).run(sid); r = rows(v)
    assert r["root-box"] == ("failed", "1 security update, 1 fix, 1 unsorted update installed, but the restart could not be started: sudo: a password is required") and r["pi-box"][0] == "skipped"


def test_waits_for_another_program_that_installs_updates(v, fleet, monkeypatch):
    said = []; v.listeners.append(lambda host, level, text: said.append(text)); monkeypatch.setattr(engine, "LOCK_PAUSE", 0.01); fleet.busy = 2
    sid = schedule.save(v, {**NIGHT, "all": False, "hosts": ["root-box"]}); schedule.Planner(v).run(sid); assert rows(v)["root-box"][0] == "done" and sum("another program" in x for x in said) == 1
    monkeypatch.setattr(engine, "LOCK_WAIT", 0); fleet.patched.clear(); fleet.busy = 9; schedule.Planner(v).run(sid); assert rows(v)["root-box"][0] == "failed" and "held by process 812" in rows(v)["root-box"][1]


def test_the_window_shows_a_container_that_is_off(ctrl, monkeypatch):
    monkeypatch.setattr(ssh, "run", lambda h, c, timeout=0: (255, "", "container '101' not running!")); ctrl.scan_hosts(["web"]); end = time.time() + 8
    while time.time() < end and "web" not in ctrl.scan_errors: time.sleep(0.02)
    e = next(h for h in ctrl.get_state()["hosts"] if h["name"] == "web")["scan_error"]; assert e["off"] and not [l for l in ctrl.logbuf if l["level"] == "bad"]


def test_the_time_can_run_out(v, fleet):
    sid = schedule.save(v, {**NIGHT, "hours": 1}); schedule.Planner(v).run(sid, "plan", time.time() - 7200)
    assert not fleet.log and v.data["runs"][-1]["result"] == "partly" and "time for this schedule was over" in rows(v)["root-box"][1]


def test_a_machine_that_does_not_come_back(v, fleet, monkeypatch):
    monkeypatch.setattr(engine, "uptime", lambda v, n: 99999); real = time.time; skip = [0]
    monkeypatch.setattr(schedule.time, "sleep", lambda s: skip.__setitem__(0, skip[0] + 400)); monkeypatch.setattr(schedule.time, "time", lambda: real() + skip[0])
    with pytest.raises(VaultError, match="did not come back within 15 minutes"): schedule.restart(v, "root-box", "x")


def test_a_restart_counts_even_if_the_scan_after_it_fails(v, fleet, monkeypatch):
    sid = schedule.save(v, {**NIGHT, "all": False, "hosts": ["root-box"], "patch": False, "restart": "always"})
    def busy(v, n): raise OSError("Windows Update is still starting")
    monkeypatch.setattr(engine, "scan_host", busy); schedule.Planner(v).run(sid)
    assert rows(v)["root-box"] == ("done", "restarted, but the scan after it did not work (Windows Update is still starting)") and fleet.log == [("root-box", "reboot")]


def at(p, t): p.since, p._last = t - 3600, t - 5


def test_due_missed_and_late(v, fleet):
    sid = schedule.save(v, {**NIGHT, "all": False, "hosts": ["root-box"]}); s = v.data["schedules"][sid]; p = schedule.Planner(v); due = s["next"]
    at(p, due - 60); p.tick(due - 60); assert not v.data["runs"] and s["next"] == due
    at(p, due + 5); p.tick(due + 5); assert len(v.data["runs"]) == 1 and v.data["runs"][0]["how"] == "plan" and fleet.log
    s["next"] = int(time.time()) - 8 * 3600; q = schedule.Planner(v); q.tick()                                                # PatchPilot was opened only now
    assert v.data["runs"][-1]["result"] == "missed" and s["next"] > time.time() and any("did not run" in a["msg"] for a in v.data["alerts"]) and len(fleet.log) == 1
    s["late"], s["next"] = True, int(time.time()) - 8 * 3600; fleet.patched.clear(); q = schedule.Planner(v); q.tick(); assert v.data["runs"][-1]["how"] == "late" and len(fleet.log) == 2
    p = schedule.Planner(v); at(p, time.time()); s["late"], s["next"] = False, int(time.time()) - 600; p.tick(); assert v.data["runs"][-1]["how"] == "plan"       # it was open, only busy with another schedule
    one = schedule.save(v, {**NIGHT, "name": "Once", "when": {"every": "once", "time": "03:00", "date": "2099-01-01"}}); o = v.data["schedules"][one]; o["when"]["date"] = "2020-01-01"; o["next"] = int(time.time()) - 5
    p.tick(); assert o["on"] is False and o["next"] is None and v.data["runs"][-1]["name"] == "Once"


def test_cut_off_in_the_middle(v, fleet, monkeypatch):
    sid = schedule.save(v, NIGHT); path = v.path; p = schedule.Planner(v); real = engine.scan_host
    def lock(v, n):
        if n == "pi-box": v.save(); v.lock_now()
        return real(v, n)
    monkeypatch.setattr(engine, "scan_host", lock); p.run(sid); assert v.locked and p.current is None
    w = Vault(path); w.unlock("correct horse battery"); assert w.data["runs"][-1]["end"] is None; schedule.fail_interrupted(w)
    r = {x["name"]: x["status"] for x in w.data["runs"][-1]["hosts"]}; assert w.data["runs"][-1]["result"] == "failed" and r["root-box"] == "done" and r["pi-box"] == "failed"


# ---------- schedules and the locked window
def test_planned_updates_run_while_the_window_is_locked(ctrl, monkeypatch):
    fleet = Fleet(ctrl.v, monkeypatch); v = ctrl.v; tok = v.create_agent("bot", "*", 1); now = time.time()
    sid = schedule.save(v, {**NIGHT, "all": False, "hosts": ["pve"]}); s = v.data["schedules"][sid]; due = s["next"]
    ctrl.last_active = now - 31 * 60; ctrl._lock_check(now); st = ctrl.get_state()
    assert ctrl.app_locked and not v.locked and st["locked"] and st["plans_next"] == due and not st["mcp_open"] and "pve" not in json.dumps(st)
    assert mcp_server.self_test(ctrl.srv.url, tok, ca=ctrl.srv.ca) == (False, "HTTPError: HTTP Error 503: Service Unavailable")      # AI apps are locked out all the same
    at(ctrl.plans, due + 5); ctrl.plans.tick(due + 5); assert fleet.log and v.data["runs"][-1]["result"] == "ok"
    ctrl._lock_check(now + 99999); assert not v.locked
    with pytest.raises(VaultError): ctrl.unlock_vault("wrong wrong wrong")
    ctrl.unlock_vault(PW); assert not ctrl.locked and mcp_server.self_test(ctrl.srv.url, tok, ca=ctrl.srv.ca)[0]
    schedule.save(v, {**NIGHT, "locked": False}, sid=sid); ctrl.lock(); assert v.locked                                       # "only while it is unlocked": then nothing is kept open
    ctrl.unlock_vault(PW); assert mcp_server.wait_ready(ctrl.srv)


def test_a_schedule_that_waits_for_the_window(ctrl, monkeypatch):
    fleet = Fleet(ctrl.v, monkeypatch); v = ctrl.v; a = schedule.save(v, {**NIGHT, "name": "Open", "all": False, "hosts": ["pve"], "locked": False}); schedule.save(v, {**NIGHT, "name": "Always", "when": {"every": "once", "time": "03:00", "date": "2099-01-01"}})
    ctrl.lock(); assert not v.locked; s = v.data["schedules"][a]; s["next"] = int(time.time()) - 600; at(ctrl.plans, time.time()); ctrl.plans.since = 1; ctrl.plans.tick(); assert not v.data["runs"]
    ctrl.unlock_vault(PW); ctrl.plans.tick(); assert v.data["runs"][-1]["result"] == "missed" and not fleet.log


def test_closing_and_locking_know_about_running_schedules(ctrl):
    ctrl.plans.current = {"hosts": [{"name": "pve", "status": "running"}, {"name": "web", "status": "waiting"}]}
    assert ctrl.running_requests() == ["pve"] and ctrl._patch_running() and next(h for h in ctrl.get_state()["hosts"] if h["name"] == "pve")["job"] == "Planned work"
    ctrl.last_active = 0; ctrl._lock_check(time.time()); assert ctrl.app_locked and not ctrl.v.locked
    ctrl.plans.current = None; ctrl._lock_check(time.time()); assert ctrl.v.locked


# ---------- the window's server
def test_schedule_and_category_calls(ctrl, api, monkeypatch):
    Fleet(ctrl.v, monkeypatch); body = {**NIGHT, "all": False, "hosts": ["web"], "cats": ["security"]}
    code, r = api("POST", "/api/schedules", {**body, "when": {"every": "week", "time": "03:00", "days": []}}); assert code == 400 and "day of the week" in r["error"]
    code, r = api("POST", "/api/schedules", body); assert code == 200 and r["state"]["schedules"][0]["machines"] == ["web"] and r["state"]["schedules"][0]["when_text"] == "every day at 03:00"
    sid = r["id"]; assert api("POST", f"/api/schedules/{sid}/off")[1]["state"]["schedules"][0]["next"] is None and api("POST", f"/api/schedules/{sid}/on")[1]["state"]["schedules"][0]["next"]
    api("POST", f"/api/schedules/{sid}/run"); end = time.time() + 20
    while time.time() < end and not (ctrl.v.data["runs"] and ctrl.v.data["runs"][-1]["end"]): time.sleep(0.05)
    st = api("GET", "/api/state")[1]["state"]; assert st["runs"][0]["result"] == "ok" and st["runs"][0]["how"] == "you" and "1 security update installed" in st["runs"][0]["hosts"][0]["text"], st["runs"]
    give(ctrl.v, "pve", [U("pve-manager"), U("bash", "fix")]); uid = sorting.to_sort(ctrl.v, ["pve"])[0]["id"]
    assert api("POST", "/api/updates/sort", {"items": [{"id": uid, "category": "feature"}]})[0] == 200 and api("POST", "/api/updates/sort", {"items": [{"id": "x", "category": "fix"}]})[0] == 400
    code, r = api("POST", "/api/approvals/request-patch", {"names": ["pve"], "cats": ["fix"]}); assert r["state"]["pending"][0]["what"] == "1 fix" and r["state"]["pending"][0]["items"] == ["bash 2"]
    assert api("DELETE", f"/api/schedules/{sid}")[1]["state"]["schedules"] == [] and api("POST", f"/api/schedules/{sid}/on")[0] == 400
    api("POST", "/api/hosts/remove", {"names": ["web"]}); ctrl.lock(everything=True); assert api("POST", "/api/schedules", body)[0] == 423


def test_a_new_pc_asks_about_ai_apps_first(tmp_path):
    c = controller(tmp_path); c.create_vault(PW, mcp=False)
    try:
        assert c.srv is None and c.settings["mcp"] is False and not c.get_state()["mcp"]["enabled"]
        with pytest.raises(VaultError, match="Turn on"): c.invite_agent()
        c.set_mcp(True); assert c.invite_agent()["self_test"]["ok"]
    finally: c.shutdown()


def test_moving_to_a_new_pc_leaves_schedules_off(ctrl, tmp_path):
    schedule.save(ctrl.v, NIGHT); give(ctrl.v, "pve", [U("x")]); sorting.sort(ctrl.v, [{"id": "proxmox|x|2", "category": "fix"}], "you", ["pve"])
    blob = backup.pack(ctrl.v, {}, BPW); assert backup.summary(backup.unpack(blob, BPW))["schedules"] == 1
    ctrl.import_backup(blob, BPW, "replace"); s = next(iter(ctrl.v.data["schedules"].values())); assert s["name"] == "Nightly" and not s["on"] and s["next"] is None and ctrl.v.data["sorted"]


def test_vaults_from_before(tmp_path):
    w = Vault(tmp_path / "v.pp"); w.create(PW); w.add_host("a", "10.0.0.1", "debian", "root", password="x"); give(w, "a", [{"pkg": "x", "old": "1", "new": "2", "security": True}, {"pkg": "y", "old": "1", "new": "2"}])
    for k in ("sorted", "schedules", "runs"): del w.data[k]
    w.save(); x = Vault(tmp_path / "v.pp"); x.unlock(PW); assert x.data["schedules"] == {} and cats(x.host("a")["last_scan"]["updates"]) == {"x": "security", "y": "unsorted"}
    assert "--only-upgrade x" in x.data["pending"][engine.request_patch(x, "a", cats=["security"])]["cmd"]
