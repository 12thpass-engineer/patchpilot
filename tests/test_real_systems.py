"""PatchPilot's own scan and patch code against real systems. Runs in CI only (jobs "linux-checks" and "windows-checks").
Linux: every supported family in a container, reached through `docker exec` instead of SSH; the shell lines are the same.
Windows: the CI machine itself, over real SSH."""
import concurrent.futures, os, re, shlex, shutil, subprocess, sys, time
import pytest
from patchpilot import engine, online, scan, schedule, sorting, ssh, windows
from patchpilot.vault import Vault, VaultError

LINUX = os.environ.get("PP_REAL") == "linux" and bool(shutil.which("docker"))
WINDOWS = os.environ.get("PP_REAL") == "windows" and sys.platform == "win32"

# name -> (image, family it must be recognised as). Old images on purpose, so there are updates to find.
IMAGES = {
    "owrt-opkg": ("openwrt/rootfs:x86-64-24.10.7", "openwrt"), "owrt-apk": ("openwrt/rootfs:x86-64-25.12.0", "openwrt"),
    "debian": ("debian:bookworm-20240110", "debian"), "ubuntu": ("ubuntu:noble-20240423", "debian"),
    "fedora": ("fedora:43", "fedora"), "rocky": ("rockylinux:9.3", "fedora"),
    "arch": ("archlinux:base-20260607.0.541780", "arch"), "suse": ("opensuse/leap:16.0", "suse"), "alpine": ("alpine:3.19.0", "alpine"),
    "debian-offline": ("debian:bookworm-20240110", "debian"), "owrt-offline": ("openwrt/rootfs:x86-64-25.12.0", "openwrt"),
}
# CI splits the systems over two jobs that run side by side
PART = {"a": ("owrt", "alpine", "debian"), "b": ("ubuntu", "fedora", "rocky", "arch", "suse")}.get(os.environ.get("PP_PART", ""))
if PART: IMAGES = {n: x for n, x in IMAGES.items() if n.split("-")[0] in PART}
needs = lambda name: pytest.mark.skipif(name not in IMAGES, reason="runs in the other part")
START = {"owrt": "mkdir -p /var/lock /var/run /tmp; "}


def sh(*args, timeout=240):
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    return r.returncode, r.stdout, r.stderr


@pytest.fixture(scope="module")
def fleet(tmp_path_factory):
    v = Vault(tmp_path_factory.mktemp("v") / "v.pp"); v.create("correct horse battery")
    took = {}
    old, ssh.run = ssh.run, lambda h, cmd, timeout=120: sh("docker", "exec", h["address"], "/bin/sh", "-c", cmd)

    def one(name):
        image, _ = IMAGES[name]; t = time.time()
        rc, out, err = sh("docker", "run", "-d", "--name", f"pp-{name}", *(["--network", "none"] if "offline" in name else []), image, "/bin/sh", "-c",
                          START.get(name.split("-")[0], "") + "while :; do sleep 60; done")
        if rc: return name, f"could not start: {err[-300:]}"
        v.add_host(name, f"pp-{name}", "openwrt" if name == "owrt-apk" else "linux", "root")
        try: engine.scan_host(v, name)
        except Exception as e: return name, f"{type(e).__name__}: {e}"
        took[name] = round(time.time() - t); return name, None
    with concurrent.futures.ThreadPoolExecutor(len(IMAGES)) as ex: errors = {n: e for n, e in ex.map(one, IMAGES) if e}
    for n in IMAGES:
        s = v.host(n)["last_scan"] or {}
        print(f"{n:15} {took.get(n, '-'):>4}s {s.get('os')} | {len(s.get('updates', []))} updates, {s.get('security_updates')} security, "
              f"{sum('released' in u for u in s.get('updates', []))} dated | first {s.get('updates', [None])[:1]} | {s.get('problems')} | {errors.get(n, '')}")
    yield v, errors
    ssh.run = old
    sh("docker", "rm", "-f", *[f"pp-{n}" for n in IMAGES])


@pytest.mark.skipif(not LINUX, reason="CI job linux-checks")
class TestLinux:
    @pytest.mark.parametrize("name", [n for n in IMAGES if "offline" not in n])
    def test_scan(self, fleet, name):
        v, errors = fleet
        assert name not in errors, errors[name]
        h = v.host(name); s = h["last_scan"]
        assert h["kind"] == IMAGES[name][1] and h["access"]["level"] == "root" and not s["problems"], s["problems"]
        assert s["os"] and s["kernel"] and s["mem_mb"] > 100 and 0 <= s["disk_used"] <= 100 and s["uptime"] is not None and not s["reboot_required"]
        ups = [u for u in s["updates"] if u["src"] == "system"]
        assert ups and all(u["pkg"] and u["new"] and not u["pkg"].endswith("-") for u in ups), s["updates"][:3]
        assert all(u["old"] and u["old"] != "?" and u["old"] != u["new"] for u in ups if u["new"] != "security patch"), [u for u in ups if u["old"] in ("", "?")][:3]
        if name in ("debian", "ubuntu", "fedora", "rocky"): assert s["security_updates"] > 0
        if name not in ("alpine", "suse"):                                  # those two do not publish a date per package
            dated = [u for u in ups if u.get("released", 0) > 1_600_000_000]
            assert len(dated) >= len(ups) * 0.5, (len(dated), len(ups))

    @needs("owrt-apk")
    def test_openwrt_finds_newer_firmware(self, fleet):
        v, _ = fleet
        for name in ("owrt-opkg", "owrt-apk"):
            fw = [u for u in v.host(name)["last_scan"]["updates"] if u["src"] == "firmware"]
            assert len(fw) == 1 and fw[0]["new"].startswith(fw[0]["old"][:5]) and fw[0].get("released"), fw

    @needs("debian-offline")
    def test_offline_is_never_up_to_date(self, fleet):
        v, errors = fleet
        for name in ("debian-offline", "owrt-offline"):
            assert name not in errors, errors[name]
            assert any(p["src"] == "system" for p in v.host(name)["last_scan"]["problems"]), name

    def test_updates_are_sorted(self, fleet):
        v, _ = fleet
        want = {"debian": ("security", "fix"), "alpine": ("security", "fix"), "ubuntu": ("security", "fix"), "fedora": ("security", "feature"), "rocky": ("security", "fix"), "suse": ("fix",), "arch": ("unsorted",), "owrt-apk": ("release", "unsorted")}
        for n in IMAGES:
            got = sorting.counts(v.host(n)["last_scan"]["updates"]); print(n, got)
            assert all(got.get(c) for c in want.get(n, ())), (n, got)
            if n in ("debian", "alpine", "ubuntu", "suse"): assert not got.get("unsorted"), (n, got)
            if n in ("fedora", "rocky") and got.get("unsorted"):                # allowed only where the system itself says nothing: ask it again, in another way
                left = [u["pkg"] for u in v.host(n)["last_scan"]["updates"] if sorting.cat_of(u) == "unsorted"]; said = ssh.run(v.host(n), "dnf -q updateinfo list")[1].splitlines()
                known = [l for p in left for l in said if re.search(rf"\s{re.escape(p)}-(\d+:)?\d", l) and re.search(r"\s(security|\S+/Sec\.|bugfix|enhancement|newpackage)\s", l)]
                print(n, "says nothing about", left); assert len(said) > 10 and not known and len(left) < sum(got.values()) * 0.2, known

    @needs("suse")
    def test_waits_while_zypper_is_in_use(self, fleet):
        v, _ = fleet; ssh.run(v.host("suse"), "sleep 22 >/dev/null 2>&1 </dev/null & echo $! > /run/zypp.pid")            # zypper's own lock: the number of a running program
        assert "System management is locked" in "".join(ssh.run(v.host("suse"), "zypper -n refresh")[1:]); t = time.time(); s = engine.scan_host(v, "suse"); assert not s["problems"] and time.time() - t > 12

    def test_only_the_chosen_kind_is_installed(self, fleet):
        """Security updates only (openSUSE has none waiting, so its fixes); everything else has to stay as it is."""
        v, _ = fleet
        def one(n):
            kind = "fix" if n == "suse" else "security"
            if n == "owrt-opkg":                                               # nobody says what these are: sort one by hand first
                u = next(u for u in v.host(n)["last_scan"]["updates"] if u["pkg"] == "rpcd"); sorting.sort(v, [{"id": sorting.key_of("openwrt", u), "category": "security"}], "you", [n])
            before = {u["pkg"]: sorting.cat_of(u) for u in v.host(n)["last_scan"]["updates"] if u["src"] == "system"}
            wanted = lambda: ssh.run(v.host(n), "{ apt-mark showmanual; cat /etc/apk/world; dnf -q repoquery --userinstalled --qf '%{name}\\n' | sort; zypper -n -q packages --userinstalled | cut -d'|' -f3 | sort -u; } 2>/dev/null")[1]      # what the owner asked for, and what only came along
            was = wanted(); aid = engine.request_patch(v, n, cats=[kind]); cmd, what = (v.data["pending"][aid][k] for k in ("cmd", "what")); p = engine.approve(v, aid)
            assert wanted() == was, n
            after = {u["pkg"]: sorting.cat_of(u) for u in engine.scan_host(v, n)["updates"] if u["src"] == "system"}
            return n, kind, before, after, p, cmd, what
        with concurrent.futures.ThreadPoolExecutor() as ex: done = list(ex.map(one, [n for n in ("alpine", "debian", "owrt-opkg", "ubuntu", "fedora", "suse") if n in IMAGES]))
        for n, kind, before, after, p, cmd, what in done:
            chosen, others = [k for k, c in before.items() if c == kind], [k for k, c in before.items() if c != kind]
            print(f"{n}: {what}; {len(others)} others, {sum(k in after for k in others)} still waiting | {cmd[:150]}")
            assert p["status"] == "done", (n, p["tail"][-600:])
            assert chosen and not [k for k in chosen if after.get(k) == kind], (n, after)
            assert sum(k in after for k in others) >= len(others) * 0.7, (n, others, after)      # a few come along, because the chosen ones need them

    @needs("arch")
    def test_arch_is_only_updated_as_a_whole(self, fleet):
        v, _ = fleet; ups = v.host("arch")["last_scan"]["updates"]
        sorting.sort(v, [{"id": sorting.key_of("arch", ups[0]), "category": "security"}], "you", ["arch"])
        with pytest.raises(engine.WholeOnly): engine.request_patch(v, "arch", cats=["security"])

    @needs("owrt-apk")
    def test_a_planned_run(self, fleet):
        v, _ = fleet; before = len(v.host("owrt-apk")["last_scan"]["updates"])
        sid = schedule.save(v, {"name": "Night", "hosts": ["debian-offline", "owrt-apk"], "when": {"every": "day", "time": "03:00"}, "restart": "needed"})
        schedule.Planner(v).run(sid); r = {x["name"]: x for x in v.data["runs"][-1]["hosts"]}; print(r)
        assert r["debian-offline"]["status"] == "failed" and "incomplete" in r["debian-offline"]["text"]      # not reachable is never "nothing to install"
        assert r["owrt-apk"]["status"] == "done" and "installed" in r["owrt-apk"]["text"] and len(v.host("owrt-apk")["last_scan"]["updates"]) < before / 2 and v.host("owrt-apk")["last_patch"]["by"] == "Schedule Night"

    def test_patching_works_and_is_remembered(self, fleet):
        v, _ = fleet; system = lambda s: {u["pkg"] for u in s["updates"] if u["src"] == "system"}
        def patch(name):
            before = system(v.host(name)["last_scan"])
            p = engine.approve(v, engine.request_patch(v, name))
            return name, before, p, system(s := engine.scan_host(v, name)), s["patched"]
        with concurrent.futures.ThreadPoolExecutor() as ex: done = list(ex.map(patch, [n for n in ("alpine", "debian", "rocky") if n in IMAGES]))
        for name, before, p, left, patched in done:
            assert p["status"] == "done", (name, p["tail"][-600:])
            assert v.host(name)["last_patch"]["t"] >= time.time() - 400
            assert len(left) <= len(before) / 2 and patched and patched >= time.time() - 700, (name, len(before), left, patched)

    @needs("ubuntu")
    def test_known_apps(self, fleet):
        """A real, old AdGuard Home and a Nextcloud version file on a real Debian."""
        v, _ = fleet
        url = "https://github.com/AdguardTeam/AdGuardHome/releases/download/v0.107.40/AdGuardHome_linux_amd64.tar.gz"
        assert sh("sh", "-c", f"curl -sL {url} | tar xz -C /tmp && docker cp /tmp/AdGuardHome pp-ubuntu:/opt/")[0] == 0
        sh("docker", "exec", "pp-ubuntu", "sh", "-c", "mkdir -p /var/www/nextcloud; echo \"\\$OC_VersionString = '28.0.1';\" > /var/www/nextcloud/version.php")
        s = engine.scan_host(v, "ubuntu")
        apps = {a["id"]: a for a in s["apps"]}
        assert apps["adguardhome"]["version"] == "0.107.40" and apps["nextcloud"]["version"] == "28.0.1", s["apps"]
        behind = {u["pkg"]: u for u in s["updates"] if u["src"] == "apps"}
        assert "AdGuard Home" in behind and behind["AdGuard Home"]["released"] > 1_700_000_000, (behind, s["problems"])

    @needs("ubuntu")
    def test_docker_on_this_machine(self, tmp_path):
        """The CI machine itself has Docker, systemd, npm and pip."""
        sh("docker", "run", "-d", "--name", "pp-web", "nginx:1.27", timeout=120)
        v = Vault(tmp_path / "v.pp"); v.create("correct horse battery"); v.add_host("me", "x", "docker", "root")
        v.host("me")["extra"]["checks"] = {"services": True, "npm": True, "pip": True, "fwupd": True}
        old, ssh.run = ssh.run, lambda h, cmd, timeout=120: sh("sudo", "sh", "-c", cmd)
        try: s = engine.scan_host(v, "me")
        finally: ssh.run = old; sh("docker", "rm", "-f", "pp-web")
        print({k: s[k] for k in ("os", "tools", "problems", "patched", "apps")}, [u for u in s["updates"] if u["src"] != "system"][:12])
        assert v.host("me")["kind"] == "debian" and v.host("me")["extra"]["label"] == "docker"
        assert any(c["name"] == "pp-web" for c in s["containers"]) and "docker" in s["services"]
        assert {"npm", "pip"} & {u["src"] for u in s["updates"]}

    @needs("ubuntu")
    def test_registries(self):
        fake = "sha256:" + "0" * 64
        ups, failed = online.image_updates([("nginx:latest", ["nginx@" + fake]), ("ghcr.io/home-assistant/home-assistant:stable", ["x@" + fake]),
                                            ("quay.io/prometheus/prometheus:latest", ["x@" + fake]), ("192.168.1.5:5000/own:1", ["x@" + fake])])
        assert not failed and {u["pkg"].split(":")[0] for u in ups} == {"nginx", "ghcr.io/home-assistant/home-assistant", "quay.io/prometheus/prometheus"}
        assert ups[0].get("released", 0) > 1_700_000_000
        now = online.remote_digest(online.image_ref("nginx:latest"))
        assert online.image_updates([("nginx:latest", ["nginx@" + now])]) == ([], [])


@pytest.mark.skipif(not WINDOWS, reason="CI job windows-checks")
def test_windows_over_real_ssh(tmp_path):
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    pem, pub = engine.new_ssh_key()
    for _ in range(2):                                                       # twice: must not add the key a second time
        r = subprocess.run(windows.adopt_key(pub), capture_output=True, text=True, timeout=60); assert r.returncode == 0, r.stderr
    keys = open(os.path.join(os.environ["ProgramData"], "ssh", "administrators_authorized_keys")).read()
    assert keys.count(pub) == 1
    v.add_host("win", "127.0.0.1", "windows", os.environ["USERNAME"], key_pem=pem)
    v.host("win")["extra"]["checks"] = {"services": True}
    t = time.time(); s = engine.scan_host(v, "win")
    print(f"scan {time.time() - t:.0f}s", {k: x for k, x in s.items() if k != "services"}, s["services"][:4])
    h = v.host("win")
    assert h["access"]["level"] == "root" and "Windows Server" in s["os"] and s["mem_mb"] > 1000 and s["uptime"] > 0 and len(s["services"]) > 10
    assert not [p for p in s["problems"] if p["src"] == "system"], s["problems"]

    with pytest.raises(VaultError, match="administrator"): engine.request_command(v, "win", "whoami")
    p = engine.approve(v, engine.request_command(v, "win", "Write-Output \"it's é\"; cmd /c exit 5", admin=True))
    assert p["rc"] == 5 and "it's é" in p["tail"] and "administrator" in p["run_as"], p
    p = engine.approve(v, engine.request_command(v, "win", "Get-Item C:\\nope", admin=True))
    assert "nope" in p["tail"] and "CLIXML" not in p["tail"], p["tail"]

    # Only one kind of update, by its id. Whether the CI machine has something to install differs from day to day.
    assert all(sorting.cat_of(u) in sorting.CATS and len(u["uid"]) == 8 for u in s["updates"] if u["src"] == "system"), s["updates"]; print(sorting.counts(s["updates"]))
    if ups := engine.waiting(h, ["system"]):
        p = engine.approve(v, engine.request_patch(v, "win", parts=["system"], cats=[sorting.cat_of(ups[0])])); print("install some:", p["what"], p["ids"], p["tail"])
        assert p["status"] == "done" and "FAILED" not in p["tail"] and ups[0]["uid"] in p["ids"]["system"], p["tail"]
    pid = {"host": "win", "cmd": "", "t": int(time.time()), "status": "pending", "by": "x", "parts": ["system"], "ids": {"system": ["00000000"]}, "warn": ""}; v.data["pending"]["none"] = pid
    assert "No updates to install" in engine.approve(v, "none")["tail"]          # an id that is not offered installs nothing, never everything
    assert abs(engine.uptime(v, "win") - s["uptime"]) < 600

    # The installer goes through a one-time SYSTEM task.
    p = engine.approve(v, engine.request_patch(v, "win"))
    print("install:", p["tail"])
    assert p["status"] == "done" and ("No updates to install" in p["tail"] or "ok  " in p["tail"]) and "FAILED" not in p["tail"], p["tail"]
    assert h["last_patch"]["t"] > t
    left = engine.run_on(v, h, "@(Get-ScheduledTask | Where-Object TaskName -like 'PatchPilot*').Count; @(Get-ChildItem $env:SystemRoot\\Temp\\patchpilot-* -ErrorAction SilentlyContinue).Count", 60, admin=None)[1].split()
    assert left == ["0", "0"], left                                          # cleans up after itself
    ssh.close_all()


# ---------- WinRM: this CI machine, prepared with exactly the commands the app shows (job "winrm-checks")
@pytest.mark.skipif(os.environ.get("PP_REAL") != "winrm", reason="CI job winrm-checks")
def test_windows_over_real_winrm(tmp_path):
    import json, re, secrets
    from patchpilot import mcp_server, winrm
    js = open(os.path.join(os.path.dirname(engine.__file__), "web", "app.js"), encoding="utf-8").read()
    setup = json.loads(re.search(r'const WINRM_SETUP = (".*?");\n', js).group(1))
    user, pw = "pp-test", "Aa1!" + secrets.token_urlsafe(16)
    do = lambda s: subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';" + s], capture_output=True, text=True, timeout=120,
                                  env={k: x for k, x in os.environ.items() if k.upper() != "PSMODULEPATH"})
    r = do(f"New-LocalUser {user} -Password (ConvertTo-SecureString '{pw}' -AsPlainText -Force) | Out-Null; Add-LocalGroupMember Administrators {user}"); assert r.returncode == 0, r.stderr
    r = do("Get-ChildItem WSMan:\\localhost\\Listener | Where-Object Keys -contains 'Transport=HTTPS' | Remove-Item -Recurse -Force"); assert r.returncode == 0, r.stderr   # the CI machine brings one
    for _ in range(2):                                                       # running the commands again must not hurt
        r = do(setup.replace("\n", ";")); assert r.returncode == 0, r.stdout + r.stderr
    ip = mcp_server.lan_addresses()[0]
    for port in (5986, 5985):
        t = time.time(); c = engine.test_connection(ip, "windows", user, port, pw, conn="winrm"); print(port, c, f"{time.time() - t:.1f}s")
        assert c["ok"] and bool(c["fingerprint"]) == (port == 5986)
        c = engine.test_connection(ip, "windows", user, port, "wrong" + pw, conn="winrm"); print(port, c); assert not c["ok"] and "authentication failed" in c["message"]
    c = engine.test_connection(ip, "windows", user, 5999, pw, conn="winrm"); print(c); assert not c["ok"] and "does not answer" in c["message"]

    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    v.add_host("win", ip, "windows", user, 5986, password=pw, extra={"conn": "winrm", "checks": {"services": True}}); h = v.host("win")
    t = time.time(); s = engine.scan_host(v, "win"); print(f"scan {time.time() - t:.0f}s", {k: x for k, x in s.items() if k != "services"})
    assert h["fingerprint"].startswith("SHA256:") and h["access"]["level"] == "root" and h["access"]["user"] == user
    assert "Windows Server" in s["os"] and len(s["services"]) > 10 and not [p for p in s["problems"] if p["src"] == "system"], s["problems"]
    p = engine.approve(v, engine.request_command(v, "win", "Write-Output \"it's é\"; cmd /c exit 5", admin=True)); assert p["rc"] == 5 and "it's é" in p["tail"], p
    p = engine.approve(v, engine.request_command(v, "win", "Get-Item C:\\nope", admin=True)); assert "nope" in p["tail"] and "CLIXML" not in p["tail"], p["tail"]
    with pytest.raises(TimeoutError, match="may still be running"): winrm.run_limited(h, windows.ps("Start-Sleep 60"), 3)
    with pytest.raises(EOFError, match="may or may not"): winrm.run(h, "powershell Start-Sleep 2; Restart-Service WinRM -Force; Start-Sleep 30", 60)     # cut off in the middle
    r = do("Start-Service WinRM"); assert r.returncode == 0, r.stderr
    rc, out, _ = winrm.run_limited(h, windows.ps("'x'*5000;'end'"), 60, 1000); assert rc == 0 and out.startswith("[earlier") and out.strip().endswith("end")
    with pytest.raises(VaultError, match="password stays"): engine.adopt_key(v, "win")
    p = engine.approve(v, engine.request_patch(v, "win")); print("install:", p["tail"])
    assert p["status"] == "done" and ("No updates to install" in p["tail"] or "ok  " in p["tail"]) and "FAILED" not in p["tail"], p["tail"]
    good, h["fingerprint"] = h["fingerprint"], "SHA256:" + "0" * 64
    with pytest.raises(ConnectionError, match="HOST KEY CHANGED"): ssh.run(h, "echo hi")
    # Somebody takes over between our look at the certificate and the login: the login must not be sent
    real, winrm.certificate = winrm.certificate, lambda *a: h["fingerprint"]
    try:
        with pytest.raises(ConnectionError, match="refusing to log in") as e: ssh.run(h, "echo hi")
        print("wrong certificate:", repr(e.value)[:300])
    finally: winrm.certificate, h["fingerprint"] = real, good
    assert ssh.run(h, "echo hi")[1].strip() == "hi"


# ---------- routers: the real systems in virtual machines, over real SSH (job "routers-checks", started by tests/router_vms.sh)
ROUTERS = os.environ.get("PP_REAL") == "routers"


def up(v, name, tries=60):
    for _ in range(tries):
        try:
            if engine.check_access(v, name): return
        except Exception: ssh.close_all()
        time.sleep(4)
    raise AssertionError(f"{name} did not start")


@pytest.mark.skipif(not ROUTERS, reason="CI job routers-checks")
def test_opnsense(tmp_path):
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    v.add_host("fw", "127.0.0.1", "opnsense", "root", 2201, password="opnsense"); up(v, "fw"); h = v.host("fw")
    assert engine.test_connection("127.0.0.1", "opnsense", "root", 2201, "opnsense")["ok"] and h["access"]["level"] == "root"
    engine.run_on(v, h, "echo nameserver 127.0.0.9 > /etc/resolv.conf")      # nothing answers there: it must say so
    s = engine.scan_host(v, "fw")
    print("offline:", s["os"], len(s["updates"]), s["problems"])
    assert s["os"].startswith("OPNsense 2") and s["mem_mb"] > 3000 and s["uptime"] > 0 and s["problems"]
    engine.run_on(v, h, "echo nameserver 10.9.0.3 > /etc/resolv.conf")
    s = engine.scan_host(v, "fw")
    print("online:", {k: x for k, x in s.items() if k != "updates"}, len(s["updates"]), s["updates"][:2])
    assert not s["problems"] and len(s["updates"]) > 5 and s["updates"][0]["pkg"] == "OPNsense" and s["updates"][0]["released"] > 1_700_000_000
    p = engine.approve(v, engine.request_command(v, "fw", "echo \"it's\"; exit 3", admin=True)); assert p["rc"] == 3 and "it's" in p["tail"]
    with pytest.raises(VaultError): engine.request_command(v, "fw", "id")
    # The live CD cannot replace its own files, so the update starts and then fails halfway. OPNsense calls that a success; PatchPilot must not.
    p = engine.approve(v, engine.request_patch(v, "fw")); print("update:", p["status"], p["tail"][-300:])
    assert p["status"] == "failed" and "GOT REQUEST" not in p["tail"][-200:] and "last_patch" not in h


@pytest.mark.skipif(not ROUTERS, reason="CI job routers-checks")
def test_mikrotik_upgrade(tmp_path):
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    v.add_host("mt", "127.0.0.1", "mikrotik", "admin", 2202, password=""); up(v, "mt"); h = v.host("mt")
    assert engine.test_connection("127.0.0.1", "mikrotik", "admin", 2202, "")["ok"] and h["access"] ["level"] == "root"
    s = engine.scan_host(v, "mt"); print(s)
    assert "7.18.2" in s["os"] and s["mem_mb"] == 256 and s["uptime"] > 0 and not s["problems"]
    new = s["updates"][0]; assert new["pkg"] == "RouterOS" and new["old"] == "7.18.2" and new["released"] > 1_760_000_000
    p = engine.approve(v, engine.request_command(v, "mt", ":put [/system identity get name]", admin=True)); assert "MikroTik" in p["tail"]
    p = engine.approve(v, engine.request_patch(v, "mt")); print("upgrade:", p["status"], p["tail"])
    assert p["status"] == "done" and new["new"] in p["tail"]
    assert not [u for u in engine.scan_host(v, "mt")["updates"] if u["pkg"] == "RouterOS"]
    booted = lambda: time.time() - engine.scan_host(v, "mt")["uptime"]
    before = booted(); time.sleep(20)
    sid = schedule.save(v, {"name": "Router", "hosts": ["mt"], "when": {"every": "day", "time": "03:00"}, "patch": False, "restart": "always"})      # a planned restart, until the router is back
    t = time.time(); schedule.Planner(v).run(sid); r = v.data["runs"][-1]; print(f"planned restart took {time.time() - t:.0f}s", r["hosts"]); assert r["result"] == "ok" and r["hosts"][0]["text"] == "restarted"
    after = booted(); print("booted later by", after - before); assert after - before > 15


# ---------- a planned night on a real Linux in a virtual machine: a new kernel, the restart, and another program that is using apt at that moment.
# A container has no kernel of its own and can show none of this (jobs "restart-...-checks", started by tests/linux_vm.sh)
@pytest.mark.skipif(os.environ.get("PP_REAL") != "restart", reason="CI jobs restart-...-checks")
def test_a_planned_night(tmp_path):
    box = os.environ["PP_VM"]; v = Vault(tmp_path / "v.pp"); v.create("correct horse battery"); said = []; v.listeners.append(lambda host, level, text: said.append(text))
    v.add_host("vm", "127.0.0.1", "linux", "pat", 2203, key_pem=open("vm_key", encoding="utf-8").read()); up(v, "vm"); h = v.host("vm")
    print(engine.run_on(v, h, "cloud-init status --wait; cat /etc/apt/sources.list /etc/apt/sources.list.d/* /etc/apt/mirrors/* 2>/dev/null | grep -v '^#'; dpkg -l unattended-upgrades update-notifier-common 2>/dev/null | tail -2; rpm -q dnf-utils yum-utils dnf-plugins-core 2>/dev/null", 240)[1])
    t = time.time(); s = engine.scan_host(v, "vm"); ups, kernel = s["updates"], s["kernel"]
    print(f"scan {time.time() - t:.0f}s", {k: x for k, x in s.items() if k not in ("updates", "vulns")}, sorting.counts(ups), f"{sum('released' in u for u in ups)} of {len(ups)} dated", ups[:2], [u["pkg"] for u in ups if u["cat"] == "unsorted"])
    assert h["kind"] == ("fedora" if box == "rocky" else "debian") and h["access"]["level"] == "sudo" and not s["problems"] and not s["reboot_required"], (h["kind"], h["access"], s["problems"])
    assert sorting.counts(ups)["security"] > 10 and any(u["pkg"].startswith(("linux-image", "kernel")) and u["cat"] == "security" for u in ups), [(u["pkg"], u.get("suite"), u["cat"]) for u in ups if "linux" in u["pkg"]]
    assert sum("released" in u for u in ups) >= min(100, len(ups) * 0.8), engine.run_on(v, h, "apt-get --print-uris -qq dist-upgrade | head -5", 60)

    if box != "rocky":                                                       # as Debian's and Ubuntu's own automatic updates do: first the lists, then the packages
        hold = "import fcntl, time; a, b = (open(p, 'a') for p in ('/var/lib/apt/lists/lock', '/var/lib/dpkg/lock-frontend')); fcntl.lockf(a, fcntl.LOCK_EX); fcntl.lockf(b, fcntl.LOCK_EX); time.sleep(25); a.close(); time.sleep(75)"
        engine.run_on(v, h, f"nohup python3 -c {shlex.quote(hold)} >/dev/null 2>&1 </dev/null &", 20); time.sleep(2)
    plan = {"name": "Night", "hosts": ["vm"], "when": {"every": "day", "time": "03:00"}, "restart": "needed"}
    sid = schedule.save(v, {**plan, "cats": ["security"]}); t = time.time(); schedule.Planner(v).run(sid); s, r = h["last_scan"], v.data["runs"][-1]; left = sorting.counts(s["updates"])
    print(f"security only: {time.time() - t:.0f}s", r["hosts"], kernel, "->", s["kernel"], left, s["problems"], *said, sep="\n  ")
    assert r["result"] == "ok" and r["hosts"][0]["text"].endswith("restarted") and s["kernel"] != kernel and not s["reboot_required"] and s["uptime"] < time.time() - t and not s["problems"]
    assert not left.get("security") and left and (box == "rocky" or any("another program" in x for x in said)), left

    schedule.save(v, plan, sid=sid); t = time.time(); schedule.Planner(v).run(sid); s, r = h["last_scan"], v.data["runs"][-1]        # and now everything else
    print(f"everything: {time.time() - t:.0f}s", r["hosts"], s["kernel"], sorting.counts(s["updates"]), [(u["pkg"], u["new"]) for u in s["updates"]][:20], s["problems"], sep="\n  ")
    assert r["result"] == "ok" and not engine.waiting(h, ["system"]) and not s["reboot_required"], s["updates"]


@pytest.mark.skipif(not ROUTERS, reason="CI job routers-checks")
def test_vendor_lists():
    ver, date = online.unifi_latest("UDMPRO"); assert int(ver.split(".")[0]) >= 4 and date > 1_700_000_000 and online.unifi_latest("NOPE99") is None