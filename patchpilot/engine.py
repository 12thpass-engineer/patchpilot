import contextlib, json, logging, re, shlex, ssl, time, urllib.request, uuid
from . import online, routers, scan, sorting, ssh, vulns, windows, winrm
from .vault import VaultError

log = logging.getLogger("patchpilot.scan")


class NothingToDo(VaultError):
    """The chosen kind of update is not waiting on this machine."""


class WholeOnly(VaultError):
    """Only some updates were chosen for a system that can only be updated all at once."""


class Off(VaultError):
    """This container is turned off, so nothing can be said about its updates."""


def no_answer(h, name, rc, out, err):
    """The error for a machine that could not do what was asked. Proxmox says so when a container is turned off."""
    said = (err or out).strip()[-200:]
    if h.get("extra", {}).get("via") == "pct" and "not running" in said: return Off(f"{name or 'This container'} is turned off")
    return VaultError(f"the machine did not answer: {said or f'code {rc}'}")


def new_ssh_key():
    """Fresh ed25519 keypair: (OpenSSH private key PEM, authorized_keys line)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as S
    k = Ed25519PrivateKey.generate()
    pem = k.private_bytes(S.Encoding.PEM, S.PrivateFormat.OpenSSH, S.NoEncryption()).decode()
    pub = k.public_key().public_bytes(S.Encoding.OpenSSH, S.PublicFormat.OpenSSH).decode() + " patchpilot"
    return pem, pub


def adopt_key(v, name):
    """Replace a stored password with a PatchPilot-only SSH key: install the public key, prove it works, then forget the password."""
    h = v.host(name)
    if h.get("extra", {}).get("via") == "pct" or h["kind"] == "portainer":
        raise VaultError("this machine does not use an SSH password")
    if winrm.uses(h):
        raise VaultError("WinRM logs in with the Windows password, so the password stays")
    if h["kind"] in routers.NO_KEY_SWITCH:
        raise VaultError("this router manages login keys in its own settings, so the password stays")
    if not h.get("password"):
        raise VaultError("this machine already uses a key")
    pem, pub = new_ssh_key()
    ak = "/etc/dropbear/authorized_keys" if h["kind"] == "openwrt" else "~/.ssh/authorized_keys"
    cmd = (f"umask 077; mkdir -p $(dirname {ak}); touch {ak}; grep -qF {shlex.quote(pub)} {ak} || echo {shlex.quote(pub)} >> {ak}; "
           f"chmod 600 {ak}" + ("" if h["kind"] == "openwrt" else "; chmod 700 ~/.ssh"))
    if h["kind"] == "windows": cmd = windows.adopt_key(pub)
    rc, out, err = ssh.run(h, cmd)
    if rc != 0:
        raise VaultError("could not install the key: " + windows.clean(err or out)[-200:])
    test = dict(h, password=None, key_pem=pem)               # key only, no password
    rc, out, err = ssh.run(test, "echo ok")
    if rc != 0 or "ok" not in out:
        raise VaultError("the new key did not work, so your password was kept")
    with v.lock:
        h["key_pem"], h["password"] = pem, None
    v.log(f"{name}: switched from password to PatchPilot SSH key"); v.save()
    return "ok"


# ---- what the login PatchPilot uses on a machine may do there: "root", "sudo" (without a password) or "user" (no admin rights)
ACCESS_CMD = ('echo "uid=$(id -u) user=$(id -un)"; '
              '[ "$(id -u)" = 0 ] || { sudo -n true >/dev/null 2>&1 && echo sudo=yes || echo sudo=no; }')


def parse_access(text):
    m = re.search(r"uid=(\d+) user=(\S+)", text)
    if not m: return None
    return {"level": "root" if m[1] == "0" else "sudo" if "sudo=yes" in text else "user", "user": m[2]}


def access_level(h):
    return (h.get("access") or {}).get("level")


def check_access(v, name):
    """Ask the machine itself which rights the stored login has. Returns None if it could not tell."""
    h = v.host(name)
    if h["kind"] == "portainer": return None
    if h["kind"] == "windows": a = _windows_facts(v, h)["access"]
    elif h["kind"] == "mikrotik":
        group = routers.values(run_on(v, h, routers.MIKROTIK_ACCESS % re.sub(r"[^\w.@-]", "", h["user"]), 30, admin=None)[1]).get("group")
        a = {"level": "root" if group == "full" else "user", "user": h["user"]} if group else None
    else: a = parse_access(run_on(v, h, ACCESS_CMD, 30, admin=None)[1])
    with v.lock: h["access"] = dict(a, t=int(time.time())) if a else None
    return h["access"]


def as_admin(h, cmd):
    """Run with admin rights: root already has them, a sudo login goes through sudo, any other login runs it as it is."""
    return f"sudo -n sh -c {shlex.quote(cmd)}" if access_level(h) == "sudo" else cmd


def as_plain(h, cmd):
    """Run WITHOUT admin rights, whatever the login could do: root becomes 'nobody', and sudo is switched off for the command."""
    q = shlex.quote(cmd)
    if access_level(h) == "root":
        return f"cd / && setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs env HOME=/ sh -c {q}"
    return cmd if access_level(h) == "user" else f"setpriv --no-new-privs sh -c {q}"


def run_on(v, h, cmd, timeout=120, admin=True, run=None):
    """Run a command on a host. LXC guests added via their Proxmox host run through `pct exec` on the parent:
    no separate login or credentials for the container are needed. admin: True = with admin rights, False = without, None = as it is."""
    run = run or ssh.run
    ex = h.get("extra", {})
    if h["kind"] == "windows":                                     # cmd is a PowerShell script there
        if admin is False and access_level(h) == "root":
            raise VaultError("this login is an administrator, and on Windows PatchPilot cannot run a command with fewer rights than its login has")
        try: line = windows.ps(cmd)
        except ValueError as e: raise VaultError(str(e)) from None
        rc, out, err = run(h, line, timeout)
        return rc, out, windows.clean(err)
    if h["kind"] in routers.FIXED_RIGHTS:
        if admin is False and access_level(h) == "root": raise VaultError("on this system PatchPilot cannot run a command with fewer rights than its login has")
        return run(h, routers.bsd(cmd) if h["kind"] in routers.BSD else cmd, timeout)
    if admin is not None:
        cmd = as_admin(h, cmd) if admin else as_plain(h, cmd)
    if ex.get("via") == "pct":
        p = v.host(ex["parent"])
        return run(p, as_admin(p, f"pct exec {int(ex['vmid'])} -- sh -c {shlex.quote(cmd)}"), timeout)
    return run(h, cmd, timeout)


def parse_pct_list(text):
    """`pct list` -> [(vmid, status, name)]. The Lock column is usually empty, so take first, second and last fields."""
    out = []
    for l in text.splitlines()[1:]:
        f = l.split()
        if len(f) >= 3 and f[0].isdigit():
            out.append((int(f[0]), f[1], f[-1]))
    return out


def discover_lxc(v, parent_name):
    """Find the LXC containers on a Proxmox host and add each as a managed machine reached through the host."""
    p = v.host(parent_name)
    if p["kind"] != "proxmox":
        raise VaultError(f"{parent_name} is not a Proxmox host")
    rc, out, err = ssh.run(p, as_admin(p, "pct list"))
    if rc != 0:
        raise VaultError("pct list failed: " + (err or out)[-200:])
    have = {(h.get("extra", {}).get("parent"), h.get("extra", {}).get("vmid")) for h in v.data["hosts"].values()}
    result = []
    for vmid, status, name in parse_pct_list(out):
        if (parent_name, vmid) in have:
            result.append({"vmid": vmid, "name": name, "status": status, "result": "already added"}); continue
        kind, note = "linux", ""
        if status == "running":
            rc, osr, _ = ssh.run(p, as_admin(p, f"pct exec {vmid} -- cat /etc/os-release"))
            osid, kind = scan.os_release(osr).get("ID", ""), scan.family(osr)
            if kind is None:
                result.append({"vmid": vmid, "name": name, "status": status, "result": f"skipped: unsupported OS '{osid or 'unknown'}'"}); continue
        else:
            note = "stopped when discovered; start it before scanning"
        hn = name if name not in v.data["hosts"] else f"{name}-{vmid}"
        v.add_host(hn, f"via {parent_name} (CT {vmid})", kind, "root", notes=note,
                   extra={"parent": parent_name, "vmid": vmid, "guest_type": "ct", "via": "pct", **({"label": osid} if status == "running" and osid != kind else {})})
        result.append({"vmid": vmid, "name": hn, "status": status, "result": "added"})
    v.log(f"discover lxc on {parent_name}: {sum(r['result'] == 'added' for r in result)} added")
    return result


def guests_of(v, parent_name):
    return [n for n, h in v.data["hosts"].items() if h.get("extra", {}).get("via") == "pct" and h["extra"].get("parent") == parent_name]


def request_patch_all(v, parent_name, by="", allowed=lambda name: True, cats=None):
    """Queue (not run) a patch for every guest of this Proxmox host that has pending updates. Returns {guest: id|error}."""
    out = {}
    for n in guests_of(v, parent_name):
        if not allowed(n):
            out[n] = "skipped: this app may not use this machine"; continue
        s = v.host(n)["last_scan"]
        if not s or not any(u.get("src", "system") == "system" for u in s["updates"]):
            out[n] = "skipped: no pending updates (scan first)"; continue
        try: out[n] = request_patch(v, n, by, cats=cats)
        except NothingToDo as e: out[n] = f"skipped: {e}"
        except VaultError as e: out[n] = f"error: {e}"
    return out


def _portainer(h, path):
    ctx = None if not h["extra"].get("tls_insecure") else ssl._create_unverified_context()
    r = urllib.request.Request(h["address"].rstrip("/") + "/api" + path, headers={"X-API-Key": h["password"]})
    return json.load(urllib.request.urlopen(r, timeout=20, context=ctx))


def scan_portainer(h):
    """Inventory only: endpoints, stacks, containers and their images. Image update checks and stack redeploys
    are not implemented for Portainer yet - scan the Docker host directly over SSH for those."""
    cs = []
    for e in _portainer(h, "/endpoints"):
        for c in _portainer(h, f"/endpoints/{e['Id']}/docker/containers/json"):
            cs.append({"name": (c["Names"] or ["?"])[0].lstrip("/"), "image": c["Image"], "status": c["Status"], "endpoint": e["Name"]})
    return {"stacks": [s["Name"] for s in _portainer(h, "/stacks")], "containers": cs, "updates": []}


def test_connection(address, kind, user="root", port=22, password=None, key_pem=None, tls_insecure=False, conn=""):
    """Test connectivity to a prospective machine before saving it to the vault."""
    if kind == "portainer":
        try:
            eps = _portainer({"address": address, "password": password, "extra": {"tls_insecure": bool(tls_insecure)}}, "/endpoints")
            return {"ok": True, "message": f"Connected to Portainer ({len(eps)} endpoint(s))", "fingerprint": None}
        except Exception as e:
            return {"ok": False, "message": f"{type(e).__name__}: {e}", "fingerprint": None}
    ok, msg, fp = ssh.probe({"address": address, "port": int(port), "user": user, "password": password, "key_pem": key_pem, "kind": kind, "extra": {"conn": conn}})
    return {"ok": ok, "message": msg, "fingerprint": fp}


def scan_host(v, name):
    v.host(name)
    with v.at(name): return _scan_host(v, name)


def _scan_host(v, name):
    h = v.host(name)
    prev = (h["last_scan"] or {}).get("updates", []) if h["last_scan"] else None
    v.emit(name, f"scanning {h['address']} ({h['kind']}) ...")
    info = _scan(v, h, name)
    now, seen = int(time.time()), {(u["pkg"], u["new"]): u.get("seen") for u in prev or []}
    for u in info["updates"]: u["seen"] = seen.get((u["pkg"], u["new"])) or now      # since when PatchPilot knows it: its age, if no date is known
    with v.lock:
        sorting.settle(v, h["kind"], info["updates"])
        info["security_updates"] = sum(u["security"] for u in info["updates"])
        h["last_scan"] = {"t": now, **info}
    new = [u for u in info["updates"] if (u["pkg"], u["new"]) not in seen]
    sec = [u for u in new if u.get("security")]
    if sec:
        v.alert(name, "high", f"{len(sec)} new SECURITY update(s): " + ", ".join(u["pkg"] for u in sec[:8]))
    elif new and prev is not None:
        v.alert(name, "info", f"{len(new)} new update(s) released: " + ", ".join(u["pkg"] for u in new[:8]))
    prev_vulns = h.get("_pv") or {}
    newv = {p: ids for p, ids in info.get("vulns", {}).items() if p not in prev_vulns}
    if newv:
        n = sum(len(i) for i in newv.values())
        v.alert(name, "high", f"{n} known vulnerabilit{'y' if n == 1 else 'ies'} in installed packages: " +
                ", ".join(f"{p} ({', '.join(i[:2])})" for p, i in list(newv.items())[:5]))
    h["_pv"] = info.get("vulns", {})
    if info.get("reboot_required"):
        v.alert(name, "medium", "reboot required to finish patching")
    for p in info.get("problems", []): v.emit(name, f"not fully checked: {p['msg']}", "warn")
    v.emit(name, f"scan finished: {len(info['updates'])} update(s), {info['security_updates']} security", "bad" if info["security_updates"] else "info")
    log.info("scan %s: %s (%s), %d updates, %d security, not checked: %s", name, info.get("os") or "?", h["kind"], len(info["updates"]),
             info["security_updates"], "; ".join(f"{p['src']}: {p['msg']}" for p in info.get("problems", [])) or "nothing")
    v.log(f"scan {name}"); v.save()
    return h["last_scan"]


def _scan(v, h, name=""):
    if h["kind"] == "portainer":
        return scan_portainer(h)
    if h["kind"] in routers.KINDS:
        return _scan_router(v, h, name)
    return _scan_windows(v, h, name) if h["kind"] == "windows" else _scan_unix(v, h, name)


def _identify(v, h, name, facts):
    """Use the update method that fits the system that really answered, whatever was picked when it was added."""
    fam = facts.pop("family", None)
    if fam and fam != h["kind"]:
        osid = scan.os_release(facts.get("osrel", "")).get("ID") or fam
        with v.lock:
            ex = h.setdefault("extra", {})
            if h["kind"] == "docker": ex.setdefault("label", "docker"); ex["checks"] = {"docker": True, **(ex.get("checks") or {})}
            else: ex["label"] = osid
            v.emit(name, f"recognised as {facts.get('os') or osid}")
            h["kind"] = fam
    if h["kind"] == "unifi": return
    if h["kind"] == "linux":
        raise VaultError(f"PatchPilot does not know how to check this system for updates ({facts.get('os') or 'it did not say what it is'})")


def _checks(v, h, name, info, extra):
    """Run the optional checks that are on for this machine. One that fails is reported and does not stop the others."""
    for check in scan.active_checks(h["kind"], info["tools"], (h.get("extra") or {}).get("checks")):
        label = scan.CHECKS[check][1]
        v.emit(name, f"checking: {label}", "dim")
        try:
            if check in extra: extra[check](); continue
            if check == "lxc": discover_lxc(v, name); continue
            rc, out, err = run_on(v, h, scan.APPS_CMD if check == "apps" else scan.CHECK_CMD[check], 180)
            failed = []
            if check in ("docker", "podman"):
                found, images = scan.parse_containers(out)
                info["containers"] = info.get("containers", []) + found
                ups, failed = online.image_updates(images, check)
            elif check == "apps":
                info["apps"] = scan.parse_apps(out)
                ups, failed = online.app_updates(info["apps"])
            elif check == "services":
                info["services"] = sorted({l.strip() for l in scan.sections(out).get("services", "").splitlines() if l.strip()}); ups = []
            else: ups = scan.parse_check(check, out)
            info["updates"] += ups
            if failed: info["problems"].append({"src": check, "msg": "The newest version could not be looked up for: " + ", ".join(failed)[:300]})
        except Exception as e:
            info["problems"].append({"src": check, "msg": f"{label}: {e if isinstance(e, (VaultError, ValueError)) else type(e).__name__ + ': ' + str(e)}"[:400]})


def _scan_unix(v, h, name=""):
    check_access(v, name)
    v.emit(name, "reading system details", "dim")
    rc, out, err = run_on(v, h, scan.FACTS, 90)
    if rc and "@@end" not in out: raise no_answer(h, name, rc, out, err)         # no answer is not "no updates"
    facts = scan.parse_facts(out)
    known = "raw" not in facts
    _identify(v, h, name, facts)
    if h["kind"] == "unifi": return _scan_router(v, h, name)
    osrel, kind = facts.pop("osrel", facts.pop("raw", "")), h["kind"]
    info = {**facts, "updates": [], "problems": []}
    if kind in scan.SYSTEM:
        v.emit(name, "refreshing package lists and checking for updates", "dim")
        rc, out, err = run_on(v, h, scan.SYSTEM[kind], 400)
        info["updates"], problem = scan.parse_system(kind, out)
        for u in info["updates"]: u.setdefault("src", "system")
        if known and "end" not in scan.sections(out):
            problem = problem or "the check stopped early: " + ((err or out).strip()[-200:] or f"code {rc}")
        if problem: info["problems"].append({"src": "system", "msg": problem})
        if kind == "openwrt": _openwrt_extras(info, out)
        if kind in ("debian", "proxmox", "alpine"): _vulnerabilities(info, kind, vulns.ecosystem(osrel))
    _checks(v, h, name, info, {})
    return info


def _vulnerabilities(info, kind, eco):
    """Known holes in what is installed, and which updates close one: those are security updates, whatever the system calls them. Alpine says
    nothing itself, but a finished Alpine release only gets security updates and corrections, so what closes no hole is a correction."""
    info["vulns"] = {}
    try:
        info["vulns"] = vulns.lookup(info["updates"], eco)
        gone = vulns.closed(info["updates"], info["vulns"], eco)
    except Exception as e: info["vuln_lookup_error"] = str(e)[:120]; return
    for u in info["updates"]:
        if gone.get(u["pkg"]): u["cat"], u["closes"] = "security", gone[u["pkg"]][:20]
        elif kind == "alpine" and eco: u["cat"] = "fix"


def _openwrt_extras(info, out):
    """What the router cannot tell by itself: whether its OpenWrt release is current, and when the new packages came out."""
    urls = scan.parse_urls(out)
    if urls:
        dates = online.openwrt_dates(urls)
        for u in info["updates"]:
            if dates.get(u["pkg"]): u["released"] = dates[u["pkg"]]
    box = info.get("openwrt")
    if box:
        try:
            fw = online.openwrt_firmware(box["release"], box.get("target"))
            if fw: info["updates"].insert(0, fw)
        except Exception as e:
            info["problems"].append({"src": "firmware", "msg": f"The newest OpenWrt release could not be looked up ({type(e).__name__})."})


def _scan_router(v, h, name=""):
    kind = h["kind"]
    check_access(v, name)
    v.emit(name, "asking the router for its version and updates", "dim")
    ask = {"opnsense": routers.OPNSENSE, "pfsense": routers.PFSENSE, "mikrotik": routers.MIKROTIK, "unifi": routers.UNIFI}[kind]
    rc, out, err = run_on(v, h, ask, 400)
    try:
        if kind == "unifi":
            code, here = routers.parse_unifi(out)
            info = {k: x for k, x in scan.parse_facts(run_on(v, h, scan.FACTS, 90)[1]).items() if k not in ("family", "osrel", "raw")}
            info.update(os=f"UniFi OS {here}", model=code, tools=[], reboot_required=False)
            ups, problem = [], ""
            try:
                got = online.unifi_latest(code)
                if not got: problem = f"Ubiquiti lists no firmware for the model {code}"
                elif scan.version_tuple(got[0]) > scan.version_tuple(here):
                    ups = [{"pkg": "UniFi OS", "old": here, "new": got[0], "released": got[1], "security": False, "cat": "release", "src": "firmware", "note": "Install it in the UniFi console"}]
            except Exception as e: problem = f"The newest UniFi firmware could not be looked up ({type(e).__name__})"
        else:
            info, ups, problem = {"opnsense": routers.parse_opnsense, "pfsense": routers.parse_pfsense, "mikrotik": routers.parse_mikrotik}[kind](out)
    except ValueError as e: raise VaultError(f"{e} {(err or '')[-200:]}".strip()) from None
    if kind == "mikrotik":
        for x in ups:
            if x["src"] == "system":
                try:
                    if d := online.mikrotik_date(x["new"], info["channel"]): x["released"] = d
                except Exception: pass
    return {**info, "updates": ups, "problems": [{"src": "system", "msg": problem}] if problem else []}


def _mikrotik_upgrade(v, h):
    """RouterOS downloads, restarts by itself and cuts the connection. It worked if the router comes back with the new version."""
    want = next((u["new"] for u in (h["last_scan"] or {}).get("updates", []) if u["pkg"] == "RouterOS"), None)
    try: out = run_on(v, h, routers.MIKROTIK_PATCH, 900)[1]
    except Exception as e: out = f"connection closed ({type(e).__name__})"
    said = " ".join(out.split())[-300:]
    end = time.time() + 300
    while time.time() < end:
        time.sleep(8)
        try: here = routers.values(ssh.run(h, ':put ("v=" . [/system resource get version])', 15)[1]).get("v", "").split()[0]
        except Exception: continue                                 # still restarting
        if not want or here == want: return 0, f"{said}\nThe router is back with RouterOS {here}.", ""
        if re.search(r"error|not enough|failed", said, re.I): return 1, f"{said}\nThe router still runs RouterOS {here}.", ""
    return 1, f"{said}\nThe router did not come back with version {want} within five minutes. Check it.", ""


def _windows_facts(v, h):
    rc, out, err = run_on(v, h, windows.FACTS, 120, admin=None)
    try: return windows.parse_facts(out)
    except (ValueError, KeyError): raise VaultError("Windows did not answer as expected: " + (err or out)[-250:]) from None


def _scan_windows(v, h, name=""):
    facts = _windows_facts(v, h)
    with v.lock: h["access"] = dict(facts.pop("access"), t=int(time.time()))
    facts.pop("family")
    info = {**facts, "updates": [], "problems": []}
    v.emit(name, "asking Windows Update (this can take a few minutes)", "dim")
    rc, out, err = run_on(v, h, windows.SEARCH, 900, admin=None)
    try: info["updates"], info["vulns"], problem = windows.parse_updates(out)
    except ValueError: raise VaultError("Windows Update could not search: " + (err or out)[-300:]) from None
    if problem: info["problems"].append({"src": "system", "msg": problem})

    def winget():
        rc, out, err = run_on(v, h, windows.WINGET, 240, admin=None)
        info["updates"] += windows.parse_winget(out)
    def services():
        info["services"] = windows.data(run_on(v, h, windows.SERVICES, 60, admin=None)[1])["services"]
    _checks(v, h, name, info, {"winget": winget, "services": services})
    return info


PATCH = {**scan.PATCH, "opnsense": routers.OPNSENSE_PATCH, "mikrotik": routers.MIKROTIK_PATCH}
PATCH_WARN = {**scan.PATCH_WARN,
              "opnsense": "This updates your firewall. The internet connection can drop, and OPNsense restarts by itself if the update needs it. Download a configuration backup first (System > Configuration > Backups).",
              "mikrotik": "RouterOS restarts by itself to install this, so the network behind it is down for a minute or two. Make a backup first (Files > Backup)."}


def patch_parts(h):
    """What can be patched on this machine right now: the system, and other sources the last scan found something for."""
    s = h["last_scan"] or {}
    parts = ["system"] if h["kind"] in PATCH or h["kind"] == "windows" else []
    if any(c.get("compose") for c in s.get("containers", [])): parts.append("docker")
    return parts + [p for p in ("snap", "flatpak", "winget") if any(u.get("src") == p for u in s.get("updates", []))]


def src_of(u):
    return u.get("src") or "system"


def waiting(h, parts=None, cats=None, min_age=0):
    """Updates from the last scan that PatchPilot can install here and that fit the choice. min_age: only those that have been out for so many days."""
    s, can, now = h["last_scan"] or {}, patch_parts(h), time.time()
    composed = {c.get("image") for c in s.get("containers", []) if c.get("compose")}
    return [u for u in s.get("updates", []) if src_of(u) in can and (not parts or src_of(u) in parts) and not u.get("optional") and not u.get("held")
            and (src_of(u) != "docker" or u["pkg"] in composed) and (not cats or sorting.cat_of(u) in cats)
            and (not min_age or (u.get("released") or u.get("seen") or now) <= now - min_age * 86400)]


def whole(h):
    """Can this system only be updated all at once? Then nothing may be picked out: a half-updated Arch Linux breaks."""
    return h["kind"] in ("arch", "opnsense", "mikrotik") or h["kind"] == "suse" and "tumbleweed" in str((h["last_scan"] or {}).get("os")).lower()


def _pick(v, name, h, parts, cats, min_age):
    """The updates a choice covers. Packages built from one source go together. NothingToDo if there are none."""
    if odd := [c for c in cats or [] if c not in sorting.CATS or c == "optional"]: raise VaultError(f"unknown category '{odd[0]}'")
    pick = waiting(h, parts, cats, min_age)
    if not pick:
        what = " or ".join(sorting.CATS[c][3] for c in cats) if cats else "updates"
        raise NothingToDo(f"no {what}{f' that are at least {min_age} days old' if min_age else ''} waiting on {name}")
    sources = {u["source"] for u in pick if src_of(u) == "system" and u.get("source")}
    pick = [u for u in waiting(h, parts) if u in pick or src_of(u) == "system" and u.get("source") in sources]
    left = [u for u in waiting(h, ["system"]) if u not in pick]
    if whole(h) and left and any(src_of(u) == "system" for u in pick):
        raise WholeOnly(f"{name} can only be updated as a whole, and other updates are waiting there too ({sorting.text(left)}). Choose all kinds of updates for it")
    return pick


def request_patch(v, name, by="", parts=None, cats=None, min_age=0):
    """AI may only *request*. A human must approve out-of-band. parts: see patch_parts(); the system alone if nothing is chosen.
    cats and min_age limit it to some of the updates; without parts they apply to everything PatchPilot can update there."""
    h = v.host(name)
    if h["kind"] == "portainer":
        raise VaultError("Portainer is inventory-only for now; request the patch on the underlying Docker host")
    can, chosen = patch_parts(h), bool(cats or min_age)
    parts = list(dict.fromkeys(parts or (can if chosen else can[:1])))
    if not parts: raise VaultError("nothing to patch is known yet; scan the machine first")
    if bad := [p for p in parts if p not in can]:
        raise VaultError(f"cannot patch {', '.join(map(str, bad))} here; possible: {', '.join(can) or 'nothing, scan first'}")
    pick = _pick(v, name, h, parts, cats, min_age) if chosen else waiting(h, parts)
    if chosen: parts = [p for p in parts if any(src_of(u) == p for u in pick)]
    some = {p: [u for u in pick if src_of(u) == p] for p in parts} if chosen else {}
    if "system" in some and whole(h): del some["system"]                         # everything that waits is chosen, so the usual command fits
    try: cmd, ids = _commands(h, parts, some)
    except ValueError as e: raise VaultError(f"{name}: {e}") from None
    aid = uuid.uuid4().hex[:8]
    with v.lock:
        v.data["pending"][aid] = {"host": name, "cmd": cmd, "t": int(time.time()), "status": "pending", "by": by, "parts": parts,
                                  "what": sorting.text(pick) if pick else "", "items": [f"{u['pkg']} {u.get('new', '')}".strip() for u in pick[:80]], "chosen": chosen, "ids": ids,
                                  "warn": PATCH_WARN.get(h["kind"], "") if "system" in parts and not (chosen and h["kind"] == "openwrt") else ""}
    v.log(f"patch requested {name} {aid} ({', '.join(parts)}{': ' + sorting.text(pick) if chosen else ''})")
    return aid


def _commands(h, parts, some):
    """-> (what will run, {part: ids} for Windows). some: {part: only these updates}; a part that is missing there is updated completely."""
    if h["kind"] == "windows":
        ids = {p: [u.get("uid", "") if p == "system" else u.get("note", "") for u in ups] for p, ups in some.items()}
        if "system" in ids:
            if "" in ids["system"]: raise ValueError("scan this machine again first")
            windows.install(ids["system"])                                       # refuses ids it does not know
        if "winget" in ids: windows.winget_some(ids["winget"])
        text = {"system": "Windows Update: install all offered updates except optional ones, and accept their licence terms (runs once as SYSTEM)",
                "winget": windows.WINGET_PATCH.split(";")[0]}
        if "system" in some: text["system"] = "Windows Update: install these updates and accept their licence terms (runs once as SYSTEM):\n" + "\n".join(f"- {u['pkg']} ({u['new']})" for u in some["system"][:windows.MAX_PICK])
        if "winget" in some: text["winget"] = "winget upgrade: " + ", ".join(ids["winget"])
        return "\n".join(text[p] for p in parts), ids
    s, names = h["last_scan"] or {}, lambda p: scan.names([u["pkg"] for u in some[p]])
    images = {u["pkg"] for u in some.get("docker", [])}
    made = {"system": PATCH.get(h["kind"]), "docker": scan.compose_patch_cmd([c for c in s.get("containers", []) if not images or c.get("image") in images]), **scan.PART_CMD}
    if "system" in some: made["system"] = scan.PATCH_SOME[h["kind"]].format(names("system"))
    for p in ("snap", "flatpak"):
        if p in some: made[p] += " " + names(p)
    return scan.join_parts([made[p] for p in parts]), {}


def uptime(v, name):
    """Seconds since the machine started, asked over a new connection. None if it did not say. Raises if it cannot be reached."""
    h = v.host(name)
    if h.get("extra", {}).get("via") != "pct": ssh.forget(h)                      # after a restart the old connection is dead but may not know it yet
    ask = {"windows": windows.UPTIME, "mikrotik": routers.MIKROTIK_UPTIME, "opnsense": routers.BSD_UPTIME, "pfsense": routers.BSD_UPTIME}.get(h["kind"], "cut -d. -f1 /proc/uptime")
    rc, out, err = run_on(v, h, ask, 20, admin=None)
    if rc > 0: raise no_answer(h, name, rc, out, err)
    if h["kind"] == "mikrotik": return routers.seconds(routers.values(out).get("uptime", "")) or None
    return int(out) if (out := out.strip()).isdigit() else None


def request_reboot(v, name, by=""):
    """Reboot is allowed, but never without the owner's approval in the app."""
    h = v.host(name)
    if h["kind"] in ("portainer", "docker"):
        raise VaultError("reboot is only available for Linux/OpenWrt/Proxmox machines")
    aid = uuid.uuid4().hex[:8]
    warn = "This will take down ALL containers and VMs on this Proxmox host." if h["kind"] == "proxmox" else ""
    with v.lock:
        v.data["pending"][aid] = {"host": name, "cmd": {"windows": windows.REBOOT, "mikrotik": routers.MIKROTIK_REBOOT, "opnsense": "shutdown -r now", "pfsense": "shutdown -r now"}.get(h["kind"], scan.REBOOT), "t": int(time.time()), "status": "pending",
                                  "action": "reboot", "warn": warn, "by": by}
    v.log(f"reboot requested {name} {aid}")
    return aid


ACTION = {"patch": "Patching", "reboot": "Rebooting", "command": "Running a command"}
MAX_CMD, MAX_OUT, KEEP_FINISHED = 8000, 20000, 100
WIN_EXIT = "\nif($LASTEXITCODE){exit $LASTEXITCODE}"          # hand on the exit code of the last program a PowerShell command started


def run_as(h, admin):
    """Who a command runs as, in words for the owner."""
    lvl, user = access_level(h), (h.get("access") or {}).get("user") or h["user"]
    if h["kind"] == "windows": return f"{user} (administrator)" if lvl == "root" else f"{user} (no admin rights)"
    if h["kind"] == "mikrotik": return f"{user} ({'full' if lvl == 'root' else 'limited'} rights)"
    if lvl == "root": return "root" if admin else "nobody (no admin rights)"
    return f"{user} with sudo" if admin else f"{user} (no admin rights)"


def request_command(v, name, cmd, by="", reason="", admin=False, timeout=120):
    """Queue a shell command. Whether it waits for the owner is decided by the caller from the app's permissions."""
    h = v.host(name)
    if h["kind"] == "portainer":
        raise VaultError("Portainer is inventory-only; add its Docker host over SSH to run commands")
    cmd = (cmd or "").strip()
    if not cmd: raise VaultError("the command is empty")
    if len(cmd) > MAX_CMD or "\0" in cmd: raise VaultError(f"the command is too long (limit {MAX_CMD} characters) or contains a NUL character")
    if not access_level(h) and not check_access(v, name):
        raise VaultError(f"PatchPilot could not find out which rights its login has on {name}, so it does not run commands there")
    if h["kind"] == "windows":
        try: windows.ps(cmd + WIN_EXIT)
        except ValueError as e: raise VaultError(str(e)) from None

    if h["kind"] in routers.FIXED_RIGHTS and not admin and access_level(h) == "root":
        raise VaultError(f"the login on {name} is an administrator and this system cannot limit that, so commands there always have admin rights: use admin=True")
    if admin and access_level(h) == "user":
        raise VaultError(f"the login '{h['access']['user']}' on {name} has no admin rights: it is not root and cannot use sudo without a password")
    aid = uuid.uuid4().hex[:8]
    with v.lock:
        v.data["pending"][aid] = {"host": name, "cmd": cmd, "t": int(time.time()), "status": "pending", "action": "command", "by": by,
                                  "reason": (reason or "").strip()[:500], "admin": bool(admin), "run_as": run_as(h, admin),
                                  "timeout": max(1, min(1800, int(timeout)))}
    v.log(f"command requested {name} {aid} by {by or 'you'} as {run_as(h, admin)}: {cmd[:300]}")
    return aid


def prune_finished(v):
    """Keep the newest finished requests only, so outputs do not make the vault grow forever."""
    with v.lock:
        done = sorted((p["t"], k) for k, p in v.data["pending"].items() if p["status"] not in ("pending", "running"))
        for _, k in done[:-KEEP_FINISHED]: del v.data["pending"][k]


def refuse(v, tool, action, reason=""):
    """An AI app asked for something the owner has not allowed, or that PatchPilot does not do. Log it visibly."""
    v.alert("*", "warn", f"{tool} wanted to {action[:160]}. Refused: {reason or 'this app is not allowed to do that'}.")
    v.log(f"refused request from {tool}: {action[:120]}"); v.save()
    return ("REFUSED. This app is not allowed to do that, or PatchPilot does not do it. Tell the user it was declined. "
            "The owner decides what each app may do in PatchPilot under AI Access > Permissions. Do not try to get around it another way.")


def approve(v, aid, max_age=900):
    with v.lock:                                 # claim it first, so a second click or a second tool can never run it twice
        p = v.data["pending"].get(aid)
        if not p or p["status"] != "pending": raise VaultError("no such pending action")
        if time.time() - p["t"] > max_age: p["status"] = "expired"; v.save(); raise VaultError("approval expired")
        p["status"] = "running"; v.save()
    try:
        with v.at(p["host"]) if p.get("action", "patch") == "patch" else contextlib.nullcontext(): _run_approved(v, aid, p)
        prune_finished(v)
        return p
    except Exception as e:
        p.update(status="failed", tail=(str(e) if isinstance(e, VaultError) else f"{type(e).__name__}: {e}")[:500])
        if not v.locked: v.save()
        raise


def fail_interrupted(v):
    """After unlocking: anything still marked 'running' was cut off by a lock, crash or exit. Never leave it looking alive."""
    n = 0
    for p in v.data["pending"].values():
        if p["status"] == "running":
            n += 1
            p.update(status="failed", tail="Interrupted: PatchPilot was locked or closed while this was running. Scan the machine to see its real state.")
    if n: v.save()
    return n


LOCKED = re.compile(r"Could not get lock|System management is locked")           # apt and zypper; dnf waits by itself
LOCK_WAIT, LOCK_PAUSE = 1800, 15


def _when_free(v, name, run):
    """Another program may be installing updates there right now, such as Debian's and Ubuntu's own automatic ones. Then nothing of ours has
    started yet, so wait until it is done."""
    end, told = time.time() + LOCK_WAIT, False
    while True:
        rc, out, err = run()
        if rc == 0 or not LOCKED.search(out + err) or time.time() > end: return rc, out, err
        if not told: v.emit(name, "another program is installing updates there right now, waiting until it is done", "warn"); told = True
        time.sleep(LOCK_PAUSE)


def _run_approved(v, aid, p):
    h = v.host(p["host"]); ex = h.get("extra", {})
    v.emit(p["host"], f"{p.get('action', 'patch')} approved ({aid}) - starting", "warn")
    if ex.get("parent") and ex.get("vmid") and ex.get("snapshot", True) and p.get("action", "patch") == "patch":  # snapshot the guest from its Proxmox host first; abort if it fails
        vm = str(int(ex["vmid"])); tool = "qm" if ex.get("guest_type") == "vm" else "pct"
        snap = f"pp-{time.strftime('%Y%m%d-%H%M%S')}"
        v.emit(p["host"], f"$ {tool} snapshot {vm} {snap}", "dim")
        parent = v.host(ex["parent"])
        rc, out, err = ssh.run(parent, as_admin(parent, f"{tool} snapshot {vm} {snap}"), timeout=600)
        if rc != 0:
            p.update(status="failed", rc=rc, tail="snapshot failed, patch NOT run (if this storage cannot snapshot, turn snapshots off for this machine): " + (out + err)[-500:])
            v.log(f"patch aborted {aid}: snapshot failed"); v.save(); return p
        p["snapshot"] = f"{tool} rollback {vm} {snap}"
        v.emit(p["host"], f"safety snapshot {snap} taken (remove it later under the Snapshots tab)", "warn")
    if p.get("action") == "reboot":
        uptime(v, p["host"])                     # raises if the machine is not there, so that "sent" is only said when it was
        try: rc, out, err = run_on(v, h, p["cmd"], timeout=20)
        except Exception as e: rc, out, err = 0, f"connection closed while rebooting ({type(e).__name__})", ""
        sent = rc <= 0 or 128 < rc < 160         # no exit code, or ended by a signal: the restart itself cut it off
        p.update(status="done" if sent else "failed", rc=rc, tail=("reboot command sent: " if sent else "the restart could not be started: ") + (out + err).strip()[-300:])
        v.log(f"reboot {'approved' if sent else 'failed'} {aid}"); v.save(); return p
    if p.get("action") == "command":
        v.emit(p["host"], f"$ {p['cmd'][:300]}   (as {p['run_as']})", "dim")
        rc, out, err = run_on(v, h, p["cmd"] + (WIN_EXIT if h["kind"] == "windows" else ""), p["timeout"], admin=p["admin"], run=ssh.run_limited)
        tail = out.rstrip() + (f"\n[errors]\n{err.rstrip()}" if err.strip() else "")
        p.update(status="done" if rc == 0 else "failed", rc=rc, tail=tail.strip()[-MAX_OUT:])
        v.emit(p["host"], f"command finished, exit code {rc}", "info" if rc == 0 else "warn")
        v.log(f"command finished {aid} rc={rc}"); return p
    v.emit(p["host"], "$ " + p["cmd"][:120], "dim")
    parts, ids = p.get("parts") or ["system"], p.get("ids") or {}
    if h["kind"] == "windows":
        done = [run_on(v, h, windows.install(ids.get(x, ())) if x == "system" else windows.winget_some(ids[x]) if x in ids else windows.WINGET_PATCH, timeout=10800) for x in parts]      # large Windows updates take their time
        rc, out, err = next((d[0] for d in done if d[0]), 0), "\n".join(d[1].strip() for d in done), "\n".join(d[2] for d in done if d[2])
    elif h["kind"] == "mikrotik": rc, out, err = _mikrotik_upgrade(v, h)
    else: rc, out, err = _when_free(v, p["host"], lambda: run_on(v, h, p["cmd"], timeout=1800))
    v.emit(p["host"], f"patch finished rc={rc}", "info" if rc == 0 else "bad")
    if rc == 0:
        with v.lock: h["last_patch"] = {"t": int(time.time()), "by": p.get("by") or "you", "parts": parts, "what": p.get("what", "")}
    p.update(status="done" if rc == 0 else "failed", rc=rc, tail=(out + err)[-1500:])
    v.log(f"patch approved {aid} rc={rc}"); v.save()
    return p


# ---- snapshots PatchPilot takes before patching a container (named pp-YYYYMMDD-HHMMSS); nothing else is ever deleted
SNAP_RE = re.compile(r"^pp-(\d{8})-(\d{6})$")


def parse_snapshots(text):
    """`pct listsnapshot <id>` -> [(name, info)] without the 'current' marker."""
    out = []
    for l in text.splitlines():
        m = re.search(r"->\s+(\S+)\s*(.*)$", l)
        if m and m[1] != "current":
            out.append((m[1], m[2].strip()))
    return out


def snapshot_time(name):
    m = SNAP_RE.match(name)
    return time.mktime(time.strptime(m[1] + m[2], "%Y%m%d%H%M%S")) if m else None


def set_snapshots(v, names, on):
    for n in names:
        ex = v.host(n).get("extra", {})
        if ex.get("parent"): ex["snapshot"] = bool(on)
    v.log(f"pre-patch snapshots {'ON' if on else 'OFF'} for {', '.join(names)[:150]}"); v.save()


def list_snapshots(v, parents):
    """Every snapshot of every known container on these Proxmox hosts. 'ours' = taken by PatchPilot (safe to bulk-delete)."""
    rows = []
    for pn in parents:
        p = v.host(pn)
        for g in guests_of(v, pn):
            vmid = int(v.host(g)["extra"]["vmid"])
            rc, out, err = ssh.run(p, as_admin(p, f"pct listsnapshot {vmid}"))
            if rc != 0:
                v.emit(g, f"could not list snapshots: {(err or out).strip()[-120:]}", "bad"); continue
            for name, info in parse_snapshots(out):
                t = snapshot_time(name)
                rows.append({"parent": pn, "guest": g, "vmid": vmid, "snap": name, "ours": t is not None, "t": t, "info": info})
    v.emit("*", f"found {len(rows)} snapshot(s), {sum(r['ours'] for r in rows)} made by PatchPilot")
    return rows


# Proxmox keeps each guest's snapshots in its config file, for every node of the cluster: one quick read instead of one slow
# command per guest. Only these keys are read; config files can also contain cloud-init passwords.
PVE_SNAP_CMD = (r"""for d in /etc/pve/nodes/*/; do [ -d "$d" ] && echo "NODE $d"; done; """
                r"""for f in /etc/pve/nodes/*/lxc/*.conf /etc/pve/nodes/*/qemu-server/*.conf; do [ -e "$f" ] || continue; """
                r"""[ -r "$f" ] || { echo DENIED; continue; }; echo "FILE $f"; """
                r"""grep -E '^(\[|hostname:|name:|snaptime:)' "$f"; done; echo END""")


def parse_pve_snapshots(text):
    """-> every VM and container with its snapshots: [{node, type, vmid, name, snapshots: [{name, t, by_patchpilot}]}]"""
    guests, g, snap, main = [], None, None, True
    for l in text.splitlines():
        if m := re.match(r"^FILE \S*/nodes/([^/]+)/(lxc|qemu-server)/(\d+)\.conf$", l):
            g = {"node": m[1], "type": "container" if m[2] == "lxc" else "vm", "vmid": int(m[3]), "name": "", "snapshots": []}
            guests.append(g); snap, main = None, True
        elif g is None:
            continue
        elif m := re.match(r"^\[(.+)\]\s*$", l):
            main, snap = False, None
            if m[1].upper() != "PENDING" and ":" not in m[1]:      # [PENDING] and [special:...] are not snapshots
                snap = {"name": m[1], "t": None, "by_patchpilot": bool(SNAP_RE.match(m[1]))}
                g["snapshots"].append(snap)
        elif main and (m := re.match(r"^(?:hostname|name):\s*(\S+)", l)):
            g["name"] = m[1]
        elif snap and (m := re.match(r"^snaptime:\s*(\d+)", l)):
            snap["t"] = int(m[1])
    return guests


def snapshot_overview(v, parents):
    """Which VMs and containers have snapshots, on every node reachable from these Proxmox hosts (read-only)."""
    guests, errors, seen, names = [], {}, set(), {}
    for pn in parents:
        try:
            p = v.host(pn)
            rc, out, err = ssh.run(p, as_admin(p, PVE_SNAP_CMD), 60)
            if "DENIED" in out.splitlines():
                raise VaultError("its login may not read the Proxmox configuration (needs root or sudo without a password)")
            if "END" not in out.splitlines(): raise VaultError("could not read the Proxmox configuration: " + (err or out).strip()[-160:])
            found = parse_pve_snapshots(out)
            ident = json.dumps(found, sort_keys=True)
            if found and ident in seen: continue                   # two hosts of one cluster show exactly the same guests
            seen.add(ident)
            guests += [dict(g, host=pn) for g in found]
            names[pn] = re.findall(r"(?m)^NODE \S*/nodes/([^/\s]+)/", out)
        except Exception as e:
            errors[pn] = str(e) if isinstance(e, VaultError) else f"{type(e).__name__}: {e}"
    nodes = {}
    def node(pn, name):
        return nodes.setdefault((pn, name), {"host": pn, "node": name, "guests": 0, "with_snapshots": 0, "snapshots": 0})
    for pn, found in names.items():
        for name in found: node(pn, name)                          # nodes without any guest count too
    for g in guests:
        n = node(g["host"], g["node"])
        n["guests"] += 1; n["with_snapshots"] += bool(g["snapshots"]); n["snapshots"] += len(g["snapshots"])
    snaps = [s for g in guests for s in g["snapshots"]]
    return {"summary": {"nodes": len(nodes), "nodes_with_snapshots": sum(bool(n["snapshots"]) for n in nodes.values()),
                        "vms_and_containers": len(guests), "with_snapshots": sum(bool(g["snapshots"]) for g in guests),
                        "snapshots": len(snaps), "made_by_patchpilot": sum(s["by_patchpilot"] for s in snaps)},
            "nodes": list(nodes.values()), "guests_with_snapshots": [g for g in guests if g["snapshots"]], "not_checked": errors}


def delete_snapshots(v, items):
    """items: [(guest, snapshot)]. Refuses anything that is not a PatchPilot snapshot name. Returns {guest/snap: 'deleted'|error}."""
    res = {}
    for g, snap in items:
        key = f"{g}/{snap}"
        if not SNAP_RE.match(snap):
            res[key] = "refused: not a PatchPilot snapshot"; continue
        ex = v.host(g).get("extra", {})
        if ex.get("via") != "pct":
            res[key] = "refused: not a container managed through Proxmox"; continue
        v.emit(g, f"$ pct delsnapshot {ex['vmid']} {snap}", "dim")
        p = v.host(ex["parent"])
        rc, out, err = ssh.run(p, as_admin(p, f"pct delsnapshot {int(ex['vmid'])} {snap}"), timeout=600)
        res[key] = "deleted" if rc == 0 else f"failed: {(err or out).strip()[-120:]}"
        v.emit(g, f"snapshot {snap}: {res[key]}", "info" if rc == 0 else "bad")
    v.log(f"snapshots deleted: {sum(r == 'deleted' for r in res.values())} of {len(res)}")
    return res
