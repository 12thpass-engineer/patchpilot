import json, re, shlex, ssl, time, urllib.request, uuid
from . import ssh, scan, vulns
from .vault import VaultError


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
    if not h.get("password"):
        raise VaultError("this machine already uses a key")
    pem, pub = new_ssh_key()
    ak = "/etc/dropbear/authorized_keys" if h["kind"] == "openwrt" else "~/.ssh/authorized_keys"
    cmd = (f"umask 077; mkdir -p $(dirname {ak}); touch {ak}; grep -qF {shlex.quote(pub)} {ak} || echo {shlex.quote(pub)} >> {ak}; "
           f"chmod 600 {ak}" + ("" if h["kind"] == "openwrt" else "; chmod 700 ~/.ssh"))
    rc, out, err = ssh.run(h, cmd)
    if rc != 0:
        raise VaultError("could not install the key: " + (err or out)[-200:])
    test = dict(h, password=None, key_pem=pem)               # key only, no password
    rc, out, err = ssh.run(test, "echo ok")
    if rc != 0 or "ok" not in out:
        raise VaultError("the new key did not work, so your password was kept")
    with v.lock:
        h["key_pem"], h["password"] = pem, None
    v.log(f"{name}: switched from password to PatchPilot SSH key"); v.save()
    return "ok"


def run_on(v, h, cmd, timeout=120):
    """Run a command on a host. LXC guests added via their Proxmox host run through `pct exec` on the parent:
    no separate login or credentials for the container are needed."""
    ex = h.get("extra", {})
    if ex.get("via") == "pct":
        vm = int(ex["vmid"])
        return ssh.run(v.host(ex["parent"]), f"pct exec {vm} -- sh -c {shlex.quote(cmd)}", timeout)
    return ssh.run(h, cmd, timeout)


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
    rc, out, err = ssh.run(p, "pct list")
    if rc != 0:
        raise VaultError("pct list failed: " + (err or out)[-200:])
    have = {(h.get("extra", {}).get("parent"), h.get("extra", {}).get("vmid")) for h in v.data["hosts"].values()}
    result = []
    for vmid, status, name in parse_pct_list(out):
        if (parent_name, vmid) in have:
            result.append({"vmid": vmid, "name": name, "status": status, "result": "already added"}); continue
        kind, note = "debian", ""
        if status == "running":
            rc, osr, _ = ssh.run(p, f"pct exec {vmid} -- cat /etc/os-release")
            kv = dict(l.split("=", 1) for l in osr.splitlines() if "=" in l)
            osid = kv.get("ID", "").strip('"')
            if osid not in ("debian", "ubuntu"):
                result.append({"vmid": vmid, "name": name, "status": status, "result": f"skipped: unsupported OS '{osid or 'unknown'}' (only Debian/Ubuntu containers for now)"}); continue
        else:
            note = "stopped when discovered; assumed Debian/Ubuntu, start it before scanning"
        hn = name if name not in v.data["hosts"] else f"{name}-{vmid}"
        v.add_host(hn, f"via {parent_name} (CT {vmid})", kind, "root", notes=note,
                   extra={"parent": parent_name, "vmid": vmid, "guest_type": "ct", "via": "pct"})
        result.append({"vmid": vmid, "name": hn, "status": status, "result": "added"})
    v.log(f"discover lxc on {parent_name}: {sum(r['result'] == 'added' for r in result)} added")
    return result


def guests_of(v, parent_name):
    return [n for n, h in v.data["hosts"].items() if h.get("extra", {}).get("via") == "pct" and h["extra"].get("parent") == parent_name]


def request_patch_all(v, parent_name, by=""):
    """Queue (not run) a patch for every guest of this Proxmox host that has pending updates. Returns {guest: id|error}."""
    out = {}
    for n in guests_of(v, parent_name):
        s = v.host(n)["last_scan"]
        if not s or not s["updates"]:
            out[n] = "skipped: no pending updates (scan first)"; continue
        try: out[n] = request_patch(v, n, by)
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


def test_connection(address, kind, user="root", port=22, password=None, key_pem=None, tls_insecure=False):
    """Test connectivity to a prospective machine before saving it to the vault."""
    if kind == "portainer":
        try:
            eps = _portainer({"address": address, "password": password, "extra": {"tls_insecure": bool(tls_insecure)}}, "/endpoints")
            return {"ok": True, "message": f"Connected to Portainer ({len(eps)} endpoint(s))", "fingerprint": None}
        except Exception as e:
            return {"ok": False, "message": f"{type(e).__name__}: {e}", "fingerprint": None}
    ok, msg, fp = ssh.probe({"address": address, "port": int(port), "user": user, "password": password, "key_pem": key_pem})
    return {"ok": ok, "message": msg, "fingerprint": fp}


def scan_host(v, name):
    h = v.host(name)
    prev = (h["last_scan"] or {}).get("updates", []) if h["last_scan"] else None
    v.emit(name, f"scanning {h['address']} ({h['kind']}) ...")
    info = _scan(v, h, name)
    info["security_updates"] = sum(u.get("security", False) for u in info["updates"])
    with v.lock:
        h["last_scan"] = {"t": int(time.time()), **info}
    seen = {(u["pkg"], u["new"]) for u in prev or []}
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
    v.emit(name, f"scan finished: {len(info['updates'])} update(s), {info['security_updates']} security", "bad" if info["security_updates"] else "info")
    v.log(f"scan {name}"); v.save()
    return h["last_scan"]


def _scan(v, h, name=""):
    if h["kind"] == "portainer":
        return scan_portainer(h)
    return _scan_ssh(v, h, name)


def _scan_ssh(v, h, name=""):
    outs = []
    for cmd in scan.SCAN[h["kind"]]:
        v.emit(name, "$ " + cmd[:90].replace("\n", " "), "dim")
        rc, o, e = run_on(v, h, cmd)
        outs.append(o)
    k = h["kind"]
    if k in ("debian", "proxmox"):
        up = scan.parse_apt(outs[6])
        info = {"os": outs[0].splitlines()[0] if k == "debian" else outs[0].strip(),
                "kernel": outs[1].strip(), "cpus": outs[2].strip(), "mem_mb": outs[3].strip(),
                "disk": outs[4].strip(), "reboot_required": "REBOOT" in outs[7], "updates": up}
        try:
            info["vulns"] = vulns.lookup(up, vulns.ecosystem(outs[8]))
        except Exception as e:
            info["vulns"] = {}; info["vuln_lookup_error"] = str(e)[:120]
    elif k == "fedora":
        info = {"os": outs[0].splitlines()[0], "kernel": outs[1].strip(), "cpus": outs[2].strip(), "mem_mb": outs[3].strip(),
                "disk": outs[4].strip(), "reboot_required": "REBOOT" in outs[7], "updates": scan.parse_dnf(outs[5], outs[6])}
    elif k == "openwrt":
        info = {"release": outs[0], "kernel": outs[1].strip(), "cpus": outs[2].strip(),
                "updates": scan.parse_opkg(outs[5])}
    else:
        info = {"docker": outs[0].strip(), "containers": scan.parse_docker(outs[1]),
                "updates": scan.parse_image_digests(outs[2])}
    return info


def request_patch(v, name, by=""):
    """AI may only *request*. A human must approve out-of-band."""
    h = v.host(name)
    if h["kind"] == "portainer":
        raise VaultError("Portainer is inventory-only for now; request the patch on the underlying Docker host")
    cmd = scan.PATCH[h["kind"]] or scan.compose_patch_cmd((h["last_scan"] or {}).get("containers", []))
    if not cmd:
        raise VaultError("no compose projects found; scan the host first")
    aid = uuid.uuid4().hex[:8]
    with v.lock:
        v.data["pending"][aid] = {"host": name, "cmd": cmd, "t": int(time.time()), "status": "pending", "by": by}
    v.log(f"patch requested {name} {aid}")
    return aid


def request_reboot(v, name, by=""):
    """Reboot is allowed, but never without the owner's approval in the app."""
    h = v.host(name)
    if h["kind"] in ("portainer", "docker"):
        raise VaultError("reboot is only available for Linux/OpenWrt/Proxmox machines")
    aid = uuid.uuid4().hex[:8]
    warn = "This will take down ALL containers and VMs on this Proxmox host." if h["kind"] == "proxmox" else ""
    with v.lock:
        v.data["pending"][aid] = {"host": name, "cmd": scan.REBOOT, "t": int(time.time()), "status": "pending",
                                  "action": "reboot", "warn": warn, "by": by}
    v.log(f"reboot requested {name} {aid}")
    return aid


def refuse(v, tool, action, reason=""):
    """An AI tool asked for something PatchPilot never does (power off, delete files, run commands...). Log it visibly."""
    v.alert("*", "warn", f"{tool} asked PatchPilot to: {action[:160]}. Refused: PatchPilot only scans, patches and (with your approval) reboots.")
    v.log(f"refused request from {tool}: {action[:120]}"); v.save()
    return ("REFUSED. PatchPilot is limited to vulnerability scanning, patching and reboot-with-owner-approval. "
            "It cannot power machines off, delete files or run arbitrary commands. Tell the user this request was declined "
            "and that they can do it themselves outside PatchPilot.")


def approve(v, aid, max_age=900):
    with v.lock:                                 # claim it first, so a second click or a second tool can never run it twice
        p = v.data["pending"].get(aid)
        if not p or p["status"] != "pending": raise VaultError("no such pending action")
        if time.time() - p["t"] > max_age: p["status"] = "expired"; v.save(); raise VaultError("approval expired")
        p["status"] = "running"; v.save()
    try:
        return _run_approved(v, aid, p)
    except Exception as e:
        p.update(status="failed", tail=f"{type(e).__name__}: {e}"[:500])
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


def _run_approved(v, aid, p):
    h = v.host(p["host"]); ex = h.get("extra", {})
    v.emit(p["host"], f"{p.get('action', 'patch')} approved ({aid}) - starting", "warn")
    if ex.get("parent") and ex.get("vmid") and ex.get("snapshot", True) and p.get("action") != "reboot":  # snapshot the guest from its Proxmox host first; abort if it fails
        vm = str(int(ex["vmid"])); tool = "qm" if ex.get("guest_type") == "vm" else "pct"
        snap = f"pp-{time.strftime('%Y%m%d-%H%M%S')}"
        v.emit(p["host"], f"$ {tool} snapshot {vm} {snap}", "dim")
        rc, out, err = ssh.run(v.host(ex["parent"]), f"{tool} snapshot {vm} {snap}", timeout=600)
        if rc != 0:
            p.update(status="failed", rc=rc, tail="snapshot failed, patch NOT run (if this storage cannot snapshot, turn snapshots off for this machine): " + (out + err)[-500:])
            v.log(f"patch aborted {aid}: snapshot failed"); v.save(); return p
        p["snapshot"] = f"{tool} rollback {vm} {snap}"
        v.emit(p["host"], f"safety snapshot {snap} taken (remove it later under the Snapshots tab)", "warn")
    if p.get("action") == "reboot":
        try: rc, out, err = run_on(v, h, p["cmd"], timeout=20)
        except Exception as e: rc, out, err = 0, f"connection closed while rebooting ({type(e).__name__})", ""
        p.update(status="done", rc=rc, tail="reboot command sent: " + (out + err)[-300:])
        v.log(f"reboot approved {aid}"); v.save(); return p
    v.emit(p["host"], "$ " + p["cmd"][:120], "dim")
    rc, out, err = run_on(v, h, p["cmd"], timeout=1800)
    v.emit(p["host"], f"patch finished rc={rc}", "info" if rc == 0 else "bad")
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
            rc, out, err = ssh.run(p, f"pct listsnapshot {vmid}")
            if rc != 0:
                v.emit(g, f"could not list snapshots: {(err or out).strip()[-120:]}", "bad"); continue
            for name, info in parse_snapshots(out):
                t = snapshot_time(name)
                rows.append({"parent": pn, "guest": g, "vmid": vmid, "snap": name, "ours": t is not None, "t": t, "info": info})
    v.emit("*", f"found {len(rows)} snapshot(s), {sum(r['ours'] for r in rows)} made by PatchPilot")
    return rows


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
        rc, out, err = ssh.run(v.host(ex["parent"]), f"pct delsnapshot {int(ex['vmid'])} {snap}", timeout=600)
        res[key] = "deleted" if rc == 0 else f"failed: {(err or out).strip()[-120:]}"
        v.emit(g, f"snapshot {snap}: {res[key]}", "info" if rc == 0 else "bad")
    v.log(f"snapshots deleted: {sum(r == 'deleted' for r in res.values())} of {len(res)}")
    return res
