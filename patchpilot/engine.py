import json, shlex, ssl, time, urllib.request, uuid
from . import ssh, scan, vulns
from .vault import VaultError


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


def request_patch_all(v, parent_name):
    """Queue (not run) a patch for every guest of this Proxmox host that has pending updates. Returns {guest: id|error}."""
    out = {}
    for n in guests_of(v, parent_name):
        s = v.host(n)["last_scan"]
        if not s or not s["updates"]:
            out[n] = "skipped: no pending updates (scan first)"; continue
        try: out[n] = request_patch(v, n)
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


def scan_host(v, name):
    h = v.host(name)
    prev = (h["last_scan"] or {}).get("updates", []) if h["last_scan"] else None
    info = _scan(v, h)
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
    v.log(f"scan {name}"); v.save()
    return h["last_scan"]


def _scan(v, h):
    if h["kind"] == "portainer":
        return scan_portainer(h)
    return _scan_ssh(v, h)


def _scan_ssh(v, h):
    outs = []
    for cmd in scan.SCAN[h["kind"]]:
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
    elif k == "openwrt":
        info = {"release": outs[0], "kernel": outs[1].strip(), "cpus": outs[2].strip(),
                "updates": scan.parse_opkg(outs[5])}
    else:
        info = {"docker": outs[0].strip(), "containers": scan.parse_docker(outs[1]),
                "updates": scan.parse_image_digests(outs[2])}
    return info


def request_patch(v, name):
    """AI may only *request*. A human must approve out-of-band."""
    h = v.host(name)
    if h["kind"] == "portainer":
        raise VaultError("Portainer is inventory-only for now; request the patch on the underlying Docker host")
    cmd = scan.PATCH[h["kind"]] or scan.compose_patch_cmd((h["last_scan"] or {}).get("containers", []))
    if not cmd:
        raise VaultError("no compose projects found; scan the host first")
    aid = uuid.uuid4().hex[:8]
    with v.lock:
        v.data["pending"][aid] = {"host": name, "cmd": cmd, "t": int(time.time()), "status": "pending"}
    v.log(f"patch requested {name} {aid}")
    return aid


def approve(v, aid, max_age=900):
    p = v.data["pending"].get(aid)
    if not p or p["status"] != "pending": raise VaultError("no such pending action")
    if time.time() - p["t"] > max_age: p["status"] = "expired"; v.save(); raise VaultError("approval expired")
    h = v.host(p["host"]); ex = h.get("extra", {})
    if ex.get("parent") and ex.get("vmid") and ex.get("snapshot", True):  # snapshot the guest from its Proxmox host first; abort if it fails
        vm = str(int(ex["vmid"])); tool = "qm" if ex.get("guest_type") == "vm" else "pct"
        snap = f"pp-{time.strftime('%Y%m%d-%H%M%S')}"
        rc, out, err = ssh.run(v.host(ex["parent"]), f"{tool} snapshot {vm} {snap}", timeout=600)
        if rc != 0:
            p.update(status="failed", rc=rc, tail="snapshot failed, patch NOT run (if this storage cannot snapshot, turn snapshots off for this machine): " + (out + err)[-500:])
            v.log(f"patch aborted {aid}: snapshot failed"); v.save(); return p
        p["snapshot"] = f"{tool} rollback {vm} {snap}"
    rc, out, err = run_on(v, h, p["cmd"], timeout=1800)
    p.update(status="done" if rc == 0 else "failed", rc=rc, tail=(out + err)[-1500:])
    v.log(f"patch approved {aid} rc={rc}"); v.save()
    return p
