import json, ssl, time, urllib.request, uuid
from . import ssh, scan, vulns
from .vault import VaultError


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
    info = _scan(h)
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


def _scan(h):
    if h["kind"] == "portainer":
        return scan_portainer(h)
    return _scan_ssh(h)


def _scan_ssh(h):
    outs = []
    for cmd in scan.SCAN[h["kind"]]:
        rc, o, e = ssh.run(h, cmd)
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
    if ex.get("parent") and ex.get("vmid"):  # snapshot the guest from its Proxmox host first; abort if it fails
        vm = str(int(ex["vmid"])); tool = "qm" if ex.get("guest_type") == "vm" else "pct"
        snap = f"pp-{time.strftime('%Y%m%d-%H%M%S')}"
        rc, out, err = ssh.run(v.host(ex["parent"]), f"{tool} snapshot {vm} {snap}", timeout=600)
        if rc != 0:
            p.update(status="failed", rc=rc, tail="snapshot failed, patch NOT run: " + (out + err)[-500:])
            v.log(f"patch aborted {aid}: snapshot failed"); v.save(); return p
        p["snapshot"] = f"{tool} rollback {vm} {snap}"
    rc, out, err = ssh.run(h, p["cmd"], timeout=1800)
    p.update(status="done" if rc == 0 else "failed", rc=rc, tail=(out + err)[-1500:])
    v.log(f"patch approved {aid} rc={rc}"); v.save()
    return p
