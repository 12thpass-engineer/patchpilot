"""Public vulnerability lookup via OSV.dev (Debian and Ubuntu packages). Only package names and versions
are sent; never hostnames, IPs or credentials."""
import json, urllib.request

OSV = "https://api.osv.dev/v1/querybatch"


def ecosystem(os_release: str):
    kv = dict(l.split("=", 1) for l in os_release.splitlines() if "=" in l)
    kv = {k: v.strip().strip('"') for k, v in kv.items()}
    if kv.get("ID") == "debian" and kv.get("VERSION_ID"):
        return f"Debian:{kv['VERSION_ID']}"
    if kv.get("ID") == "ubuntu" and kv.get("VERSION_ID"):
        return f"Ubuntu:{kv['VERSION_ID']}" + (":LTS" if kv["VERSION_ID"].endswith(".04") and int(kv["VERSION_ID"][:2]) % 2 == 0 else "")
    return None


def lookup(updates, eco, post=None):
    """Return {pkg: [vuln ids]} for the INSTALLED (old) versions of upgradable packages."""
    if not eco or not updates:
        return {}
    qs = [{"package": {"name": u.get("source") or u["pkg"], "ecosystem": eco}, "version": u.get("source_old") or u["old"]} for u in updates]
    out = {}
    for i in range(0, len(qs), 500):
        chunk = qs[i:i + 500]
        res = (post or _post)({"queries": chunk})
        for u, r in zip(updates[i:i + 500], res.get("results", [])):
            ids = [v["id"] for v in r.get("vulns", [])]
            if ids: out[u["pkg"]] = ids
    return out


def _post(body):
    r = urllib.request.Request(OSV, json.dumps(body).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=30))
