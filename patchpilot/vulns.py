"""Public vulnerability lookup via OSV.dev (Debian, Ubuntu and Alpine packages). Only package names and versions
are sent; never hostnames, IPs or credentials."""
import json, re, urllib.request

OSV = "https://api.osv.dev/v1/querybatch"


def ecosystem(os_release: str):
    kv = dict(l.split("=", 1) for l in os_release.splitlines() if "=" in l)
    kv = {k: v.strip().strip('"') for k, v in kv.items()}
    if kv.get("ID") == "debian" and kv.get("VERSION_ID"):
        return f"Debian:{kv['VERSION_ID']}"
    if kv.get("ID") == "ubuntu" and kv.get("VERSION_ID"):
        return f"Ubuntu:{kv['VERSION_ID']}" + (":LTS" if kv["VERSION_ID"].endswith(".04") and int(kv["VERSION_ID"][:2]) % 2 == 0 else "")
    if kv.get("ID") == "alpine" and (m := re.match(r"(\d+\.\d+)(\.\d+)?$", kv.get("VERSION_ID", ""))):      # "3.23_alpha..." is the rolling edge
        return f"Alpine:v{m[1]}"
    return None


def _ask(pairs, eco, post):
    """[(package, version)] -> [[vulnerability ids]]"""
    out = []
    for i in range(0, len(pairs), 500):
        qs = [{"package": {"name": n, "ecosystem": eco}, "version": v} for n, v in pairs[i:i + 500]]
        out += [[v["id"] for v in r.get("vulns", [])] for r in (post or _post)({"queries": qs}).get("results", [])]
    return out


def lookup(updates, eco, post=None):
    """Return {pkg: [vuln ids]} for the INSTALLED (old) versions of upgradable packages."""
    if not eco or not updates: return {}
    got = _ask([(u.get("source") or u["pkg"], u.get("source_old") or u["old"]) for u in updates], eco, post)
    return {u["pkg"]: ids for u, ids in zip(updates, got) if ids}


def _new_source(u, updates):
    """Version of the source package an update is built from. Some packages count differently from their source ("1:2.38" from "2.38"); then
    another package of the same source tells. None if nothing does."""
    plain = lambda x: re.sub(r"\+b\d+$", "", x)                 # "+b2": rebuilt without a change
    same = lambda x: not x.get("source_old") or plain(x["old"]) == plain(x["source_old"])
    if same(u): return plain(u["new"])
    return next((plain(x["new"]) for x in updates if x.get("source") == u.get("source") and same(x)), None)


def closed(updates, found, eco, post=None):
    """Which of the vulnerabilities that lookup() found are gone in the new version: {pkg: [vuln ids]}. An update that closes one is a
    security update, also when the system does not call it that."""
    ask = [(u, new) for u in updates if found.get(u["pkg"]) and (new := _new_source(u, updates))]
    if not eco or not ask: return {}
    out = {}
    for (u, _), left in zip(ask, _ask([(u.get("source") or u["pkg"], new) for u, new in ask], eco, post)):
        if gone := [i for i in found[u["pkg"]] if i not in left]: out[u["pkg"]] = gone
    return out


def _post(body):
    r = urllib.request.Request(OSV, json.dumps(body).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=30))
