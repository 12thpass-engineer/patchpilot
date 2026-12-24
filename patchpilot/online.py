"""Public look-ups PatchPilot makes from this PC: newest OpenWrt release, newest container images, newest app releases, release dates.
Only public names and versions are sent, never machine names, addresses or credentials. Answers are kept for a few hours."""
import concurrent.futures, ipaddress, json, re, threading, time, urllib.error, urllib.parse, urllib.request
from . import scan

_cache, _lock = {}, threading.Lock()
UA = {"User-Agent": "PatchPilot"}


def cached(key, hours, fn):
    """fn() at most once per `hours`. A failure is remembered for ten minutes, so a dead site is not asked over and over."""
    with _lock: hit = _cache.get(key)
    if hit and hit[0] > time.time():
        if isinstance(hit[1], Exception): raise hit[1]
        return hit[1]
    try: val, keep = fn(), hours * 3600
    except Exception as e: val, keep = e, 600
    with _lock: _cache[key] = (time.time() + keep, val)
    if isinstance(val, Exception): raise val
    return val


def _get(url, headers=None, method="GET", timeout=12):
    if not url.startswith("https://"): raise ValueError("only https")
    return urllib.request.urlopen(urllib.request.Request(url, headers={**UA, **(headers or {})}, method=method), timeout=timeout)


def _json(url, headers=None):
    with _get(url, headers) as r: return json.loads(r.read(5_000_000))


def many(fn, items, workers=8):
    """fn over items in parallel; failures come back as exceptions in the list."""
    def one(x):
        try: return fn(x)
        except Exception as e: return e
    with concurrent.futures.ThreadPoolExecutor(workers) as ex: return list(ex.map(one, items))


# ---------- OpenWrt
OWRT = "https://downloads.openwrt.org/"


def last_modified(url):
    with _get(url, method="HEAD") as r: return scan.when(r.headers.get("Last-Modified"))


def openwrt_firmware(release, target):
    up = scan.openwrt_firmware(release, cached("openwrt", 6, lambda: _json(OWRT + ".versions.json")))
    if up and re.fullmatch(r"[\w-]+/[\w-]+", target or ""):
        try: up["released"] = cached(f"openwrt {up['new']} {target}", 72, lambda: last_modified(f"{OWRT}releases/{up['new']}/targets/{target}/version.buildinfo"))
        except Exception: pass
    return up


def openwrt_dates(urls):
    """{package: url} -> {package: release date}. The router names the files; only OpenWrt's own server is asked."""
    ok = {p: u for p, u in list(urls.items())[:150] if u.startswith(OWRT)}
    got = many(lambda u: cached(u, 72, lambda: last_modified(u)), ok.values())
    return {p: d for p, d in zip(ok, got) if isinstance(d, int)}


# ---------- MikroTik, UniFi
def mikrotik_date(version, channel):
    """Release date of the newest RouterOS version, if it is the one the router was offered."""
    if not re.fullmatch(r"[a-z-]{1,20}", channel or ""): return None
    def ask():
        with _get(f"https://upgrade.mikrotik.com/routeros/NEWESTa{int(version.split('.')[0])}.{channel}") as r: return r.read(200).decode().split()
    got = cached(("mikrotik", version.split(".")[0], channel), 6, ask)
    return int(got[1]) if len(got) == 2 and got[0] == version else None


def unifi_latest(platform):
    """-> (version, date) or None if Ubiquiti lists nothing for this model."""
    if not re.fullmatch(r"[A-Z0-9-]{2,20}", platform): return None
    q = "&".join(f"filter=eq~~{k}~~{x}" for k, x in (("product", "unifi-dream"), ("channel", "release"), ("platform", platform)))
    fw = cached(("unifi", platform), 6, lambda: _json("https://fw-update.ubnt.com/api/firmware-latest?" + q))["_embedded"]["firmware"]
    return (re.search(r"\d+\.\d+\.\d+", fw[0]["version"])[0], scan.when(re.sub(r"\.\d+", "", fw[0]["created"]))) if fw else None


# ---------- container images
ACCEPT = ", ".join(("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
                    "application/vnd.docker.distribution.manifest.v2+json", "application/vnd.oci.image.manifest.v1+json"))


def image_ref(image):
    """'nginx:1.25' -> (registry, repository, tag). None: nothing to compare (pinned to a digest, local, or not a public registry)."""
    if "@" in image or image.startswith("sha256:"): return None
    first, _, rest = image.partition("/")
    host, path = (first, rest) if rest and ("." in first or ":" in first or first == "localhost") else ("docker.io", image)
    repo, _, tag = path.partition(":")
    if host in ("docker.io", "index.docker.io", "registry-1.docker.io"): host, repo = "docker.io", repo if "/" in repo else "library/" + repo
    if ":" in host or "." not in host or not re.fullmatch(r"[a-z0-9._/-]+", repo) or not re.fullmatch(r"[\w][\w.-]{0,127}", tag or "latest"): return None
    try: ipaddress.ip_address(host); return None
    except ValueError: return host, repo, tag or "latest"


def remote_digest(ref):
    host, repo, tag = ref
    url = f"https://{'registry-1.docker.io' if host == 'docker.io' else host}/v2/{repo}/manifests/{tag}"
    try:
        with _get(url, {"Accept": ACCEPT}, "HEAD") as r: return r.headers.get("Docker-Content-Digest")
    except urllib.error.HTTPError as e:
        auth = dict(re.findall(r'(\w+)="([^"]*)"', e.headers.get("WWW-Authenticate", "")))
        if e.code != 401 or "realm" not in auth: raise
    q = urllib.parse.urlencode({k: auth[k] for k in ("service", "scope") if k in auth})      # anonymous pull token, as docker itself does
    tok = _json(auth["realm"] + "?" + q); tok = tok.get("token") or tok.get("access_token")
    with _get(url, {"Accept": ACCEPT, "Authorization": f"Bearer {tok}"}, "HEAD") as r: return r.headers.get("Docker-Content-Digest")


def image_date(ref):
    host, repo, tag = ref
    if host != "docker.io": return None
    d = _json(f"https://hub.docker.com/v2/repositories/{repo}/tags/{tag}")
    return scan.when(re.sub(r"\.\d+", "", d.get("tag_last_pushed") or d.get("last_updated") or ""))


def image_updates(images, src="docker"):
    """[(image, [local digests])] -> (updates, [images that could not be checked])."""
    refs = {i: image_ref(i) for i, _ in images}
    ask = [i for i, digests in images if refs[i] and digests]
    got = dict(zip(ask, many(lambda i: cached(("digest", refs[i]), 1, lambda: remote_digest(refs[i])), ask)))
    out, failed = [], [i for i in ask if not isinstance(got[i], str)]
    for i, digests in images:
        new = got.get(i)
        if isinstance(new, str) and new not in {d.split("@")[-1] for d in digests}:
            u = {"pkg": i, "old": scan.short_digest(digests[0]), "new": new[:19], "security": False, "src": src}
            try: u["released"] = cached(("date", refs[i]), 6, lambda: image_date(refs[i]))
            except Exception: pass
            out.append(u)
    return out, failed


# ---------- apps
def latest_release(repo):
    """-> (version, date) of the newest full release."""
    if repo == "wordpress":
        return cached("wordpress", 6, lambda: (_json("https://api.wordpress.org/core/version-check/1.7/")["offers"][0]["current"], None))
    def ask():
        d = _json(f"https://api.github.com/repos/{repo}/releases/latest", {"Accept": "application/vnd.github+json"})
        return re.sub(r"^\D*(?=\d)", "", d["tag_name"]), scan.when(d.get("published_at"))
    return cached(("release", repo), 12, ask)


def app_updates(apps):
    """Adds latest/released to the apps (in place). -> (updates for apps that are behind, [apps that could not be checked])"""
    ask = [a for a in apps if a["repo"] and not a["managed"]]
    out, failed = [], []
    for a, got in zip(ask, many(lambda a: latest_release(a["repo"]), ask)):
        if isinstance(got, Exception): failed.append(a["label"]); continue
        a["latest"], a["released"] = got
        if scan.version_tuple(got[0]) > scan.version_tuple(a["version"]):
            out.append({"pkg": a["label"], "old": a["version"], "new": got[0], "released": got[1], "security": False, "src": "apps",
                        "note": "Update it with its own updater"})
    return out, failed
