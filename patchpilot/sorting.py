"""What an update is for, in the same words for every system: security, fixes, features and so on.
Every system labels its updates in its own way, and some do not label them at all. Those stay "unsorted" until the owner, or an AI app the
owner allows to do that, says what they are. PatchPilot itself never guesses, and what a system says about its updates is never overruled."""
import re, time

# id -> (title, meaning, one, many). This is also the order on screen, the most important first.
CATS = {
    "security": ("Security", "Close known security holes", "security update", "security updates"),
    "fix": ("Fixes", "Correct faults, without big changes", "fix", "fixes"),
    "feature": ("Features", "New functions and newer versions", "feature update", "feature updates"),
    "driver": ("Drivers and firmware", "For the hardware", "driver", "drivers"),
    "definitions": ("Virus definitions", "What Microsoft Defender needs to recognise new threats", "virus definition update", "virus definition updates"),
    "release": ("New releases", "The next version of the whole system", "new release", "new releases"),
    "optional": ("Optional", "Previews. PatchPilot shows them but does not install them", "optional update", "optional updates"),
    "unsorted": ("Not sorted", "The system does not say what these are for", "unsorted update", "unsorted updates"),
}
CHOICES = ("security", "fix", "feature", "driver", "release")            # what a person or an AI app may sort an update into
RANK = {c: i for i, c in enumerate(CATS)}
KEEP, MAX_WHY = 3000, 300


def cat_of(u):
    """The category of an update. Scans from before v0.16 only know security or not."""
    return u.get("cat") or ("security" if u.get("security") else "unsorted")


def best(*cats):
    """The most important of several categories."""
    return min((c for c in cats if c), key=RANK.__getitem__, default="unsorted")


def key_of(kind, u):
    """The same update on several machines has one key. Packages built from one source belong together."""
    src = u.get("src") or "system"
    return f"{kind if src == 'system' else src}|{u.get('source') or u['pkg']}|{u['new']}"


# ---------- what the systems say
_POOL = re.compile(r"/pool/(?:updates/)?(?:main|contrib|non-free|non-free-firmware|universe|multiverse|restricted)/(?:lib)?[a-z0-9]/")


def apt(suites, url=""):
    """Debian and Ubuntu only bring security updates and corrections into a finished release. Other sources (Docker, Proxmox, PPAs) do not
    say what their updates are; they are told apart by where the file comes from."""
    s = suites.lower().split(",")
    if any("security" in x for x in s): return "security"
    if any("backports" in x for x in s): return "feature"
    official = not url or bool(_POOL.search(url)) and not re.search("launchpad|raspberrypi", url)
    return "fix" if official and any(x.endswith("-updates") or x in ("stable", "oldstable", "oldoldstable") for x in s) else "unsorted"


DNF = {"security": "security", "bugfix": "fix", "enhancement": "feature", "newpackage": "feature"}
ZYPPER = {"security": "security", "recommended": "fix", "optional": "feature", "feature": "feature", "document": "fix", "yast": "fix"}
# Microsoft's own classes. Drivers and new Windows versions are not in its public table; Windows also marks drivers by their type.
WINDOWS = {"0fa1201d-4330-4fa8-8ae9-b877473b6441": "security", "e6cf1350-c01b-414d-a61f-263d14d133b4": "fix", "28bc880e-0592-4cbf-8f95-c79b17911d5f": "fix",
           "cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83": "fix", "68c5b0a3-d1a6-4553-ae49-01d3a7827828": "fix", "b54e7d24-7add-428f-8b75-90a396fa584f": "feature",
           "5c9376ab-8ce6-464a-b136-22113dd69801": "feature", "b4832bd8-e735-4761-8daf-37f882276dab": "feature", "ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0": "driver",
           "3689bdc8-b205-4af4-8d4a-a63924c5e9d5": "release", "e0789628-ce08-4437-be74-2495b842f43b": "definitions"}


def windows(classes, severity="", driver=False, optional=False):
    found = [WINDOWS[c] for c in classes if c in WINDOWS]
    if severity or "security" in found: return "security"
    return "optional" if optional else "driver" if driver else best(*found)


# ---------- what the owner or an AI app says
def _mark(u, m):
    u.update(cat=m["cat"], cat_by=m["by"], why=m["why"], security=m["cat"] == "security")
    if m["cat"] == "unsorted": del u["cat_by"], u["why"]


def _open(u):
    """May somebody sort this one? Only if the system itself did not say what it is."""
    return cat_of(u) == "unsorted" or bool(u.get("cat_by"))


def settle(v, kind, updates):
    """After a scan: every update gets a category, from the system or from what was sorted before."""
    for u in updates:
        u["cat"] = cat_of(u)
        if u["cat"] == "unsorted" and (m := v.data["sorted"].get(key_of(kind, u))): _mark(u, m)
        u["security"] = u["cat"] == "security"


def to_sort(v, names, again=False):
    """Updates nobody has sorted yet, each one once with the machines that wait for it. again=True: also those that were sorted by hand."""
    out = {}
    for n in names:
        h = v.data["hosts"][n]; s = h.get("last_scan") or {}
        for u in s.get("updates", []):
            if not (_open(u) if again else cat_of(u) == "unsorted"): continue
            k = key_of(h["kind"], u)
            x = out.setdefault(k, {"id": k, "name": u.get("source") or u["pkg"], "packages": [], "from": u.get("old") or "", "to": u["new"],
                                   "source": u.get("src") or "system", "system": s.get("os") or h["kind"], "released": u.get("released"), "machines": []})
            if u["pkg"] not in x["packages"]: x["packages"].append(u["pkg"])
            if n not in x["machines"]: x["machines"].append(n)
    return list(out.values())


def sort(v, items, by, names):
    """items: [{"id", "category", "reason"}] -> {"sorted": n, "not_sorted": {id: why}}. Only updates that are waiting on these machines, and
    an AI app never changes what the owner sorted."""
    known, marks = {x["id"] for x in to_sort(v, names, again=True)}, v.data["sorted"]
    done, bad = {}, {}
    for it in items:
        k, c = str(it.get("id") or ""), str(it.get("category") or "").lower()
        if k not in known: bad[k[:120]] = "no update with this id is waiting to be sorted"
        elif c not in (*CHOICES, "unsorted"): bad[k[:120]] = f"the category must be one of {', '.join(CHOICES)}"
        elif by != "you" and marks.get(k, {}).get("by") == "you": bad[k[:120]] = "the owner has sorted this one"
        else: done[k] = {"cat": c, "by": by, "why": " ".join(str(it.get("reason") or "").split())[:MAX_WHY], "t": int(time.time())}
    with v.lock:
        for k, m in done.items():
            marks.pop(k, None)
            if m["cat"] != "unsorted": marks[k] = m
        while len(marks) > KEEP: marks.pop(next(iter(marks)))
        for h in v.data["hosts"].values():
            s = h.get("last_scan")
            if not s: continue
            for u in s.get("updates", []):
                if (m := done.get(key_of(h["kind"], u))) and _open(u): _mark(u, m)
            s["security_updates"] = sum(bool(u.get("security")) for u in s.get("updates", []))
    if done: v.log(f"{len(done)} update(s) sorted by {by}: " + ", ".join(f"{k.split('|')[1]} = {m['cat']}" for k, m in list(done.items())[:12]))
    return {"sorted": len(done), "not_sorted": bad}


# ---------- in words
def counts(updates):
    """{category: number}, in the usual order."""
    n = {}
    for u in updates: n[cat_of(u)] = n.get(cat_of(u), 0) + 1
    return {c: n[c] for c in CATS if c in n}


def text(updates):
    """'2 security updates, 1 fix'"""
    return ", ".join(f"{n} {CATS[c][2 if n == 1 else 3]}" for c, n in counts(updates).items()) or "no updates"
