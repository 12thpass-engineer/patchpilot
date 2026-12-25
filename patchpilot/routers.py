"""Routers and firewalls that are not plain Linux: OPNsense, pfSense, MikroTik RouterOS and UniFi gateways.
OPNsense and MikroTik are tested on the real systems in CI. pfSense and UniFi only follow their documentation, so they are check-only."""
import base64, json, re
from . import scan

BSD = ("opnsense", "pfsense")
KINDS = BSD + ("mikrotik", "unifi")
FIXED_RIGHTS = BSD + ("mikrotik", "windows")          # no way to run a command there with fewer rights than the login has
NO_KEY_SWITCH = KINDS                                 # these manage login keys in their own settings


def bsd(script):
    """Their login shell is csh, which cannot take a multi-line sh script, so hand it over encoded."""
    return f"echo {base64.b64encode(script.encode()).decode()} | openssl base64 -d -A | /bin/sh"


# ---------- OPNsense / pfSense
_BSD_FACTS = r"""echo @@kernel; uname -r; echo @@cpus; sysctl -n hw.ncpu; echo @@mem; sysctl -n hw.physmem
echo @@disk; df -h / | tail -1; echo @@boot; sysctl -n kern.boottime | sed 's/.* sec = \([0-9]*\).*/\1/'; echo @@now; date +%s
echo @@model; kenv -q smbios.system.product 2>/dev/null; echo @@patched; pkg query %t | sort -n | tail -1
"""
OPNSENSE = _BSD_FACTS + r"""echo @@version; opnsense-version -v
f=/tmp/pkg_upgrade.json; L=/usr/local/opnsense/scripts/firmware
$L/launcher.sh check >/dev/null 2>&1; echo @@json; cat $f
echo @@dates; n=$(sed -n 's/.*{"name":"opnsense"[^}]*"new_version":"\([^"]*\)".*/\1/p' $f | head -1); n=$(echo "$n" | sed 's/[^0-9.].*//'); [ -n "$n" ] && $L/changelog-date.php "$n"
echo @@end"""
# OPNsense's own update, in the background as its web page does it: it goes on even if the connection drops. It reports success after a
# partial failure, so its words count, not its exit code.
OPNSENSE_PATCH = r"""f=/tmp/pkg_upgrade.progress; configctl firmware update; i=0
while ! { grep -q 'GOT REQUEST TO UPDATE' $f && grep -qE '^\*\*\*(DONE|REBOOT)\*\*\*' $f; }; do sleep 3; i=$((i+1)); [ $i -gt 1200 ] && { echo 'error: no result after an hour'; exit 1; }; printf ' '; done
tail -40 $f; grep -qiE 'update failure|error report' $f && exit 1; exit 0"""
PFSENSE = _BSD_FACTS + r"""echo @@version; cat /etc/version; echo @@check; pfSense-upgrade -c 2>&1; echo "rc=$?"; echo @@end"""


def _bsd_facts(s, name):
    num = lambda k: int(m[0]) if (m := re.search(r"\d+", s.get(k, ""))) else None
    disk = re.search(r"(\d+)%", s.get("disk", ""))
    ver = (s.get("version", "").split() or ["?"])[0]
    return {"os": f"{name} {ver}", "version": ver, "kernel": s.get("kernel", ""), "cpus": s.get("cpus", ""), "model": s.get("model", "")[:60],
            "mem_mb": round((num("mem") or 0) / 1048576) or None, "disk_used": int(disk[1]) if disk else None,
            "uptime": (num("now") or 0) - (num("boot") or 0) or None, "patched": num("patched"), "reboot_required": False, "tools": []}


def parse_opnsense(text):
    s = scan.sections(text)
    if "json" not in s: raise ValueError("it did not answer like an OPNsense firewall")
    info, updates = _bsd_facts(s, "OPNsense"), []
    try: d = json.loads(s["json"])
    except ValueError: return info, [], "OPNsense gave no result for its update check. Another update task may be running."
    problem = ""
    if d.get("connection") != "ok" or d.get("repository") != "ok":
        problem = f"OPNsense could not reach its update server (connection: {d.get('connection')}, packages: {d.get('repository')})"
    released = scan.when(s.get("dates", "").strip())
    for x in d.get("upgrade_sets") or []: updates.append({"pkg": x["name"], "old": x["current_version"], "new": x["new_version"], "security": False})
    for x in d.get("upgrade_packages") or []:
        main = x["name"] == "opnsense"
        updates.insert(0 if main else len(updates), {"pkg": "OPNsense" if main else x["name"], "old": x["current_version"], "new": x["new_version"],
                                                    "security": False, **({"released": released} if main and released else {})})
    for u in updates: u["src"] = "system"
    if d.get("upgrade_major_version"):
        updates.insert(0, {"pkg": "OPNsense, new series", "old": info["version"], "new": d["upgrade_major_version"], "security": False, "cat": "release", "src": "firmware",
                           "note": "Install it in OPNsense itself, after reading its release notes"})
    return info, updates, problem


def parse_pfsense(text):
    s = scan.sections(text)
    if "check" not in s: raise ValueError("it did not answer like a pfSense firewall")
    info, said = _bsd_facts(s, "pfSense"), s["check"]
    m = re.search(r"(\d+\.\d+[\w.\-]*) version of \S+ is available", said)
    if m: return info, [{"pkg": "pfSense", "old": info["version"], "new": m[1], "security": False, "cat": "release", "src": "firmware", "note": "Install it in pfSense itself"}], ""
    return info, [], "" if re.search(r"up to date", said, re.I) else "pfSense did not say whether it is up to date: " + " ".join(said.split())[-200:]


# ---------- MikroTik: its own command language, one line, values as key=value
MIKROTIK = (':do { /system package update check-for-updates once } on-error={}; :local n 0; '
            ':while ((([/system package update get status] ~ "finding") or ([:len [/system package update get status]] = 0)) and ($n < 20)) do={ :delay 1s; :set n ($n + 1) }; '
            ':foreach k in={"version";"board-name";"cpu-count";"total-memory";"uptime";"build-time";"total-hdd-space";"free-hdd-space"} do={ :put ($k . "=" . [/system resource get $k]) }; '
            ':foreach k in={"channel";"installed-version";"latest-version";"status"} do={ :do { :put ("pkg-" . $k . "=" . [/system package update get $k]) } on-error={} }; '
            ':do { :put ("fw-current=" . [/system routerboard get current-firmware]); :put ("fw-upgrade=" . [/system routerboard get upgrade-firmware]) } on-error={}; '
            ':put "end=1"')
MIKROTIK_ACCESS = ':put ("group=" . [/user get [find name="%s"] group])'
MIKROTIK_PATCH = "/system package update install"
MIKROTIK_REBOOT = ":execute {/system reboot}"
MIKROTIK_UPTIME = ':put ("uptime=" . [/system resource get uptime])'
BSD_UPTIME = r"echo $(( $(date +%s) - $(sysctl -n kern.boottime | sed 's/.* sec = \([0-9]*\).*/\1/') ))"


def values(text):
    return dict(l.strip().split("=", 1) for l in text.splitlines() if "=" in l)


def seconds(text):
    """MikroTik's way to write a time span: 1w2d03:04:05"""
    up = sum(int(n) * {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}[c] for n, c in re.findall(r"(\d+)([wdhms])", text))
    if m := re.search(r"(\d+):(\d+):(\d+)$", text.strip()): up += int(m[1]) * 3600 + int(m[2]) * 60 + int(m[3])
    return up


def parse_mikrotik(text):
    d = values(text)
    if "end" not in d or "version" not in d: raise ValueError("it did not answer like a MikroTik router: " + " ".join(text.split())[-200:])
    def size(x):
        m = re.match(r"([\d.]+)\s*([KMG]?)", x or ""); return float(m[1]) * {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3}[m[2]] if m else 0
    total, free = size(d.get("total-hdd-space")), size(d.get("free-hdd-space"))
    here = d.get("pkg-installed-version") or d["version"].split()[0]
    info = {"os": f"RouterOS {d['version']}", "version": here, "kernel": "", "cpus": d.get("cpu-count", ""), "model": d.get("board-name", "")[:60],
            "mem_mb": round(size(d.get("total-memory")) / 1024**2) or None, "disk_used": round(100 - 100 * free / total) if total else None,
            "uptime": seconds(d.get("uptime", "")), "patched": None, "reboot_required": False, "tools": [], "channel": d.get("pkg-channel", "stable")}
    updates, new, status = [], d.get("pkg-latest-version", ""), d.get("pkg-status", "")
    if new and new != here: updates.append({"pkg": "RouterOS", "old": here, "new": new, "security": False, "src": "system"})
    if d.get("fw-current") and d.get("fw-upgrade") and d["fw-current"] != d["fw-upgrade"]:
        updates.append({"pkg": "RouterBOARD firmware", "old": d["fw-current"], "new": d["fw-upgrade"], "security": False, "cat": "driver", "src": "firmware", "note": "Upgrade it under System > RouterBOARD, then restart"})
    return info, updates, "" if new else f"MikroTik could not look up its newest version ({status or 'no answer'})"


# ---------- UniFi gateways: Linux inside, but updating its packages with apt would break it, so only the firmware is compared
UNIFI = r"""echo @@id; grep -E '^(shortname|name)=' /proc/ubnthal/system.info 2>/dev/null; echo @@lib; cat /usr/lib/version 2>/dev/null
echo @@version; ubnt-device-info firmware 2>/dev/null; echo @@end"""


def parse_unifi(text):
    """-> (platform code, version)"""
    s = scan.sections(text); lib = s.get("lib", "").strip()
    code = values(s.get("id", "")).get("shortname") or lib.split(".")[0]
    m = re.search(r"\d+\.\d+\.\d+", s.get("version", "")) or re.search(r"\d+\.\d+\.\d+", lib)
    if not code or not m: raise ValueError("it did not say which UniFi gateway and version it is")
    return code.strip().upper(), m[0]