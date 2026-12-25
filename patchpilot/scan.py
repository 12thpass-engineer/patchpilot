"""What PatchPilot runs on machines to scan and patch them, and the parsers for the answers.
Everything here is a constant or a pure function. The shell lines run on the real systems in CI (see tests/test_real_systems.py).

Output is split into sections by lines that start with "@@". A check that fails must say so: it ends up under "problems" and is shown
to the owner. "No updates" is only ever reported when the machine really answered."""
import datetime, email.utils, json, re, shlex
from . import sorting

# ---------- machine families ("kind" of a machine). "linux" = find out at the first scan.
LINUX = ("debian", "fedora", "arch", "suse", "alpine", "linux")
KINDS = LINUX + ("proxmox", "openwrt", "docker", "windows", "portainer", "opnsense", "pfsense", "mikrotik", "unifi")

_IDS = {"debian": "debian", "ubuntu": "debian", "raspbian": "debian", "linuxmint": "debian", "pop": "debian", "kali": "debian", "devuan": "debian",
        "fedora": "fedora", "rhel": "fedora", "centos": "fedora", "rocky": "fedora", "almalinux": "fedora", "ol": "fedora", "amzn": "fedora",
        "arch": "arch", "manjaro": "arch", "endeavouros": "arch", "alpine": "alpine", "openwrt": "openwrt",
        "opensuse-leap": "suse", "opensuse-tumbleweed": "suse", "sles": "suse", "opensuse": "suse", "suse": "suse"}


def sections(text):
    """'@@name' lines -> {name: text}. Text before the first marker is kept under ''."""
    out, key = {"": []}, ""
    for l in text.splitlines():
        if l.startswith("@@"): key = l[2:].strip(); out.setdefault(key, [])
        else: out[key].append(l)
    return {k: "\n".join(v).strip("\n") for k, v in out.items()}


def os_release(text):
    kv = {}
    for l in text.splitlines():
        if "=" in l and re.match(r"^[A-Z_]+=", l):
            k, x = l.split("=", 1); kv[k] = x.strip().strip("\"'")
    return kv


def family(osr, tools=()):
    """Which update method fits this system, from /etc/os-release and the package tools it has. None = not supported."""
    kv = os_release(osr)
    if "ubnt-device-info" in tools: return "unifi"             # Debian inside, but apt must never touch it
    if kv.get("ID", "").lower() == "vyos": return None         # the same: updated as a whole image
    for x in [kv.get("ID", "").lower(), *kv.get("ID_LIKE", "").lower().split()]:
        if x in _IDS: return _IDS[x]
    for tool, fam in (("apt-get", "debian"), ("dnf", "fedora"), ("pacman", "arch"), ("zypper", "suse"), ("apk", "alpine")):
        if tool in tools: return fam
    return None


# ---------- facts: one quick read of what the machine is
# @@reboot: Debian, Proxmox and small installations of other systems do not say that a restart is due. A kernel that was put into /boot after the
# machine started says it as well (not in a container, which uses the kernel of its host).
TOOLS = ("apt-get dnf pacman zypper apk opkg docker podman snap flatpak npm pip3 fwupdmgr systemctl rc-status pct ubnt-device-info")
FACTS = r"""export LC_ALL=C
echo @@os; cat /etc/os-release 2>/dev/null
echo @@owrt; cat /etc/openwrt_release 2>/dev/null
echo @@pve; command -v pveversion >/dev/null 2>&1 && pveversion
echo @@kernel; uname -r
echo @@cpus; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo
echo @@mem; grep -E '^Mem(Total|Available):' /proc/meminfo
echo @@disk; df -h / 2>/dev/null | tail -1
echo @@uptime; cut -d. -f1 /proc/uptime
echo @@model; cat /tmp/sysinfo/model 2>/dev/null || cat /sys/class/dmi/id/product_name 2>/dev/null
echo @@tools; for t in """ + TOOLS + r"""; do command -v $t >/dev/null 2>&1 && echo $t; done
echo @@reboot; b=$(($(date +%s) - $(cut -d. -f1 /proc/uptime || echo 0)))
if [ -f /var/run/reboot-required ] || { ! systemd-detect-virt -cq 2>/dev/null && [ -n "$(find /boot -maxdepth 1 -type f -name 'vmlinuz-*' -newerct "@$b" 2>/dev/null)" ]; }; then echo REBOOT
elif command -v dnf >/dev/null 2>&1; then dnf -C needs-restarting -r 2>/dev/null | grep -qi 'reboot is required' && echo REBOOT
elif command -v zypper >/dev/null 2>&1; then zypper needs-rebooting >/dev/null 2>&1; [ $? = 102 ] && echo REBOOT
elif command -v pacman >/dev/null 2>&1 && [ -d /usr/lib/modules ] && [ ! -d "/usr/lib/modules/$(uname -r)" ] && ! systemd-detect-virt -cq 2>/dev/null; then echo REBOOT
fi
echo @@patched
if [ -f /var/lib/dpkg/status ]; then l=$(cat /var/log/dpkg.log.1 /var/log/dpkg.log 2>/dev/null | grep ' upgrade ' | tail -1 | cut -c1-19); [ -n "$l" ] && date -d "$l" +%s
elif [ -f /var/log/pacman.log ]; then l=$(grep ' upgraded ' /var/log/pacman.log | tail -1 | sed 's/^\[\([^]]*\)\].*/\1/'); [ -n "$l" ] && date -d "$l" +%s
elif command -v rpm >/dev/null 2>&1; then rpm -qa --qf '%{INSTALLTIME}\n' | sort -n | tail -1
elif [ -f /usr/lib/opkg/status ]; then sed -n 's/^Installed-Time: //p' /usr/lib/opkg/status | sort -n | tail -1
elif [ -f /lib/apk/db/installed ]; then date -r /lib/apk/db/installed +%s
fi
echo @@end"""


def parse_facts(text):
    s = sections(text)
    if "end" not in s:                       # not a system that understands the script; keep the little it said
        return {"raw": text, "os": text.splitlines()[0] if text.strip() else "", "reboot_required": "REBOOT" in text, "tools": []}
    osr, owrt = os_release(s.get("os", "")), os_release(s.get("owrt", ""))
    mem = dict(re.findall(r"(\w+):\s+(\d+)", s.get("mem", "")))
    disk = re.search(r"(\d+)%", s.get("disk", ""))
    num = lambda k: int(s[k].split()[0]) if re.match(r"^\d+", s.get(k, "")) else None
    pve = s.get("pve", "").split("/")                              # pve-manager/8.2.7/3e0176e6 (running kernel: ...)
    out = {"os": f"Proxmox VE {pve[1]}" if len(pve) > 1 else owrt.get("DISTRIB_DESCRIPTION") or osr.get("PRETTY_NAME") or osr.get("NAME", ""),
           "kernel": s.get("kernel", ""), "cpus": s.get("cpus", ""), "model": s.get("model", "").splitlines()[0][:60] if s.get("model") else "",
           "mem_mb": round(int(mem["MemTotal"]) / 1024) if mem.get("MemTotal") else None, "disk_used": int(disk[1]) if disk else None,
           "uptime": num("uptime"), "tools": s.get("tools", "").split(), "reboot_required": "REBOOT" in s.get("reboot", ""),
           "patched": num("patched"), "osrel": s.get("os", "")}
    if owrt.get("DISTRIB_RELEASE"):
        out["openwrt"] = {"release": owrt["DISTRIB_RELEASE"], "target": owrt.get("DISTRIB_TARGET", "")}
    fam = "openwrt" if owrt else "proxmox" if s.get("pve") else family(s.get("os", ""), out["tools"])
    return dict(out, family=fam)


# ---------- system updates. $r / $o: result of refreshing the package lists, reported under @@refresh
_REFRESH = 'echo @@refresh; echo "rc=$r"; [ "$r" = 0 ] || echo "$o" | tail -5; echo "$o" | grep -E \'^(E:|W: .*(ailed|not signed|expired|NO_PUBKEY)|(ERROR|WARNING): .*(etch|rror|navailable))\' | head -4'


def _refresh(cmd, locked):
    """Refresh the package lists. The system's own automatic updates may be at work, and only one program can do this at a time: then try again
    for two minutes."""
    return f'for n in 1 2 3 4 5 6 7 8 9 10 11 12 13; do o=$({cmd} 2>&1); r=$?; case $o in *"{locked}"*) [ $n = 13 ] || sleep 10;; *) break;; esac; done; ' + _REFRESH


# Where each .deb comes from ("package url"), and its release date = when the server published the file. The dates are asked from the machine
# itself, eight at a time, 40 seconds at most: "package url" goes in, "package|date" comes out. Debian's cloud images name a file with the
# servers instead of a server (mirror+file:/etc/apt/mirrors/debian.list/pool/...), so the first one in it takes its place.
_DEB_DATES = r"""u=$(apt-get --print-uris -qq dist-upgrade 2>/dev/null | sed -n "s/^'\([^']*\)' \([^_ ]*\)_.*/\2 \1/p")
case $u in *mirror+file:*) u=$(echo "$u" | while read -r p l; do case $l in mirror+file:*.list/*) f=${l#mirror+file:}; f=${f%%.list/*}.list
if [ "$f" != "$g" ]; then g=$f; m=$(sed -n 's/^\(https\{0,1\}:[^[:space:]]*\).*/\1/p' "$f" 2>/dev/null | head -1); fi; [ -z "$m" ] || l="${m%/}/${l#*.list/}";; esac; echo "$p $l"; done);; esac
echo @@from; echo "$u"; u=$(echo "$u" | head -120); echo @@dates
t=; command -v timeout >/dev/null 2>&1 && t='timeout 40'
if [ -z "$u" ]; then :
elif command -v curl >/dev/null 2>&1; then echo "$u" | $t xargs -P 8 -n 2 sh -c 'd=$(curl -sIL --max-time 6 "$1" | tr -d "\r" | sed -n "s/^[Ll]ast-[Mm]odified: //p" | tail -1); [ -z "$d" ] || echo "$0|$d"'
elif command -v wget >/dev/null 2>&1; then echo "$u" | $t xargs -P 8 -n 2 sh -c 'd=$(wget -S --spider -T 6 -t 1 "$1" 2>&1 | sed -n "s/^ *[Ll]ast-[Mm]odified: //p" | tail -1); [ -z "$d" ] || echo "$0|$d"'
else echo "$u" | $t perl -MIO::Socket::INET -ne 'my($p,$h,$f)=/^(\S+) http:\/\/([^\/]+)(\/\S+)/ or next; my $s=IO::Socket::INET->new(PeerAddr=>$h=~/:/?$h:"$h:80",Timeout=>5) or next; print $s "HEAD $f HTTP/1.1\r\nHost: $h\r\nConnection: close\r\n\r\n"; while(my $l=<$s>){ print "$p|$1\n" if $l=~/^Last-Modified:\s*(.+?)\r?$/i }' 2>/dev/null
fi"""
# @@secure: a newer version from the ordinary source can stand in front of a security update that was never installed (kernels do that often).
# So look at every version above "***", the installed one. Ubuntu counts its security updates in the same way.
_APT = "export LC_ALL=C\n" + _refresh("apt-get update -qq", "Could not get lock") + r"""
echo @@updates; apt list --upgradable 2>/dev/null
echo @@src; apt list --upgradable 2>/dev/null | sed -n 's/\/.*//p' | head -400 | xargs dpkg-query -W -f '${Package}|${source:Package}|${source:Version}\n' 2>/dev/null
echo @@held; apt-mark showhold 2>/dev/null
echo @@secure; apt list --upgradable 2>/dev/null | sed -n 's/\/.*//p' | head -400 | xargs apt-cache policy 2>/dev/null | awk '/^[^ ]/{p=$1;sub(/:$/,"",p);t=0} /^  Version table/{t=1} /^ \*\*\*/{t=0} t&&/-security\//{print p}' | sort -u
""" + _DEB_DATES + "\necho @@end"
SYSTEM = {
    "debian": _APT, "proxmox": _APT,
    "fedora": r"""export LC_ALL=C
o=$(dnf -q --refresh makecache 2>&1); r=$?; """ + _REFRESH + r"""
echo @@updates; dnf -q check-update 2>/dev/null
echo @@notes; dnf -q updateinfo list 2>/dev/null | head -6000
echo @@meta; dnf -q repoquery --upgrades --qf '%{name}|%{buildtime}\n' 2>/dev/null | head -800
echo @@old; rpm -qa --qf '%{NAME}|%{EVR}\n'
echo @@end""",
    "arch": r"""export LC_ALL=C
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT; chmod 755 "$D"; ln -s /var/lib/pacman/local "$D/local"
o=$(pacman -Sy --dbpath "$D" --logfile /dev/null --noconfirm 2>&1); r=$?; """ + _REFRESH + r"""
echo @@updates; pacman -Qu --dbpath "$D" 2>/dev/null
echo @@meta; l=$(pacman -Qu --dbpath "$D" 2>/dev/null | cut -d' ' -f1 | head -300); [ -z "$l" ] || pacman -Si --dbpath "$D" $l 2>/dev/null | grep -E '^(Name|Build Date)'
echo @@end""",
    "suse": "export LC_ALL=C\n" + _refresh("zypper -n -q refresh", "System management is locked") + r"""
echo @@updates; zypper -n -q --xmlout list-updates 2>/dev/null
echo @@patches; x=$(zypper -n -q --xmlout list-patches 2>/dev/null); echo "$x"
l=$(echo "$x" | sed -n 's/^.*<update kind="patch" name="\([^"]*\)".*/\1/p' | head -200)
echo @@info; [ -z "$l" ] || zypper -n -q patch-info $l 2>/dev/null | grep -E '^Name  *: |^ +[^ ]+ < [^ ]+$'
echo @@end""",
    "alpine": r"""o=$(apk update 2>&1); r=$?; """ + _REFRESH + r"""
echo @@updates; apk list -u 2>/dev/null
echo @@end""",
    # OpenWrt replaced opkg with apk in 25.12, so ask for whichever this router has
    "openwrt": r"""if command -v apk >/dev/null 2>&1; then echo @@tool; echo apk; o=$(apk update 2>&1); r=$?; """ + _REFRESH + r"""; echo @@updates; apk list -u 2>/dev/null
echo @@urls; l=$(apk list -u 2>/dev/null | cut -d" " -f1 | sed "s/-[0-9][^-]*\(-r[0-9]*\)*$//" | head -150); [ -z "$l" ] || apk query --available --fields name,download-url $l 2>/dev/null
elif command -v opkg >/dev/null 2>&1; then echo @@tool; echo opkg; o=$(opkg update 2>&1); r=$?; """ + _REFRESH + r"""; echo @@updates; opkg list-upgradable 2>/dev/null
echo @@urls; l=" $(opkg list-upgradable 2>/dev/null | cut -d" " -f1 | tr "\n" " ")"; sed -n "s/^src\/gz  *//p" /etc/opkg/distfeeds.conf 2>/dev/null | while read n u; do
{ gunzip -c /var/opkg-lists/$n 2>/dev/null || cat /var/opkg-lists/$n 2>/dev/null; } | awk -v L="$l" -v U="$u" "/^Package: /{p=\$2} /^Filename: /{if(index(L,\" \" p \" \"))print \"Name: \" p \"\nDownload-URL: \" U \"/\" \$2}"; done
else echo @@refresh; echo rc=127; echo "this router has neither apk nor opkg"; fi
echo @@end""",
}


def when(text):
    """Date in any of the forms the tools use -> Unix time, or None."""
    t = (text or "").strip()
    if re.fullmatch(r"\d{9,11}", t): return int(t)
    try: return int(email.utils.parsedate_to_datetime(t).timestamp())
    except (ValueError, TypeError): pass
    for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d", "%B %d, %Y", "%a %b %d %H:%M:%S %Y", "%a %d %b %Y %I:%M:%S %p"):
        try: return int(datetime.datetime.strptime(re.sub(r"\s+(UTC|GMT)$|\.\d+(?=Z$)", "", t), f).replace(tzinfo=datetime.timezone.utc).timestamp())
        except ValueError: pass
    return None


def pairs(text):
    return [l.split("|") for l in text.splitlines() if "|" in l]


def refresh_problem(text):
    """Why the package lists could not be refreshed, in the machine's own words, or '' if they were."""
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    rc = next((l[3:] for l in lines if l.startswith("rc=")), "0")
    said = list(dict.fromkeys(l for l in lines if not l.startswith("rc=")))
    if rc == "0" and not said: return ""
    return " ".join(said)[:400] or f"refreshing the package lists failed with code {rc}"


def parse_system(kind, text):
    """-> (updates, problem). Raises ValueError when the answer cannot be trusted at all."""
    s = sections(text); body = s.get("updates", s[""]); problem = refresh_problem(s.get("refresh", ""))
    if kind in ("debian", "proxmox"):
        up, src, dates = parse_apt(body), {p[0]: p[1:] for p in pairs(s.get("src", ""))}, {p[0]: when(p[1]) for p in pairs(s.get("dates", ""))}
        urls = dict(l.split(" ", 1) for l in s.get("from", "").splitlines() if " " in l); held, secure = set(s.get("held", "").split()), set(s.get("secure", "").split())
        for u in up:
            if u["pkg"] in held: u.update(held=True, note="Held on this machine, so it stays as it is")
            if u["pkg"] in dates: u["released"] = dates[u["pkg"]]
            if src.get(u["pkg"]): u["source"] = src[u["pkg"]][0]; u["source_old"] = src[u["pkg"]][1]
            u["cat"] = "security" if u["pkg"] in secure else sorting.apt(u["suite"], urls.get(u["pkg"], ""))
    elif kind == "fedora":
        up, dates, old = parse_dnf(body, s.get("notes", "")), {p[0]: when(p[1]) for p in pairs(s.get("meta", ""))}, dict(p[:2] for p in pairs(s.get("old", "")))
        for u in up:
            u["old"] = old.get(u["pkg"], "?").removeprefix("0:").removeprefix("(none):")
            if dates.get(u["pkg"]): u["released"] = dates[u["pkg"]]
    elif kind == "arch":
        up = parse_pacman(body); dates, name = {}, ""
        for l in s.get("meta", "").splitlines():
            k, _, x = l.partition(":")
            if k.strip() == "Name": name = x.strip()
            elif k.strip() == "Build Date": dates[name] = when(x)
        for u in up:
            if dates.get(u["pkg"]): u["released"] = dates[u["pkg"]]
    elif kind == "suse": up = parse_zypper(body, s.get("patches", ""), s.get("info", ""))
    elif kind == "alpine" or kind == "openwrt" and s.get("tool") == "apk": up = parse_apk(body)
    elif kind == "openwrt": up = parse_opkg(body)
    else: raise ValueError(f"no update check for '{kind}'")
    return up, problem


def parse_urls(text):
    """'Name:' / 'Download-URL:' lines -> {package: url}"""
    out, name = {}, ""
    for l in sections(text).get("urls", "").splitlines():
        k, _, x = l.partition(": ")
        if k == "Name": name = x.strip()
        elif k == "Download-URL" and name: out[name] = x.strip()
    return out


def parse_apt(text):
    out = []
    for l in text.splitlines():
        m = re.match(r"^(\S+?)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: (\S+)\]", l)
        if m:
            out.append({"pkg": m[1], "suite": m[2], "new": m[3], "old": m[4],
                        "security": "security" in m[2]})
    return out


def parse_dnf(check_update, notes=""):
    """`dnf check-update` lines are `name.arch  version-release  repo`. The advisories say what an update is for and name the package in full
    (dnf 4: "id type package", security as "Severity/Sec."; dnf 5: "id type severity package date"); compare by name, because the version
    there can be an earlier fix or lack the epoch."""
    cats = {}
    for l in notes.splitlines():
        f = l.split()
        if len(f) < 3: continue
        kind = "security" if f[1] == "security" or f[1].endswith("/Sec.") else f[1]
        full = f[2] if len(f) == 3 else f[3]
        if kind in sorting.DNF and full.count("-") >= 2:
            name = full.rsplit("-", 2)[0]; cats[name] = sorting.best(cats.get(name), sorting.DNF[kind])
    out = []
    for l in check_update.splitlines():
        if l.startswith("Obsoleting"):
            break
        f = l.split()
        if len(f) == 3 and "." in f[0] and f[1][:1].isdigit():
            name = f[0].rsplit(".", 1)[0]
            if not any(u["pkg"] == name for u in out):
                out.append({"pkg": name, "old": "?", "new": f[1], "security": cats.get(name) == "security", "cat": cats.get(name, "unsorted")})
    return out


def parse_pacman(text):
    return [{"pkg": m[1], "old": m[2], "new": m[3], "security": False} for m in re.finditer(r"(?m)^(\S+) (\S+) -> (\S+)", text)]


def _xml_items(text, tag):
    for m in re.finditer(rf"<{tag}\s([^>]*?)/?>(.*?)(?=<{tag}\s|</update-list>|$)", text, re.S):
        yield dict(re.findall(r'([\w-]+)="([^"]*)"', m[1])), m[2]


def parse_zypper(updates, patches="", info=""):
    """openSUSE says what an update is for in its patches, and the details of a patch say which packages it brings. A patch that none of the
    listed updates belongs to is listed as an entry of its own, so an open security patch can never be missed."""
    open_, brings, name = {}, {}, ""
    for a, inner in _xml_items(patches, "update"):
        d = re.search(r'<issue-date[^>]*time_t="(\d+)"', inner)
        open_[a.get("name", "?")] = (sorting.ZYPPER.get(a.get("category"), "unsorted"), int(d[1]) if d else None, a.get("severity", ""))
    for l in info.splitlines():
        if m := re.match(r"Name\s*: (\S+)", l): name = m[1]
        elif (m := re.match(r"\s+(\S+)\.[^.\s]+ < \S+$", l)) and name in open_: brings.setdefault(m[1], []).append(name)
    out, used = [], set()
    for a, _ in _xml_items(updates, "update"):
        pkg = a.get("name", "?"); mine = sorted(brings.get(pkg, []), key=lambda p: sorting.RANK[open_[p][0]]); used.update(mine)
        cat, date, severity = open_[mine[0]] if mine else ("unsorted", None, "")
        out.append({"pkg": pkg, "old": a.get("edition-old", "?"), "new": a.get("edition", "?"), "security": cat == "security", "cat": cat,
                    **({"released": date} if date else {}), **({"note": severity} if cat == "security" and severity else {})})
    alone = [{"pkg": n, "old": "", "new": f"{'security ' if c == 'security' else ''}patch", "security": c == "security", "cat": c, "note": severity,
              **({"released": date} if date else {})} for n, (c, date, severity) in open_.items() if n not in used]
    return alone + out


def parse_apk(text):
    """`name-1.2-r3 arch {origin} (licence) [upgradable from: name-1.2-r1]`. A version starts with a digit and only contains '-' before rN."""
    out = []
    for l in text.splitlines():
        m = re.match(r"^(\S+)\s.*\[upgradable from: (\S+)\]", l)
        n = m and re.match(r"^(.+)-(\d[^-]*(?:-r\d+)?)$", m[1])
        if n and m[2].startswith(n[1] + "-"):
            origin = re.search(r"\s\{([^}\s]+)\}", l)
            out.append({"pkg": n[1], "old": m[2][len(n[1]) + 1:], "new": n[2], "security": False, **({"source": origin[1].split("/")[-1]} if origin else {})})
    return out


def parse_opkg(text):
    out = []
    for l in text.splitlines():
        p = l.split(" - ")
        if len(p) >= 3: out.append({"pkg": p[0], "old": p[1], "new": p[2], "security": False})
    return out


# ---------- OpenWrt firmware: packages alone do not bring a router to a newer release
def openwrt_firmware(release, versions):
    """release: '24.10.5'; versions: downloads.openwrt.org/.versions.json -> update entry or None."""
    num = lambda x: tuple(int(p) for p in x.split(".")) if re.fullmatch(r"\d+(\.\d+)+", x or "") else None
    here = num(release)
    if not here: return None                                       # snapshot or custom build
    all_ = sorted(n for x in versions.get("versions_list", []) if (n := num(x)))
    same = [n for n in all_ if n[:2] == here[:2] and n > here]
    stable, old = num(versions.get("stable_version")), num(versions.get("oldstable_version"))
    text = lambda n: ".".join(f"{p:02d}" if i == 1 else str(p) for i, p in enumerate(n))
    ended = here[:2] not in {x[:2] for x in (stable, old) if x}
    best = same[-1] if same and not ended else stable if stable and stable > here else None
    if not best: return None
    note = "This OpenWrt series no longer gets fixes." if ended else f"The newest series is {text(stable)}." if stable and stable[:2] != here[:2] else ""
    return {"pkg": "OpenWrt firmware", "old": release, "new": text(best), "security": False, "cat": "release", "src": "firmware", "note": note}


# ---------- optional checks the owner can switch on or off per machine
# category, label, text, tool that must be there, on by default when it is, families it applies to (None = every Linux)
CHECKS = {
    "docker": ("Containers", "Docker containers", "Newer images for running containers", "docker", True, None),
    "podman": ("Containers", "Podman containers", "Newer images for running containers", "podman", True, None),
    "lxc": ("Containers", "New LXC containers", "Look for new containers on this Proxmox host and add them", "pct", False, ("proxmox",)),
    "snap": ("App stores", "Snap apps", "Updates from the Snap store", "snap", True, None),
    "flatpak": ("App stores", "Flatpak apps", "Updates from Flathub and other sources", "flatpak", True, None),
    "winget": ("App stores", "Windows apps", "Updates that winget knows for installed programs", "winget", True, ("windows",)),
    "apps": ("Services", "Known self-hosted apps", "AdGuard Home, Pi-hole, Nextcloud, Home Assistant and more, compared with their latest release", "", True, None),
    "services": ("Services", "Running services", "A list of what is running", "systemctl|rc-status|service", False, None),
    "fwupd": ("Hardware", "Device firmware", "BIOS and device firmware through fwupd", "fwupdmgr", False, None),
    "npm": ("Developer tools", "Global npm packages", "Newer versions, for information", "npm", False, None),
    "pip": ("Developer tools", "Python packages (pip)", "Newer versions, for information", "pip3", False, None),
}


def available_checks(kind, tools):
    """{check: is its tool on this machine} for the checks that make sense for this kind. tools=None: not scanned yet."""
    out = {}
    for k, (_, _, _, tool, _, kinds) in CHECKS.items():
        if kind in ("portainer", "opnsense", "pfsense", "mikrotik", "unifi") or (kinds and kind not in kinds) or (kind == "windows" and not kinds and k != "services"): continue
        out[k] = None if tools is None else not tool or kind == "openwrt" and k == "services" or any(t in tools for t in tool.split("|"))
    return out


def active_checks(kind, tools, chosen):
    """Checks to run: the owner's choice where there is one, else the default; only where the tool exists. chosen: {check: bool}"""
    return [k for k, there in available_checks(kind, tools).items() if there and (chosen or {}).get(k, CHECKS[k][4])]


CHECK_CMD = {
    "docker": r"""echo @@ps; docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Label "com.docker.compose.project.config_files"}}' 2>&1 || echo "@@failed"
echo @@images; for i in $(docker ps --format '{{.Image}}' | sort -u); do echo "$i|$(docker image inspect --format '{{join .RepoDigests ","}}' "$i" 2>/dev/null)|$(docker image inspect --format '{{.Created}}' "$i" 2>/dev/null)"; done
echo @@version; docker version --format '{{.Server.Version}}' 2>/dev/null""",
    "podman": r"""echo @@ps; podman ps --format '{{.Names}}|{{.Image}}|{{.Status}}|' 2>&1 || echo "@@failed"
echo @@images; for i in $(podman ps --format '{{.Image}}' | sort -u); do echo "$i|$(podman image inspect --format '{{join .RepoDigests ","}}' "$i" 2>/dev/null)|$(podman image inspect --format '{{.Created}}' "$i" 2>/dev/null)"; done""",
    "snap": r"""echo @@list; snap list 2>/dev/null; echo @@updates; snap refresh --list 2>&1""",
    "flatpak": r"""echo @@list; flatpak list --columns=application,version 2>/dev/null; echo @@updates; flatpak remote-ls --updates --columns=application,version 2>&1""",
    "fwupd": r"""fwupdmgr refresh >/dev/null 2>&1; echo @@updates; fwupdmgr get-updates --json 2>/dev/null""",
    "npm": r"""echo @@updates; npm outdated -g --json 2>/dev/null""",
    "pip": r"""echo @@updates; pip3 list --outdated --format json --disable-pip-version-check 2>/dev/null""",
    "services": r"""echo @@services
if [ -f /etc/openwrt_release ]; then for f in /etc/init.d/*; do "$f" running >/dev/null 2>&1 && echo "${f##*/}"; done
elif command -v systemctl >/dev/null 2>&1; then systemctl list-units --type=service --state=running --no-legend --plain --no-pager | sed 's/\.service .*//'
elif command -v rc-status >/dev/null 2>&1; then rc-status -a 2>/dev/null | sed -n 's/^ *\([^ ]*\) *\[ *started.*/\1/p'; fi""",
}


def short_digest(d):
    return d.split("@")[-1][:19]


def parse_containers(text):
    """-> (containers, [(image, [digests])]). Raises ValueError if docker/podman did not answer."""
    s = sections(text)
    if "failed" in s: raise ValueError(s.get("ps", "").strip()[:200] or "it did not answer")
    return parse_docker(s.get("ps", "")), [(p[0], [d for d in p[1].split(",") if "@" in d]) for p in pairs(s.get("images", ""))]


def parse_docker(text):
    return [dict(zip(("name", "image", "status", "compose"), l.split("|"))) for l in text.splitlines() if "|" in l]


def parse_check(check, text):
    """Updates found by one of the simple checks (containers and known apps have their own code)."""
    s = sections(text); body = s.get("updates", ""); out = []
    def add(pkg, old, new, **kw): out.append({"pkg": pkg, "old": old or "?", "new": new or "newer", "security": False, "src": check, **kw})
    if check == "snap":
        if re.search(r"(?m)^error:", body): raise ValueError(body.strip()[:200])
        old = {f[0]: f[1] for l in s.get("list", "").splitlines()[1:] if len(f := l.split()) > 2}
        for l in body.splitlines():
            f = l.split()
            if len(f) >= 4 and f[0] != "Name" and f[0] in old: add(f[0], old[f[0]], f[1])
    elif check == "flatpak":
        if re.search(r"(?m)^error:", body): raise ValueError(body.strip()[:200])
        old = {f[0]: f[1] for l in s.get("list", "").splitlines() if len(f := l.split("\t")) > 1}
        for l in body.splitlines():
            f = l.split("\t")
            if re.fullmatch(r"[\w-]+(\.[\w-]+){2,}", f[0]): add(f[0], old.get(f[0]), f[1] if len(f) > 1 else "")
    elif check in ("npm", "pip", "fwupd") and body.strip():
        try: data = json.loads(body)
        except ValueError: raise ValueError("its answer could not be read") from None
        if check == "npm":
            for n, d in data.items():
                if isinstance(d, dict) and d.get("latest") and d["latest"] != str(d.get("current", "")).lstrip("v"): add(n, d.get("current"), d["latest"])
        elif check == "pip":
            for d in data: add(d["name"], d["version"], d["latest_version"])
        else:
            for d in data.get("Devices", []):
                if d.get("Releases"):
                    r = d["Releases"][0]; urgent = r.get("Urgency") in ("high", "critical")
                    add(d.get("Name", "device"), d.get("Version"), r.get("Version"), security=urgent, cat="security" if urgent else "driver",
                        **({"released": r["Created"]} if r.get("Created") else {}))
    return out


# ---------- known self-hosted apps: id -> (label, GitHub repository for the latest release or "", shell that prints the version)
APPS = {
    "adguardhome": ("AdGuard Home", "AdguardTeam/AdGuardHome", "x=/opt/AdGuardHome/AdGuardHome; [ -x $x ] || x=$(command -v AdGuardHome); [ -n \"$x\" ] && $x --version"),
    "pihole": ("Pi-hole", "pi-hole/pi-hole", "command -v pihole && pihole -v | grep -i -m1 core"),
    "homeassistant": ("Home Assistant", "home-assistant/core", "cat /config/.HA_VERSION /root/.homeassistant/.HA_VERSION /home/homeassistant/.homeassistant/.HA_VERSION /var/lib/hass/.HA_VERSION | head -1"),
    "nextcloud": ("Nextcloud", "nextcloud/server", "sed -n \"s/.*OC_VersionString *= *'\\([^']*\\)'.*/\\1/p\" /var/www/version.php /var/www/*/version.php /var/www/*/*/version.php | head -1"),
    "wordpress": ("WordPress", "wordpress", "sed -n \"s/^.wp_version *= *'\\([^']*\\)'.*/\\1/p\" /var/www/wp-includes/version.php /var/www/*/wp-includes/version.php /var/www/*/*/wp-includes/version.php | head -1"),
    "jellyfin": ("Jellyfin", "jellyfin/jellyfin", "dpkg-query -W -f '${Version}' jellyfin-server || jellyfin --version"),
    "plex": ("Plex Media Server", "", "dpkg-query -W -f '${Version}' plexmediaserver || rpm -q --qf '%{VERSION}' plexmediaserver"),
    "vaultwarden": ("Vaultwarden", "dani-garcia/vaultwarden", "/opt/vaultwarden/bin/vaultwarden --version"),
    "gitea": ("Gitea", "go-gitea/gitea", "command -v gitea && gitea --version"),
    "grafana": ("Grafana", "grafana/grafana", "grafana-server -v || grafana --version"),
    "prometheus": ("Prometheus", "prometheus/prometheus", "prometheus --version 2>&1 | head -1"),
    "traefik": ("Traefik", "traefik/traefik", "traefik version | grep -m1 Version"),
    "caddy": ("Caddy", "caddyserver/caddy", "caddy version"),
    "syncthing": ("Syncthing", "syncthing/syncthing", "syncthing --version"),
    "uptimekuma": ("Uptime Kuma", "louislam/uptime-kuma", "sed -n 's/^ *\"version\": *\"\\([^\"]*\\)\".*/\\1/p' /opt/uptime-kuma/package.json | head -1"),
    "zigbee2mqtt": ("Zigbee2MQTT", "Koenkk/zigbee2mqtt", "sed -n 's/^ *\"version\": *\"\\([^\"]*\\)\".*/\\1/p' /opt/zigbee2mqtt/package.json | head -1"),
    "tailscale": ("Tailscale", "tailscale/tailscale", "tailscale version | head -1"),
    "cloudflared": ("Cloudflare Tunnel", "cloudflare/cloudflared", "cloudflared --version"),
    "twingate": ("Twingate Connector", "", "dpkg-query -W -f '${Version}' twingate-connector"),
    "wireguard": ("WireGuard tools", "", "wg --version"),
    "nginx": ("nginx", "", "nginx -v 2>&1"), "apache": ("Apache", "", "apache2 -v || httpd -v"),
    "mariadb": ("MariaDB / MySQL", "", "mariadbd --version || mysqld --version"), "postgres": ("PostgreSQL", "", "psql --version"),
    "redis": ("Redis", "", "redis-server --version"), "samba": ("Samba", "", "smbd --version"),
    "pbs": ("Proxmox Backup Server", "", "proxmox-backup-manager version | head -1"),
}
_PKG_OWNED = {"adguardhome": "adguardhome", "gitea": "gitea", "grafana": "grafana", "prometheus": "prometheus", "traefik": "traefik", "caddy": "caddy",
              "syncthing": "syncthing", "tailscale": "tailscale", "cloudflared": "cloudflared", "jellyfin": "jellyfin-server", "vaultwarden": "vaultwarden"}
# "app|managed|first line": managed = came with the system's package manager, so the system update covers it
APPS_CMD = ("export LC_ALL=C; m() { dpkg-query -W -f '${Status}' \"$1\" 2>/dev/null | grep -q 'ok installed' || rpm -q \"$1\" >/dev/null 2>&1 || pacman -Q \"$1\" >/dev/null 2>&1 "
            "|| apk info -e \"$1\" >/dev/null 2>&1 || opkg status \"$1\" 2>/dev/null | grep -q '^Status: install'; }\n"
            "t=; command -v timeout >/dev/null 2>&1 && t=yes\n"
            "a() { v=$(eval \"$3\" 2>/dev/null </dev/null | tail -1 | cut -c1-160); [ -z \"$v\" ] && return; o=no; [ -n \"$2\" ] && m \"$2\" && o=yes; echo \"$1|$o|$v\"; }\necho @@apps\n"
            + "\n".join(f"a {k} {shlex.quote(_PKG_OWNED.get(k, ''))} {shlex.quote(cmd)}" for k, (_, _, cmd) in APPS.items()) + "\necho @@end")


def version_tuple(text):
    m = re.search(r"\d+(?:\.\d+)+|\d+", text or "")
    return tuple(int(x) for x in m[0].split(".")) if m else ()


def parse_apps(text):
    out = []
    for p in pairs(sections(text).get("apps", "")):
        m = re.search(r"\d+\.\d+(?:\.\d+)*[\w.+~-]*", "|".join(p[2:]))
        if p[0] in APPS and m:
            label, repo, _ = APPS[p[0]]
            out.append({"id": p[0], "label": label, "version": m[0], "managed": p[1] == "yes" or not repo, "repo": repo})
    return out


# ---------- patching. "system" is the operating system; the other parts only run when asked for
PATCH = {
    # A new kernel is a new package, and without --with-new-pkgs apt-get would leave it waiting forever. Nothing is ever removed.
    "debian": "DEBIAN_FRONTEND=noninteractive apt-get -y --with-new-pkgs -o Dpkg::Options::=--force-confold upgrade",
    "proxmox": "DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confold dist-upgrade",
    "fedora": "dnf -y upgrade",
    "arch": "pacman -Syu --noconfirm",
    # 102 and 103: it worked, and a restart (of the machine, or of zypper itself) is due
    "suse": "if grep -q tumbleweed /etc/os-release; then zypper -n dup; else zypper -n update; fi; r=$?; case $r in 102|103) r=0;; esac; exit $r",
    "alpine": "apk update && apk upgrade",
    "openwrt": ("if command -v apk >/dev/null 2>&1; then apk update && apk upgrade; "
                "else opkg update && l=$(opkg list-upgradable | cut -d' ' -f1) && { [ -z \"$l\" ] || opkg upgrade $l; }; fi"),
}
# Only some packages. Systems that are missing here are only ever updated as a whole (engine.whole).
PATCH_SOME = {
    # apt then counts these packages as wanted by the owner and would never tidy them up again, so that is put back as it was
    "debian": ("a=$(apt-mark showauto {0}); DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confold install --only-upgrade {0}; r=$?; "
               "[ -z \"$a\" ] || apt-mark auto $a >/dev/null; exit $r"),
    "fedora": "dnf -y upgrade {}",
    "suse": "zypper -n update {}; r=$?; case $r in 102|103) r=0;; esac; exit $r",
    "alpine": "apk update && apk upgrade {}",
    "openwrt": "if command -v apk >/dev/null 2>&1; then apk update && apk upgrade {0}; else opkg update && opkg upgrade {0}; fi",
}
PATCH_SOME["proxmox"] = PATCH_SOME["debian"]
PART_LABEL = {"system": "System updates", "docker": "Docker containers (Compose)", "snap": "Snap apps", "flatpak": "Flatpak apps", "winget": "Windows apps (winget)"}
PART_CMD = {"snap": "snap refresh", "flatpak": "flatpak update -y --noninteractive"}
PATCH_WARN = {"openwrt": "OpenWrt advises against upgrading all packages at once: it can fill a small router's storage or break it. "
                         "For a new release, install the firmware image instead."}
# Reboot is the only power action PatchPilot can perform by itself, and only as far as the owner allows it.
REBOOT = "reboot"


def names(items):
    """Names of packages for a command line. They come from the machine's own answer, so anything unusual is an error."""
    if bad := [x for x in items if not re.fullmatch(r"[\w@][\w@+.:~-]*", x)]: raise ValueError(f"unexpected package name {bad[0]!r}")
    return " ".join(shlex.quote(x) for x in dict.fromkeys(items))


def compose_patch_cmd(containers):
    files = sorted({f.split(",")[0] for c in containers if (f := c.get("compose"))})
    return " && ".join(f"docker compose -f {shlex.quote(f)} pull && docker compose -f {shlex.quote(f)} up -d" for f in files)


def join_parts(cmds):
    """Run every part even if one fails, and still report the failure."""
    if len(cmds) == 1: return cmds[0]
    return "r=0; " + "; ".join(f"( {c} ) || r=$?" for c in cmds) + "; exit $r"
