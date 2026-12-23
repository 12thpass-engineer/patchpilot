"""Per-platform scan + patch commands, and output parsers (pure functions, unit-tested)."""
import re

SCAN = {
    "debian": ["cat /etc/os-release", "uname -r", "nproc", "free -m | sed -n 2p", "df -h / | tail -1",
               "apt-get update -qq 2>&1 | tail -2", "apt list --upgradable 2>/dev/null",
               "[ -f /var/run/reboot-required ] && echo REBOOT || echo OK", "cat /etc/os-release"],
    "proxmox": ["pveversion", "uname -r", "nproc", "free -m | sed -n 2p", "df -h / | tail -1",
                "apt-get update -qq 2>&1 | tail -2", "apt list --upgradable 2>/dev/null",
                "[ -f /var/run/reboot-required ] && echo REBOOT || echo OK", "cat /etc/os-release"],
    "fedora": ["cat /etc/os-release", "uname -r", "nproc", "free -m | sed -n 2p", "df -h / | tail -1",
               "dnf -q check-update --refresh 2>/dev/null; true", "dnf -q updateinfo list --security 2>/dev/null | head -300; true",
               "needs-restarting -r >/dev/null 2>&1 && echo OK || echo REBOOT", "cat /etc/os-release"],
    "openwrt": ["cat /etc/openwrt_release", "uname -r", "grep -c ^processor /proc/cpuinfo",
                "free | sed -n 2p", "df -h / | tail -1", "opkg update >/dev/null 2>&1; opkg list-upgradable"],
    "docker": ["docker version --format '{{.Server.Version}}'",
               "docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Label \"com.docker.compose.project.config_files\"}}'",
               # per running image: name|local digest|registry digest (empty remote = could not check)
               "for i in $(docker ps --format '{{.Image}}' | sort -u); do "
               "l=$(docker image inspect --format '{{index .RepoDigests 0}}' \"$i\" 2>/dev/null | sed 's/.*@//'); "
               "r=$(docker buildx imagetools inspect \"$i\" --format '{{.Manifest.Digest}}' 2>/dev/null); echo \"$i|$l|$r\"; done"],
}
PATCH = {
    "debian": "DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confold upgrade",
    "proxmox": "DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confold dist-upgrade",
    "fedora": "dnf -y upgrade",
    "openwrt": "opkg upgrade $(opkg list-upgradable | cut -d' ' -f1)",
    "docker": None,  # built from the compose files found at scan time (compose_patch_cmd)
}


def parse_apt(text):
    out = []
    for l in text.splitlines():
        m = re.match(r"^(\S+?)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: (\S+)\]", l)
        if m:
            out.append({"pkg": m[1], "suite": m[2], "new": m[3], "old": m[4],
                        "security": "security" in m[2]})
    return out


def parse_dnf(check_update, security_list=""):
    """`dnf check-update` lines are `name.arch  version-release  repo`; security advisories list full NEVRAs."""
    sec = set()
    for l in security_list.splitlines():
        f = l.split()
        if len(f) >= 3 and "/Sec." in f[1]:
            sec.add(f[2])
    out = []
    for l in check_update.splitlines():
        if l.startswith("Obsoleting"):
            break
        f = l.split()
        if len(f) == 3 and "." in f[0] and f[1][:1].isdigit():
            name, arch = f[0].rsplit(".", 1)
            out.append({"pkg": name, "old": "?", "new": f[1], "security": f"{name}-{f[1]}.{arch}" in sec})
    return out


# Reboot is the only power action PatchPilot can perform, and only after the owner approves it.
REBOOT = "reboot"


def parse_opkg(text):
    out = []
    for l in text.splitlines():
        p = l.split(" - ")
        if len(p) >= 3: out.append({"pkg": p[0], "old": p[1], "new": p[2], "security": False})
    return out


def parse_docker(text):
    return [dict(zip(("name", "image", "status", "compose"), l.split("|"))) for l in text.splitlines() if "|" in l]


def parse_image_digests(text):
    """Images whose registry digest differs from the local one = update available."""
    out = []
    for l in text.splitlines():
        p = l.split("|")
        if len(p) == 3 and p[1] and p[2] and p[1] != p[2]:
            out.append({"pkg": p[0], "old": p[1][:19], "new": p[2][:19], "security": False})
    return out


def compose_patch_cmd(containers):
    import shlex
    files = sorted({f.split(",")[0] for c in containers if (f := c.get("compose"))})
    return " && ".join(f"docker compose -f {shlex.quote(f)} pull && docker compose -f {shlex.quote(f)} up -d" for f in files)
