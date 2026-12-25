"""Who may reach the MCP server from the network: a list of addresses the owner sets.
Two layers. PatchPilot itself drops connections from any other address before a single byte is sent (Gate in mcp_server.py). But Windows
answers the very first knock on an open port before any program is asked, so real silence, where a port scan finds nothing, is the job of
Windows Firewall: a block rule for every address that is not on the list. Block rules win over any "allow" rule Windows made earlier.
Changing the firewall needs an administrator, so Windows asks the owner."""
import base64, ctypes, hashlib, ipaddress, os, re, subprocess, sys
from . import certs
from .vault import VaultError

LOCAL_NETS = [n for n in map(ipaddress.ip_network, certs.PRIVATE) if n.version == 4 and not n.is_loopback]
KEY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
GROUP = "PatchPilot MCP server"


def parse(given):
    """Clean list of addresses ('10.0.0.8') and networks ('10.0.8.0/24'). Local addresses only."""
    out = []
    for x in re.split(r"[\s,;]+", given) if isinstance(given, str) else given:
        x = str(x).strip()
        if not x: continue
        try: n = ipaddress.ip_network(x, strict=False)
        except ValueError: raise VaultError(f"'{x}' is not an address. Write 10.0.0.8, or 10.0.0.0/24 for a whole network.") from None
        if n.version != 4: raise VaultError(f"'{x}': use the device's IPv4 address")
        if not any(n.subnet_of(l) for l in LOCAL_NETS): raise VaultError(f"'{x}' is not a local network address")
        text = str(n.network_address) if n.prefixlen == 32 else str(n)
        if text not in out: out.append(text)
    if len(out) > 50: raise VaultError("Use at most 50 addresses; a whole network counts as one")
    return out


def everyone_else(allow):
    """All IPv4 addresses that are not allowed, as ranges. This PC itself (127.x) is left alone."""
    nets = ipaddress.collapse_addresses([ipaddress.ip_network(a) for a in allow] + [ipaddress.ip_network("127.0.0.0/8")])
    out, at = [], 1
    for lo, hi in [(int(n.network_address), int(n.broadcast_address)) for n in nets] + [(2**32 - 1, 2**32 - 1)]:
        if lo > at: out.append(f"{ipaddress.ip_address(at)}-{ipaddress.ip_address(lo - 1)}")
        at = max(at, hi + 1)
    return out


def _names(port, allow):
    mark = hashlib.sha256(f"{port}|{sys.executable}|{','.join(sorted(allow))}".encode()).hexdigest()[:12]
    return f"PatchPilot-MCP-Block-{mark}", f"PatchPilot-MCP-Allow-{mark}"


def status(port, allow):
    """'on': everybody else gets no answer. 'old': the rules are for another list, port or program. 'missing', or 'disabled' if the firewall is off."""
    if os.name != "nt":
        from . import unix
        return unix.firewall_status(port, allow)
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY + r"\FirewallRules") as k:
            rules = {n: x for n, x, _ in (winreg.EnumValue(k, i) for i in range(winreg.QueryInfoKey(k)[1])) if n.startswith("PatchPilot-MCP-")}
        if not rules: return "missing"
        block, allowed = _names(port, allow)
        if not all("|Active=TRUE|" in rules.get(n, "") and f"|LPort={port}|" in rules[n] for n in (block, allowed)) or "|Action=Block|" not in rules[block]:
            return "old"
        for profile in ("StandardProfile", "PublicProfile", "DomainProfile"):
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY + "\\" + profile) as k:
                if not winreg.QueryValueEx(k, "EnableFirewall")[0]: return "disabled"
        return "on"
    except OSError:
        return "missing"


def _elevated(script):
    code = base64.b64encode(script.encode("utf-16-le")).decode()
    ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", code]
    if ctypes.windll.shell32.IsUserAnAdmin(): cmd = [ps, *args]
    else:                                        # Windows shows its administrator question here
        quoted = ",".join(f"'{a}'" for a in args)
        cmd = [ps, "-NoProfile", "-NonInteractive", "-Command", f"Start-Process -FilePath '{ps}' -ArgumentList {quoted} -Verb RunAs -WindowStyle Hidden -Wait"]
    env = {k: x for k, x in os.environ.items() if k.upper() != "PSMODULEPATH"}      # PowerShell 7 leaves a path there that Windows PowerShell cannot use
    try: subprocess.run(cmd, capture_output=True, timeout=240, creationflags=0x08000000, env=env)
    except subprocess.TimeoutExpired: raise VaultError("Windows got no answer to its administrator question. Try again.") from None


REMOVE = f"$ErrorActionPreference='Stop'; Get-NetFirewallRule -Group '{GROUP}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; "


def apply(port, allow):
    """Set the rules for this list. Raises if they are not in force afterwards, for example because the owner answered No."""
    if os.name != "nt":
        from . import unix
        return unix.firewall_apply(port, allow)
    if status(port, allow) == "on": return
    block, allowed = _names(port, allow)
    many = lambda items: ",".join(f"'{i}'" for i in items)
    exe = sys.executable.replace("'", "''")
    rule = f"New-NetFirewallRule -Group '{GROUP}' -Direction Inbound -Protocol TCP -LocalPort {int(port)} -Profile Any"
    _elevated(REMOVE + f"{rule} -Name '{block}' -DisplayName 'PatchPilot MCP: silent for everyone else' -Action Block -RemoteAddress {many(everyone_else(allow))} | Out-Null; "
                       f"{rule} -Name '{allowed}' -DisplayName 'PatchPilot MCP: allowed devices' -Action Allow -Program '{exe}' -RemoteAddress {many(allow)} | Out-Null")
    now = status(port, allow)
    if now == "disabled": raise VaultError("The rules are set, but Windows Firewall is turned off on this PC, so they do nothing. Turn the firewall on.")
    if now != "on": raise VaultError("Windows Firewall was not changed: the administrator question was answered with No, or a policy forbids it.")


def remove():
    if os.name != "nt":
        from . import unix
        return unix.firewall_remove()
    if os.name == "nt": _elevated(REMOVE)
