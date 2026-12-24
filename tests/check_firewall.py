"""CI check on Windows: knocks on the MCP server's port from another machine (a small container with its own network address).
curl's exit code tells the difference: 28 = no answer at all, 7 = refused, 35/52/56 = connected and then dropped, 0 = an answer.
Usage: python tests/check_firewall.py <container image>"""
import os, pathlib, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_v13 import controller, PW
from patchpilot import firewall, mcp_server

sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
def sh(*a, check=True):
    r = subprocess.run(a, capture_output=True, text=True, timeout=180)
    if check and r.returncode: raise SystemExit(f"{a}: {r.stdout}{r.stderr}")
    return r

box = sh("docker", "run", "-d", sys.argv[1], "cmd", "/c", "ping -t 127.0.0.1").stdout.strip()
fmt = "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.Gateway}}{{end}}"
guest, here = sh("docker", "inspect", "-f", fmt, box).stdout.split()
print("container", guest, "reaches this PC at", here)
def knock(port):
    r = sh("docker", "exec", box, "curl.exe", "-sk", "-m", "6", "-o", "NUL", "-w", "%{http_code}", f"https://{here}:{port}/mcp", check=False)
    return r.returncode, r.stdout.strip()
def profiles(on): sh("powershell", "-NoProfile", "-Command", f"Set-NetFirewallProfile -All -Enabled {on}")

c = controller(pathlib.Path(tempfile.mkdtemp())); c.create_vault(PW); assert mcp_server.wait_ready(c.srv), c.srv.error
tok = c.v.create_agent("t", "*", 1)
own = lambda: mcp_server.self_test(c.srv.url, tok, ca=c.srv.ca)[0]
try:
    profiles("False")
    c.set_network(True, [guest]); r = knock(c.srv.port); print("no firewall, allowed:", r); assert r == (0, "401")
    c.set_network(True, ["10.99.99.99"]); r = knock(c.srv.port); print("no firewall, not on the list:", r); assert r[0] in (35, 52, 56)
    profiles("True")
    # The rule Windows itself makes when somebody clicks "Allow" on its question. It must not open the door for others.
    sh("netsh", "advfirewall", "firewall", "add", "rule", "name=windows-allow", "dir=in", "action=allow", f"program={sys.executable}", "enable=yes")
    r = knock(c.srv.port); print("firewall on, only Windows' own allow rule:", r); assert r[0] in (35, 52, 56)
    t = time.time(); c.set_network(True, ["10.99.99.99"], silent=True); print(f"rules set in {time.time() - t:.0f}s:", c.firewall_state()); assert c.firewall_state() == "on"
    r = knock(c.srv.port); print("rules on, not on the list:", r); assert r[0] == 28 and own()
    c.set_network(True, [guest], silent=True); r = knock(c.srv.port); print("rules on, allowed:", r); assert r == (0, "401") and own()
    c.set_network(True, ["10.99.99.99"]); c._fw = (0, ""); assert c.firewall_state() == "old"
    firewall.remove(); c._fw = (0, ""); assert c.firewall_state() == "missing"
    print("FIREWALL OK"); code = 0
except BaseException as e: print("FAILED", type(e).__name__, e); code = 1
sh("docker", "rm", "-f", box, check=False); c.shutdown(); os._exit(code)
