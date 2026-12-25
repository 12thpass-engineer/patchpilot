"""CI check on Linux: knocks on the MCP server's port from another machine (a container with its own network address).
curl's exit code tells the difference: 28 = no answer at all, 7 = refused, 0 = an answer. Usage: python tests/check_silence.py <image with curl>"""
import os, pathlib, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_v13 import controller, PW
from patchpilot import mcp_server

sys.stdout.reconfigure(line_buffering=True)
sh = lambda *a: subprocess.run(a, capture_output=True, text=True, timeout=120)
box = sh("docker", "run", "-d", "--entrypoint", "sleep", sys.argv[1], "600").stdout.strip(); assert box
guest, here = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.Gateway}}{{end}}", box).stdout.split()


def knock(port):
    r = sh("docker", "exec", box, "curl", "-sk", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}", f"https://{here}:{port}/mcp"); return r.returncode, r.stdout.strip()


c = controller(pathlib.Path(tempfile.mkdtemp())); c.create_vault(PW); assert mcp_server.wait_ready(c.srv), c.srv.error
tok = c.v.create_agent("t", "*", 1); own = lambda: mcp_server.self_test(c.srv.url, tok, ca=c.srv.ca)[0]
try:
    r = knock(c.srv.port); print("closed to the network:", r); assert r[0] == 7
    c.set_network(True, [guest]); r = knock(c.srv.port); print("allowed:", r, c.firewall_state()); assert r == (0, "401") and own() and c.firewall_state() == "on"
    c.set_network(True, ["10.99.99.99"]); r = knock(c.srv.port); print("not on the list:", r); assert r[0] == 28 and own()
    c.set_network(True, [guest.rsplit(".", 1)[0] + ".0/24"]); r = knock(c.srv.port); print("its whole network allowed:", r); assert r == (0, "401")
    print("SILENCE OK"); code = 0
except BaseException as e: print("FAILED", type(e).__name__, e); code = 1
sh("docker", "rm", "-f", box); c.shutdown(); os._exit(code)
