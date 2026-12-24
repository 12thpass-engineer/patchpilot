"""CI check on Windows with real clients: the built .exe as a link, and the real Claude Code against the HTTPS address.
Usage: python tests/check_clients.py dist/PatchPilot.exe (Claude Code must be installed; needs administrator rights)"""
import os, pathlib, shutil, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_v13 import App, controller, PW
from patchpilot import certs, mcp_server

sys.stdout.reconfigure(encoding="utf-8")
where = pathlib.Path(tempfile.mkdtemp())
c = controller(where); c.create_vault(PW); assert mcp_server.wait_ready(c.srv), c.srv.error
c.v.add_host("router", "10.0.0.1", "openwrt", "root", password="x")
tok = c.v.create_agent("claude", "*", 1)

t = time.time(); app = App(where, tok, [os.path.abspath(sys.argv[1]), "--link"])
assert "result" in app.start(); print(f"exe link: first answer after {time.time() - t:.1f}s")
assert "router" in str(app.ask("tools/call", name="list_hosts", arguments={}))
assert app.close() == 0; print("exe link: tool call works, exits cleanly")

claude = shutil.which("claude")
def run(*a): r = subprocess.run([claude, *a], capture_output=True, text=True, encoding="utf-8", timeout=120, cwd=where); return r.stdout + r.stderr
print(run("--version"))
run("mcp", "add", "--transport", "http", "patchpilot", c.srv.url, "--header", f"Authorization: Bearer {tok}")
before = run("mcp", "list"); print("not trusted:", before.replace(tok, "***"))
assert not certs.is_trusted(c.srv.ca) and "Connected" not in before
# The machine-wide store, because Windows shows no question there; Claude Code and Windows read both
subprocess.run(["certutil", "-addstore", "-f", "Root", str(where / certs.CA_FILE)], check=True, capture_output=True)
assert certs.is_trusted(c.srv.ca)
after = run("mcp", "list"); print("trusted:", after.replace(tok, "***"))
assert "Connected" in after
c.shutdown(); print("CLIENTS OK"); os._exit(0)
