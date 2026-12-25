"""CI check with real clients (Windows; macOS and Linux on the branch mac-linux): the built .exe as a link, and the real Claude Code, connected exactly as PatchPilot tells people to.
Usage: python tests/check_clients.py dist/PatchPilot.exe (Claude Code must be installed; needs administrator rights)"""
import json, os, pathlib, re, shutil, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_v13 import App, controller, PW
from patchpilot import certs, mcp_server, ui_server, words
if os.name != "nt": from patchpilot import unix

sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
exe = os.path.abspath(sys.argv[1]); ui_server.link_command = lambda: (exe, ["--link"])       # as in the built app
ME, CLAUDE = ("python.exe", "claude.exe") if os.name == "nt" else (unix.program_name(unix.me()), "claude"); on = lambda program: words.say(program + " on this PC")
where = pathlib.Path(tempfile.mkdtemp()); os.environ["PATCHPILOT_DIR"] = str(where)
c = controller(where); c.create_vault(PW); assert mcp_server.wait_ready(c.srv), c.srv.error
c.v.add_host("router", "10.0.0.1", "openwrt", "root", password="x")
hide = lambda s: re.sub(r"pp_[\w-]+(\.[\w-]+)?", "pp_***", s)


def hello(): return next((i for i in c.get_state()["invites"] if i["hello"]), None)


def confirm(name):
    i = hello(); assert i, "nobody said hello"
    print(f"{name}: hello from", {k: i["hello"][k] for k in ("app", "version", "place", "key")})
    c.confirm_agent({"id": i["id"], "name": name, "hosts": "*", "perms": {"patch": "ask"}}); return i


# ---------- the built .exe as a link
def link(tok): return App(where, tok, [exe, "--link"])


tok = json.loads(c.invite_agent()["configs"]["Claude desktop app"]["text"])["mcpServers"]["patchpilot"]["env"]["PATCHPILOT_TOKEN"]
t = time.time(); app = link(tok)
assert "result" in app.start(); print(f"exe link: first answer after {time.time() - t:.1f}s")
first = confirm("Link")["hello"]; assert first["key"] and first["place"] == on(ME), first        # the app that started the link, not the link
assert "router" in str(app.ask("tools/call", name="list_hosts", arguments={})) and app.close() == 0
app = link(tok); app.start(); assert "router" in str(app.ask("tools/call", name="list_hosts", arguments={})); assert app.close() == 0
print("exe link: works, also after a restart of the app")
assert not mcp_server.self_test(c.srv.url, tok, ca=c.srv.ca)[0]; print("its token alone: refused")

# ---------- Claude Code, with the command from the invitation
claude = shutil.which("claude")
work = where / "project"; work.mkdir()


def run(*a, shell=False):
    r = subprocess.run(a[0] if shell else [claude, *a], capture_output=True, text=True, encoding="utf-8", timeout=120, cwd=work, shell=shell); return hide(r.stdout + r.stderr)


print(run("--version"))
inv = c.invite_agent(); line = inv["configs"]["Claude Code"]["text"]; assert line in inv["prompt"]
print(hide(line)); print(run(line, shell=True))
conf = pathlib.Path.home() / ".claude.json"; d = json.loads(conf.read_text("utf-8"))                       # as if the owner had said "yes, I trust this folder"
for p in (str(work), os.path.realpath(work), str(work).replace("\\", "/")): d.setdefault("projects", {}).setdefault(p, {})["hasTrustDialogAccepted"] = True
conf.write_text(json.dumps(d), "utf-8")
out = run("mcp", "list"); print("before it is confirmed:", out); assert "Connected" in out                  # it may say hello and look at the list of tools
i = confirm("Claude Code"); assert i["hello"]["app"] == "Claude Code" and i["hello"]["place"] == on(CLAUDE) and i["hello"]["key"], i
out = run("mcp", "list"); print("after:", out); assert "Connected" in out and c.v.data["agents"][i["id"]]["used"]["program"] == CLAUDE

# ---------- Claude Code over the HTTPS address, with a key of its own behind the token
run("mcp", "remove", "--scope", "user", "patchpilot")
tok = re.search(r"pp_[\w-]+", c.invite_agent()["prompt"])[0]; mine = f"{tok}.{'0123456789abcdef' * 2}"
run("mcp", "add", "--scope", "user", "--transport", "http", "patchpilot", c.srv.url, "--header", f"Authorization: Bearer {mine}")
before = run("mcp", "list"); print("certificate not trusted:", before); assert not certs.is_trusted(c.srv.ca) and "Connected" not in before and not hello()
# The machine-wide store, because Windows shows no question there; Claude Code and Windows read both
file = str(where / certs.CA_FILE)
if os.name == "nt": subprocess.run(["certutil", "-addstore", "-f", "Root", file], check=True, capture_output=True)
elif unix.MAC: subprocess.run(["sudo", "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", file], check=True)
else: unix.ADMIN[:] = ["sudo", "-n"]; certs.trust(c.srv.ca, file)
assert certs.is_trusted(c.srv.ca)
print("trusted:", run("mcp", "list")); i = confirm("Claude Code 2"); assert i["hello"]["place"] == on(CLAUDE) and i["hello"]["key"]
out = run("mcp", "list"); assert "Connected" in out
assert not mcp_server.self_test(c.srv.url, mine, ca=c.srv.ca)[0]                                            # everything copied, but used by another program
a = next(x for x in c.get_state()["agents"] if x["name"] == "Claude Code 2"); print("copied into another program:", a["blocked"]); assert a["blocked"]["place"] == on(ME)
assert "Connected" in run("mcp", "list")
c.shutdown(); print("CLIENTS OK"); os._exit(0)
