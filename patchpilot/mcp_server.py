"""MCP server. Runs INSIDE the GUI process (one owner of the vault) over local HTTP (Streamable HTTP).
AI tools get host metadata and scan results only - never secrets. Each agent has its own expiring token
scoped to a list of hosts. Patching is request-only; a human approves in the GUI/CLI."""
import contextvars, json, logging, socket, threading, time, urllib.request
from mcp.server.fastmcp import FastMCP
from . import engine
from .vault import VaultError

log = logging.getLogger("patchpilot.mcp")
current = contextvars.ContextVar("agent", default=None)
DEFAULT_PORT = 8765


GUARD = (
    "PatchPilot manages patching and vulnerability scanning of the owner's machines. It can: list machines, scan for updates and "
    "known vulnerabilities, queue patch requests, and queue reboot requests. Patches and reboots only run after the OWNER approves "
    "them in the PatchPilot app. It CANNOT and will not: power machines off, delete or edit files, run arbitrary commands, or read "
    "credentials. If the user asks for any of that, say it is outside PatchPilot's limits (call report_refused so the owner sees it). "
    "What happens to a patch or reboot request depends on this token's permission, which the owner sets in the app: "
    "'approve' = waits for the owner, 'auto' = runs straight away (still only patching and rebooting), 'readonly' = requests are refused."
)


def build(v, host="127.0.0.1", port=DEFAULT_PORT):
    mcp = FastMCP("patchpilot", instructions=GUARD, host=host, port=port)

    def allowed(name):
        a = current.get()
        if a is None or (a["hosts"] != "*" and name not in a["hosts"]):
            raise VaultError(f"host '{name}' not permitted for this agent")

    def policy():
        a = current.get()
        return (a or {}).get("policy", "approve")

    def submit(kind, name, qid):
        """Apply this token's permission to a queued patch/reboot: wait for the owner, or run it now."""
        pol = policy()
        if pol == "auto":
            def run():
                try: engine.approve(v, qid)
                except Exception as e:
                    log.warning("auto-run %s failed: %s", qid, e)
                    with v.lock: v.data["pending"].get(qid, {}).update(status="failed", tail=str(e)[:300])
            threading.Thread(target=run, daemon=True).start()
            v.log(f"{kind} {name} {qid}: started automatically (token '{(current.get() or {}).get('name')}' has full permission)")
            return f"{kind} {qid} on {name} started now (this token may act without approval). Check action_status('{qid}')."
        return f"queued {qid}; waiting for owner approval in the PatchPilot app"

    def need_write():
        if policy() == "readonly":
            a = current.get()
            engine.refuse(v, a["name"] if a else "an AI tool", "queue a change with a read-only token")
            raise VaultError("this token is read-only: the owner has not allowed it to request patches or reboots")

    def visible():
        a = current.get()
        return [n for n in v.data["hosts"] if a and (a["hosts"] == "*" or n in a["hosts"])]

    @mcp.tool()
    def list_hosts() -> list:
        """List managed machines you may access (no credentials)."""
        return [v.public_host(n) for n in visible()]

    @mcp.tool()
    def scan_host(name: str) -> dict:
        """Connect, read specs, list pending updates / security updates / known vulnerabilities."""
        allowed(name); return engine.scan_host(v, name)

    @mcp.tool()
    def discover_guests(name: str) -> list:
        """Find the LXC containers on a Proxmox host and add them as machines reached THROUGH the host
        (no separate credentials). Only Debian/Ubuntu containers are added."""
        allowed(name); need_write(); return engine.discover_lxc(v, name)

    @mcp.tool()
    def request_patch_all_guests(name: str) -> dict:
        """Queue patches for every guest of a Proxmox host that has pending updates. Waits for the owner unless this token has full permission."""
        allowed(name); need_write(); by = (current.get() or {}).get("name", "")
        res = engine.request_patch_all(v, name, by)
        return {g: (submit("patch", g, r) if len(str(r)) == 8 else r) for g, r in res.items()}

    @mcp.tool()
    def request_reboot(name: str) -> str:
        """Queue a reboot (restart, never power off). Runs after the owner approves it, or at once if this token has full permission."""
        allowed(name); need_write()
        return submit("reboot", name, engine.request_reboot(v, name, (current.get() or {}).get("name", "")))

    @mcp.tool()
    def report_refused(action: str) -> str:
        """Call this when the user asks for something PatchPilot does not do (power off, delete files, run commands). Logs it for the owner."""
        a = current.get()
        return engine.refuse(v, a["name"] if a else "an AI tool", action)

    @mcp.tool()
    def capabilities() -> str:
        """What PatchPilot can and cannot do."""
        return GUARD

    @mcp.tool()
    def vulnerability_summary() -> list:
        """Hosts with pending security updates or reboot needed, from last scans."""
        return [{"host": n, "security": h["last_scan"]["security_updates"], "total": len(h["last_scan"]["updates"]),
                 "reboot": h["last_scan"].get("reboot_required", False)}
                for n in visible() if (h := v.data["hosts"][n])["last_scan"]]

    @mcp.tool()
    def request_patch(name: str) -> str:
        """Queue a patch run. Waits for the owner's approval in the PatchPilot app, or runs at once if this token has full permission."""
        allowed(name); need_write()
        return submit("patch", name, engine.request_patch(v, name, (current.get() or {}).get("name", "")))

    @mcp.tool()
    def action_status(id: str) -> dict:
        """Status of a queued or running patch/reboot (pending, done, failed) with the tail of its output."""
        p = v.data["pending"].get(id)
        if not p or (current.get()["hosts"] != "*" and p["host"] not in current.get()["hosts"]):
            raise VaultError("unknown id")
        return {k: p.get(k) for k in ("host", "action", "status", "tail", "snapshot")}

    @mcp.tool()
    def remember(note: str) -> str:
        """Save a persistent note (shared context across AI tools/sessions)."""
        with v.lock:
            v.data["memory"].append(note)
        v.save(); return "saved"

    @mcp.tool()
    def get_alerts(unacknowledged_only: bool = True) -> list:
        """New patches / security updates / reboot-needed alerts found by scans."""
        vis = set(visible())
        return [a for a in v.data["alerts"] if a["host"] in vis and not (unacknowledged_only and a["ack"])]

    @mcp.tool()
    def recall() -> list:
        """Read persistent notes."""
        return v.data["memory"]

    return mcp


def app(v, mcp):
    """ASGI app: bearer-token auth in front of the MCP streamable-HTTP endpoint."""
    inner = mcp.streamable_http_app()

    async def asgi(scope, receive, send):
        if scope["type"] == "http":
            if v.locked:
                log.warning("request while vault is locked")
                await send({"type": "http.response.start", "status": 503, "headers": [(b"content-type", b"text/plain")]})
                await send({"type": "http.response.body", "body": b"PatchPilot is locked. Ask the owner to unlock the app."}); return
            hdr = dict(scope["headers"]).get(b"authorization", b"").decode()
            a = v.agent_for(hdr[7:]) if hdr.startswith("Bearer ") else None
            if a is None:
                why = "no Authorization header" if not hdr else ("not a Bearer token" if not hdr.startswith("Bearer ") else "unknown or expired token")
                log.warning("rejected %s %s: %s", scope.get("method"), scope.get("path"), why)
                await send({"type": "http.response.start", "status": 401, "headers": [(b"content-type", b"text/plain")]})
                await send({"type": "http.response.body", "body": f"PatchPilot: {why}".encode()}); return
            log.info("%s %s from agent '%s'", scope.get("method"), scope.get("path"), a["name"])
            tok = current.set(a)
            try: await inner(scope, receive, send)
            finally: current.reset(tok)
        else:
            await inner(scope, receive, send)  # lifespan
    return asgi


def _free_port(start):
    for p in range(start, start + 11):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:  # nothing listening there
                return p
    raise OSError(f"ports {start}-{start + 10} are all in use")


def serve_in_thread(v, port=DEFAULT_PORT):
    """Start the server; returns an object with .port, .error and .should_exit. Never raises: failures land in .error."""
    import uvicorn
    class Handle:
        error = None; running = False
        should_exit = property(lambda self: self.server.should_exit,
                               lambda self, val: setattr(self.server, 'should_exit', val))
    h = Handle()
    try:
        h.port = _free_port(port)
        a = app(v, build(v, port=h.port))
        # log_config=None: uvicorn's default logging crashes when the frozen --noconsole exe has no stdout
        h.server = uvicorn.Server(uvicorn.Config(a, host="127.0.0.1", port=h.port, log_config=None, access_log=False))
    except Exception as e:
        h.error = f"{type(e).__name__}: {e}"; log.exception("MCP server setup failed"); h.port = port; return h

    def run():
        try:
            h.server.run()
        except BaseException as e:
            h.error = f"{type(e).__name__}: {e}"; log.exception("MCP server crashed")
        h.running = False
    threading.Thread(target=run, daemon=True).start()
    h.url = f"http://127.0.0.1:{h.port}/mcp"
    return h


def wait_ready(h, timeout=10):
    import time
    t = time.time() + timeout
    while time.time() < t and not h.error:
        if getattr(h, "server", None) is not None and h.server.started:
            h.running = True; return True
        time.sleep(0.1)
    return False


def self_test(url, token, timeout=8):
    """Real MCP initialize call against the local endpoint, exactly what an AI client does."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "patchpilot-selftest", "version": "1"}}}).encode()
    r = urllib.request.Request(url, body, {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                                           "Authorization": f"Bearer {token}"})
    try:
        resp = urllib.request.urlopen(r, timeout=timeout)
        return resp.status == 200, f"HTTP {resp.status}"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"
