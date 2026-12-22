"""MCP server. Runs INSIDE the GUI process (one owner of the vault) over local HTTP, or standalone via `python -m`.
AI tools get host metadata and scan results only - never secrets. Each agent has its own expiring token
scoped to a list of hosts. Patching is request-only; a human approves in the GUI/CLI."""
import contextvars, threading
from mcp.server.fastmcp import FastMCP
from . import engine
from .vault import VaultError

current = contextvars.ContextVar("agent", default=None)


def build(v, host="127.0.0.1", port=8765):
    mcp = FastMCP("patchpilot", host=host, port=port)

    def allowed(name):
        a = current.get()
        if a is None or (a["hosts"] != "*" and name not in a["hosts"]):
            raise VaultError(f"host '{name}' not permitted for this agent")

    def visible():
        a = current.get()
        return [n for n in v.data["hosts"] if a and (a["hosts"] == "*" or n in a["hosts"])]

    @mcp.tool()
    def list_hosts() -> list:
        """List managed machines you may access (no credentials)."""
        return [v.public_host(n) for n in visible()]

    @mcp.tool()
    def scan_host(name: str) -> dict:
        """Connect, read specs, list pending updates / security updates."""
        allowed(name); return engine.scan_host(v, name)

    @mcp.tool()
    def vulnerability_summary() -> list:
        """Hosts with pending security updates or reboot needed, from last scans."""
        return [{"host": n, "security": h["last_scan"]["security_updates"], "total": len(h["last_scan"]["updates"]),
                 "reboot": h["last_scan"].get("reboot_required", False)}
                for n in visible() if (h := v.data["hosts"][n])["last_scan"]]

    @mcp.tool()
    def request_patch(name: str) -> str:
        """Queue a patch run. Does NOT execute: the owner approves it in the PatchPilot app."""
        allowed(name); return f"queued {engine.request_patch(v, name)}; waiting for owner approval"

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
            hdr = dict(scope["headers"]).get(b"authorization", b"").decode()
            a = v.agent_for(hdr[7:]) if hdr.startswith("Bearer ") else None
            if a is None:
                await send({"type": "http.response.start", "status": 401, "headers": [(b"content-type", b"text/plain")]})
                await send({"type": "http.response.body", "body": b"invalid or expired agent token"}); return
            tok = current.set(a)
            try: await inner(scope, receive, send)
            finally: current.reset(tok)
        else:
            await inner(scope, receive, send)  # lifespan
    return asgi


def serve_in_thread(v, port=8765):
    import uvicorn
    a = app(v, build(v, port=port))
    srv = uvicorn.Server(uvicorn.Config(a, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=srv.run, daemon=True).start()
    return srv
