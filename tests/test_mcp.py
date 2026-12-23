import asyncio, time, pytest
from patchpilot.vault import Vault
from patchpilot import mcp_server
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

def test_agent_auth_and_scoping(tmp_path):
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    v.add_host("pve", "10.0.0.2", "proxmox", "root", password="S3CRET")
    v.add_host("router", "10.0.0.1", "openwrt", "root", password="S3CRET2")
    tok = v.create_agent("codex", hosts=["router"])
    assert "S3CRET" not in open(tmp_path / "v.pp").read()
    srv = mcp_server.serve_in_thread(v, port=18765); assert mcp_server.wait_ready(srv), srv.error

    async def go(token):
        async with streamablehttp_client("http://127.0.0.1:18765/mcp", headers={"Authorization": f"Bearer {token}"}) as (r, w, _):
            async with ClientSession(r, w) as s:
                await s.initialize()
                return await s.call_tool("list_hosts", {})
    res = asyncio.run(go(tok))
    txt = str(res)
    assert "router" in txt and "pve" not in txt and "S3CRET" not in txt and "password" not in txt
    with pytest.raises(Exception): asyncio.run(go("pp_bogus"))
    srv.should_exit = True


def test_server_starts_without_console(tmp_path):
    """Regression: frozen --noconsole exe has no stdout/stderr and uvicorn's default logging used to crash silently."""
    import sys
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery"); tok = v.create_agent("t")
    old = sys.stdout, sys.stderr; sys.stdout = sys.stderr = None
    try:
        srv = mcp_server.serve_in_thread(v, port=18770); ok = mcp_server.wait_ready(srv)
        good = mcp_server.self_test(srv.url, tok); bad = mcp_server.self_test(srv.url, "pp_wrong")
    finally:
        sys.stdout, sys.stderr = old
    assert ok and srv.error is None and good[0] and not bad[0]
    srv.should_exit = True


def test_port_fallback(tmp_path):
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 18780)); s.listen()
    v = Vault(tmp_path / "v.pp"); v.create("correct horse battery")
    srv = mcp_server.serve_in_thread(v, port=18780)
    assert mcp_server.wait_ready(srv) and srv.port == 18781
    srv.should_exit = True; s.close()
