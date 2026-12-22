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
    srv = mcp_server.serve_in_thread(v, port=18765); time.sleep(1.5)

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
