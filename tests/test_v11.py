"""Tests for v0.11: work started by AI apps is visible, and the layout settings are kept."""
import asyncio, threading, time
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from patchpilot import engine, mcp_server, ui_server


def test_work_of_ai_apps_shows_up(tmp_path, monkeypatch):
    c = ui_server.AppController(vault_path=str(tmp_path / "vault.pp"), appdir=str(tmp_path), smoke=True, enable_timers=False)
    c.create_vault("correct horse battery"); assert mcp_server.wait_ready(c.srv)
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "patchpilot-ca.crt"))      # how a Python client is told to trust the certificate
    c.v.add_host("box", "10.0.0.5", "debian", "root", password="pw")
    tok, gate, seen = c.v.create_agent("bot", "*", 1), threading.Event(), []
    monkeypatch.setattr(engine, "scan_host", lambda v, n: (gate.wait(8), {"ok": True})[1])

    async def go():
        async with streamablehttp_client(c.srv.url, headers={"Authorization": f"Bearer {tok}"}) as (r, w, _):
            async with ClientSession(r, w) as s:
                await s.initialize(); await s.call_tool("scan_host", {"name": "box"})
    before = c.get_state(); assert before["busy"] == []
    t = threading.Thread(target=lambda: asyncio.run(go())); t.start()
    try:
        end = time.time() + 8
        while time.time() < end and not (seen := c.get_state()["busy"]): time.sleep(0.03)
        assert seen == ["bot: scanning box"]
        gate.set(); t.join(8)
        after = c.get_state()
        assert after["busy"] == [] and after["work_seq"] == before["work_seq"] + 1      # also tells about work nobody saw running
    finally: gate.set(); c.shutdown()


def test_layout_settings(tmp_path):
    c = ui_server.AppController(vault_path=str(tmp_path / "vault.pp"), appdir=str(tmp_path), smoke=True, enable_timers=False)
    st = c.get_state(); assert st["split_view"] is True and st["sidebar_mini"] is False
    c.update_settings({"split_view": False, "sidebar_mini": True}); c.update_settings({"split_view": "yes"})
    st = c.get_state(); assert st["split_view"] is False and st["sidebar_mini"] is True
    c.shutdown()