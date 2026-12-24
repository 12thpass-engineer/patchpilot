"""Tests for v0.13: HTTPS with PatchPilot's own certificate, this PC only by default, and the link for apps that start MCP servers themselves."""
import glob, json, os, queue, socket, ssl, subprocess, sys, tempfile, threading, time
import pytest
from cryptography import x509
from patchpilot import certs, mcp_server, ui_server
from patchpilot.vault import Vault, VaultError

PW = "correct horse battery"


def controller(path, **settings):
    c = ui_server.AppController(vault_path=str(path / "vault.pp"), appdir=str(path), smoke=True, enable_timers=False)
    c.settings.update(settings)
    return c


@pytest.fixture
def ctrl(tmp_path):
    c = controller(tmp_path); c.create_vault(PW); assert mcp_server.wait_ready(c.srv), c.srv.error
    yield c
    c.shutdown()


def served_cert(port, ca, name="127.0.0.1", to="127.0.0.1", **kw):
    ctx = ssl.create_default_context(cadata=ca)
    for k, x in kw.items(): setattr(ctx, k, x)
    with socket.create_connection((to, port), timeout=5) as s, ctx.wrap_socket(s, server_hostname=name) as t:
        return x509.load_der_x509_certificate(t.getpeercert(True))


# ---------- HTTPS
def test_https_on_this_pc_only_by_default(ctrl):
    tok = ctrl.v.create_agent("bot", "*", 1); m = ctrl.get_state()["mcp"]
    assert m["url"].startswith("https://127.0.0.1:") and not m["lan"] and m["lan_urls"] == [] and not m["http"] and ctrl.http is None
    assert mcp_server.self_test(m["url"], tok, ca=ctrl.srv.ca)[0]
    ok, why = mcp_server.self_test(m["url"], tok)                                    # nobody has been told to trust the certificate
    assert not ok and "CERTIFICATE_VERIFY_FAILED" in why
    assert not mcp_server.self_test(m["url"].replace("https", "http"), tok, timeout=3)[0]
    for ip in mcp_server.lan_addresses():
        with pytest.raises(OSError): socket.create_connection((ip, ctrl.srv.port), timeout=3)


def test_certificate_is_strict_and_limited(ctrl):
    ca = x509.load_pem_x509_certificate(ctrl.srv.ca.encode())
    limits = ca.extensions.get_extension_for_class(x509.NameConstraints)
    assert limits.critical and "google.com" not in str(limits.value) and ca.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0
    for name in ("127.0.0.1", "localhost", certs.pc_name()):
        served_cert(ctrl.srv.port, ctrl.srv.ca, name, verify_flags=ssl.VERIFY_X509_STRICT | ssl.VERIFY_X509_TRUSTED_FIRST)
    with pytest.raises(ssl.SSLCertVerificationError): served_cert(ctrl.srv.port, ctrl.srv.ca, "example.com")
    with pytest.raises((ssl.SSLError, OSError)): served_cert(ctrl.srv.port, ctrl.srv.ca, maximum_version=ssl.TLSVersion.TLSv1_1)


def test_stolen_ca_key_is_useless_for_websites(tmp_path, monkeypatch):
    v = Vault(tmp_path / "v.pp"); v.create(PW); ca = certs.ensure_ca(v)["cert"]
    monkeypatch.setattr(certs, "_dns", lambda: [x509.DNSName("example.com")])
    with certs.issued(v) as (cert, key, pw):
        srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); srv.load_cert_chain(cert, key, pw)
    a, b = socket.socketpair()
    def answer():
        try: srv.wrap_socket(b, server_side=True)
        except OSError: pass
    threading.Thread(target=answer, daemon=True).start()
    with pytest.raises(ssl.SSLCertVerificationError, match="permitted subtree"):
        ssl.create_default_context(cadata=ca).wrap_socket(a, server_hostname="example.com")


def test_keys_stay_in_the_vault(ctrl, tmp_path):
    key = ctrl.v.data["tls"]["key"].splitlines()[1]
    for f in tmp_path.rglob("*"):
        if f.is_file():
            text = f.read_text("latin1"); assert key not in text and "PRIVATE KEY" not in text, f
    assert (tmp_path / certs.CA_FILE).read_text() == ctrl.srv.ca
    assert "PRIVATE KEY" not in json.dumps(ctrl.get_state()) and not glob.glob(os.path.join(tempfile.gettempdir(), "pp-tls-*"))


def test_same_ca_after_restart_new_one_after_rename(tmp_path, monkeypatch):
    p = tmp_path / "v.pp"; v = Vault(p); v.create(PW); first = certs.ensure_ca(v)["cert"]
    w = Vault(p); w.unlock(PW); assert certs.ensure_ca(w)["cert"] == first
    monkeypatch.setattr(certs, "pc_name", lambda: "new-name")
    assert certs.ensure_ca(w)["cert"] != first
    w.lock_now()
    with pytest.raises(VaultError): certs.ensure_ca(w)


def test_new_network_address_gets_a_new_certificate(ctrl, monkeypatch):
    monkeypatch.setattr(mcp_server, "lan_addresses", lambda: ["192.168.7.7"])
    ctrl.set_network(True, ["10.0.0.8"]); port, ca = ctrl.srv.port, ctrl.srv.ca
    assert ctrl.lan_urls() == [f"https://192.168.7.7:{port}/mcp", f"https://{certs.pc_name()}.local:{port}/mcp"]
    served_cert(port, ca, "192.168.7.7"); assert not mcp_server.renew(ctrl.srv, ctrl.v)
    monkeypatch.setattr(mcp_server, "lan_addresses", lambda: ["192.168.8.8"])
    with pytest.raises(ssl.SSLCertVerificationError): served_cert(port, ca, "192.168.8.8")
    assert mcp_server.renew(ctrl.srv, ctrl.v); served_cert(port, ca, "192.168.8.8")


def test_other_devices_never_over_http(ctrl):
    with pytest.raises(ValueError): mcp_server.serve_in_thread(ctrl.v, lan=True)
    ctrl.set_http(True); ctrl.set_network(True, ["10.0.0.8"])
    for ip in mcp_server.lan_addresses():
        with pytest.raises(OSError): socket.create_connection((ip, ctrl.http.port), timeout=3)


# ---------- moving from v0.12
def test_upgrade_keeps_apps_and_closes_the_network(tmp_path):
    v = Vault(tmp_path / "vault.pp"); v.create(PW); tok = v.create_agent("old-app", "*", 1, perms={"network": True})
    c = controller(tmp_path, lan=True); c.unlock_vault(PW); c._wait_servers()
    try:
        assert c.settings["lan"] is False and c.settings["http"] is True and not c.srv.lan
        assert mcp_server.self_test(c.http.url, tok)[0] and mcp_server.self_test(c.srv.url, tok, ca=c.srv.ca)[0]
        assert c.get_state()["mcp"]["http_url"] == c.http.url
        c.set_network(True, ["10.0.0.8"]); old = c.http.url
        c.lock(); c.unlock_vault(PW); assert c.settings["lan"] is True                # asked once, then the owner's choice stays
        c.set_http(False); assert c.http is None and not mcp_server.self_test(old, tok, timeout=3)[0]
        c.set_mcp(False); c.set_http(True); assert c.http is None                     # the whole server is off
        c.set_mcp(True); assert mcp_server.self_test(c.http.url, tok)[0]
    finally: c.shutdown()


def test_configs(ctrl):
    make = lambda tool, network=False: ctrl.create_agent({"tool": tool, "perms": {"network": network}})["configs"]
    here = make("Claude desktop app")
    for tool in ("Claude desktop app", "Antigravity"):
        entry = json.loads(here[tool]["text"])["mcpServers"]["patchpilot"]
        assert entry["command"] == sys.executable and entry["env"]["PATCHPILOT_TOKEN"].startswith("pp_")
    assert "https://127.0.0.1" in here["Claude Code"]["text"] and "Trust on this PC" in here["Claude Code"]["hint"]
    with pytest.raises(VaultError): make("Claude desktop app", True)
    away = make("Antigravity", True)
    assert "Claude desktop app" not in away and "https://" in away["Antigravity"]["text"] and certs.CA_FILE in away["Antigravity"]["hint"]


# ---------- the link
class App:
    """An AI app that starts the link and talks to it, as the Claude desktop app does."""
    def __init__(self, where, tok, cmd=None):
        env = {**os.environ, "PATCHPILOT_DIR": str(where), "PATCHPILOT_TOKEN": tok}
        self.p = subprocess.Popen(cmd or [sys.executable, "-m", "patchpilot.link"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
        self.q, self.n = queue.Queue(), 0
        threading.Thread(target=lambda: [self.q.put(json.loads(x)) for x in self.p.stdout], daemon=True).start()

    def tell(self, method, **params):
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method, "params": params}).encode() + b"\n"); self.p.stdin.flush()

    def ask(self, method, **params):
        self.n += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params}).encode() + b"\n"); self.p.stdin.flush()
        while True:
            m = self.q.get(timeout=40)
            if m.get("id") == self.n: return m

    def start(self):
        r = self.ask("initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name": "t", "version": "1"})
        self.tell("notifications/initialized"); return r

    def close(self):
        self.p.stdin.close(); return self.p.wait(15)


def test_link(ctrl, tmp_path):
    ctrl.v.add_host("router", "10.0.0.1", "openwrt", "root", password="S3CRET")
    app = App(tmp_path, ctrl.v.create_agent("claude", "*", 1))
    try:
        assert app.start()["result"]["protocolVersion"] == "2025-06-18"
        assert "list_hosts" in [t["name"] for t in app.ask("tools/list")["result"]["tools"]]
        text = json.dumps(app.ask("tools/call", name="list_hosts", arguments={})); assert "router" in text and "S3CRET" not in text
        ctrl.lock(); assert "locked" in app.ask("tools/call", name="list_hosts", arguments={})["error"]["message"]
    finally: code = app.close()
    assert code == 0


def test_link_waits_for_patchpilot(tmp_path):
    v = Vault(tmp_path / "vault.pp"); v.create(PW); tok = v.create_agent("claude", "*", 1)
    app = App(tmp_path, tok); c = controller(tmp_path)
    try:
        assert "not open" in app.start()["result"]["instructions"] and app.ask("tools/list")["result"]["tools"] == []
        c.unlock_vault(PW)
        assert app.q.get(timeout=30)["method"] == "notifications/tools/list_changed"
        assert app.ask("tools/list")["result"]["tools"]
    finally: app.close(); c.shutdown()


def test_link_refuses_wrong_token_and_wrong_server(ctrl, tmp_path):
    app = App(tmp_path, "pp_wrong")
    try: assert "unknown or expired token" in app.start()["error"]["message"]
    finally: app.close()
    other = Vault(tmp_path / "other.pp"); other.create(PW)
    certs.publish(str(tmp_path), ctrl.srv.url, certs.ensure_ca(other)["cert"])          # something else answers at PatchPilot's address
    app = App(tmp_path, ctrl.v.create_agent("claude", "*", 1))
    try: assert "is not PatchPilot" in app.start()["error"]["message"]
    finally: app.close()
