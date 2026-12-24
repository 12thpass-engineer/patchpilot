"""Windows Remote Management (WinRM), the other way to reach Windows machines besides SSH. Same commands, same results as ssh.py.
Port 5986 is HTTPS; the machine's own certificate is pinned on first contact, like an SSH host key, so it does not have to be trusted
anywhere. Port 5985 is HTTP, where every message is encrypted with the login itself. Basic login, which sends the password, is never used."""
import hashlib, socket, ssl, time

HTTP_PORT = 5985


def uses(host):
    return (host.get("extra") or {}).get("conn") == "winrm"


def certificate(address, port, timeout=12):
    """Fingerprint of the certificate the machine shows."""
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((address, port), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=address) as t:
        return "SHA256:" + hashlib.sha256(t.getpeercert(True)).hexdigest()


def _pin(transport, fingerprint):
    """Make every connection of this transport, also later ones, insist on the pinned certificate. Checked before the login is sent."""
    from requests.adapters import HTTPAdapter

    class Pinned(HTTPAdapter):
        def init_poolmanager(self, *a, **kw):
            super().init_poolmanager(*a, assert_fingerprint=fingerprint.split(":", 1)[1], assert_hostname=False, **kw)
    build = transport._build_session

    def pinned():
        s = build(); s.mount("https://", Pinned()); return s
    transport._build_session = pinned


def _open(host, timeout=15):
    from pypsrp.wsman import WSMan
    if not host.get("password"): raise ConnectionError("WinRM needs the Windows password")
    tls = int(host["port"]) != HTTP_PORT
    if tls:
        now = certificate(host["address"], host["port"], timeout)
        if host.get("fingerprint") is None: host["fingerprint"] = now
        elif host["fingerprint"] != now: raise ConnectionError(f"HOST KEY CHANGED ({now}); refusing to connect")
    w = WSMan(host["address"], port=int(host["port"]), username=host["user"], password=host["password"], ssl=tls, auth="negotiate",
              encryption="auto" if tls else "always", cert_validation=False, connection_timeout=timeout, no_proxy=True,
              operation_timeout=75, read_timeout=90)      # the first login of an account can take a minute: Windows builds its profile then
    if tls: _pin(w.transport, host["fingerprint"])
    return w


def _plain(e, host):
    """The machine's refusal in words that help."""
    from pypsrp.exceptions import AuthenticationError, WinRMTransportError
    import requests
    where = f"{host['address']} port {host['port']}"
    if isinstance(e, AuthenticationError) or isinstance(e, WinRMTransportError) and getattr(e, "code", 0) == 401:
        return ConnectionError(f"WinRM authentication failed on {where}. Check the user name and password; the user must be an administrator on that PC")
    if isinstance(e, requests.exceptions.SSLError): return ConnectionError(f"HOST KEY CHANGED on {where}; refusing to log in")
    if isinstance(e, (requests.exceptions.ConnectionError, requests.exceptions.Timeout, TimeoutError, ConnectionRefusedError, socket.gaierror)):
        return ConnectionError(f"WinRM does not answer on {where}. Is it switched on, and allowed in that PC's firewall?")
    return e


def _run(host, command, timeout, limit):
    from pypsrp.shell import CommandState, Process, SignalCode, WinRS
    started, late = False, None
    try:
        with _open(host) as w, WinRS(w, codepage=65001) as shell:
            p = Process(shell, command); started = True; p.begin_invoke()      # sent once, never again
            end, cut = time.time() + timeout, False
            while p.state != CommandState.DONE:
                p.poll_invoke(timeout=max(1, min(20, int(end - time.time()))))
                if limit:
                    for k in ("stdout", "stderr"):
                        if len(getattr(p, k)) > limit: setattr(p, k, getattr(p, k)[-limit:]); cut = True
                if time.time() > end:
                    try: p.signal(SignalCode.TERMINATE)
                    except Exception: pass
                    late = TimeoutError(f"no result after {timeout} seconds; it may still be running on the machine. Output so far: "
                                       + (p.stdout + p.stderr).decode(errors="replace")[-2000:])
                    raise late
            if p.rc is None: raise EOFError("the command ended without an exit code, so it may not have finished")
            rc = p.rc - 2**32 if p.rc >= 2**31 else p.rc          # Windows counts exit codes without a sign; SSH shows them signed
            out = p.stdout.decode(errors="replace")
            return rc, ("[earlier output left out]\n" + out if cut else out), p.stderr.decode(errors="replace")
    except Exception as e:
        if late: raise late from None            # also when closing the session failed after that
        better = _plain(e, host)
        if better is e: raise
        if started: raise EOFError("the connection was lost while the command was running; it may or may not have finished") from None
        raise better from None


def run(host, command, timeout=120):
    return _run(host, command, timeout, 0)


def run_limited(host, command, timeout=120, limit=200_000):
    return _run(host, command, timeout, limit)


def probe(host, timeout=12):
    """Connection test before a machine is saved. Returns (ok, message, fingerprint)."""
    h = dict(host, fingerprint=None)
    try:
        rc, out, _ = _run(h, "echo ok", timeout * 3, 0)
        return ("ok" in out, "WinRM connection succeeded" if "ok" in out else "Connected, but the test command gave no answer.", h["fingerprint"])
    except Exception as e:
        return False, str(e) if isinstance(e, ConnectionError) else f"{type(e).__name__}: {e}", h["fingerprint"]


def self_check():
    """Is everything this module needs inside the .exe? Builds a login message without connecting anywhere."""
    import spnego
    from pypsrp.shell import Process, WinRS                       # noqa: F401
    from pypsrp.wsman import WSMan
    WSMan("127.0.0.1", ssl=False, username="u", password="p", encryption="always").close()
    return bool(spnego.client("u", "p", hostname="127.0.0.1", service="http", protocol="ntlm").step())
