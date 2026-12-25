import io, hashlib, base64, threading, time
import paramiko
from . import winrm


class PinPolicy(paramiko.MissingHostKeyPolicy):
    """Trust-on-first-use: pin the host key fingerprint in the vault, reject changes."""
    def __init__(self, host): self.host = host
    def missing_host_key(self, client, hostname, key):
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        if self.host["fingerprint"] is None:
            self.host["fingerprint"] = fp
        elif self.host["fingerprint"] != fp:
            raise paramiko.SSHException(f"HOST KEY CHANGED ({fp}); refusing to connect")


# One live connection per machine is reused for the commands of a scan or patch (a fresh login per command was the slow part).
_pool, _plock, IDLE = {}, threading.Lock(), 60


def _key(host):
    return (host["address"], host["port"], host["user"], hash(host.get("password")), hash(host.get("key_pem")))


def _connect(host):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(PinPolicy(host))
    pkey = None
    if host.get("key_pem"):
        for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
            try: pkey = cls.from_private_key(io.StringIO(host["key_pem"])); break
            except Exception: continue
    c.connect(host["address"], port=host["port"], username=host["user"], password=host.get("password"),
              pkey=pkey, timeout=15, look_for_keys=False, allow_agent=False)
    return c


def _client(host, fresh=False):
    k = _key(host)
    with _plock:
        for old in [x for x, (cl, t) in _pool.items() if time.time() - t > IDLE]:
            try: _pool.pop(old)[0].close()
            except Exception: pass
        ent = _pool.get(k)
        if ent and not fresh:
            tr = ent[0].get_transport()
            if tr is not None and tr.is_active():
                _pool[k] = (ent[0], time.time()); return ent[0]
        if ent:
            try: ent[0].close()
            except Exception: pass
    c = _connect(host)
    with _plock: _pool[k] = (c, time.time())
    return c


def close_all():
    with _plock:
        for cl, _ in _pool.values():
            try: cl.close()
            except Exception: pass
        _pool.clear()


def forget(host):
    """Drop the kept connection to one machine, for example because it is restarting."""
    with _plock: ent = _pool.pop(_key(host), None)
    if ent:
        try: ent[0].close()
        except Exception: pass


def run(host: dict, command: str, timeout=120):
    if winrm.uses(host): return winrm.run(host, command, timeout)
    for attempt in (0, 1):
        c = _client(host, fresh=attempt == 1)
        try:
            _, o, e = c.exec_command(command, timeout=timeout)
        except (paramiko.SSHException, EOFError, OSError):
            if attempt == 1: raise
            continue                        # a stale pooled connection gets one clean retry: nothing has started yet
        # From here on the command may be running, so a lost connection is an error and never a reason to run it again.
        return _collect(o, e)


def _collect(o, e):
    out, err = o.read().decode(errors="replace"), e.read().decode(errors="replace")
    return o.channel.recv_exit_status(), out, err


def run_limited(host: dict, command: str, timeout=120, limit=200_000):
    """One command for an AI app: started at most once, one deadline for the whole run, and only the end of long output is kept."""
    if winrm.uses(host): return winrm.run_limited(host, command, timeout, limit)
    for attempt in (0, 1):
        try:
            ch = _client(host, fresh=attempt == 1).get_transport().open_session(timeout=15); break
        except (paramiko.SSHException, EOFError, OSError):
            if attempt == 1: raise
    buf, cut, end, exited = {"o": b"", "e": b""}, False, time.time() + timeout, None

    def text():
        t = buf["o"].decode(errors="replace"), buf["e"].decode(errors="replace")
        return ("[earlier output left out]\n" + t[0] if cut else t[0]), t[1]
    try:
        ch.exec_command(command)
        ch.shutdown_write()                 # no keyboard: a command that waits for input gets end-of-file instead of hanging
        while True:
            got = False
            for k, ready, recv in (("o", ch.recv_ready, ch.recv), ("e", ch.recv_stderr_ready, ch.recv_stderr)):
                if ready():
                    got = True; buf[k] += recv(65536)
                    if len(buf[k]) > limit: buf[k] = buf[k][-limit:]; cut = True
            if ch.exit_status_ready():
                exited = exited or time.time()
                # background jobs can keep the output open after the command itself has finished
                if not got and (ch.eof_received or time.time() - exited > 1): break
            elif ch.closed and not got:
                raise EOFError("the connection was lost while the command was running; it may or may not have finished")
            if time.time() > end:
                raise TimeoutError(f"no result after {timeout} seconds; it may still be running on the machine. Output so far: " + "".join(text())[-2000:])
            if not got: time.sleep(0.03)
        rc = ch.recv_exit_status()
        if rc == -1:                        # paramiko's "never told": not a result, and never to be shown as one
            raise EOFError("the command ended without an exit code: the connection was lost or the command was killed, "
                           "so it may not have finished. Output so far: " + "".join(text())[-2000:])
        return (rc, *text())
    finally:
        ch.close()


def probe(host: dict, timeout=12):
    """One-shot SSH connectivity test (not pooled). Returns (ok, message, fingerprint)."""
    if winrm.uses(host): return winrm.probe(host, timeout)
    seen = {"fp": None}

    class CapturePolicy(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):
            seen["fp"] = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")

    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(CapturePolicy())
    pkey = None
    if host.get("key_pem"):
        for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
            try: pkey = cls.from_private_key(io.StringIO(host["key_pem"])); break
            except Exception: continue
        if pkey is None:
            return False, "Could not parse the provided SSH private key.", None
    try:
        c.connect(host["address"], port=int(host.get("port", 22)), username=host.get("user", "root"),
                  password=host.get("password"), pkey=pkey, timeout=timeout, look_for_keys=False, allow_agent=False)
        _, o, e = c.exec_command(":put ok" if host.get("kind") == "mikrotik" else "echo ok", timeout=timeout)
        out = o.read().decode(errors="replace")
        if "ok" in out:
            return True, "SSH connection succeeded", seen["fp"]
        return False, "Connected, but test command returned unexpected output.", seen["fp"]
    except Exception as ex:
        return False, f"{type(ex).__name__}: {ex}", seen["fp"]
    finally:
        try: c.close()
        except Exception: pass
