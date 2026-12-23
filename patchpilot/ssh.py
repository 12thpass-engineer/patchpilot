import io, hashlib, base64, threading, time
import paramiko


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


def run(host: dict, command: str, timeout=120):
    for attempt in (0, 1):
        c = _client(host, fresh=attempt == 1)
        try:
            _, o, e = c.exec_command(command, timeout=timeout)
            out, err, rc = o.read().decode(errors="replace"), e.read().decode(errors="replace"), o.channel.recv_exit_status()
            return rc, out, err
        except (paramiko.SSHException, EOFError, OSError):
            if attempt == 1: raise          # a stale pooled connection gets one clean retry


def probe(host: dict, timeout=12):
    """One-shot SSH connectivity test (not pooled). Returns (ok, message, fingerprint)."""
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
        _, o, e = c.exec_command("echo ok", timeout=timeout)
        out = o.read().decode(errors="replace")
        if "ok" in out:
            return True, "SSH connection succeeded", seen["fp"]
        return False, "Connected, but test command returned unexpected output.", seen["fp"]
    except Exception as ex:
        return False, f"{type(ex).__name__}: {ex}", seen["fp"]
    finally:
        try: c.close()
        except Exception: pass
