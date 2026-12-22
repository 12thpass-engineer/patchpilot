import io, hashlib, base64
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


def run(host: dict, command: str, timeout=120):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(PinPolicy(host))
    pkey = None
    if host.get("key_pem"):
        for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
            try: pkey = cls.from_private_key(io.StringIO(host["key_pem"])); break
            except Exception: continue
    c.connect(host["address"], port=host["port"], username=host["user"], password=host.get("password"),
              pkey=pkey, timeout=15, look_for_keys=False, allow_agent=False)
    try:
        _, o, e = c.exec_command(command, timeout=timeout)
        out, err, rc = o.read().decode(errors="replace"), e.read().decode(errors="replace"), o.channel.recv_exit_status()
        return rc, out, err
    finally:
        c.close()
