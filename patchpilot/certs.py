"""Certificates for the MCP server's HTTPS address. PatchPilot is its own small certificate authority (CA), so nothing has to be bought.
- The CA's private key lives only inside the encrypted vault. Server keys are made fresh at every start and touch the disk only encrypted,
  with a password that is never stored, and only while they are being loaded.
- The CA is limited to this PC's own names and to private addresses. Even a stolen CA key could not be used to fake a website.
- Only the CA's certificate, which is public, is written to a file, so that other apps and devices can be told to trust it."""
import contextlib, datetime, ipaddress, json, os, secrets, shutil, socket, ssl, subprocess, tempfile
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from .vault import VaultError, put

CA_FILE, LINK_FILE = "patchpilot-ca.crt", "link.json"
SUFFIXES = ("local", "lan", "home", "home.arpa", "localdomain", "fritz.box")
PRIVATE = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7")
DAY = datetime.timedelta(days=1)


def pc_name():
    if os.name != "nt":
        from . import unix
        return unix.pc_name()
    return socket.gethostname().lower()


def own_names():
    """Names under which this PC may be reached: itself, and its name with the endings home networks use."""
    me = pc_name()
    return ["localhost", me, *(f"{me}.{s}" for s in SUFFIXES)]


def _dns():
    return [x509.DNSName(n) for n in own_names() if n.isascii()]


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _usage(**on):
    keys = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{k: on.get(k, False) for k in keys})


def _pem(cert):
    return cert.public_bytes(ser.Encoding.PEM).decode()


def ensure_ca(v):
    """This vault's CA as {"pc", "cert", "key"}; made on first use, and again if the PC was renamed or the CA is about to expire."""
    with v.lock:
        if v.locked: raise VaultError("PatchPilot is locked")
        t = v.data.get("tls")
        if t and t["pc"] == pc_name() and x509.load_pem_x509_certificate(t["cert"].encode()).not_valid_after_utc > _now() + 30 * DAY:
            return t
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PatchPilot"),
                          x509.NameAttribute(NameOID.COMMON_NAME, f"PatchPilot on {pc_name()}"[:64])])
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        limits = [*_dns(), *(x509.IPAddress(ipaddress.ip_network(n)) for n in PRIVATE)]
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(_now() - DAY).not_valid_after(_now() + 3650 * DAY)
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(_usage(key_cert_sign=True, crl_sign=True), critical=True)
                .add_extension(x509.NameConstraints(permitted_subtrees=limits, excluded_subtrees=None), critical=True)
                .add_extension(ski, critical=False)
                .sign(key, hashes.SHA256()))
        t = v.data["tls"] = {"pc": pc_name(), "cert": _pem(cert),
                             "key": key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()}
        v.save()
        return t


@contextlib.contextmanager
def issued(v, ips=()):
    """A fresh server certificate for this PC as (certificate file, encrypted key file, password). The files are gone afterwards."""
    t = ensure_ca(v)
    ca, ca_key = x509.load_pem_x509_certificate(t["cert"].encode()), ser.load_pem_private_key(t["key"].encode(), None)
    key = ec.generate_private_key(ec.SECP256R1())
    names = [*_dns(), *(x509.IPAddress(ipaddress.ip_address(i)) for i in dict.fromkeys(("127.0.0.1", "::1", *ips)))]
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PatchPilot MCP server")]))
            .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(_now() - DAY).not_valid_after(_now() + 365 * DAY)
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(_usage(digital_signature=True), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pw = secrets.token_urlsafe(32)
    d = tempfile.mkdtemp(prefix="pp-tls-")
    try:
        cf, kf = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
        with open(cf, "w") as f: f.write(_pem(cert) + t["cert"])
        with open(kf, "wb") as f:
            f.write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(pw.encode())))
        yield cf, kf, pw
    finally:
        shutil.rmtree(d, ignore_errors=True)


def publish(appdir, url, ca):
    """Write what apps on this PC need to connect: the public CA certificate, and the current address for `PatchPilot.exe --link`."""
    os.makedirs(appdir, exist_ok=True)
    for name, text in ((CA_FILE, ca), (LINK_FILE, json.dumps({"url": url, "ca": ca}))):
        tmp = os.path.join(appdir, name + ".tmp")
        with open(tmp, "w", encoding="ascii", newline="\n") as f: f.write(text)
        put(tmp, os.path.join(appdir, name))


# ---- trust on this PC (Windows certificate store of the signed-in user; Windows itself asks the user to confirm)
def is_trusted(ca):
    if not ca: return False
    if os.name != "nt":
        from . import unix
        return unix.is_trusted(ca)
    der = ssl.PEM_cert_to_DER_cert(ca)
    return any(c == der for c, _, _ in ssl.enum_certificates("ROOT"))


def _certutil(*args):
    if os.name != "nt": raise VaultError("This works on Windows only")
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "certutil.exe")
    try: subprocess.run([exe, "-user", *args], capture_output=True, timeout=180, creationflags=0x08000000)
    except subprocess.TimeoutExpired: raise VaultError("Windows got no answer to its question. Try again.") from None


def trust(ca, path):
    if os.name != "nt":
        from . import unix
        return unix.trust(ca, path)
    if not is_trusted(ca): _certutil("-addstore", "Root", path)
    if not is_trusted(ca): raise VaultError("The certificate is not trusted: the Windows question was answered with No, or Windows refused it.")


def untrust(ca):
    if os.name != "nt":
        from . import unix
        return unix.untrust(ca)
    if is_trusted(ca):
        _certutil("-delstore", "Root", x509.load_pem_x509_certificate(ca.encode()).fingerprint(hashes.SHA1()).hex())
    if is_trusted(ca): raise VaultError("Windows still trusts the certificate: its question was answered with No, or an administrator installed it.")
