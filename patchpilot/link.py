"""`PatchPilot.exe --link`: lets AI apps that start their MCP servers themselves (Claude, Antigravity and most others) use the running PatchPilot.
It passes messages between the app (stdin/stdout, one JSON message per line) and PatchPilot's HTTPS address on this PC, and accepts only
PatchPilot's own certificate, so nothing has to be trusted in Windows. The token comes from the app's config (PATCHPILOT_TOKEN) and all
checks are made by PatchPilot, as for any other app. The app's own key (see pairing.py) is made here, at random, and kept in a file that only
this Windows account can open; it never shows up in a chat or in the app's config. Standard library only, so it starts quickly."""
import ctypes, hashlib, json, os, secrets, ssl, sys, threading, time, urllib.error, urllib.request

CLOSED = "PatchPilot is not open or is locked. Ask the owner to open and unlock PatchPilot on this PC, then try again."


class Unavailable(Exception):
    pass


def folder():
    """PatchPilot's own folder. PATCHPILOT_DIR gives it another one, for example to try things out beside the real setup."""
    if os.name != "nt" and not os.environ.get("PATCHPILOT_DIR"):
        from . import unix
        return unix.folder()
    return os.environ.get("PATCHPILOT_DIR") or os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "PatchPilot")


def key_file(where, token_hash):
    return os.path.join(where, "apps", token_hash[:32] + ".key")


def _dpapi(name, data, extra):
    """Encrypt or decrypt with this Windows account's own key."""
    class Blob(ctypes.Structure): _fields_ = [("n", ctypes.c_ulong), ("p", ctypes.POINTER(ctypes.c_char))]
    blob = lambda b: Blob(len(b), ctypes.cast(ctypes.create_string_buffer(b, len(b)), ctypes.POINTER(ctypes.c_char)))
    out = Blob()
    if not getattr(ctypes.WinDLL("crypt32"), name)(ctypes.byref(blob(data)), None, ctypes.byref(blob(extra)), None, None, 1, ctypes.byref(out)):
        raise OSError(name)
    try: return ctypes.string_at(out.p, out.n)
    finally: ctypes.WinDLL("kernel32").LocalFree(ctypes.cast(out.p, ctypes.c_void_p))


def own_key(token, where):
    """The app's own key that belongs to this token: made on first use, the same one from then on. "" if Windows cannot protect it."""
    path, win = key_file(where, hashlib.sha256(token.encode()).hexdigest()), os.name == "nt"
    try:
        for _ in range(20):
            try:
                with open(path, "rb") as f: data = f.read()
                if data: return (_dpapi("CryptUnprotectData", data, token.encode()) if win else data).decode("ascii")
            except FileNotFoundError:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                new = secrets.token_urlsafe(32)
                data = _dpapi("CryptProtectData", new.encode(), token.encode()) if win else new.encode()
                try: fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
                except FileExistsError: continue
                with os.fdopen(fd, "wb") as f: f.write(data)
                return new
            time.sleep(0.05)                     # another link process is just writing it
    except (OSError, ValueError): pass
    return ""


def streams():
    """stdin and stdout as binary files. The .exe has no console, so Python does not set them up; Windows still hands them over."""
    if sys.stdin is not None and sys.stdout is not None:
        return sys.stdin.buffer, sys.stdout.buffer
    import ctypes, msvcrt
    k = ctypes.windll.kernel32
    k.GetStdHandle.restype = ctypes.c_void_p
    return (os.fdopen(msvcrt.open_osfhandle(k.GetStdHandle(-10), os.O_RDONLY), "rb"),
            os.fdopen(msvcrt.open_osfhandle(k.GetStdHandle(-11), os.O_WRONLY), "wb", 0))


class Link:
    def __init__(self, out, token, where):
        own = own_key(token, where) if token else ""
        self.out, self.token, self.where = out, f"{token}.{own}" if own else token, where
        self.lock = threading.Lock()
        self.version = None                      # protocol version both sides agreed on
        self.waiting = False

    def send(self, msg):
        with self.lock:
            self.out.write(json.dumps(msg).encode() + b"\n"); self.out.flush()

    def post(self, msg, timeout=900):
        """Send one message to PatchPilot and yield what comes back."""
        try:                                     # read every time: the address can change when PatchPilot restarts
            with open(os.path.join(self.where, "link.json"), encoding="ascii") as f: at = json.load(f)
        except (OSError, ValueError): raise Unavailable from None
        hdr = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Authorization": f"Bearer {self.token}", "X-PatchPilot-Link": "1"}
        if self.version: hdr["MCP-Protocol-Version"] = self.version
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPSHandler(context=ssl.create_default_context(cadata=at["ca"])))
        try: r = opener.open(urllib.request.Request(at["url"], json.dumps(msg).encode(), hdr), timeout=timeout)
        except urllib.error.HTTPError as e:
            if e.code == 503: raise Unavailable from None
            raise RuntimeError(e.read(2000).decode("utf-8", "replace") or f"HTTP {e.code}") from None
        except OSError as e:
            if isinstance(getattr(e, "reason", e), ssl.SSLCertVerificationError):
                raise RuntimeError("the program at PatchPilot's address is not PatchPilot") from None
            raise Unavailable from None
        with r:
            if "event-stream" in r.headers.get("Content-Type", ""):
                for line in r:
                    if line.startswith(b"data:") and line[5:].strip(): yield json.loads(line[5:])
            else:
                body = r.read().strip()
                if body: yield json.loads(body)

    def handle(self, msg):
        method, id = (msg.get("method"), msg.get("id")) if isinstance(msg, dict) else (None, None)
        try:
            for back in self.post(msg):
                if method == "initialize" and isinstance(back, dict): self.version = back.get("result", {}).get("protocolVersion")
                self.send(back)
        except Unavailable:
            if id is None: return
            # Stay connected while PatchPilot is closed, and tell the app as soon as the tools are there
            if method == "initialize":
                self.send({"jsonrpc": "2.0", "id": id, "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {"listChanged": True}},
                                                                  "serverInfo": {"name": "patchpilot", "version": "1"}, "instructions": CLOSED}})
            elif method == "tools/list":
                self.send({"jsonrpc": "2.0", "id": id, "result": {"tools": []}}); self.watch()
            else: self.send({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": CLOSED}})
        except Exception as e:
            if id is not None: self.send({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": f"PatchPilot: {e}"}})

    def watch(self):
        with self.lock:
            if self.waiting: return
            self.waiting = True

        def run():
            while True:
                time.sleep(3)
                try: list(self.post({"jsonrpc": "2.0", "id": "pp-ping", "method": "ping"}, 10))
                except Unavailable: continue
                except Exception: pass           # it answers; what is wrong shows up in the next request
                self.waiting = False
                self.send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}); return
        threading.Thread(target=run, daemon=True).start()


def main():
    try:
        inp, out = streams()
        link = Link(out, os.environ.get("PATCHPILOT_TOKEN", ""), folder())
        work = []
        for line in inp:
            try: msg = json.loads(line)
            except ValueError: continue
            if isinstance(msg, dict) and msg.get("method") == "initialize":
                link.handle(msg); continue       # what comes next depends on it
            t = threading.Thread(target=link.handle, args=(msg,), daemon=True); t.start()
            work = [w for w in work if w.is_alive()] + [t]
        end = time.time() + 5                    # the app has closed the connection: let last answers out, then go
        for t in work: t.join(max(0, end - time.time()))
    except Exception:
        pass                                     # the app went away; a windowed .exe must never open an error box here


if __name__ == "__main__": main()
