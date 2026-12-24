"""`PatchPilot.exe --link`: lets AI apps that start their MCP servers themselves (the Claude desktop app, Antigravity) use the running PatchPilot.
It passes messages between the app (stdin/stdout, one JSON message per line) and PatchPilot's HTTPS address on this PC, and accepts only
PatchPilot's own certificate, so nothing has to be trusted in Windows. The token comes from the app's config (PATCHPILOT_TOKEN) and all
checks are made by PatchPilot, as for any other app. Standard library only, so it starts quickly."""
import json, os, ssl, sys, threading, time, urllib.error, urllib.request

CLOSED = "PatchPilot is not open or is locked. Ask the owner to open and unlock PatchPilot on this PC, then try again."


class Unavailable(Exception):
    pass


def folder():
    """PatchPilot's own folder. PATCHPILOT_DIR gives it another one, for example to try things out beside the real setup."""
    return os.environ.get("PATCHPILOT_DIR") or os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "PatchPilot")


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
        self.out, self.token, self.where = out, token, where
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
        hdr = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Authorization": f"Bearer {self.token}"}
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
