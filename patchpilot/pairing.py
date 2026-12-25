"""Connecting an AI app in a way that its token works for this one app only.
1. The owner makes an invitation and gives it to the app: a token that is good for nothing but saying hello, once, within half an hour.
2. The app says hello with that token and with a key of its own, which nobody shows to anybody. PatchPilot looks up who is calling: which
   program on this PC, or which device in the network.
3. The owner sees who says hello, gives the app a name and decides what it may do.
From then on the token only works together with the app's own key, and only from the program or the device that said hello. Whoever finds the
token in a chat, a screenshot or a config file cannot use it, and the owner is told about the attempt.
What this cannot stop: a program that already runs under the owner's own Windows account and takes over the app itself."""
import hashlib, hmac, re, threading, time
from .words import say

TTL = 30 * 60                                                    # an invitation nobody has used
WAIT_TOLD = 600                                                  # tell the owner about the same stranger once in ten minutes
OWN_KEY = re.compile(r"[\w~+/=-]{24,200}", re.A)
KNOWN = {"claude-code": "Claude Code", "claude-ai": "Claude", "claude-desktop": "Claude", "codex-mcp-client": "Codex", "gemini-cli-mcp-client": "Gemini CLI",
         "cursor-vscode": "Cursor", "antigravity-client": "Antigravity", "visual studio code": "VS Code"}


def split(bearer):
    """'token.own key' -> (token, own key)"""
    tok, _, own = bearer.partition(".")
    return tok, own


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest() if text else ""


def _word(x, most=60):
    """Something an app says about itself, safe to show."""
    return re.sub(r"[^\w .()/+-]", "", str(x or ""))[:most].strip()


def introduce(msg, agent=""):
    """Name and version from an app's first message: in the older protocol as clientInfo, in the newer one beside every request."""
    p = msg.get("params") if isinstance(msg, dict) else None
    p = p if isinstance(p, dict) else {}
    meta = p.get("_meta") if isinstance(p.get("_meta"), dict) else {}
    info = p.get("clientInfo") or meta.get("io.modelcontextprotocol/clientInfo")
    if not isinstance(info, dict): return {}
    name = _word(info.get("name"))
    return {"app": _word(info.get("title")) or KNOWN.get(name.lower(), name), "version": _word(info.get("version"), 20)}


def place(who):
    """'claude.exe on this PC', 'the device 10.0.0.8'"""
    if who["where"] == "here": return say(f"{who['program'] or 'an unknown program'} on this PC")
    return "another device, through a proxy" if who["where"] == "proxy" else f"the device {who['where']}"


def differs(lock, who):
    """Why this caller is not the app a token belongs to, or ''."""
    if who["where"] != lock["where"] or lock["program"] and who["program"] != lock["program"]: return f"from {place(who)}, but it belongs to {place(lock)}"
    if lock["key"] and not hmac.compare_digest(lock["key"], who["key"]): return f"from {place(who)} without the app's own key"
    return ""


class Pairing:
    """Invitations that are open, and strangers the owner was told about. Kept in memory only: they end when PatchPilot closes."""
    def __init__(self):
        self.open, self._told, self._lock = {}, {}, threading.RLock()

    def invite(self, key, network):
        """key: hash of the new token. An older invitation that nobody has used is void now."""
        now = int(time.time())
        with self._lock:
            self.open = {k: i for k, i in self.open.items() if i["hello"]}
            self.open[key] = {"t": now, "expires": now + TTL, "network": bool(network), "hello": None}
            return dict(self.open[key])

    def get(self, key):
        with self._lock:
            i = self.open.get(key) if key else None
            if i and not i["hello"] and i["expires"] < time.time(): del self.open[key]; return None
            return i

    def drop(self, key):
        with self._lock: return self.open.pop(key, None)

    def clear(self):
        with self._lock: self.open = {}

    def hello(self, key, who, about):
        """The first app that says hello gets the invitation. Returns '' or why it does not."""
        with self._lock:
            i = self.get(key)
            if i is None: return "this invitation is over; ask the owner for a new one"
            if i["hello"]:
                if differs(i["hello"], who) or not i["hello"]["key"] and who["key"]: return "another app has already used this invitation"
                for k, x in about.items():
                    if x and not i["hello"][k]: i["hello"][k] = x
                return ""
            if (who["where"] != "here") != i["network"]:
                return "this invitation is for an app on another device" if i["network"] else say("this invitation is for an app on the PC that runs PatchPilot")
            i["hello"] = {**who, "app": "", "version": "", "t": int(time.time()), **about}
            return ""

    def public(self):
        """For the window: what is open and who said hello. No token and no key."""
        with self._lock:
            return [{"id": k, "t": i["t"], "expires": i["expires"], "network": i["network"],
                     "hello": {**{x: i["hello"][x] for x in ("where", "program", "app", "version", "t")}, "key": bool(i["hello"]["key"]), "place": place(i["hello"])} if i["hello"] else None}
                    for k, i in list(self.open.items()) if self.get(k)]

    def tell(self, key, who):
        """Should the owner be told about this stranger now?"""
        with self._lock:
            what, now = (key, who["where"], who["program"], bool(who["key"])), time.time()
            if now - self._told.get(what, 0) < WAIT_TOLD: return False
            if len(self._told) > 500: self._told.clear()
            self._told[what] = now
            return True
