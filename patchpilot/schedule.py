"""Planned updates and restarts, like a small update server: which machines, what to install, when, and what came of it.
PatchPilot does the work itself, so it has to be open at that time and this PC awake. Making a schedule is the owner's approval for everything
it does; an AI app can only propose one. Machines are done in an order that cannot cut the work off: containers first, then other machines,
then the Proxmox hosts they run on, routers last. The PC PatchPilot runs on is never restarted."""
import contextlib, concurrent.futures, ctypes, datetime, json, logging, os, re, socket, threading, time, uuid
from . import certs, engine, sorting
from .words import say
from .vault import VaultError

log = logging.getLogger("patchpilot.schedule")
DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
NTH = {1: "first", 2: "second", 3: "third", 4: "fourth", -1: "last"}
EVERY, RESTART, HOURS, TOGETHER = ("day", "week", "month", "once"), ("no", "needed", "always"), (0, 1, 2, 3, 4, 6, 8, 12), (1, 2, 4, 8)
ROUTERS = ("openwrt", "opnsense", "pfsense", "mikrotik", "unifi")
KEEP_RUNS = 60
GAP = 120                                        # no sign of life for this long: PatchPilot was closed or this PC asleep
WAIT, PAUSE = 20, 10                             # seconds after a restart until the first look, and between two looks


class Skip(VaultError):
    """This machine is left out on purpose; that is not a failure."""


class Unreached(VaultError):
    """Nothing could be done there, and nothing was changed. A failure, but no reason to leave the other machines alone."""


# ---------- when
def day_number(text):
    t = str(text).strip().lower()
    for i, d in enumerate(DAYS):
        if len(t) > 1 and d.lower().startswith(t): return i
    raise VaultError(f"unknown day of the week '{text}'")


def _when(w):
    every = w.get("every")
    if every not in EVERY: raise VaultError("Choose how often it runs")
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", str(w.get("time") or "").strip())
    if not m: raise VaultError("Enter the time in hours and minutes, for example 03:00")
    out = {"every": every, "time": f"{int(m[1]):02d}:{m[2]}"}
    try:
        if every == "week":
            out["days"] = sorted({int(d) for d in w.get("days") or []})
            if not out["days"] or out["days"][0] < 0 or out["days"][-1] > 6: raise VaultError("Choose at least one day of the week")
        elif every == "month":
            out["nth"], out["day"] = int(w.get("nth", 1)), int(w.get("day", 6))
            if out["nth"] not in NTH or not 0 <= out["day"] <= 6: raise VaultError("Choose a day of the month")
        elif every == "once": out["date"] = datetime.date.fromisoformat(str(w.get("date") or "")).isoformat()
    except (ValueError, TypeError): raise VaultError("Choose a date" if every == "once" else "Choose a day") from None
    return out


def next_run(w, after):
    """The next time this is due, in the local time of this PC (also across the change to summer time). None: never again."""
    h, m = map(int, w["time"].split(":"))
    day = datetime.date.fromtimestamp(after)
    for _ in range(0, 62):
        fits = {"day": True, "week": day.weekday() in w.get("days", ()), "once": day.isoformat() == w.get("date"),
                "month": day.weekday() == w.get("day") and (w.get("nth") == (day.day - 1) // 7 + 1 or w.get("nth") == -1 and (day + datetime.timedelta(7)).month != day.month)}[w["every"]]
        if fits and (t := datetime.datetime(day.year, day.month, day.day, h, m).timestamp()) > after: return int(t)
        day = datetime.date.fromisoformat(w["date"]) if w["every"] == "once" and day.isoformat() < w["date"] else day + datetime.timedelta(1)
    return None


def _and(words):
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def when_text(w):
    at = f"at {w['time']}"
    if w["every"] == "day" or w["every"] == "week" and len(w["days"]) == 7: return f"every day {at}"
    if w["every"] == "week": return f"Monday to Friday {at}" if w["days"] == [0, 1, 2, 3, 4] else f"every {_and([DAYS[d] for d in w['days']])} {at}"
    if w["every"] == "month": return f"on the {NTH[w['nth']]} {DAYS[w['day']]} of the month {at}"
    d = datetime.date.fromisoformat(w["date"]); return f"once on {d.day} {d:%B} {d.year} {at}"


def what_text(s):
    age = f" that are at least {s['age']} days old" if s["age"] else ""
    out = []
    if s["patch"]:
        what = _and([sorting.CATS[c][3] for c in s["cats"]]) if s["cats"] else "all updates"
        out.append(f"install {what}{age}{', also for containers and app stores' if s['apps'] else ''}")
    if s["restart"] != "no": out.append("restart if needed" if s["restart"] == "needed" else "restart")
    return ", then ".join(out)


# ---------- which machines
def category(h):
    return {"windows": "windows", **dict.fromkeys(ROUTERS, "network"), "proxmox": "virtual", "docker": "virtual", "portainer": "virtual"}.get(h["kind"], "linux")


def members(v, s):
    """Names of the machines this schedule is for right now. Folders and types also take in machines that are added later."""
    hosts, out = v.data["hosts"], []
    for n, h in hosts.items():
        ex = h.get("extra") or {}
        group = ex.get("group") or ((hosts.get(ex.get("parent")) or {}).get("extra") or {}).get("group") or ""
        if h["kind"] != "portainer" and (s["all"] or n in s["hosts"] or group and group in s["groups"] or category(h) in s["types"]): out.append(n)
    return out


def this_pc(h):
    """Is this the PC PatchPilot runs on? Restarting it would end the work in the middle. PatchPilot only runs on Windows, so any other system
    that answers at an address of this PC is a virtual machine on it."""
    if os.name != "nt":
        from . import unix
        return h["kind"] not in ("windows", "portainer", *ROUTERS) and unix.own_ssh(h["address"], h.get("port"))
    if h["kind"] != "windows": return False
    a = str(h["address"]).lower()
    if a.startswith("127.") or a in ("::1", *certs.own_names()): return True
    try: return a in socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError: return False


def waves(v, names):
    """Groups of machines, one after the other: whatever others depend on comes later."""
    def rank(n):
        h = v.data["hosts"][n]
        return 4 if this_pc(h) else 3 if h["kind"] in ROUTERS else 2 if h["kind"] == "proxmox" else 0 if (h.get("extra") or {}).get("via") == "pct" else 1
    out = {}
    for n in names: out.setdefault(rank(n), []).append(n)
    return [out[r] for r in sorted(out)]


# ---------- the list of schedules
def save(v, given, by="you", sid=None):
    """Check and store a schedule. Returns its id."""
    old = v.data["schedules"].get(sid) if sid else None
    if sid and old is None: raise VaultError("This schedule is not there any more")
    name = " ".join(str(given.get("name") or "").split())
    if not name or len(name) > 60: raise VaultError("Give the schedule a name of up to 60 characters")
    if any(k != sid and x["name"].lower() == name.lower() for k, x in v.data["schedules"].items()): raise VaultError(f"There is already a schedule named '{name}'")
    pick = lambda k: [str(x) for x in dict.fromkeys(given.get(k) or [])]
    one = lambda k, allowed, default: given.get(k, default) if given.get(k, default) in allowed else default
    s = {"name": name, "by": old["by"] if old else by, "made": old["made"] if old else int(time.time()), "on": bool(given.get("on", True)), "when": _when(given.get("when") or {}),
         "all": bool(given.get("all")), "hosts": pick("hosts"), "groups": pick("groups"), "types": pick("types"),
         "patch": bool(given.get("patch", True)), "cats": pick("cats"), "apps": bool(given.get("apps")), "restart": one("restart", RESTART, "needed"),
         "hours": one("hours", HOURS, 0), "together": one("together", TOGETHER, 1), "stop": bool(given.get("stop", True)), "late": bool(given.get("late")), "locked": bool(given.get("locked", True))}
    try: s["age"] = max(0, min(365, int(given.get("age") or 0)))
    except (ValueError, TypeError): raise VaultError("Enter how many days as a number") from None
    if odd := [n for n in s["hosts"] if n not in v.data["hosts"]]: raise VaultError(f"There is no machine named {odd[0]}")
    if odd := [g for g in s["groups"] if g not in v.data["groups"]]: raise VaultError(f"There is no folder named {odd[0]}")
    if [t for t in s["types"] if t not in ("linux", "windows", "network", "virtual")]: raise VaultError("Unknown kind of machine")
    if [c for c in s["cats"] if c not in sorting.CATS or c == "optional"]: raise VaultError("Unknown category of updates")
    if not (s["all"] or s["hosts"] or s["groups"] or s["types"]): raise VaultError("Choose at least one machine")
    if not s["patch"] and s["restart"] == "no": raise VaultError("Choose what it should do: install updates, restart, or both")
    s["next"] = next_run(s["when"], time.time()) if s["on"] else None
    if s["on"] and s["next"] is None: raise VaultError("This time is already over")
    if given.get("proposed") and not s["on"]: s["proposed"] = True
    if old and "last" in old: s["last"] = old["last"]
    sid = sid or uuid.uuid4().hex[:8]
    with v.lock: v.data["schedules"][sid] = s
    v.log(f"schedule {'changed' if old else 'proposed' if s.get('proposed') else 'made'} by {by}: {name}, {when_text(s['when'])}, {what_text(s)}{'' if s['on'] else ' (off)'}")
    return sid


def switch(v, sid, on):
    s = v.data["schedules"].get(sid)
    if s is None: raise VaultError("This schedule is not there any more")
    if on and next_run(s["when"], time.time()) is None: raise VaultError("Its date is over. Choose a new one first.")
    with v.lock:
        s.update(on=bool(on), next=next_run(s["when"], time.time()) if on else None); s.pop("proposed", None)
    v.log(f"schedule {s['name']} turned {'on' if on else 'off'}")


def delete(v, sid):
    with v.lock: s = v.data["schedules"].pop(sid, None)
    if s: v.log(f"schedule deleted: {s['name']}")


def overview(v):
    """For AI apps."""
    return [{"name": s["name"], "state": "on" if s["on"] else "waiting for the owner" if s.get("proposed") else "off", "when": when_text(s["when"]), "what": what_text(s),
             "next_run": time.strftime("%Y-%m-%d %H:%M", time.localtime(s["next"])) if s.get("next") else None, "machines": members(v, s),
             "last_run": next(({"when": time.strftime("%Y-%m-%d %H:%M", time.localtime(r["t"])), "result": r["result"], "machines": r["hosts"]}
                               for r in reversed(v.data["runs"]) if r["sid"] == sid), None)} for sid, s in v.data["schedules"].items()]


def public(v):
    """For the window."""
    return [{**s, "id": sid, "when_text": when_text(s["when"]), "what_text": what_text(s), "machines": members(v, s)} for sid, s in v.data["schedules"].items()]


def next_locked(v):
    """The next run that has to work while the window is locked, or None. As long as there is one, the vault must stay open."""
    return min((s["next"] for s in v.data["schedules"].values() if s["on"] and s["locked"] and s.get("next")), default=None)


def fail_interrupted(v):
    """After unlocking: a run without an end was cut off by a lock, a crash or closing PatchPilot."""
    for r in v.data["runs"]:
        if r["end"] is None:
            r.update(end=int(time.time()), result="failed")
            for x in r["hosts"]:
                if x["status"] in ("waiting", "running"): x.update(status="failed", text="interrupted: PatchPilot was locked or closed. Scan the machine to see its real state.")
            if r["sid"] in v.data["schedules"]: v.data["schedules"][r["sid"]]["last"] = {"t": r["t"], "result": "failed"}


# ---------- running
@contextlib.contextmanager
def awake():
    """Keeps this PC from falling asleep meanwhile. The screen may still turn off."""
    if os.name != "nt":
        from . import unix
        with unix.awake(): yield
        return
    say = ctypes.windll.kernel32.SetThreadExecutionState if os.name == "nt" else lambda flags: None
    say(0x80000001)
    try: yield
    finally: say(0x80000000)


def restart(v, name, by):
    """Restart a machine and wait until it is back. Raises if it does not come back."""
    h, t = v.host(name), time.time()
    p = engine.approve(v, engine.request_reboot(v, name, by))
    if p["status"] != "done": raise VaultError(str(p.get("tail"))[-300:])
    minutes = 40 if h["kind"] == "windows" else 15                               # Windows finishes its updates while it restarts
    time.sleep(WAIT)
    while time.time() < t + minutes * 60:
        if v.locked: raise VaultError("PatchPilot was locked while the machine was restarting")
        try: up = engine.uptime(v, name)
        except Exception: up = None
        if up is not None and up < time.time() - t: return                       # it started after we asked for it
        time.sleep(PAUSE)
    raise VaultError(f"it did not come back within {minutes} minutes after the restart")


class Planner:
    """Runs what is due. One schedule at a time, so two of them never work on the same machine."""
    def __init__(self, v):
        self.v, self.current = v, None           # the run that is going on
        self.since, self._last = 0, 0            # since when PatchPilot could have run something without a break
        self.window_locked, self.window_since = False, 0                         # the same for schedules that wait for an unlocked window
        self._busy, self._halt = threading.Lock(), threading.Event()

    def tick(self, now=None):
        """Call this every few seconds."""
        now, v = now or time.time(), self.v
        if v.locked: self._last = 0; return
        if not self._last or now - self._last > GAP: self.since = now
        self._last = now
        for sid, s in sorted(v.data["schedules"].items(), key=lambda x: x[1].get("next") or 0):
            if not s["on"] or not s.get("next") or s["next"] > now or self.window_locked and not s["locked"]: continue
            planned = s["next"]; closed = planned < (self.since if s["locked"] else max(self.since, self.window_since)) - 60
            try:
                if closed and not s["late"]: self._missed(sid, s, planned)
                else: self.run(sid, "late" if closed else "plan", planned)
            except Exception as e: log.warning("schedule %s: %s", s["name"], e)      # deleted meanwhile, or the vault was locked
            if v.locked: return
        self._last = max(now, time.time())

    def _step(self, sid, s):
        """Before the work starts, so that a crash cannot repeat it: set the next time."""
        s["next"] = next_run(s["when"], max(time.time(), s.get("next") or 0)) if s["on"] else None
        if s["next"] is None: s["on"] = False

    def _missed(self, sid, s, planned):
        v = self.v
        with v.lock:
            self._step(sid, s)
            v.data["runs"].append({"id": uuid.uuid4().hex[:8], "sid": sid, "name": s["name"], "t": planned, "end": planned, "how": "plan", "result": "missed", "hosts": []})
            s["last"] = {"t": planned, "result": "missed"}
        v.alert("*", "warn", say(f"{s['name']} did not run on {time.strftime('%d %b at %H:%M', time.localtime(planned))}: PatchPilot was closed or locked, or this PC was asleep."), "schedule")
        v.log(f"schedule missed: {s['name']}")

    def stop(self):
        """Start no further machine. What is running on a machine is finished."""
        self._halt.set()

    def run(self, sid, how="you", planned=None):
        """how: "plan", "late" (it was due while PatchPilot was closed) or "you" (Run now)."""
        v = self.v
        if not self._busy.acquire(blocking=how != "you"): raise VaultError("Another schedule is running. Try again when it is finished.")
        try:
            with v.lock:
                s = v.data["schedules"].get(sid)
                if s is None: raise VaultError("This schedule is not there any more")
                if how != "you": self._step(sid, s)
                s, names = json.loads(json.dumps(s)), members(v, s)
                by, t = f"Schedule {s['name']}", time.time()
                end = (planned if how == "plan" and planned else t) + s["hours"] * 3600 if s["hours"] else None
                rows = {n: {"name": n, "status": "waiting", "text": ""} for n in names}
                run = {"id": uuid.uuid4().hex[:8], "sid": sid, "name": s["name"], "t": int(t), "end": None, "how": how, "result": "running", "hosts": list(rows.values())}
                v.data["runs"] = [*v.data["runs"], run][-KEEP_RUNS:]
                v.save()
            self._halt.clear(); self.current = run
            try:
                with awake(), v.jobs.run(by, "Planned updates" if s["patch"] else "Planned restart", names, by) as job: self._work(s, rows, job, by, end)
                self._finish(sid, run)
            finally: self.current = None
        finally: self._busy.release()

    def _work(self, s, rows, job, by, end):
        v, bad = self.v, []

        def one(n):
            row = rows[n]
            if self._halt.is_set(): why = "not started: stopped by you"
            elif bad and s["stop"]: why = f"not started, because {bad[0]} failed"
            elif end and time.time() > end: why = "not started: the time for this schedule was over"
            else: why = ""
            if why: row.update(status="skipped", text=why); job.set(n, "skipped"); return
            row["status"] = "running"
            try:
                with job.step(n): row.update(status="done", text=self._one(s, n, by))
            except Skip as e: row.update(status="skipped", text=str(e)); job.set(n, "skipped"); v.emit(n, f"left out: {e}", "warn")
            except Exception as e:
                if not isinstance(e, Unreached): bad.append(n)
                row.update(status="failed", text=(str(e) if isinstance(e, VaultError) else f"{type(e).__name__}: {e}")[:400])
                log.warning("%s failed on %s: %s", by, n, e); v.emit(n, f"{by} failed: {row['text']}", "bad")

        for wave in waves(v, list(rows)):
            with concurrent.futures.ThreadPoolExecutor(max_workers=s["together"]) as ex: list(ex.map(one, wave))

    def _one(self, s, n, by):
        """The work on one machine. Returns what was done, in words."""
        v, said = self.v, []
        try:
            if s["patch"] or s["restart"] == "needed": engine.scan_host(v, n)    # what is waiting now, not what was waiting days ago
            else: engine.uptime(v, n)
        except engine.Off: raise Skip("turned off") from None
        except Exception as e:
            if v.locked: raise
            raise Unreached(f"could not be checked: {e if isinstance(e, VaultError) else f'{type(e).__name__}: {e}'}") from None
        if s["patch"]:
            h = v.host(n); blind = [p["msg"] for p in h["last_scan"].get("problems", []) if p["src"] == "system"]
            parts = [p for p in engine.patch_parts(h) if p == "system" or s["apps"]]
            if not parts: raise Skip("PatchPilot can only check this kind of machine, not update it")
            try:
                parts = [p for p in parts if engine.waiting(h, [p], s["cats"], s["age"])]
                if not parts: raise engine.NothingToDo("nothing to install")
                p = engine.approve(v, engine.request_patch(v, n, by, parts, s["cats"], s["age"]))
            except engine.NothingToDo:
                if blind: raise Unreached(f"the update check was incomplete: {blind[0][:200]}") from None
                said.append("nothing to install")
            except engine.WholeOnly as e: raise Skip(str(e)) from None
            else:
                if p["status"] != "done": raise VaultError(f"the update failed: {str(p.get('tail', '')).strip()[-300:]}")
                said.append(f"{p['what']} installed"); engine.scan_host(v, n)
            left = engine.waiting(v.host(n), None if s["apps"] else ["system"], ["unsorted"]) if s["cats"] and "unsorted" not in s["cats"] else []
            if left: said.append(f"{sorting.text(left)} left out")
        if s["restart"] == "always" or s["restart"] == "needed" and v.host(n)["last_scan"].get("reboot_required"):
            if this_pc(v.host(n)): said.append(say("restart this PC yourself, PatchPilot runs on it"))
            else:
                try: restart(v, n, by)
                except Exception as e:
                    if v.locked or not said: raise
                    raise VaultError(f"{', '.join(said)}, but {e}") from None       # what was installed before that is worth knowing
                said.append("restarted")
                try: engine.scan_host(v, n)
                except Exception as e: said.append(f"but the scan after it did not work ({str(e)[:120]})")       # the work itself is done
        elif s["restart"] == "needed": said.append("no restart needed")
        return ", ".join(said)

    def _finish(self, sid, run):
        v = self.v
        with v.lock:
            if v.locked: return                  # locked in the middle: fail_interrupted() deals with it after unlocking
            failed = [r for r in run["hosts"] if r["status"] == "failed"]
            run["result"] = ("failed" if failed else "stopped" if self._halt.is_set() else "empty" if not run["hosts"]
                             else "partly" if any(r["text"].startswith("not started") for r in run["hosts"]) else "ok")
            run["end"] = int(time.time())
            if sid in v.data["schedules"]: v.data["schedules"][sid]["last"] = {"t": run["t"], "result": run["result"]}
        if failed: v.alert("*", "warn", f"{run['name']}: {len(failed)} of {len(run['hosts'])} machines failed. " + "; ".join(f"{r['name']}: {r['text'][:120]}" for r in failed[:4]), "schedule")
        done = sum(r["status"] == "done" for r in run["hosts"])
        v.log(f"schedule finished: {run['name']}, {done} of {len(run['hosts'])} machines done{', failed: ' + ', '.join(r['name'] for r in failed) if failed else ''}")
