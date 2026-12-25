"""Who is doing what on which machine, for the activity window. Kept in memory only."""
import contextlib, threading, time

KEEP = 40


class Job:
    def __init__(self, jid, by, action, hosts, label, detail):
        self.id, self.by, self.action, self.label, self.detail = jid, by, action, label, detail
        self.t, self.end = time.time(), None
        self.hosts = {h: "waiting" for h in hosts}               # waiting | running | done | failed | skipped

    def set(self, host, status):
        self.hosts[host] = status

    @contextlib.contextmanager
    def step(self, host):
        """One machine's share of the work. An error marks it failed and is passed on."""
        self.set(host, "running")
        try:
            yield
            if self.hosts[host] == "running": self.set(host, "done")
        except BaseException:
            self.set(host, "failed"); raise                      # whoever left it out on purpose sets "skipped" afterwards

    def public(self):
        return {"id": self.id, "by": self.by, "action": self.action, "detail": self.detail, "t": int(self.t),
                "end": int(self.end) if self.end else None, "hosts": [{"name": h, "status": s} for h, s in list(self.hosts.items())]}


class Jobs:
    def __init__(self):
        self.items, self.seq, self._lock = [], 0, threading.Lock()

    @contextlib.contextmanager
    def run(self, by, action, hosts=(), label=None, detail=""):
        with self._lock:
            self.seq += 1
            job = Job(self.seq, by, action, hosts, label or f"{by}: {action[:1].lower() + action[1:]} {', '.join(hosts)}".strip(), detail)
            self.items = [j for j in self.items if not j.end][-KEEP:] + [j for j in self.items if j.end][-KEEP:] + [job]
            self.items.sort(key=lambda j: j.id)
        try:
            yield job
        except BaseException:
            for h, s in job.hosts.items():
                if s in ("waiting", "running"): job.set(h, "failed")
            raise
        finally:
            for h, s in job.hosts.items():
                if s in ("waiting", "running"): job.set(h, "done")
            job.end = time.time()

    def active(self):
        with self._lock: return [j for j in self.items if not j.end]

    def for_host(self, host):
        """The newest running job that is at work on this machine, else one that still has it waiting."""
        mine = [j for j in reversed(self.active()) if host in j.hosts]
        return next((j for j in mine if j.hosts[host] == "running"), mine[0] if mine else None)

    def public(self):
        with self._lock: return [j.public() for j in self.items]