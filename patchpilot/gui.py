"""PatchPilot desktop UI (Tkinter, stdlib only). Flow: passphrase -> connect your AI app (MCP token) -> dashboard (machines, approvals, AI & security) with a live log on the left.
Secrets are typed into forms and go straight into the encrypted vault; they are never displayed again."""
import json, logging, logging.handlers, os, queue, sys, threading, time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from .vault import Vault, VaultError
from . import engine, mcp_server, theme, ssh
from .theme import T, FONT, MONO

APPDIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "PatchPilot")
VAULT = os.path.join(APPDIR, "vault.pp")
LOG = os.path.join(APPDIR, "patchpilot.log")

TYPES = [  # (id, vault kind, title, description)
    ("proxmox", "proxmox", "Proxmox host", "Hypervisor. Its LXC containers can be found and patched through it."),
    ("openwrt", "openwrt", "OpenWrt router", "Routers and access points running OpenWrt (opkg)."),
    ("debian", "debian", "Debian", "Debian server or container (apt)."),
    ("ubuntu", "debian", "Ubuntu", "Ubuntu server or container (apt)."),
    ("fedora", "fedora", "Fedora", "Fedora server or workstation (dnf)."),
    ("docker", "docker", "Docker host", "Apps such as Nextcloud, Immich or WordPress run with Docker Compose."),
    ("portainer", "portainer", "Portainer", "Read-only inventory through the Portainer API."),
]


def setup_logging():
    os.makedirs(APPDIR, exist_ok=True)
    for s in ("stdout", "stderr"):          # frozen --noconsole exe has no std streams
        if getattr(sys, s) is None: setattr(sys, s, open(os.devnull, "w"))
    h = logging.handlers.RotatingFileHandler(LOG, maxBytes=500_000, backupCount=2, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger(); root.setLevel(logging.INFO); root.addHandler(h)
    logging.getLogger("patchpilot").info("PatchPilot starting")


def configs(url, tok, name="patchpilot"):
    """Ready-to-paste client configuration for each AI tool."""
    hdr = f"Bearer {tok}"
    return {
        "Antigravity": ("Paste into  ~/.gemini/config/mcp_config.json   (IDE: agent panel '...' > MCP Servers > Manage MCP Servers > View raw config), "
                        "then refresh MCP servers.",
                        json.dumps({"mcpServers": {name: {"serverUrl": url, "headers": {"Authorization": hdr}}}}, indent=2)),
        "Claude Code": ("Run this in a terminal:",
                        f'claude mcp add --transport http {name} {url} --header "Authorization: {hdr}"'),
        "Other / generic": ("Any client that supports Streamable HTTP MCP servers:", f"URL:      {url}\nHeader:   Authorization: {hdr}"),
    }


PERMS = {"auto": "Full: patch and reboot without asking",
         "approve": "Ask me: every patch or reboot waits for my approval",
         "readonly": "Read-only: scan and look, no requests"}
PERM_SHORT = {"auto": "Full", "approve": "Ask me", "readonly": "Read-only"}
LOGC = dict(bg="#05080a", head="#0a1014", fg="#7cfc9a", dim="#3f8f5c", warn="#f5c542", bad="#ff5c5c", host="#5ad1ff")


class App(tk.Tk):
    def __init__(self, smoke=False):
        super().__init__()
        self.title("PatchPilot"); self.geometry("1280x760"); self.minsize(1040, 620)
        self.q = queue.Queue(); self.v = None; self.srv = None; self.render = None
        self.checked = set(); self.pchecked = set(); self.schecked = set(); self.snaprows = {}; self.logbuf = []; self._lh = False; self._auto = False
        self.st = {} if smoke else theme.load_settings(APPDIR)
        theme.apply(self, self.st.get("theme", "dark"))
        self.last_active = time.time()
        for ev in ("<Any-KeyPress>", "<Motion>", "<Button>"): self.bind_all(ev, self._touch, add="+")
        self.after(100, self.pump); self.after(30_000, self.idle_check)
        self.body = tk.Frame(self, bg=T.bg); self.body.pack(fill="both", expand=True)
        if smoke:
            import tempfile
            self.v = Vault(os.path.join(tempfile.mkdtemp(), "v.pp")); self.v.create("smoke-test-passphrase")
            self.v.add_host("demo", "10.0.0.1", "debian", "root", password="x")
            self.start_server(); self.go(self.show_dashboard)
        else:
            self.go(self.show_welcome)

    # ---------- plumbing
    def _touch(self, _=None): self.last_active = time.time()

    def go(self, fn, *a):
        self.render = lambda: fn(*a); self.render()

    def save_st(self):
        if self.srv_is_real(): theme.save_settings(APPDIR, self.st)

    def srv_is_real(self): return "PATCHPILOT_SMOKE_OUT" not in os.environ

    def pump(self):
        try:
            while True: self.q.get_nowait()()
        except queue.Empty: pass
        self.after(80, self.pump)

    def bg(self, fn, done):
        def w():
            try: r = fn(); self.q.put(lambda: done(r, None))
            except Exception as e:
                if not isinstance(e, VaultError): logging.getLogger("patchpilot").exception("background task failed")
                self.q.put(lambda e=e: done(None, e))
        threading.Thread(target=w, daemon=True).start()

    def clear(self):
        for w in self.body.winfo_children(): w.destroy()

    def card(self, parent, pad=24):
        return ttk.Frame(parent, style="Card.TFrame", padding=pad)

    def textbox(self, parent, **kw):
        return tk.Text(parent, relief="flat", bg=T.field, fg=T.ink, insertbackground=T.ink, selectbackground=T.sel,
                       highlightthickness=1, highlightbackground=T.border, highlightcolor=T.acc, padx=10, pady=8, **kw)

    def start_server(self):
        if not self._lh:
            self.v.listeners.append(lambda h, l, t: self.q.put(lambda: self.add_log(h, l, t))); self._lh = True
        if self.srv is None:
            self.srv = mcp_server.serve_in_thread(self.v)
            self.bg(lambda: mcp_server.wait_ready(self.srv), lambda r, e: self.update_pill())

    def copy(self, text, note="Copied"):
        self.clipboard_clear(); self.clipboard_append(text); self.toast(note)

    def toast(self, msg):
        if hasattr(self, "status") and self.status: self.status.set(msg)

    def toggle_theme(self):
        self.st["theme"] = "light" if T.name == "dark" else "dark"; self.save_st()
        theme.apply(self, self.st["theme"]); self.body.destroy()
        self.body = tk.Frame(self, bg=T.bg); self.body.pack(fill="both", expand=True); self.render()

    # ---------- auto-lock
    def idle_check(self):
        self.after(30_000, self.idle_check)
        mins = int(self.st.get("autolock", 30))
        if self.v is not None and not self.v.locked and mins and time.time() - self.last_active > mins * 60:
            self.lock()

    def lock(self):
        if self.v is None or self.v.locked: return
        self.v.lock_now(); self.checked.clear(); self.pchecked.clear(); self.schecked.clear(); ssh.close_all()
        logging.getLogger("patchpilot").info("vault locked")
        self.go(self.show_welcome)

    # ---------- screen 1: welcome / passphrase
    def show_welcome(self):
        self.clear(); os.makedirs(APPDIR, exist_ok=True)
        if self.v is None: self.v = Vault(VAULT)
        new = not os.path.exists(self.v.path)
        wrap = tk.Frame(self.body, bg=T.bg); wrap.place(relx=.5, rely=.5, anchor="center")
        ttk.Label(wrap, text="PatchPilot", style="H1.TLabel").pack(anchor="w")
        ttk.Label(wrap, text="Keep your Proxmox, Linux, OpenWrt and Docker machines patched, with your AI doing the legwork.",
                  style="Muted.TLabel").pack(anchor="w", pady=(0, 14))
        c = self.card(wrap, 28); c.pack()
        ttk.Label(c, text="Create your master passphrase" if new else "Unlock your vault", style="H2.TLabel").pack(anchor="w")
        ttk.Label(c, justify="left", style="CardMuted.TLabel", wraplength=480, text=(
            "This passphrase encrypts everything PatchPilot stores on this PC: host passwords, SSH keys and AI tokens "
            "(AES-256, key stretched with scrypt). It is never saved or sent anywhere, and your AI tools never see your credentials.\n"
            "If you forget it, the vault cannot be recovered. Use 12 or more characters; a few random words work well."
            if new else "Enter the passphrase you chose when you created this vault. The app locks itself when you are away.")).pack(anchor="w", pady=(6, 14))
        p1 = ttk.Entry(c, show="*", width=46, font=(FONT, 11)); p1.pack(anchor="w"); p1.focus_set()
        p2 = None
        if new:
            ttk.Label(c, text="Repeat passphrase", style="CardMuted.TLabel").pack(anchor="w", pady=(10, 2))
            p2 = ttk.Entry(c, show="*", width=46, font=(FONT, 11)); p2.pack(anchor="w")
        msg = tk.StringVar(); ttk.Label(c, textvariable=msg, style="Card.TLabel", foreground=T.bad).pack(anchor="w", pady=(8, 0))

        def go(_=None):
            pw = p1.get()
            if new and len(pw) < 12: msg.set(f"{len(pw)}/12 characters. Please use at least 12."); return
            if new and pw != p2.get(): msg.set("The two passphrases don't match."); return
            msg.set("Working (the key is being derived, a second or two)..."); btn.config(state="disabled"); self.update_idletasks()
            def done(r, e):
                if not btn.winfo_exists(): return
                if e is not None:
                    btn.config(state="normal"); msg.set(str(e) if isinstance(e, VaultError) else f"Could not open the vault: {e}"); return
                self.start_server(); self.unbind("<Return>"); self._touch()
                self.go(self.show_dashboard if self.st.get("onboarded") else self.show_connect, True)
            self.bg(lambda: self.v.create(pw) if new else self.v.unlock(pw), done)
        btn = ttk.Button(c, text="Create vault and continue" if new else "Unlock", style="Accent.TButton", command=go); btn.pack(anchor="w", pady=(14, 0))
        self.bind("<Return>", go)

    # ---------- AI token form (used in onboarding and in the AI & security tab)
    def token_form(self, parent, bg_style="Card"):
        S = bg_style
        f = ttk.Frame(parent, style=f"{S}.TFrame")
        lab = lambda p, t, **k: ttk.Label(p, text=t, style=f"{S}.TLabel", **k)
        mut = lambda p, t, **k: ttk.Label(p, text=t, style=f"{S}Muted.TLabel", **k)
        row = ttk.Frame(f, style=f"{S}.TFrame"); row.pack(anchor="w")
        for i, t in enumerate(("AI app", "Machines it may use", "Valid for (days)")):
            lab(row, t).grid(row=0, column=i, sticky="w", padx=(0 if i == 0 else 14, 0))
        tool = ttk.Combobox(row, values=list(configs("", "")), state="readonly", width=18); tool.set("Antigravity"); tool.grid(row=1, column=0)
        scope = ttk.Entry(row, width=28); scope.insert(0, "*"); scope.grid(row=1, column=1, padx=14)
        days = ttk.Spinbox(row, from_=1, to=365, width=6); days.set(90); days.grid(row=1, column=2)
        mut(row, "* = all machines, or names separated by commas").grid(row=2, column=1, sticky="w", padx=14)
        lab(f, "What may this app do on its own?").pack(anchor="w", pady=(12, 2))
        perm = tk.StringVar(value="approve")
        for k in ("approve", "auto", "readonly"):
            ttk.Radiobutton(f, text=PERMS[k], variable=perm, value=k).pack(anchor="w")
        mut(f, "Every token, even a full one, can only scan, patch and reboot. It can never power off, delete files, run commands or read passwords.",
            wraplength=640, justify="left").pack(anchor="w", pady=(4, 8))
        out = self.textbox(f, height=7, font=(MONO, 10), wrap="word"); out.pack(fill="x", pady=(4, 4))
        out.insert("end", "Pick your AI app and what it may do, then click 'Create token and config'.\nThe ready-to-paste setup text appears here.")
        hint = mut(f, "", wraplength=640, justify="left"); hint.pack(anchor="w")
        res = tk.StringVar(); lab(f, "", textvariable=res).pack(anchor="w", pady=4)
        st = {"tok": None}

        def show(_=None):
            if not st["tok"]: return
            h, text = configs(self.srv.url, st["tok"])[tool.get()]
            hint.config(text=h + "   (This token is shown only once. Copy it now.)")
            out.config(state="normal"); out.delete("1.0", "end"); out.insert("end", text)

        def make():
            name = tool.get().lower().replace(" / generic", "").replace(" ", "-")
            hosts = "*" if scope.get().strip() in ("", "*") else [h.strip() for h in scope.get().split(",")]
            if perm.get() == "auto" and not messagebox.askyesno("PatchPilot", "Full permission lets this AI app patch and reboot your machines without asking you. Continue?"):
                return
            st["tok"] = self.v.create_agent(name, hosts, int(days.get()), perm.get()); show(); self.refresh()
            self.bg(lambda: mcp_server.self_test(self.srv.url, st["tok"]),
                    lambda r, e: res.set("Connection test passed: the server accepted this token." if r and r[0]
                                         else f"Connection test FAILED: {r[1] if r else e}. See the live log."))
        tool.bind("<<ComboboxSelected>>", show)
        bar = ttk.Frame(f, style=f"{S}.TFrame"); bar.pack(anchor="w", pady=8)
        ttk.Button(bar, text="Create token and config", style="Accent.TButton", command=make).pack(side="left")
        ttk.Button(bar, text="Copy", command=lambda: self.copy(out.get("1.0", "end").strip())).pack(side="left", padx=8)
        return f

    # ---------- onboarding: connect your AI app
    def show_connect(self, onboarding=False):
        self.clear(); self.unbind("<Return>")
        wrap = tk.Frame(self.body, bg=T.bg); wrap.pack(fill="both", expand=True, padx=40, pady=28)
        ttk.Label(wrap, text="Connect your AI app", style="H1.TLabel").pack(anchor="w")
        ttk.Label(wrap, style="Muted.TLabel", wraplength=900, justify="left", text=(
            "PatchPilot runs a private MCP server on this PC only. Each AI app (Antigravity, Claude, Codex or any MCP client) gets its own token "
            "with its own permission and machine list. You can add more tokens later in 'AI & security'.")).pack(anchor="w", pady=(2, 12))
        c = self.card(wrap); c.pack(fill="both", expand=True)
        self.pill = ttk.Label(c, text="", style="Card.TLabel"); self.pill.pack(anchor="w", pady=(0, 8))
        self.token_form(c).pack(anchor="w", fill="x")
        nxt = tk.Frame(wrap, bg=T.bg); nxt.pack(fill="x", pady=10)
        ttk.Button(nxt, text="Continue to dashboard" if onboarding else "Back to dashboard", style="Accent.TButton",
                   command=self.finish_onboarding).pack(side="right")
        self.status = None; self.update_pill()

    def finish_onboarding(self):
        self.st["onboarded"] = True; self.save_st(); self.go(self.show_dashboard)

    def update_pill(self):
        if not hasattr(self, "pill") or not self.pill.winfo_exists(): return
        s = self.srv
        if s is None: txt, col = "MCP server not started", T.muted
        elif s.error: txt, col = f"MCP server FAILED: {s.error}", T.bad
        elif s.running: txt, col = f"MCP server running at {s.url}", T.ok
        else: txt, col = "MCP server starting...", T.warn
        self.pill.config(text="●  " + txt, foreground=col)

    # ---------- dashboard
    def show_dashboard(self, tab=0):
        self.clear()
        top = tk.Frame(self.body, bg=T.bg); top.pack(fill="x", padx=18, pady=(12, 2))
        ttk.Label(top, text="PatchPilot", font=(FONT, 16, "bold")).pack(side="left")
        ttk.Button(top, text="Lock", command=self.lock).pack(side="right")
        ttk.Button(top, text="Dark / Light", command=self.toggle_theme).pack(side="right", padx=6)
        ttk.Button(top, text="Live log", command=self.toggle_log).pack(side="right")
        self.pill = ttk.Label(top, text="", style="Muted.TLabel"); self.pill.pack(side="right", padx=12); self.update_pill()
        self.after(1500, self.update_pill)
        self.status = tk.StringVar(value="Credentials are encrypted. AI tools never see them.")
        ttk.Label(self.body, textvariable=self.status, style="Muted.TLabel").pack(side="bottom", fill="x", padx=20, pady=(0, 8))
        self.pw = tk.PanedWindow(self.body, orient="horizontal", bg=T.border, bd=0, sashwidth=6, sashrelief="flat", opaqueresize=True)
        self.pw.pack(fill="both", expand=True, padx=14, pady=6)
        self.logf = self._log_panel(self.pw)
        right = tk.Frame(self.pw, bg=T.bg)
        self.logshown = self.st.get("log_visible", True)
        if self.logshown: self.pw.add(self.logf, minsize=180, width=int(self.st.get("log_w", 380)))
        self.pw.add(right, minsize=620, stretch="always")
        self.pw.bind("<ButtonRelease-1>", lambda e: self._log_resized())
        self.nb = nb = ttk.Notebook(right); nb.pack(fill="both", expand=True, padx=(8, 0))
        self._machines_tab(nb); self._approvals_tab(nb); self._snaps_tab(nb); self._ai_tab(nb); self._alerts_tab(nb)
        nb.select(tab); self.refresh()
        if not self._auto: self._auto = True; self.after(60_000, self.auto_scan)

    # ---------- live log panel (left)
    def _log_panel(self, parent):
        C = LOGC
        f = tk.Frame(parent, bg=C["bg"], highlightthickness=1, highlightbackground=T.border)
        hd = tk.Frame(f, bg=C["head"]); hd.pack(fill="x")
        tk.Label(hd, text="● LIVE LOG", fg=C["fg"], bg=C["head"], font=(MONO, 9, "bold")).pack(side="left", padx=8, pady=6)
        def btn(t, cmd): tk.Button(hd, text=t, relief="flat", bd=0, bg=C["head"], fg=C["fg"], activebackground="#12202a", activeforeground=C["fg"],
                                   font=(MONO, 8), padx=5, cursor="hand2", command=cmd).pack(side="right")
        btn("Hide", self.toggle_log); btn("Clear", self.log_clear); btn("A+", lambda: self.log_font(1)); btn("A-", lambda: self.log_font(-1))
        btn("L", lambda: self.log_width(600)); btn("M", lambda: self.log_width(420)); btn("S", lambda: self.log_width(260))
        sb = tk.Scrollbar(f, bg=C["head"], troughcolor=C["bg"], bd=0, width=10); sb.pack(side="right", fill="y")
        self.logt = tk.Text(f, bg=C["bg"], fg=C["fg"], relief="flat", bd=0, wrap="word", state="disabled", highlightthickness=0,
                            font=(MONO, int(self.st.get("log_font", 9))), padx=8, pady=6, yscrollcommand=sb.set, cursor="arrow")
        sb.config(command=self.logt.yview); self.logt.pack(fill="both", expand=True)
        for tag, col in (("info", C["fg"]), ("dim", C["dim"]), ("warn", C["warn"]), ("bad", C["bad"]), ("host", C["host"])):
            self.logt.tag_config(tag, foreground=col)
        self.logt.config(state="normal")
        self.logt.insert("end", "patchpilot@local:~$ tail -f activity\n", "dim")
        for tag, text in self.logbuf: self._log_write(tag, text)
        self.logt.config(state="disabled"); self.logt.see("end")
        return f

    def _log_write(self, tag, text):
        ts, host, msg = text.split("\x1f")
        self.logt.insert("end", ts + " ", "dim"); self.logt.insert("end", f"{host:<10.10} ", "host"); self.logt.insert("end", msg + "\n", tag)

    def add_log(self, host, level, text):
        tag = level if level in ("info", "dim", "warn", "bad") else "info"
        rec = "\x1f".join((time.strftime("%H:%M:%S"), host if host != "*" else "app", text))
        self.logbuf.append((tag, rec)); self.logbuf = self.logbuf[-500:]
        if hasattr(self, "logt") and self.logt.winfo_exists():
            self.logt.config(state="normal"); self._log_write(tag, rec)
            if int(self.logt.index("end-1c").split(".")[0]) > 2000: self.logt.delete("1.0", "400.0")
            self.logt.config(state="disabled"); self.logt.see("end")

    def log_clear(self):
        self.logbuf = []
        self.logt.config(state="normal"); self.logt.delete("1.0", "end"); self.logt.config(state="disabled")

    def log_font(self, d):
        n = max(7, min(16, int(self.st.get("log_font", 9)) + d)); self.st["log_font"] = n; self.save_st()
        self.logt.config(font=(MONO, n))

    def log_width(self, w):
        if not self.logshown: self.toggle_log()
        try: self.pw.sash_place(0, w, 0)
        except tk.TclError: pass
        self.st["log_w"] = w; self.save_st()

    def _log_resized(self):
        if self.logshown and self.logf.winfo_width() > 50: self.st["log_w"] = self.logf.winfo_width(); self.save_st()

    def toggle_log(self):
        if self.logshown:
            self.pw.forget(self.logf); self.logshown = False
        else:
            self.pw.add(self.logf, before=self.pw.panes()[0], minsize=180, width=int(self.st.get("log_w", 380))); self.logshown = True
        self.st["log_visible"] = self.logshown; self.save_st()

    # ---------- checkbox tables
    @staticmethod
    def box(on): return "[x]" if on else "[ ]"

    def _click_table(self, tree, checked, toggle_all, e, guard=None):
        region, col = tree.identify_region(e.x, e.y), tree.identify_column(e.x)
        if region == "heading" and col == "#1": toggle_all(); return "break"
        if region == "cell" and col == "#1":
            row = tree.identify_row(e.y)
            if row and (guard is None or guard(row)): checked.symmetric_difference_update({row}); tree.set(row, "sel", self.box(row in checked)); self._counts()
            return "break"

    def _counts(self):
        if hasattr(self, "sel_lbl") and self.sel_lbl.winfo_exists():
            n = len(self.checked); self.sel_lbl.config(text=f"{n} selected" if n else "none selected")
            self.selall.set(bool(self.v.data["hosts"]) and n == len(self.v.data["hosts"]))
        if hasattr(self, "ssel_lbl") and self.ssel_lbl.winfo_exists():
            n = len(self.schecked); self.ssel_lbl.config(text=f"{n} selected" if n else "none selected")
            ours = [k for k, r in self.snaprows.items() if r["ours"]]
            self.sselall.set(bool(ours) and n == len(ours))
        if hasattr(self, "psel_lbl") and self.psel_lbl.winfo_exists():
            n = len(self.pchecked); self.psel_lbl.config(text=f"{n} selected" if n else "none selected")
            self.pselall.set(bool(self.v.data["pending"]) and n == len(self.v.data["pending"]))

    def toggle_all_hosts(self):
        names = list(self.v.data["hosts"])
        if len(self.checked) == len(names): self.checked.clear()
        else: self.checked = set(names)
        self.refresh()

    def toggle_all_pending(self):
        ids = list(self.v.data["pending"])
        if len(self.pchecked) == len(ids): self.pchecked.clear()
        else: self.pchecked = set(ids)
        self.refresh()

    def targets(self, names=None):
        """Machines to act on: explicit names, else the ticked boxes, else the highlighted row."""
        t = list(names) if names else [n for n in self.v.data["hosts"] if n in self.checked] or list(self.tree.selection())
        if not t: self.toast("Tick one or more machines first (or double-click one).")
        return t

    # ---------- machines tab
    def _machines_tab(self, nb):
        f1 = ttk.Frame(nb, padding=12); nb.add(f1, text="  Machines  ")
        strip = ttk.Frame(f1); strip.pack(fill="x", pady=(0, 10)); self.stat = {}
        for key, title in (("hosts", "Machines"), ("updates", "Updates waiting"), ("sec", "Security updates"), ("reboot", "Need a reboot"), ("pend", "Awaiting approval")):
            c = ttk.Frame(strip, style="Card.TFrame", padding=(16, 8)); c.pack(side="left", padx=(0, 8))
            self.stat[key] = ttk.Label(c, text="0", style="Card.TLabel", font=(FONT, 16, "bold")); self.stat[key].pack(anchor="w")
            ttk.Label(c, text=title, style="CardMuted.TLabel").pack(anchor="w")
        bar = ttk.Frame(f1); bar.pack(fill="x", pady=(0, 10))
        ttk.Button(bar, text="+  Add machine", style="Accent.TButton", command=self.add_host).pack(side="left")
        self.selall = tk.BooleanVar()
        ttk.Checkbutton(bar, text="Select all", variable=self.selall, command=self.toggle_all_hosts).pack(side="left", padx=(16, 4))
        self.sel_lbl = ttk.Label(bar, text="none selected", style="Muted.TLabel"); self.sel_lbl.pack(side="left", padx=4)
        self.alert_lbl = ttk.Label(bar, text="", foreground=T.bad); self.alert_lbl.pack(side="right", padx=6)
        mb = ttk.Menubutton(bar, text="More  ▾", style="Tool.TButton"); m = tk.Menu(mb, tearoff=0, bg=T.card, fg=T.ink, activebackground=T.sel)
        mb["menu"] = m; mb.pack(side="right", padx=4)
        for t, cmd in (("Patch now (skip the queue)", lambda: self.patch_now(self.targets())),
                       ("Find LXC containers (Proxmox)", lambda: self.discover(self.targets())),
                       ("Patch all guests of a Proxmox host", lambda: self.req_all(self.targets())),
                       ("Containers: take a safety snapshot before patching", lambda: self.set_snap(self.targets(), True)),
                       ("Containers: do NOT snapshot before patching", lambda: self.set_snap(self.targets(), False)),
                       ("Switch to a PatchPilot SSH key (forget password)", lambda: self.adopt(self.targets())),
                       (None, None), ("Remove machine(s)", lambda: self.remove(self.targets()))):
            m.add_separator() if t is None else m.add_command(label=t, command=cmd)
        ttk.Button(bar, text="Request reboot", style="Tool.TButton", command=lambda: self.req_reboot(self.targets())).pack(side="right", padx=4)
        ttk.Button(bar, text="Request patch", style="Tool.TButton", command=lambda: self.req_patch(self.targets())).pack(side="right", padx=4)
        ttk.Button(bar, text="Scan", style="Tool.TButton", command=lambda: self.scan(self.targets())).pack(side="right", padx=4)
        cols = ("sel", "name", "type", "address", "snap", "updates", "security", "vulns", "reboot", "scanned")
        wrap = ttk.Frame(f1); wrap.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", height=9, selectmode="browse")
        for c, w, an in (("sel", 40, "center"), ("name", 140, "w"), ("type", 80, "w"), ("address", 140, "w"), ("snap", 50, "center"), ("updates", 62, "center"),
                         ("security", 66, "center"), ("vulns", 50, "center"), ("reboot", 55, "center"), ("scanned", 120, "center")):
            self.tree.heading(c, text=self.box(False) if c == "sel" else c.title(), anchor=an); self.tree.column(c, width=w, anchor=an, stretch=c in ("name", "address"))
        self.tree.tag_configure("sec", foreground=T.bad); self.tree.tag_configure("ok", foreground=T.ok)
        self.tree.tag_configure("never", foreground=T.faint); self.tree.tag_configure("warn", foreground=T.warn)
        sb = ttk.Scrollbar(wrap, command=self.tree.yview); self.tree.config(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Button-1>", lambda e: self._click_table(self.tree, self.checked, self.toggle_all_hosts, e))
        self.tree.bind("<Double-1>", self._dbl)
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_detail())
        ttk.Label(f1, text="Tick machines to act on several at once. Double-click a machine for everything you can do with it.",
                  style="Muted.TLabel").pack(anchor="w", pady=(6, 2))
        self.detail = self.textbox(f1, height=8, state="disabled", font=(MONO, 9)); self.detail.pack(fill="x", pady=(4, 0))

    def _dbl(self, e):
        if self.tree.identify_region(e.x, e.y) == "cell" and self.tree.identify_column(e.x) != "#1":
            row = self.tree.identify_row(e.y)
            if row: self.host_dialog(row)

    def host_dialog(self, name):
        h = self.v.host(name); s = h["last_scan"]; ex = h.get("extra", {})
        d = tk.Toplevel(self); d.title(name); d.configure(bg=T.card); d.transient(self)
        d.geometry(f"640x560+{self.winfo_rootx() + 200}+{self.winfo_rooty() + 60}")
        f = ttk.Frame(d, style="Card.TFrame", padding=20); f.pack(fill="both", expand=True)
        ttk.Label(f, text=name, style="H2.TLabel").pack(anchor="w")
        ttk.Label(f, style="CardMuted.TLabel", text=f"{ex.get('label') or h['kind']}  ·  {h['address']}" + (f"  ·  {h['notes']}" if h['notes'] else "")).pack(anchor="w", pady=(0, 6))
        tb = self.textbox(f, height=14, font=(MONO, 9), wrap="word"); tb.pack(fill="both", expand=True, pady=6)
        tb.insert("end", self._detail_text(h)); tb.config(state="disabled")
        g = ttk.Frame(f, style="Card.TFrame"); g.pack(fill="x", pady=(6, 0))
        def act(fn, *a):
            d.destroy(); fn(*a)
        buttons = [("Scan now", lambda: act(self.scan, [name]), "Accent.TButton"),
                   ("Request patch", lambda: act(self.req_patch, [name]), "TButton"),
                   ("Patch now", lambda: act(self.patch_now, [name]), "TButton"),
                   ("Request reboot", lambda: act(self.req_reboot, [name]), "TButton")]
        if h["kind"] == "proxmox":
            buttons += [("Find LXC containers", lambda: act(self.discover, [name]), "TButton"),
                        ("Patch all guests", lambda: act(self.req_all, [name]), "TButton")]
        if ex.get("parent"): buttons.append((f"Snapshots: {'on' if ex.get('snapshot', True) else 'off'} (toggle)", lambda: act(self.toggle_snap, [name]), "TButton"))
        if h.get("password") and h["kind"] != "portainer" and ex.get("via") != "pct":
            buttons.append(("Use PatchPilot SSH key", lambda: act(self.adopt, [name]), "TButton"))
        buttons.append(("Remove", lambda: act(self.remove, [name]), "Danger.TButton"))
        for i, (t, cmd, st) in enumerate(buttons):
            ttk.Button(g, text=t, style=st, command=cmd).grid(row=i // 3, column=i % 3, padx=4, pady=4, sticky="ew")
        for c in range(3): g.columnconfigure(c, weight=1)

    # ---------- approvals tab
    def _approvals_tab(self, nb):
        f2 = ttk.Frame(nb, padding=12); nb.add(f2, text="  Approvals  ")
        ttk.Label(f2, style="Muted.TLabel", wraplength=760, justify="left",
                  text="Patches and reboots waiting for you. Nothing here runs until you approve it. Guests of a Proxmox host are snapshotted first.").pack(anchor="w", pady=(0, 8))
        bar = ttk.Frame(f2); bar.pack(fill="x", pady=(0, 8))
        self.pselall = tk.BooleanVar()
        ttk.Checkbutton(bar, text="Select all", variable=self.pselall, command=self.toggle_all_pending).pack(side="left")
        self.psel_lbl = ttk.Label(bar, text="none selected", style="Muted.TLabel"); self.psel_lbl.pack(side="left", padx=10)
        ttk.Button(bar, text="Clear finished", style="Tool.TButton", command=self.clear_finished).pack(side="right", padx=4)
        ttk.Button(bar, text="Reject selected", style="Danger.TButton", command=self.reject).pack(side="right", padx=4)
        ttk.Button(bar, text="Approve selected", style="Accent.TButton", command=self.approve).pack(side="right", padx=4)
        cols = ("sel", "host", "action", "by", "what", "status", "when")
        self.pend = ttk.Treeview(f2, columns=cols, show="headings", height=8, selectmode="browse")
        for c, w, an in (("sel", 44, "center"), ("host", 130, "w"), ("action", 70, "w"), ("by", 100, "w"), ("what", 330, "w"), ("status", 80, "center"), ("when", 100, "center")):
            self.pend.heading(c, text=self.box(False) if c == "sel" else c.title(), anchor=an); self.pend.column(c, width=w, anchor=an, stretch=c == "what")
        self.pend.tag_configure("failed", foreground=T.bad); self.pend.tag_configure("done", foreground=T.ok); self.pend.tag_configure("expired", foreground=T.faint)
        self.pend.pack(fill="both", expand=True)
        self.pend.bind("<Button-1>", lambda e: self._click_table(self.pend, self.pchecked, self.toggle_all_pending, e))
        self.pend.bind("<<TreeviewSelect>>", lambda e: self.show_pending_detail())
        self.pdetail = self.textbox(f2, height=7, state="disabled", font=(MONO, 9)); self.pdetail.pack(fill="x", pady=(8, 0))

    def show_pending_detail(self):
        sel = self.pend.selection()
        p = self.v.data["pending"].get(sel[0]) if sel else None
        txt = "" if not p else f"{p['host']}: {p.get('action', 'patch')} requested by {p.get('by') or 'you'}\n" + (p.get("warn") + "\n" if p.get("warn") else "") + \
              f"Command: {p['cmd']}\n" + (f"Rollback if needed: {p['snapshot']}\n" if p.get("snapshot") else "") + (f"\nResult:\n{p['tail']}" if p.get("tail") else "")
        self.pdetail.config(state="normal"); self.pdetail.delete("1.0", "end"); self.pdetail.insert("end", txt); self.pdetail.config(state="disabled")

    # ---------- snapshots tab
    def _snaps_tab(self, nb):
        f = ttk.Frame(nb, padding=12); nb.add(f, text="  Snapshots  ")
        ttk.Label(f, style="Muted.TLabel", wraplength=760, justify="left", text=(
            "Before patching a container, PatchPilot can take a safety snapshot on the Proxmox host (named pp-date-time). Snapshots use disk space and stay "
            "until you remove them. Find them here and delete the ones you no longer need. Snapshots you made yourself are shown but never touched. "
            "Turn snapshots on or off per container in Machines > More.")).pack(anchor="w", pady=(0, 8))
        bar = ttk.Frame(f); bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Find snapshots", style="Accent.TButton", command=self.snap_find).pack(side="left")
        self.sselall = tk.BooleanVar()
        ttk.Checkbutton(bar, text="Select all", variable=self.sselall, command=self.toggle_all_snaps).pack(side="left", padx=(14, 4))
        self.ssel_lbl = ttk.Label(bar, text="none selected", style="Muted.TLabel"); self.ssel_lbl.pack(side="left", padx=6)
        ttk.Button(bar, text="Delete selected", style="Danger.TButton", command=self.snap_delete).pack(side="right")
        ttk.Button(bar, text="Select", style="Tool.TButton", command=self.snap_select_old).pack(side="right", padx=(0, 6))
        self.snapdays = ttk.Spinbox(bar, from_=0, to=365, width=4); self.snapdays.set(7); self.snapdays.pack(side="right", padx=4)
        ttk.Label(bar, text="Older than (days):", style="Muted.TLabel").pack(side="right")
        cols = ("sel", "guest", "host", "snap", "taken", "age", "owner")
        self.snaps = ttk.Treeview(f, columns=cols, show="headings", height=10, selectmode="browse")
        for c, w, an in (("sel", 44, "center"), ("guest", 150, "w"), ("host", 110, "w"), ("snap", 170, "w"), ("taken", 140, "center"), ("age", 80, "center"), ("owner", 190, "w")):
            self.snaps.heading(c, text=self.box(False) if c == "sel" else c.title(), anchor=an); self.snaps.column(c, width=w, anchor=an, stretch=c == "owner")
        self.snaps.tag_configure("mine", foreground=T.faint)
        self.snaps.pack(fill="both", expand=True)
        self.snaps.bind("<Button-1>", self._snap_click)
        self.snapmsg = ttk.Label(f, text="Click 'Find snapshots' to look at every container you manage through Proxmox.", style="Muted.TLabel"); self.snapmsg.pack(anchor="w", pady=6)
        self._fill_snaps()

    def _snap_click(self, e):
        return self._click_table(self.snaps, self.schecked, self.toggle_all_snaps, e, guard=lambda row: self.snaprows.get(row, {}).get("ours"))

    def _fill_snaps(self):
        if not hasattr(self, "snaps") or not self.snaps.winfo_exists(): return
        self.snaps.delete(*self.snaps.get_children())
        for iid, r in self.snaprows.items():
            age = "" if r["t"] is None else f"{int((time.time() - r['t']) // 86400)} d"
            self.snaps.insert("", "end", iid=iid, tags=() if r["ours"] else ("mine",), values=(
                self.box(iid in self.schecked) if r["ours"] else "-", r["guest"], r["parent"], r["snap"],
                time.strftime("%d %b %Y %H:%M", time.localtime(r["t"])) if r["t"] else "", age,
                "PatchPilot safety snapshot" if r["ours"] else "yours (protected, not touched)"))
        self._counts()

    def toggle_all_snaps(self):
        ours = {k for k, r in self.snaprows.items() if r["ours"]}
        self.schecked = set() if self.schecked == ours else ours
        self._fill_snaps()

    def snap_select_old(self):
        try: days = int(self.snapdays.get())
        except ValueError: return
        self.schecked = {k for k, r in self.snaprows.items() if r["ours"] and r["t"] and time.time() - r["t"] >= days * 86400}
        self._fill_snaps(); self.snapmsg.config(text=f"{len(self.schecked)} snapshot(s) older than {days} day(s) selected. Review them, then 'Delete selected'.")

    def snap_find(self):
        parents = [n for n, h in self.v.data["hosts"].items() if h["kind"] == "proxmox"]
        if not parents: self.snapmsg.config(text="No Proxmox host added yet."); return
        self.snapmsg.config(text="Looking... (asks each Proxmox host)")
        def done(r, e):
            if e is not None: self.snapmsg.config(text=f"Could not list snapshots: {e}"); return
            self.snaprows = {f"{x['guest']}/{x['snap']}": x for x in r}; self.schecked &= set(self.snaprows); self._fill_snaps()
            mine = sum(x["ours"] for x in r)
            self.snapmsg.config(text=f"{len(r)} snapshot(s) found: {mine} made by PatchPilot, {len(r) - mine} made by you (protected).")
        self.bg(lambda: engine.list_snapshots(self.v, parents), done)

    def snap_delete(self):
        items = [(self.snaprows[k]["guest"], self.snaprows[k]["snap"]) for k in self.snaprows if k in self.schecked]
        if not items: self.snapmsg.config(text="Tick the snapshots to delete first."); return
        lines = "\n".join(f"{g}: {s}" for g, s in items[:15]) + (f"\n... and {len(items) - 15} more" if len(items) > 15 else "")
        if not messagebox.askyesno("PatchPilot", f"Delete {len(items)} PatchPilot snapshot(s) from Proxmox?\n\n{lines}\n\nThis cannot be undone: you will no longer be able to roll those containers back to these points.\nSnapshots you made yourself are not touched."): return
        self.snapmsg.config(text="Deleting...")
        def done(r, e):
            if e is not None: self.snapmsg.config(text=f"Failed: {e}"); return
            ok = sum(v == "deleted" for v in r.values()); self.schecked.clear()
            self.snapmsg.config(text=f"{ok} deleted" + (f", {len(r) - ok} failed (see the live log)" if ok < len(r) else "") + ".")
            for k, v in r.items():
                if v == "deleted": self.snaprows.pop(k, None)
            self._fill_snaps(); self.refresh()
        self.bg(lambda: engine.delete_snapshots(self.v, items), done)

    # ---------- AI & security tab
    def _ai_tab(self, nb):
        outer = ttk.Frame(nb); nb.add(outer, text="  AI & security  ")
        cv = tk.Canvas(outer, bg=T.bg, highlightthickness=0); sb = ttk.Scrollbar(outer, command=cv.yview); cv.config(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); cv.pack(fill="both", expand=True)
        f3 = ttk.Frame(cv, padding=12); win = cv.create_window((0, 0), window=f3, anchor="nw")
        f3.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all"))); cv.bind("<Configure>", lambda e: cv.itemconfig(win, width=e.width))
        cv.bind("<Enter>", lambda e: cv.bind_all("<MouseWheel>", lambda ev: cv.yview_scroll(-1 * (ev.delta // 120), "units")))
        cv.bind("<Leave>", lambda e: cv.unbind_all("<MouseWheel>"))
        ttk.Label(f3, text="Your AI apps (MCP tokens)", style="Section.TLabel").pack(anchor="w")
        ttk.Label(f3, style="Muted.TLabel", wraplength=760, justify="left", text=(
            "Each token is one AI session. Choose what it may do on its own: a full token patches and reboots without asking, an 'ask me' token queues "
            "everything for your approval, a read-only token can only look. The server listens on this PC only.")).pack(anchor="w", pady=(2, 6))
        self.agents = ttk.Treeview(f3, columns=("perm", "hosts", "expires"), show="tree headings", height=5, selectmode="browse")
        self.agents.heading("#0", text="AI app"); self.agents.heading("perm", text="Permission"); self.agents.heading("hosts", text="Machines"); self.agents.heading("expires", text="Expires")
        self.agents.column("#0", width=160); self.agents.column("perm", width=130, anchor="center"); self.agents.column("hosts", width=200); self.agents.column("expires", width=100, anchor="center")
        self.agents.pack(fill="x", pady=4)
        b = ttk.Frame(f3); b.pack(anchor="w", pady=4)
        ttk.Label(b, text="Set selected to:", style="Muted.TLabel").pack(side="left")
        self.permbox = ttk.Combobox(b, values=[PERMS[k] for k in PERMS], state="readonly", width=48); self.permbox.set(PERMS["approve"]); self.permbox.pack(side="left", padx=6)
        ttk.Button(b, text="Apply", style="Accent.TButton", command=self.apply_perm).pack(side="left")
        ttk.Button(b, text="Revoke", style="Danger.TButton", command=self.revoke_agent).pack(side="left", padx=8)
        ttk.Button(b, text="Test connection", command=self.test_conn).pack(side="left")
        ttk.Label(f3, text="Add another AI app", style="Section.TLabel").pack(anchor="w", pady=(18, 4))
        c = self.card(f3, 16); c.pack(fill="x"); self.token_form(c).pack(anchor="w", fill="x")
        ttk.Label(f3, text="Security", style="Section.TLabel").pack(anchor="w", pady=(18, 2))
        s = ttk.Frame(f3); s.pack(anchor="w")
        ttk.Label(s, text="Lock the vault after", style="Muted.TLabel").pack(side="left")
        sp = ttk.Spinbox(s, from_=0, to=240, width=5); sp.set(self.st.get("autolock", 30)); sp.pack(side="left", padx=6)
        ttk.Label(s, text="idle minutes (0 = never)", style="Muted.TLabel").pack(side="left")
        def setlock(*_):
            try: self.st["autolock"] = max(0, int(sp.get())); self.save_st()
            except ValueError: pass
        sp.bind("<FocusOut>", setlock); sp.bind("<Return>", setlock)
        ttk.Label(f3, style="Muted.TLabel", wraplength=760, justify="left", text=(
            f"Vault file: {VAULT}\nEverything in it is encrypted (AES-256-GCM, scrypt 128 MiB). There is no export and no 'show password'. "
            "While locked, AI tools get 'PatchPilot is locked'. Network access for other devices will be a switch here later.")).pack(anchor="w", pady=8)

    def _alerts_tab(self, nb):
        f4 = ttk.Frame(nb, padding=12); nb.add(f4, text="  Alerts & notes  ")
        bb = ttk.Frame(f4); bb.pack(fill="x")
        ttk.Button(bb, text="Clear alerts", style="Tool.TButton", command=self.ack_alerts).pack(side="left")
        ttk.Button(bb, text="Open log file", style="Tool.TButton", command=lambda: os.startfile(LOG) if hasattr(os, "startfile") else None).pack(side="left", padx=8)
        self.mem = self.textbox(f4, state="disabled", font=(MONO, 9)); self.mem.pack(fill="both", expand=True, pady=10)

    # ---------- data views
    def _ordered(self):
        hosts = self.v.data["hosts"]; out = []
        for n, h in hosts.items():
            if not h.get("extra", {}).get("parent"):
                out.append(n); out += [g for g in engine.guests_of(self.v, n)]
        out += [n for n in hosts if n not in out]
        return out

    def refresh(self):
        if self.v is None or self.v.locked: return
        hosts = self.v.data["hosts"]
        self.checked &= set(hosts); self.pchecked &= set(self.v.data["pending"])
        if hasattr(self, "tree") and self.tree.winfo_exists():
            sel = self.tree.selection()
            self.tree.delete(*self.tree.get_children())
            for n in self._ordered():
                h = hosts[n]; s = h["last_scan"]; guest = bool(h.get("extra", {}).get("parent"))
                tag = "never" if not s else ("sec" if s["security_updates"] else ("warn" if s.get("reboot_required") else "ok"))
                self.tree.insert("", "end", iid=n, tags=(tag,), values=(
                    self.box(n in self.checked), ("   ↳ " if guest else "") + n, h.get("extra", {}).get("label") or h["kind"], h["address"],
                    ("on" if h["extra"].get("snapshot", True) else "off") if guest else "-",
                    len(s["updates"]) if s else "-", s["security_updates"] if s else "-", len(s.get("vulns", {})) if s else "-",
                    ("yes" if s.get("reboot_required") else "no") if s else "-",
                    time.strftime("%d %b %H:%M", time.localtime(s["t"])) if s else "never"))
            for n in sel:
                if self.tree.exists(n): self.tree.selection_set(n)
            al = [a for a in self.v.data["alerts"] if not a["ack"]]
            self.alert_lbl.config(text=f"{len(al)} alert(s)" if al else "")
        if hasattr(self, "pend") and self.pend.winfo_exists():
            self.pend.delete(*self.pend.get_children())
            for k, p in self.v.data["pending"].items():
                self.pend.insert("", "end", iid=k, tags=(p["status"],), values=(
                    self.box(k in self.pchecked), p["host"], p.get("action", "patch"), p.get("by") or "you",
                    (p.get("warn") or p["cmd"])[:90], p["status"], time.strftime("%d %b %H:%M", time.localtime(p["t"]))))
        if hasattr(self, "agents") and self.agents.winfo_exists():
            self.agents.delete(*self.agents.get_children())
            for h, a in self.v.data["agents"].items():
                if a["name"] in ("chat", "selftest", "ci"): continue
                self.agents.insert("", "end", iid=h, text=a["name"], values=(
                    PERM_SHORT.get(a.get("policy", "approve")), "all" if a["hosts"] == "*" else ", ".join(a["hosts"]) or "none",
                    time.strftime("%Y-%m-%d", time.localtime(a["expires"]))))
        if hasattr(self, "mem") and self.mem.winfo_exists():
            al = [a for a in self.v.data["alerts"] if not a["ack"]]
            txt = "ALERTS\n" + ("\n".join(f'[{a["level"].upper()}] {a["host"]}: {a["msg"]}' for a in al[-40:]) or "none") + \
                  "\n\nAI MEMORY (notes your AI apps saved)\n" + ("\n".join("- " + m for m in self.v.data["memory"]) or "none") + f"\n\nLog file: {LOG}"
            self.mem.config(state="normal"); self.mem.delete("1.0", "end"); self.mem.insert("end", txt); self.mem.config(state="disabled")
        if hasattr(self, "stat") and self.stat["hosts"].winfo_exists():
            sc = [h["last_scan"] for h in hosts.values() if h["last_scan"]]
            sec = sum(x["security_updates"] for x in sc)
            for k, val in (("hosts", len(hosts)), ("updates", sum(len(x["updates"]) for x in sc)), ("sec", sec),
                           ("reboot", sum(bool(x.get("reboot_required")) for x in sc)),
                           ("pend", sum(p["status"] == "pending" for p in self.v.data["pending"].values()))):
                self.stat[k].config(text=str(val), foreground=T.bad if (k == "sec" and val) else (T.warn if (k in ("reboot", "pend") and val) else T.ink))
        self._counts()

    def _detail_text(self, h):
        s = h["last_scan"]
        if not s: return "Not scanned yet. Click 'Scan now'."
        lines = [f"{k}: {s[k]}" for k in s if k not in ("updates", "t", "vulns", "containers", "stacks")]
        if s.get("vulns"): lines += ["", "Known vulnerabilities in installed packages:"] + [f"  {p}: {', '.join(i[:4])}" for p, i in s["vulns"].items()]
        lines += ["", "Pending updates:"] + [f'  {u["pkg"]} {u["old"]} -> {u["new"]}{"  [SECURITY]" if u.get("security") else ""}' for u in s["updates"]]
        return "\n".join(lines)

    def show_detail(self):
        sel = self.tree.selection()
        if not sel: return
        self.detail.config(state="normal"); self.detail.delete("1.0", "end"); self.detail.insert("end", self._detail_text(self.v.host(sel[0]))); self.detail.config(state="disabled")

    # ---------- add machine (step 1: what is it? step 2: details)
    def add_host(self):
        d = tk.Toplevel(self); d.title("Add machine"); d.configure(bg=T.card); d.transient(self); d.grab_set()
        d.geometry(f"+{self.winfo_rootx() + 260}+{self.winfo_rooty() + 80}")
        f = ttk.Frame(d, style="Card.TFrame", padding=22); f.pack()

        def step1():
            for w in f.winfo_children(): w.destroy()
            ttk.Label(f, text="What do you want to add?", style="H2.TLabel").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 12))
            for i, t in enumerate(TYPES):
                b = tk.Button(f, text=f"{t[2]}\n{t[3]}", justify="left", anchor="w", wraplength=250, padx=14, pady=10, relief="flat",
                              bg=T.card2, fg=T.ink, activebackground=T.hover, activeforeground=T.ink, cursor="hand2", font=(FONT, 9),
                              command=lambda t=t: step2(t))
                b.grid(row=1 + i // 2, column=i % 2, padx=5, pady=5, sticky="nsew")

        def step2(t):
            for w in f.winfo_children(): w.destroy()
            tid, kind, title, desc = t
            ttk.Label(f, text=f"Add {title}", style="H2.TLabel").grid(row=0, column=0, columnspan=2, sticky="w")
            ttk.Label(f, text=desc, style="CardMuted.TLabel", wraplength=420).grid(row=1, column=0, columnspan=2, sticky="w", pady=(0, 10))
            ents = {}; r = 2
            fields = [("Name", ""), ("URL" if kind == "portainer" else "Address", ""), ("User", "root"), ("Port", "22"), ("Notes", "")]
            if kind == "portainer": fields = [("Name", ""), ("URL", "https://")]
            for l, dv in fields:
                ttk.Label(f, text=l, style="Card.TLabel").grid(row=r, column=0, sticky="e", padx=6, pady=3)
                e = ttk.Entry(f, width=38); e.insert(0, dv); e.grid(row=r, column=1, pady=3); ents[l] = e; r += 1
            ttk.Label(f, text="API key" if kind == "portainer" else "Password", style="Card.TLabel").grid(row=r, column=0, sticky="e", padx=6)
            pw = ttk.Entry(f, width=38, show="*"); pw.grid(row=r, column=1, pady=3); r += 1
            keyvar = tk.StringVar(); adopt = tk.BooleanVar(value=True); insecure = tk.BooleanVar()
            if kind != "portainer":
                ttk.Button(f, text="or SSH key file...", command=lambda: keyvar.set(filedialog.askopenfilename(parent=d) or "")).grid(row=r, column=0, padx=6)
                ttk.Label(f, textvariable=keyvar, style="CardMuted.TLabel").grid(row=r, column=1, sticky="w"); r += 1
                ttk.Checkbutton(f, text="After the first scan, replace the password with a PatchPilot SSH key (recommended)", variable=adopt, style="Card.TCheckbutton"
                                ).grid(row=r, column=0, columnspan=2, sticky="w", pady=4); r += 1
            else:
                ttk.Checkbutton(f, text="Allow a self-signed TLS certificate", variable=insecure, style="Card.TCheckbutton").grid(row=r, column=0, columnspan=2, sticky="w"); r += 1
            err = tk.StringVar(); ttk.Label(f, textvariable=err, style="Card.TLabel", foreground=T.bad, wraplength=420).grid(row=r, column=0, columnspan=2); r += 1

            def save():
                try:
                    name = ents["Name"].get().strip(); addr = ents.get("Address", ents.get("URL")).get().strip()
                    if not name or not addr: raise ValueError("Name and address are required")
                    key = open(keyvar.get()).read() if keyvar.get() else None
                    if not key and not pw.get(): raise ValueError("Enter a password / API key, or choose a key file")
                    extra = {"label": tid} if tid != kind else {}
                    if kind == "portainer": extra["tls_insecure"] = insecure.get()
                    user = ents["User"].get().strip() if "User" in ents else "root"
                    port = int(ents["Port"].get()) if "Port" in ents else 22
                    self.v.add_host(name, addr, kind, user, port, pw.get() or None, key, ents["Notes"].get() if "Notes" in ents else "", extra=extra)
                    d.destroy(); self.refresh(); self._scan([name], adopt_key=adopt.get() and not key and kind != "portainer")
                except Exception as e: err.set(str(e))
            b = ttk.Frame(f, style="Card.TFrame"); b.grid(row=r, column=0, columnspan=2, sticky="e", pady=(10, 0))
            ttk.Button(b, text="Back", command=step1).pack(side="left", padx=6)
            ttk.Button(b, text="Save and scan", style="Accent.TButton", command=save).pack(side="left")
        step1()

    # ---------- actions (all take a list of machine names)
    def _scan(self, names, adopt_key=False):
        if not names: return
        self.toast(f"Scanning {', '.join(names)}...")
        def one(n):
            try:
                engine.scan_host(self.v, n); r = "ok"
                if adopt_key:
                    try: engine.adopt_key(self.v, n); r = "ok, now using a PatchPilot SSH key"
                    except Exception as e: r = f"ok (kept password: {e})"
            except Exception as e:
                logging.getLogger("patchpilot").warning("scan %s failed: %s", n, e); r = f"FAILED ({e})"
                self.v.emit(n, f"scan failed: {e}", "bad")
            return n, r
        def run():
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=4) as ex:      # several machines at once
                return dict(ex.map(one, names))
        self.bg(run, lambda r, e: (self.toast("; ".join(f"{k}: {x}" for k, x in (r or {}).items()) or str(e)), self.refresh()))

    def scan(self, names): self._scan(names)
    def auto_names(self): return list(self.v.data["hosts"])

    def discover(self, names):
        sel = [n for n in names if self.v.host(n)["kind"] == "proxmox"]
        if not sel: messagebox.showinfo("PatchPilot", "Select a Proxmox host first."); return
        self.toast("Looking for LXC containers...")
        def run():
            out = []
            for n in sel: out += engine.discover_lxc(self.v, n)
            return out
        self.bg(run, lambda r, e: (self.toast(("; ".join(f"CT{x['vmid']} {x['name']}: {x['result']}" for x in r)) if r is not None else f"Discovery failed: {e}"), self.refresh()))

    def req_all(self, names):
        for n in [n for n in names if self.v.host(n)["kind"] == "proxmox"]:
            r = engine.request_patch_all(self.v, n, "you")
            self.toast("; ".join(f"{g}: {x}" for g, x in r.items()) or "No guests found. Use 'Find LXC containers' first.")
        self.v.save(); self.refresh()

    def toggle_snap(self, names):
        for n in names:
            ex = self.v.host(n)["extra"]
            if not ex.get("parent"): continue
            ex["snapshot"] = not ex.get("snapshot", True); self.toast(f"{n}: pre-patch snapshots {'ON' if ex['snapshot'] else 'OFF'}")
        self.v.save()

    def set_snap(self, names, on):
        g = [n for n in names if self.v.host(n).get("extra", {}).get("parent")]
        if not g: messagebox.showinfo("PatchPilot", "Select one or more containers (the machines shown under a Proxmox host)."); return
        if not on and not messagebox.askyesno("PatchPilot", "Patch these containers without a safety snapshot?\nOnly do this if you have your own backups.\n\n" + ", ".join(g)): return
        engine.set_snapshots(self.v, g, on); self.refresh(); self.toast(f"Safety snapshots {'ON' if on else 'OFF'} for {len(g)} container(s).")

    def adopt(self, names):
        if not names: return
        self.toast("Installing a PatchPilot SSH key...")
        def run():
            out = {}
            for n in names:
                try: engine.adopt_key(self.v, n); out[n] = "now uses a PatchPilot SSH key; password forgotten"
                except Exception as e: out[n] = f"not changed: {e}"
            return out
        self.bg(run, lambda r, e: (self.toast("; ".join(f"{k}: {x}" for k, x in (r or {}).items()) or str(e)), self.refresh()))

    AUTO_HOURS = 6

    def auto_scan(self):
        self.after(self.AUTO_HOURS * 3600 * 1000, self.auto_scan)
        if self.v.locked: return
        n0 = len(self.v.data["alerts"]); self._scan(list(self.v.data["hosts"]))
        def check():
            if self.v.locked: return
            hi = [a for a in self.v.data["alerts"][n0:] if a["level"] == "high"]
            if hi: self.bell(); messagebox.showwarning("PatchPilot", "\n".join(a["host"] + ": " + a["msg"] for a in hi))
        self.after(180_000, check)

    def ack_alerts(self):
        for a in self.v.data["alerts"]: a["ack"] = True
        self.v.save(); self.refresh()

    def req_patch(self, names):
        bad = []
        for n in names:
            try: engine.request_patch(self.v, n, "you")
            except VaultError as e: bad.append(f"{n}: {e}")
        self.v.save(); self.refresh()
        if bad: messagebox.showinfo("PatchPilot", "\n".join(bad))
        if len(bad) < len(names): self.toast(f"Patch requested for {len(names) - len(bad)} machine(s): approve on the Approvals tab.")

    def patch_now(self, names):
        if not names or not messagebox.askyesno("PatchPilot", f"Patch {len(names)} machine(s) right now, without queueing?\n\n" + ", ".join(names)): return
        def run():
            out = {}
            for n in names:
                try: out[n] = engine.approve(self.v, engine.request_patch(self.v, n, "you"))["status"]
                except Exception as e: out[n] = f"error: {e}"
            return out
        self.toast("Patching..."); self.bg(run, lambda r, e: (self.toast("; ".join(f"{k}: {x}" for k, x in (r or {}).items()) or str(e)), self.refresh()))

    def req_reboot(self, names):
        bad = []
        for n in names:
            try: engine.request_reboot(self.v, n, "you")
            except VaultError as e: bad.append(f"{n}: {e}")
        self.v.save(); self.refresh()
        if bad: messagebox.showinfo("PatchPilot", "\n".join(bad))
        if len(bad) < len(names): self.toast(f"Reboot requested for {len(names) - len(bad)} machine(s): approve on the Approvals tab.")

    def remove(self, names):
        if not names or not messagebox.askyesno("PatchPilot", f"Remove {', '.join(names)} and the stored credentials?"): return
        for n in names: self.v.data["hosts"].pop(n, None); self.checked.discard(n)
        self.v.save(); self.refresh()

    def _chosen_pending(self):
        ids = [k for k in self.v.data["pending"] if k in self.pchecked] or list(self.pend.selection())
        return ids

    def approve(self):
        ids = [k for k in self._chosen_pending() if self.v.data["pending"][k]["status"] == "pending"]
        if not ids: self.toast("Tick the requests to approve first."); return
        P = self.v.data["pending"]; rb = [k for k in ids if P[k].get("action") == "reboot"]
        def snap_note(k):
            ex = self.v.host(P[k]["host"]).get("extra", {}) if P[k]["host"] in self.v.data["hosts"] else {}
            if P[k].get("action") == "reboot" or not ex.get("parent"): return ""
            return "  (safety snapshot first)" if ex.get("snapshot", True) else "  (NO snapshot)"
        msg = f"Run {len(ids)} request(s) now?\n\n" + "\n".join(f"{P[k]['host']}: {P[k].get('action', 'patch')}{snap_note(k)}" for k in ids[:12])
        if any("snapshot first" in snap_note(k) for k in ids): msg += "\n\nSnapshots stay on Proxmox until you remove them in the Snapshots tab."
        if rb: msg += "\n\nReboots interrupt everything running on those machines." + "".join(f"\n{P[k]['warn']}" for k in rb if P[k].get("warn"))
        if not messagebox.askyesno("PatchPilot", msg): return
        self.toast("Working...")
        def run():
            out = {}
            for k in ids:
                try: out[k] = engine.approve(self.v, k)["status"]
                except Exception as e: out[k] = f"error: {e}"
            return out
        self.bg(run, lambda r, e: (self.toast("; ".join(f"{P.get(k, {}).get('host', k)}: {x}" for k, x in (r or {}).items()) or str(e)), self.refresh()))

    def reject(self):
        ids = self._chosen_pending()
        if not ids: self.toast("Tick the requests to reject first."); return
        for k in ids: self.v.data["pending"].pop(k, None); self.pchecked.discard(k)
        self.v.log(f"{len(ids)} pending action(s) rejected"); self.refresh()

    def clear_finished(self):
        for k in [k for k, p in self.v.data["pending"].items() if p["status"] != "pending"]: del self.v.data["pending"][k]
        self.v.save(); self.refresh()

    def apply_perm(self):
        sel = self.agents.selection()
        if not sel: self.toast("Select an AI app in the list first."); return
        key = next((k for k, t in PERMS.items() if t == self.permbox.get()), "approve")
        if key == "auto" and not messagebox.askyesno("PatchPilot", "Full permission lets this AI app patch and reboot your machines without asking you. Continue?"): return
        self.v.set_policy(sel[0], key); self.refresh(); self.toast(f"Permission set to: {PERM_SHORT[key]}")

    def revoke_agent(self):
        for h in self.agents.selection():
            a = self.v.data["agents"].pop(h, None)
            if a: self.v.log(f"agent revoked: {a['name']}")
        self.refresh()

    def test_conn(self):
        tok = self.v.create_agent("selftest", [], 1, "readonly")
        def run():
            try: return mcp_server.self_test(self.srv.url, tok)
            finally: self.v.revoke_agent("selftest")
        self.bg(run, lambda r, e: (messagebox.showinfo("PatchPilot", f"MCP server at {self.srv.url}: " + ("OK" if r and r[0] else f"FAILED {r[1] if r else e}")), self.refresh()))


def smoke():
    """CI check on the real window AND the real MCP server (inside the frozen exe)."""
    out = os.environ.get("PATCHPILOT_SMOKE_OUT", "smoke.txt")
    os.environ["PATCHPILOT_SMOKE_OUT"] = out
    setup_logging()
    try:
        a = App(smoke=True); a.update_idletasks(); a.update()
        ok = a.winfo_ismapped() and "demo" in a.tree.get_children()
        mcp_server.wait_ready(a.srv)
        tok = a.v.create_agent("ci", "*", 1)
        good = mcp_server.self_test(a.srv.url, tok); bad = mcp_server.self_test(a.srv.url, "pp_nope")
        a.toggle_all_hosts(); a.update(); ticked = a.checked == {"demo"} and a.tree.set("demo", "sel") == "[x]"      # checkbox column
        a.v.emit("demo", "smoke line"); a.update(); a.update_idletasks()
        for _ in range(20):
            a.update(); time.sleep(0.05)
        logged = any("smoke line" in r for _, r in a.logbuf)                                                  # live log feed
        a.toggle_log(); a.toggle_log(); shown = a.logshown and hasattr(a, "snaps") and a.stat["hosts"].cget("text") == "1"
        a.toggle_theme(); a.update(); light = T.name == "light" and "demo" in a.tree.get_children()          # theme switch rebuilds the dashboard
        a.v.lock_now(); locked = mcp_server.self_test(a.srv.url, tok)                                        # locked vault => 503
        a.destroy()
        res = ("SMOKE OK" if ok and a.srv.error is None and good[0] and not bad[0] and ticked and logged and shown and light and not locked[0] and "503" in locked[1]
               else f"SMOKE FAIL: window={ok} srv_error={a.srv.error} good={good} bad={bad} ticked={ticked} logged={logged} shown={shown} light={light} locked={locked}")
    except Exception as e:
        import traceback; res = f"SMOKE FAIL: {e!r} {traceback.format_exc()[-400:]}"
    open(out, "w").write(res)
    raise SystemExit(0 if res == "SMOKE OK" else 1)


def main():
    smoke() if "--smoke" in sys.argv else (setup_logging(), App().mainloop())


if __name__ == "__main__":
    main()
