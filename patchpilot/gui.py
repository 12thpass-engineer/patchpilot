"""PatchPilot desktop UI (Tkinter, stdlib only). Flow: passphrase -> choose how to use AI -> dashboard (machines, chat, approvals).
Secrets are typed into forms and go straight into the encrypted vault; they are never displayed again."""
import json, logging, logging.handlers, os, queue, sys, threading, time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from .vault import Vault, VaultError
from . import engine, mcp_server, cli_engines, theme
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


class App(tk.Tk):
    def __init__(self, smoke=False):
        super().__init__()
        self.title("PatchPilot"); self.geometry("1080x700"); self.minsize(940, 600)
        self.q = queue.Queue(); self.v = None; self.srv = None; self.render = None; self.chat_proc = None; self.chat_token = None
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
                logging.getLogger("patchpilot").exception("background task failed")
                self.q.put(lambda e=e: done(None, e))
        threading.Thread(target=w, daemon=True).start()

    def clear(self):
        for w in self.body.winfo_children(): w.destroy()

    def card(self, parent, pad=24):
        return ttk.Frame(parent, style="Card.TFrame", padding=pad)

    def textbox(self, parent, **kw):
        t = tk.Text(parent, relief="flat", bg=T.field, fg=T.ink, insertbackground=T.ink, selectbackground=T.sel,
                    highlightthickness=1, highlightbackground=T.border, highlightcolor=T.acc, padx=10, pady=8, **kw)
        return t

    def start_server(self):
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
        self.v.lock_now(); self.chat_token = None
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
            msg.set("Working..."); self.update_idletasks()
            try:
                self.v.create(pw) if new else self.v.unlock(pw)
            except VaultError as e: msg.set(str(e)); return
            self.start_server(); self.unbind("<Return>")
            self._touch()
            self.go(self.show_dashboard if self.st.get("onboarded") else self.show_mode)
        ttk.Button(c, text="Create vault and continue" if new else "Unlock", style="Accent.TButton", command=go).pack(anchor="w", pady=(14, 0))
        self.bind("<Return>", go)

    # ---------- screen 2: how do you want to use AI?
    def show_mode(self):
        self.clear(); self.unbind("<Return>")
        wrap = tk.Frame(self.body, bg=T.bg); wrap.place(relx=.5, rely=.5, anchor="center")
        ttk.Label(wrap, text="How do you want to use AI with PatchPilot?", style="H1.TLabel").pack(anchor="w")
        ttk.Label(wrap, text="You can change this any time, and use both.", style="Muted.TLabel").pack(anchor="w", pady=(0, 16))
        row = tk.Frame(wrap, bg=T.bg); row.pack()
        def option(title, body, cmd, rec=False):
            c = self.card(row, 22); c.pack(side="left", padx=8, anchor="n")
            ttk.Label(c, text=title + ("   (recommended)" if rec else ""), style="H2.TLabel", wraplength=300).pack(anchor="w")
            ttk.Label(c, text=body, style="CardMuted.TLabel", wraplength=300, justify="left").pack(anchor="w", pady=(8, 16))
            ttk.Button(c, text="Choose", style="Accent.TButton", command=cmd).pack(anchor="w")
        option("Chat inside PatchPilot",
               "Use an AI command-line tool (Claude Code, Antigravity or Codex) that runs on this PC. You chat in this app, no separate AI "
               "app has to be open. PatchPilot checks what you have installed and shows you how to install and sign in if not.",
               lambda: self.go(self.show_cli_setup, True), True)
        option("Connect my existing AI app",
               "PatchPilot runs a private MCP server on this PC. Add it to Antigravity, Claude, Codex or any MCP client with a token you control, "
               "and chat there instead.", lambda: self.go(self.show_connect, True))

    def finish_onboarding(self):
        self.st["onboarded"] = True; self.save_st(); self.go(self.show_dashboard)

    # ---------- screen 2a: pick / install a CLI
    def show_cli_setup(self, onboarding=False):
        self.clear()
        wrap = tk.Frame(self.body, bg=T.bg); wrap.pack(fill="both", expand=True, padx=40, pady=28)
        ttk.Label(wrap, text="Chat inside PatchPilot", style="H1.TLabel").pack(anchor="w")
        ttk.Label(wrap, style="Muted.TLabel", wraplength=900, justify="left", text=(
            "PatchPilot uses an AI command-line tool that is already installed on this PC. Each message runs that tool once, with only PatchPilot's "
            "own tools attached: it cannot run commands, touch files or see your passwords.")).pack(anchor="w", pady=(2, 12))
        box = self.card(wrap); box.pack(fill="both", expand=True)
        holder = tk.Frame(box, bg=T.card); holder.pack(fill="both", expand=True)
        choice = tk.StringVar(value=self.st.get("engine", ""))

        def scan():
            for w in holder.winfo_children(): w.destroy()
            ttk.Label(holder, text="Checking this PC...", style="Card.TLabel").pack(anchor="w")
            self.bg(cli_engines.detect, lambda r, e: fill(r or {}))

        def fill(found):
            for w in holder.winfo_children(): w.destroy()
            if found and choice.get() not in found: choice.set(next(iter(found)))
            for n, e in cli_engines.ENGINES.items():
                r = ttk.Frame(holder, style="Card.TFrame"); r.pack(fill="x", pady=6)
                if n in found:
                    ttk.Radiobutton(r, text=f"{e['label']}   {found[n]['version']}", variable=choice, value=n).pack(anchor="w")
                    ttk.Label(r, text=found[n]["path"], style="CardMuted.TLabel").pack(anchor="w", padx=24)
                    ttk.Label(r, text="If it is not signed in yet: " + e["login"], style="CardMuted.TLabel").pack(anchor="w", padx=24)
                else:
                    ttk.Label(r, text=f"{e['label']}: not found on this PC", style="Card.TLabel").pack(anchor="w")
                    t = tk.Label(r, text=e["install"], bg=T.card2, fg=T.ink, font=(MONO, 9), justify="left", anchor="w", padx=10, pady=6)
                    t.pack(fill="x", padx=24, pady=2)
                    ttk.Button(r, text="Copy install command", command=lambda x=e["install"]: self.copy(x.splitlines()[0].split(":", 1)[-1].strip())
                               ).pack(anchor="w", padx=24)
            ttk.Button(holder, text="Check again", command=scan).pack(anchor="w", pady=10)
            self._found = found
        scan()
        bar = tk.Frame(wrap, bg=T.bg); bar.pack(fill="x", pady=10)
        def use():
            if not choice.get() or choice.get() not in getattr(self, "_found", {}):
                messagebox.showinfo("PatchPilot", "Install one of the tools above first, then click 'Check again'."); return
            self.st["engine"] = choice.get(); self.st["mode_cli"] = True; self.save_st()
            self.finish_onboarding() if onboarding else self.go(self.show_dashboard)
        ttk.Button(bar, text="Use this tool", style="Accent.TButton", command=use).pack(side="right")
        ttk.Button(bar, text="Back", command=lambda: self.go(self.show_mode if onboarding else self.show_dashboard)).pack(side="right", padx=8)

    # ---------- screen 2b: connect an existing AI app (MCP)
    def show_connect(self, onboarding=False):
        self.clear()
        wrap = tk.Frame(self.body, bg=T.bg); wrap.pack(fill="both", expand=True, padx=40, pady=28)
        ttk.Label(wrap, text="Connect your AI app", style="H1.TLabel").pack(anchor="w")
        ttk.Label(wrap, style="Muted.TLabel", wraplength=900, justify="left", text=(
            "PatchPilot runs a private MCP server on this PC. Each AI tool gets its own token that only allows the machines you choose, "
            "and it expires.")).pack(anchor="w", pady=(2, 12))
        c = self.card(wrap); c.pack(fill="both", expand=True)
        self.pill = ttk.Label(c, text="", style="Card.TLabel"); self.pill.pack(anchor="w")
        row = ttk.Frame(c, style="Card.TFrame"); row.pack(anchor="w", pady=10)
        for i, t in enumerate(("AI tool", "Machines it may use", "Valid for (days)")):
            ttk.Label(row, text=t, style="Card.TLabel").grid(row=0, column=i, sticky="w", padx=(0 if i == 0 else 14, 0))
        tool = ttk.Combobox(row, values=list(configs("", "")), state="readonly", width=18); tool.set("Antigravity"); tool.grid(row=1, column=0)
        scope = ttk.Entry(row, width=28); scope.insert(0, "*"); scope.grid(row=1, column=1, padx=14)
        days = ttk.Spinbox(row, from_=1, to=365, width=6); days.set(90); days.grid(row=1, column=2)
        ttk.Label(row, text="* = all machines, or names separated by commas", style="CardMuted.TLabel").grid(row=2, column=1, sticky="w", padx=14)
        out = self.textbox(c, height=9, font=(MONO, 10), wrap="word"); out.pack(fill="x", pady=(8, 4))
        out.insert("end", "Pick your AI tool, then click 'Create token and config'.\nThe ready-to-paste setup text appears here.")
        hint = ttk.Label(c, text="", style="CardMuted.TLabel", wraplength=900, justify="left"); hint.pack(anchor="w")
        res = tk.StringVar(); ttk.Label(c, textvariable=res, style="Card.TLabel").pack(anchor="w", pady=4)
        st = {"tok": None}

        def make():
            name = tool.get().lower().replace(" / generic", "").replace(" ", "-")
            hosts = "*" if scope.get().strip() in ("", "*") else [h.strip() for h in scope.get().split(",")]
            st["tok"] = self.v.create_agent(name, hosts, int(days.get()))
            show()
            self.bg(lambda: mcp_server.self_test(self.srv.url, st["tok"]),
                    lambda r, e: res.set("Connection test passed: the server accepted this token." if r and r[0]
                                         else f"Connection test FAILED: {r[1] if r else e}. See the log (Activity tab)."))

        def show(_=None):
            if not st["tok"]: return
            h, text = configs(self.srv.url, st["tok"])[tool.get()]
            hint.config(text=h + "   (This token is shown only once. Copy it now.)")
            out.config(state="normal"); out.delete("1.0", "end"); out.insert("end", text)
        tool.bind("<<ComboboxSelected>>", show)
        bar = ttk.Frame(c, style="Card.TFrame"); bar.pack(anchor="w", pady=8)
        ttk.Button(bar, text="Create token and config", style="Accent.TButton", command=make).pack(side="left")
        ttk.Button(bar, text="Copy", command=lambda: self.copy(out.get("1.0", "end").strip())).pack(side="left", padx=8)
        nxt = tk.Frame(wrap, bg=T.bg); nxt.pack(fill="x", pady=10)
        ttk.Button(nxt, text="Continue to dashboard", style="Accent.TButton",
                   command=self.finish_onboarding if onboarding else (lambda: self.go(self.show_dashboard))).pack(side="right")
        if onboarding: ttk.Button(nxt, text="Back", command=lambda: self.go(self.show_mode)).pack(side="right", padx=8)
        self.status = None; self.update_pill()

    def update_pill(self):
        if not hasattr(self, "pill") or not self.pill.winfo_exists(): return
        s = self.srv
        if s is None: txt, col = "MCP server not started", T.muted
        elif s.error: txt, col = f"MCP server FAILED: {s.error}", T.bad
        elif s.running: txt, col = f"MCP server running at {s.url}", T.ok
        else: txt, col = "MCP server starting...", T.warn
        self.pill.config(text="●  " + txt, foreground=col)

    # ---------- screen 3: dashboard
    def show_dashboard(self, tab=0):
        self.clear()
        top = tk.Frame(self.body, bg=T.bg); top.pack(fill="x", padx=22, pady=(14, 4))
        ttk.Label(top, text="PatchPilot", font=(FONT, 16, "bold")).pack(side="left")
        ttk.Button(top, text="Lock", command=self.lock).pack(side="right")
        ttk.Button(top, text="Dark / Light", command=self.toggle_theme).pack(side="right", padx=6)
        self.pill = ttk.Label(top, text="", style="Muted.TLabel"); self.pill.pack(side="right", padx=12); self.update_pill()
        self.after(1500, self.update_pill)
        self.nb = nb = ttk.Notebook(self.body); nb.pack(fill="both", expand=True, padx=22, pady=6)
        self.status = tk.StringVar(value="Credentials are encrypted. AI tools never see them.")
        ttk.Label(self.body, textvariable=self.status, style="Muted.TLabel").pack(fill="x", padx=24, pady=(0, 8))
        self._machines_tab(nb); self._chat_tab(nb); self._approvals_tab(nb); self._ai_tab(nb); self._activity_tab(nb)
        nb.select(tab); self.refresh()
        self.after(60_000, self.auto_scan)

    def _machines_tab(self, nb):
        f1 = ttk.Frame(nb, padding=12); nb.add(f1, text="Machines")
        bar = ttk.Frame(f1); bar.pack(fill="x", pady=(0, 10))
        ttk.Button(bar, text="+ Add machine", style="Accent.TButton", command=self.add_host).pack(side="left")
        for t, cmd in (("Scan", self.scan_sel), ("Request patch", self.req_patch), ("Request reboot", self.req_reboot)):
            ttk.Button(bar, text=t, command=cmd).pack(side="left", padx=4)
        mb = ttk.Menubutton(bar, text="More  ▾"); m = tk.Menu(mb, tearoff=0); mb["menu"] = m; mb.pack(side="left", padx=4)
        for t, cmd in (("Scan all machines", self.scan_all), ("Find LXC containers (Proxmox)", self.discover), ("Patch all guests of a Proxmox host", self.req_all),
                       ("Pre-patch snapshots on/off", self.toggle_snap), ("Switch to a PatchPilot SSH key (forget password)", self.adopt),
                       ("Remove machine", self.remove)):
            m.add_command(label=t, command=cmd)
        self.alert_lbl = ttk.Label(bar, text="", foreground=T.bad); self.alert_lbl.pack(side="right")
        ttk.Button(bar, text="Clear alerts", command=self.ack_alerts).pack(side="right", padx=6)
        cols = ("kind", "address", "updates", "security", "vulns", "reboot", "scanned")
        self.tree = ttk.Treeview(f1, columns=cols, show="tree headings", height=9)
        self.tree.heading("#0", text="Machine"); self.tree.column("#0", width=160)
        for c, w in zip(cols, (80, 150, 70, 70, 60, 60, 110)):
            self.tree.heading(c, text=c.title()); self.tree.column(c, width=w, anchor="center")
        self.tree.pack(fill="both", expand=True); self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_detail())
        self.detail = self.textbox(f1, height=9, state="disabled", font=(MONO, 9)); self.detail.pack(fill="x", pady=(10, 0))

    def _approvals_tab(self, nb):
        f2 = ttk.Frame(nb, padding=12); nb.add(f2, text="Approvals")
        ttk.Label(f2, style="Muted.TLabel", wraplength=900, justify="left",
                  text="Patches and reboots your AI asked for. Nothing runs until you approve it here. Guests of a Proxmox host are snapshotted first.").pack(anchor="w")
        self.pend = ttk.Treeview(f2, columns=("host", "action", "cmd", "status"), show="headings", height=8)
        for c, w in (("host", 130), ("action", 70), ("cmd", 520), ("status", 90)): self.pend.heading(c, text=c.title()); self.pend.column(c, width=w)
        self.pend.pack(fill="both", expand=True, pady=10)
        b = ttk.Frame(f2); b.pack(anchor="w")
        ttk.Button(b, text="Approve and run", style="Accent.TButton", command=self.approve).pack(side="left")
        ttk.Button(b, text="Reject", command=self.reject).pack(side="left", padx=8)

    def _ai_tab(self, nb):
        f3 = ttk.Frame(nb, padding=12); nb.add(f3, text="AI & security")
        ttk.Label(f3, text="Chat engine", font=(FONT, 11, "bold")).pack(anchor="w")
        eng = self.st.get("engine"); lbl = cli_engines.ENGINES[eng]["label"] if eng in cli_engines.ENGINES else "not set"
        r = ttk.Frame(f3); r.pack(anchor="w", pady=(2, 14))
        ttk.Label(r, text=f"Using: {lbl}", style="Muted.TLabel").pack(side="left")
        ttk.Button(r, text="Choose / install AI tool", command=lambda: self.go(self.show_cli_setup, False)).pack(side="left", padx=10)
        ttk.Label(f3, text="Connect an external AI app (MCP)", font=(FONT, 11, "bold")).pack(anchor="w")
        ttk.Button(f3, text="Create a token / get config", style="Accent.TButton", command=lambda: self.go(self.show_connect, False)).pack(anchor="w", pady=4)
        self.agents = ttk.Treeview(f3, columns=("hosts", "expires"), show="tree headings", height=5)
        self.agents.heading("#0", text="Agent"); self.agents.heading("hosts", text="Machines"); self.agents.heading("expires", text="Expires")
        self.agents.pack(fill="x", pady=6)
        b = ttk.Frame(f3); b.pack(anchor="w")
        ttk.Button(b, text="Revoke selected", command=self.revoke_agent).pack(side="left")
        ttk.Button(b, text="Test connection", command=self.test_conn).pack(side="left", padx=8)
        ttk.Label(f3, text="Security", font=(FONT, 11, "bold")).pack(anchor="w", pady=(16, 2))
        s = ttk.Frame(f3); s.pack(anchor="w")
        ttk.Label(s, text="Lock the vault after", style="Muted.TLabel").pack(side="left")
        sp = ttk.Spinbox(s, from_=0, to=240, width=5); sp.set(self.st.get("autolock", 30)); sp.pack(side="left", padx=6)
        ttk.Label(s, text="idle minutes (0 = never)", style="Muted.TLabel").pack(side="left")
        def setlock(*_):
            try: self.st["autolock"] = max(0, int(sp.get())); self.save_st()
            except ValueError: pass
        sp.bind("<FocusOut>", setlock); sp.bind("<Return>", setlock)
        ttk.Label(f3, style="Muted.TLabel", wraplength=900, justify="left", text=(
            f"Vault file: {VAULT}\nEverything in it is encrypted (AES-256-GCM, scrypt 128 MiB). There is no export and no 'show password'. "
            "While locked, AI tools get 'PatchPilot is locked'.")).pack(anchor="w", pady=8)

    def _activity_tab(self, nb):
        f4 = ttk.Frame(nb, padding=12); nb.add(f4, text="Activity")
        bb = ttk.Frame(f4); bb.pack(fill="x")
        ttk.Button(bb, text="Open log file", command=lambda: os.startfile(LOG) if hasattr(os, "startfile") else None).pack(side="left")
        self.mem = self.textbox(f4, state="disabled", font=(MONO, 9)); self.mem.pack(fill="both", expand=True, pady=10)

    # ---------- chat tab
    def _chat_tab(self, nb):
        f = ttk.Frame(nb, padding=12); nb.add(f, text="Chat")
        eng = self.st.get("engine")
        if eng not in cli_engines.ENGINES:
            c = self.card(f, 30); c.pack(anchor="nw")
            ttk.Label(c, text="Chat with your AI right here", style="H2.TLabel").pack(anchor="w")
            ttk.Label(c, style="CardMuted.TLabel", wraplength=560, justify="left", text=(
                "Pick an AI command-line tool (Claude Code, Antigravity or Codex) and PatchPilot will use it for this chat. "
                "You can also keep using your own AI app through the MCP connection.")).pack(anchor="w", pady=10)
            ttk.Button(c, text="Set up chat", style="Accent.TButton", command=lambda: self.go(self.show_cli_setup, False)).pack(anchor="w")
            return
        top = ttk.Frame(f); top.pack(fill="x")
        ttk.Label(top, text=f"Engine: {cli_engines.ENGINES[eng]['label']}", style="Muted.TLabel").pack(side="left")
        ttk.Button(top, text="New chat", command=self.chat_new).pack(side="right")
        mid = ttk.Frame(f); mid.pack(fill="both", expand=True, pady=8)
        self.chat = self.textbox(mid, state="disabled", wrap="word", font=(FONT, 10), spacing3=6); self.chat.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(mid, command=self.chat.yview); sb.pack(side="right", fill="y"); self.chat.config(yscrollcommand=sb.set)
        self.chat.tag_config("who", foreground=T.faint, font=(FONT, 8, "bold"), spacing1=10)
        self.chat.tag_config("user", background=T.card2, lmargin1=60, lmargin2=60, rmargin=8, spacing1=2)
        self.chat.tag_config("ai", background=T.card, lmargin1=8, lmargin2=8, rmargin=60, spacing1=2)
        self.chat.tag_config("sys", foreground=T.muted, font=(FONT, 9, "italic"))
        inp = ttk.Frame(f); inp.pack(fill="x")
        self.entry = self.textbox(inp, height=3, wrap="word", font=(FONT, 10)); self.entry.pack(side="left", fill="x", expand=True)
        self.entry.bind("<Return>", lambda e: (self.chat_send(), "break")[1]); self.entry.bind("<Shift-Return>", lambda e: None)
        bf = ttk.Frame(inp); bf.pack(side="right", padx=(8, 0))
        self.send_btn = ttk.Button(bf, text="Send", style="Accent.TButton", command=self.chat_send); self.send_btn.pack(fill="x")
        self.stop_btn = ttk.Button(bf, text="Stop", command=self.chat_stop, state="disabled"); self.stop_btn.pack(fill="x", pady=(6, 0))
        self.render_chat()

    def render_chat(self):
        self.chat.config(state="normal"); self.chat.delete("1.0", "end")
        hist = self.v.data["chat"]
        if not hist: self.chat.insert("end", "Ask about your machines: 'which of my machines need security updates?', 'scan pve and queue the patches'.\n"
                                      "Patches and reboots always wait for your approval in the Approvals tab.\n", "sys")
        for role, text in hist:
            self.chat.insert("end", "YOU\n" if role == "user" else "PATCHPILOT AI\n", "who")
            self.chat.insert("end", " " + text.strip() + " \n", "user" if role == "user" else "ai")
        self.chat.config(state="disabled"); self.chat.see("end")

    def chat_new(self):
        with self.v.lock: self.v.data["chat"] = []
        self.v.save(); self.render_chat()

    def _chat_token(self):
        if not self.chat_token:
            self.v.revoke_agent("chat")
            self.chat_token = self.v.create_agent("chat", "*", 1)
        return self.chat_token

    def chat_send(self):
        msg = self.entry.get("1.0", "end").strip()
        if not msg or str(self.send_btn["state"]) == "disabled": return
        eng = self.st.get("engine"); path = cli_engines.find_cli(eng)
        if not path:
            messagebox.showinfo("PatchPilot", f"{cli_engines.ENGINES[eng]['label']} was not found. Open 'AI & security' to choose or install one."); return
        self.entry.delete("1.0", "end")
        hist = list(self.v.data["chat"]); notes = list(self.v.data["memory"])
        with self.v.lock: self.v.data["chat"].append(["user", msg]); self.v.data["chat"] = self.v.data["chat"][-200:]
        self.render_chat(); self.send_btn.config(state="disabled"); self.stop_btn.config(state="normal")
        self.chat.config(state="normal"); self.chat.insert("end", "thinking...\n", "sys"); self.chat.config(state="disabled"); self.chat.see("end")
        prompt = cli_engines.build_prompt([tuple(h) for h in hist], msg, notes)
        url, tok = self.srv.url, self._chat_token()
        def run():
            return cli_engines.run_turn(eng, path, prompt, url, tok, os.path.join(APPDIR, "chat"), on_start=lambda p: setattr(self, "chat_proc", p))
        def done(r, e):
            self.chat_proc = None
            if not hasattr(self, "chat") or not self.chat.winfo_exists() or self.v.locked: return
            with self.v.lock: self.v.data["chat"].append(["assistant", r if e is None else f"Sorry, that failed: {e}"])
            self.v.save(); self.render_chat(); self.send_btn.config(state="normal"); self.stop_btn.config(state="disabled"); self.refresh()
        self.bg(run, done)

    def chat_stop(self):
        if self.chat_proc: cli_engines.kill(self.chat_proc)

    # ---------- data views
    def refresh(self):
        if not hasattr(self, "tree") or not self.tree.winfo_exists() or self.v.locked: return
        sel = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for n, h in self.v.data["hosts"].items():
            s = h["last_scan"]
            self.tree.insert("", "end", iid=n, text=n, values=(
                h.get("extra", {}).get("label") or h["kind"], h["address"], len(s["updates"]) if s else "-", s["security_updates"] if s else "-",
                len(s.get("vulns", {})) if s else "-", ("yes" if s.get("reboot_required") else "no") if s else "-",
                time.strftime("%d %b %H:%M", time.localtime(s["t"])) if s else "never"))
        for n in sel:
            if self.tree.exists(n): self.tree.selection_set(n)
        self.pend.delete(*self.pend.get_children())
        for k, p in self.v.data["pending"].items():
            self.pend.insert("", "end", iid=k, values=(p["host"], p.get("action", "patch"), (p.get("warn") or p["cmd"])[:100], p["status"]))
        self.agents.delete(*self.agents.get_children())
        for h, a in self.v.data["agents"].items():
            self.agents.insert("", "end", iid=h, text=a["name"], values=("all" if a["hosts"] == "*" else ", ".join(a["hosts"]) or "none",
                                                                          time.strftime("%Y-%m-%d", time.localtime(a["expires"]))))
        al = [a for a in self.v.data["alerts"] if not a["ack"]]
        self.alert_lbl.config(text=f"{len(al)} alert(s)" if al else "")
        txt = "ALERTS\n" + ("\n".join(f'[{a["level"].upper()}] {a["host"]}: {a["msg"]}' for a in al[-30:]) or "none") + \
              "\n\nAI MEMORY\n" + ("\n".join("- " + m for m in self.v.data["memory"]) or "none") + \
              "\n\nACTIVITY\n" + "\n".join(f'{time.strftime("%d %b %H:%M", time.localtime(e["t"]))}  {e["e"]}' for e in self.v.data["audit"][-30:]) + \
              f"\n\nLog file: {LOG}"
        self.mem.config(state="normal"); self.mem.delete("1.0", "end"); self.mem.insert("end", txt); self.mem.config(state="disabled")

    def show_detail(self):
        sel = self.tree.selection()
        if not sel: return
        h = self.v.host(sel[0]); s = h["last_scan"]
        if not s: lines = ["Not scanned yet. Click 'Scan'."]
        else:
            lines = [f"{k}: {s[k]}" for k in s if k not in ("updates", "t", "vulns", "containers", "stacks")]
            if s.get("vulns"): lines += ["", "Known vulnerabilities in installed packages:"] + [f"  {p}: {', '.join(i[:4])}" for p, i in s["vulns"].items()]
            lines += ["", "Pending updates:"] + [f'  {u["pkg"]} {u["old"]} -> {u["new"]}{"  [SECURITY]" if u.get("security") else ""}' for u in s["updates"]]
        self.detail.config(state="normal"); self.detail.delete("1.0", "end"); self.detail.insert("end", "\n".join(lines)); self.detail.config(state="disabled")

    # ---------- add machine (step 1: what is it? step 2: details)
    def add_host(self):
        d = tk.Toplevel(self); d.title("Add machine"); d.configure(bg=T.card); d.transient(self); d.grab_set()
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
                ttk.Checkbutton(f, text="After the first scan, replace the password with a PatchPilot SSH key (recommended)", variable=adopt
                                ).grid(row=r, column=0, columnspan=2, sticky="w", pady=4); r += 1
            else:
                ttk.Checkbutton(f, text="Allow a self-signed TLS certificate", variable=insecure).grid(row=r, column=0, columnspan=2, sticky="w"); r += 1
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

    # ---------- actions
    def _scan(self, names, adopt_key=False):
        if not names: return
        self.toast(f"Scanning {', '.join(names)}...")
        def run():
            out = {}
            for n in names:
                try:
                    engine.scan_host(self.v, n); out[n] = "ok"
                    if adopt_key:
                        try: engine.adopt_key(self.v, n); out[n] = "ok, now using a PatchPilot SSH key"
                        except Exception as e: out[n] = f"ok (kept password: {e})"
                except Exception as e:
                    logging.getLogger("patchpilot").warning("scan %s failed: %s", n, e); out[n] = f"FAILED ({e})"
            return out
        self.bg(run, lambda r, e: (self.toast("; ".join(f"{k}: {x}" for k, x in (r or {}).items()) or str(e)), self.refresh()))

    def scan_sel(self): self._scan(list(self.tree.selection()))
    def scan_all(self): self._scan(list(self.v.data["hosts"]))

    def discover(self):
        sel = [n for n in self.tree.selection() if self.v.host(n)["kind"] == "proxmox"]
        if not sel: messagebox.showinfo("PatchPilot", "Select a Proxmox host first."); return
        self.toast("Looking for LXC containers...")
        self.bg(lambda: engine.discover_lxc(self.v, sel[0]), lambda r, e: (
            self.toast(("; ".join(f"CT{x['vmid']} {x['name']}: {x['result']}" for x in r)) if r is not None else f"Discovery failed: {e}"), self.refresh()))

    def req_all(self):
        for n in self.tree.selection():
            r = engine.request_patch_all(self.v, n)
            self.toast("; ".join(f"{g}: {x}" for g, x in r.items()) or "No guests found. Use 'Find LXC containers' first.")
        self.v.save(); self.refresh()

    def toggle_snap(self):
        for n in self.tree.selection():
            ex = self.v.host(n)["extra"]; ex["snapshot"] = not ex.get("snapshot", True)
            self.toast(f"{n}: pre-patch snapshots {'ON' if ex['snapshot'] else 'OFF'}")
        self.v.save()

    def adopt(self):
        sel = list(self.tree.selection())
        if not sel: return
        self.toast("Installing a PatchPilot SSH key...")
        def run():
            out = {}
            for n in sel:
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

    def req_patch(self):
        for n in self.tree.selection():
            try: engine.request_patch(self.v, n)
            except VaultError as e: messagebox.showinfo("PatchPilot", str(e))
        self.v.save(); self.refresh(); self.toast("Patch requested: approve it on the Approvals tab.")

    def req_reboot(self):
        for n in self.tree.selection():
            try: engine.request_reboot(self.v, n)
            except VaultError as e: messagebox.showinfo("PatchPilot", str(e))
        self.v.save(); self.refresh(); self.toast("Reboot requested: approve it on the Approvals tab.")

    def remove(self):
        for n in self.tree.selection():
            if messagebox.askyesno("PatchPilot", f"Remove {n} and its stored credentials?"): del self.v.data["hosts"][n]
        self.v.save(); self.refresh()

    def approve(self):
        sel = self.pend.selection()
        if not sel: return
        p = self.v.data["pending"][sel[0]]
        what = "REBOOT" if p.get("action") == "reboot" else "patch"
        if not messagebox.askyesno("PatchPilot", f"Run this {what} on {p['host']} now?" + (f"\n\n{p['warn']}" if p.get("warn") else "")): return
        self.toast("Working...")
        self.bg(lambda: engine.approve(self.v, sel[0]), lambda r, e: (self.toast(f"{what}: {r['status']}" if r else f"Error: {e}"), self.refresh()))

    def reject(self):
        for k in self.pend.selection(): self.v.data["pending"].pop(k, None)
        self.v.log("pending action rejected"); self.refresh()

    def revoke_agent(self):
        for h in self.agents.selection(): self.v.revoke_agent(self.v.data["agents"][h]["name"])
        self.refresh()

    def test_conn(self):
        tok = self.v.create_agent("selftest", [], 1)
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
        a.toggle_theme(); a.update(); light = T.name == "light" and "demo" in a.tree.get_children()   # theme switch rebuilds the dashboard
        det = cli_engines.detect()                                                                      # must not raise when no CLI exists
        a.v.lock_now(); locked = mcp_server.self_test(a.srv.url, tok)                                   # locked vault => 503
        a.destroy()
        res = ("SMOKE OK" if ok and a.srv.error is None and good[0] and not bad[0] and light and not locked[0] and "503" in locked[1]
               else f"SMOKE FAIL: window={ok} srv_error={a.srv.error} good={good} bad={bad} light={light} locked={locked}")
    except Exception as e:
        import traceback; res = f"SMOKE FAIL: {e!r} {traceback.format_exc()[-400:]}"
    open(out, "w").write(res)
    raise SystemExit(0 if res == "SMOKE OK" else 1)


def main():
    smoke() if "--smoke" in sys.argv else (setup_logging(), App().mainloop())


if __name__ == "__main__":
    main()
