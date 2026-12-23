"""PatchPilot desktop UI (Tkinter, stdlib only). Flow: Welcome/passphrase -> Connect your AI -> Dashboard.
Secrets are typed into the form and go straight into the encrypted vault; they are never displayed again."""
import json, logging, logging.handlers, os, queue, sys, threading, time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from .vault import Vault, VaultError
from . import engine, mcp_server

APPDIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "PatchPilot")
VAULT = os.path.join(APPDIR, "vault.pp")
LOG = os.path.join(APPDIR, "patchpilot.log")

BG, CARD, INK, MUTED, ACC, ACC_D, OK, BAD, WARN = "#f4f6fa", "#ffffff", "#1f2937", "#6b7280", "#2563eb", "#1d4ed8", "#16a34a", "#dc2626", "#d97706"
F = "Segoe UI"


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
        self.title("PatchPilot"); self.geometry("1020x660"); self.minsize(900, 560); self.configure(bg=BG)
        self.q = queue.Queue(); self.v = None; self.srv = None; self.busy = 0
        self.style_it(); self.after(100, self.pump)
        self.body = tk.Frame(self, bg=BG); self.body.pack(fill="both", expand=True)
        if smoke:
            import tempfile
            self.v = Vault(os.path.join(tempfile.mkdtemp(), "v.pp")); self.v.create("smoke-test-passphrase")
            self.v.add_host("demo", "10.0.0.1", "debian", "root", password="x")
            self.start_server(); self.show_dashboard()
        else:
            self.show_welcome()

    # ---------- plumbing
    def style_it(self):
        s = ttk.Style(self); s.theme_use("clam")
        s.configure(".", font=(F, 10), background=BG, foreground=INK)
        s.configure("Card.TFrame", background=CARD)
        s.configure("TLabel", background=BG); s.configure("Card.TLabel", background=CARD)
        s.configure("Muted.TLabel", foreground=MUTED); s.configure("CardMuted.TLabel", background=CARD, foreground=MUTED)
        s.configure("H1.TLabel", font=(F, 22, "bold")); s.configure("H2.TLabel", font=(F, 13, "bold"), background=CARD)
        s.configure("TButton", padding=(12, 7), borderwidth=0, background="#e5e7eb")
        s.map("TButton", background=[("active", "#d1d5db")])
        s.configure("Accent.TButton", background=ACC, foreground="white", font=(F, 10, "bold"))
        s.map("Accent.TButton", background=[("active", ACC_D), ("disabled", "#9ca3af")])
        s.configure("Treeview", rowheight=30, font=(F, 10), borderwidth=0, background=CARD, fieldbackground=CARD)
        s.configure("Treeview.Heading", font=(F, 9, "bold"), background="#eef1f6", relief="flat")
        s.configure("TNotebook", background=BG, borderwidth=0); s.configure("TNotebook.Tab", padding=(16, 8), font=(F, 10))
        s.map("TNotebook.Tab", background=[("selected", CARD)])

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
        c = ttk.Frame(parent, style="Card.TFrame", padding=pad); return c

    def start_server(self):
        if self.srv is None:
            self.srv = mcp_server.serve_in_thread(self.v)
            self.bg(lambda: mcp_server.wait_ready(self.srv), lambda r, e: self.update_pill())

    def copy(self, text, note="Copied"):
        self.clipboard_clear(); self.clipboard_append(text); self.toast(note)

    def toast(self, msg):
        if hasattr(self, "status"): self.status.set(msg)

    # ---------- screen 1: welcome / passphrase
    def show_welcome(self):
        self.clear(); os.makedirs(APPDIR, exist_ok=True)
        new = not os.path.exists(VAULT); self.v = Vault(VAULT)
        wrap = tk.Frame(self.body, bg=BG); wrap.place(relx=.5, rely=.5, anchor="center")
        ttk.Label(wrap, text="PatchPilot", style="H1.TLabel").pack(anchor="w")
        ttk.Label(wrap, text="Keep your Proxmox, Linux, OpenWrt and Docker machines patched, with your AI doing the legwork.",
                  style="Muted.TLabel").pack(anchor="w", pady=(0, 14))
        c = self.card(wrap, 28); c.pack()
        ttk.Label(c, text="Create your master passphrase" if new else "Unlock your vault", style="H2.TLabel").pack(anchor="w")
        ttk.Label(c, justify="left", style="CardMuted.TLabel", wraplength=460, text=(
            "This passphrase encrypts everything PatchPilot stores on this PC: host passwords, SSH keys and AI tokens "
            "(AES-256). It is never saved or sent anywhere, and your AI tools never see your credentials.\n"
            "If you forget it, the vault cannot be recovered. Use 12 or more characters; a few random words work well."
            if new else "Enter the passphrase you chose when you created this vault.")).pack(anchor="w", pady=(6, 14))
        p1 = ttk.Entry(c, show="*", width=44, font=(F, 11)); p1.pack(anchor="w"); p1.focus_set()
        p2 = None
        if new:
            ttk.Label(c, text="Repeat passphrase", style="CardMuted.TLabel").pack(anchor="w", pady=(10, 2))
            p2 = ttk.Entry(c, show="*", width=44, font=(F, 11)); p2.pack(anchor="w")
        msg = tk.StringVar(); ttk.Label(c, textvariable=msg, style="Card.TLabel", foreground=BAD).pack(anchor="w", pady=(8, 0))

        def go(_=None):
            pw = p1.get()
            if new and len(pw) < 12: msg.set(f"{len(pw)}/12 characters. Please use at least 12."); return
            if new and pw != p2.get(): msg.set("The two passphrases don't match."); return
            try:
                self.v.create(pw) if new else self.v.unlock(pw)
            except VaultError as e: msg.set(str(e)); return
            self.start_server()
            self.show_connect(first=new)
        btn = ttk.Button(c, text="Create vault and continue" if new else "Unlock", style="Accent.TButton", command=go)
        btn.pack(anchor="w", pady=(14, 0)); self.bind("<Return>", go)

    # ---------- screen 2: connect your AI
    def show_connect(self, first=False):
        self.clear(); self.unbind("<Return>")
        wrap = tk.Frame(self.body, bg=BG); wrap.pack(fill="both", expand=True, padx=40, pady=28)
        ttk.Label(wrap, text="Connect your AI tools", style="H1.TLabel").pack(anchor="w")
        ttk.Label(wrap, style="Muted.TLabel", wraplength=860, justify="left", text=(
            "PatchPilot runs a private MCP server on this PC. Each AI tool gets its own token that only allows the machines "
            "you choose, and it expires. You can skip this now and do it later from the AI connection tab.")).pack(anchor="w", pady=(2, 12))
        c = self.card(wrap); c.pack(fill="both", expand=True)
        self.pill = ttk.Label(c, text="", style="Card.TLabel"); self.pill.pack(anchor="w")
        row = ttk.Frame(c, style="Card.TFrame"); row.pack(anchor="w", pady=10)
        ttk.Label(row, text="AI tool", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(row, text="Machines it may use", style="Card.TLabel").grid(row=0, column=1, sticky="w", padx=14)
        ttk.Label(row, text="Valid for (days)", style="Card.TLabel").grid(row=0, column=2, sticky="w")
        tool = ttk.Combobox(row, values=list(configs("", "")), state="readonly", width=18); tool.set("Antigravity"); tool.grid(row=1, column=0)
        scope = ttk.Entry(row, width=28); scope.insert(0, "*"); scope.grid(row=1, column=1, padx=14)
        days = ttk.Spinbox(row, from_=1, to=365, width=6); days.set(90); days.grid(row=1, column=2)
        ttk.Label(row, text="* = all machines, or names separated by commas", style="CardMuted.TLabel").grid(row=2, column=1, sticky="w", padx=14)
        out = tk.Text(c, height=9, font=("Consolas", 10), wrap="word", relief="flat", bg="#f3f4f6"); out.pack(fill="x", pady=(8, 4))
        out.insert("end", "Pick your AI tool, then click 'Create token and config'.\nThe ready-to-paste setup text appears here.")
        hint = ttk.Label(c, text="", style="CardMuted.TLabel", wraplength=860, justify="left"); hint.pack(anchor="w")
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
        ttk.Button(wrap, text="Continue to dashboard", style="Accent.TButton", command=self.show_dashboard).pack(anchor="e", pady=10)
        self.status = tk.StringVar(); self.update_pill()

    def update_pill(self):
        if not hasattr(self, "pill") or not self.pill.winfo_exists(): return
        s = self.srv
        if s is None: txt, col = "MCP server not started", MUTED
        elif s.error: txt, col = f"MCP server FAILED: {s.error}", BAD
        elif s.running: txt, col = f"MCP server running at {s.url}", OK
        else: txt, col = "MCP server starting...", WARN
        self.pill.config(text="●  " + txt, foreground=col)

    # ---------- screen 3: dashboard
    def show_dashboard(self):
        self.clear()
        top = tk.Frame(self.body, bg=BG); top.pack(fill="x", padx=20, pady=(14, 4))
        ttk.Label(top, text="PatchPilot", font=(F, 16, "bold")).pack(side="left")
        self.pill = ttk.Label(top, text=""); self.pill.pack(side="right"); self.update_pill()
        self.after(1500, self.update_pill)
        nb = ttk.Notebook(self.body); nb.pack(fill="both", expand=True, padx=20, pady=6)
        self.status = tk.StringVar(value="Credentials are encrypted. AI tools never see them.")
        ttk.Label(self.body, textvariable=self.status, style="Muted.TLabel").pack(fill="x", padx=22, pady=(0, 8))
        # machines
        f1 = ttk.Frame(nb, padding=10); nb.add(f1, text="Machines")
        bar = ttk.Frame(f1); bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="+ Add machine", style="Accent.TButton", command=self.add_host).pack(side="left")
        for t, cmd in (("Scan selected", self.scan_sel), ("Scan all", self.scan_all), ("Request patch", self.req_patch), ("Remove", self.remove)):
            ttk.Button(bar, text=t, command=cmd).pack(side="left", padx=4)
        ttk.Button(bar, text="Discover LXC", command=self.discover).pack(side="left", padx=4)
        ttk.Button(bar, text="Patch all guests", command=self.req_all).pack(side="left", padx=4)
        ttk.Button(bar, text="Snapshots on/off", command=self.toggle_snap).pack(side="left", padx=4)
        self.alert_lbl = ttk.Label(bar, text="", foreground=BAD); self.alert_lbl.pack(side="right")
        ttk.Button(bar, text="Clear alerts", command=self.ack_alerts).pack(side="right", padx=6)
        cols = ("kind", "address", "updates", "security", "vulns", "reboot", "scanned")
        self.tree = ttk.Treeview(f1, columns=cols, show="tree headings", height=9)
        self.tree.heading("#0", text="Machine"); self.tree.column("#0", width=150)
        for c, w in zip(cols, (80, 130, 70, 70, 60, 60, 110)):
            self.tree.heading(c, text=c.title()); self.tree.column(c, width=w, anchor="center")
        self.tree.pack(fill="both", expand=True); self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_detail())
        self.detail = tk.Text(f1, height=9, state="disabled", relief="flat", bg="#f3f4f6", font=("Consolas", 9)); self.detail.pack(fill="x", pady=(8, 0))
        # approvals
        f2 = ttk.Frame(nb, padding=10); nb.add(f2, text="Approvals")
        ttk.Label(f2, style="Muted.TLabel", wraplength=860, justify="left",
                  text="Patches your AI asked for. Nothing runs until you approve it here. For guests of a Proxmox host a snapshot is taken first.").pack(anchor="w")
        self.pend = ttk.Treeview(f2, columns=("host", "cmd", "status"), show="headings", height=8)
        for c, w in (("host", 120), ("cmd", 560), ("status", 100)): self.pend.heading(c, text=c.title()); self.pend.column(c, width=w)
        self.pend.pack(fill="both", expand=True, pady=8)
        ttk.Button(f2, text="Approve and run selected", style="Accent.TButton", command=self.approve).pack(anchor="w")
        # AI connection
        f3 = ttk.Frame(nb, padding=10); nb.add(f3, text="AI connection")
        ttk.Button(f3, text="Create a token / get config", style="Accent.TButton", command=self.show_connect).pack(anchor="w")
        self.agents = ttk.Treeview(f3, columns=("hosts", "expires"), show="tree headings", height=6)
        self.agents.heading("#0", text="Agent"); self.agents.heading("hosts", text="Machines"); self.agents.heading("expires", text="Expires")
        self.agents.pack(fill="both", expand=True, pady=8)
        b = ttk.Frame(f3); b.pack(anchor="w")
        ttk.Button(b, text="Revoke selected", command=self.revoke_agent).pack(side="left")
        ttk.Button(b, text="Test connection (new temporary token)", command=self.test_conn).pack(side="left", padx=8)
        # activity
        f4 = ttk.Frame(nb, padding=10); nb.add(f4, text="Activity")
        bb = ttk.Frame(f4); bb.pack(fill="x")
        ttk.Button(bb, text="Open log file", command=lambda: os.startfile(LOG) if hasattr(os, "startfile") else None).pack(side="left")
        self.mem = tk.Text(f4, state="disabled", relief="flat", bg="#f3f4f6", font=("Consolas", 9)); self.mem.pack(fill="both", expand=True, pady=8)
        self.refresh()
        self.after(60_000, self.auto_scan)

    def refresh(self):
        if not hasattr(self, "tree") or not self.tree.winfo_exists(): return
        sel = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for n, h in self.v.data["hosts"].items():
            s = h["last_scan"]
            self.tree.insert("", "end", iid=n, text=n, values=(
                h["kind"], h["address"], len(s["updates"]) if s else "-", s["security_updates"] if s else "-",
                len(s.get("vulns", {})) if s else "-", ("yes" if s.get("reboot_required") else "no") if s else "-",
                time.strftime("%d %b %H:%M", time.localtime(s["t"])) if s else "never"))
        for n in sel:
            if self.tree.exists(n): self.tree.selection_set(n)
        self.pend.delete(*self.pend.get_children())
        for k, p in self.v.data["pending"].items(): self.pend.insert("", "end", iid=k, values=(p["host"], p["cmd"][:90], p["status"]))
        self.agents.delete(*self.agents.get_children())
        for h, a in self.v.data["agents"].items():
            self.agents.insert("", "end", iid=h, text=a["name"], values=("all" if a["hosts"] == "*" else ", ".join(a["hosts"]),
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
        if not s: lines = ["Not scanned yet. Click 'Scan selected'."]
        else:
            lines = [f"{k}: {s[k]}" for k in s if k not in ("updates", "t", "vulns", "containers", "stacks")]
            if s.get("vulns"): lines += ["", "Known vulnerabilities in installed packages:"] + [f"  {p}: {', '.join(i[:4])}" for p, i in s["vulns"].items()]
            lines += ["", "Pending updates:"] + [f'  {u["pkg"]} {u["old"]} -> {u["new"]}{"  [SECURITY]" if u.get("security") else ""}' for u in s["updates"]]
        self.detail.config(state="normal"); self.detail.delete("1.0", "end"); self.detail.insert("end", "\n".join(lines)); self.detail.config(state="disabled")

    # ---------- actions
    def add_host(self):
        d = tk.Toplevel(self); d.title("Add machine"); d.configure(bg=CARD); d.transient(self); d.grab_set()
        f = ttk.Frame(d, style="Card.TFrame", padding=20); f.pack()
        ents = {}
        rows = (("Name", ""), ("Address", ""), ("User", "root"), ("Port", "22"), ("Notes", ""))
        for i, (l, dv) in enumerate(rows):
            ttk.Label(f, text=l, style="Card.TLabel").grid(row=i, column=0, sticky="e", padx=6, pady=3)
            e = ttk.Entry(f, width=36); e.insert(0, dv); e.grid(row=i, column=1, pady=3); ents[l] = e
        ttk.Label(f, text="Type", style="Card.TLabel").grid(row=5, column=0, sticky="e", padx=6)
        kind = ttk.Combobox(f, values=["debian", "proxmox", "openwrt", "docker", "portainer"], state="readonly", width=33); kind.set("debian"); kind.grid(row=5, column=1, pady=3)
        ttk.Label(f, text="Password / API key", style="Card.TLabel").grid(row=6, column=0, sticky="e", padx=6)
        pw = ttk.Entry(f, width=36, show="*"); pw.grid(row=6, column=1, pady=3)
        keyvar = tk.StringVar()
        ttk.Button(f, text="or SSH key file...", command=lambda: keyvar.set(filedialog.askopenfilename(parent=d) or "")).grid(row=7, column=0, padx=6)
        ttk.Label(f, textvariable=keyvar, style="CardMuted.TLabel").grid(row=7, column=1, sticky="w")
        ttk.Label(f, text="Guest of a Proxmox host? (for pre-patch snapshots)", style="CardMuted.TLabel").grid(row=8, column=0, columnspan=2, pady=(10, 0), sticky="w")
        g = ttk.Frame(f, style="Card.TFrame"); g.grid(row=9, column=0, columnspan=2, sticky="w")
        par = ttk.Entry(g, width=16); par.pack(side="left"); ttk.Label(g, text="host name   VMID", style="CardMuted.TLabel").pack(side="left", padx=4)
        vmid = ttk.Entry(g, width=7); vmid.pack(side="left")
        gt = ttk.Combobox(g, values=["ct", "vm"], state="readonly", width=4); gt.set("ct"); gt.pack(side="left", padx=4)
        insecure = tk.BooleanVar()
        ttk.Checkbutton(f, text="Portainer: allow self-signed TLS", variable=insecure).grid(row=10, column=0, columnspan=2, sticky="w", pady=6)
        err = tk.StringVar(); ttk.Label(f, textvariable=err, style="Card.TLabel", foreground=BAD).grid(row=11, column=0, columnspan=2)

        def save():
            try:
                name = ents["Name"].get().strip()
                if not name or not ents["Address"].get().strip(): raise ValueError("Name and address are required")
                key = open(keyvar.get()).read() if keyvar.get() else None
                if not key and not pw.get(): raise ValueError("Enter a password / API key, or choose a key file")
                extra = {"tls_insecure": insecure.get()}
                if par.get().strip() and vmid.get().strip():
                    extra.update(parent=par.get().strip(), vmid=int(vmid.get()), guest_type=gt.get())
                self.v.add_host(name, ents["Address"].get().strip(), kind.get(), ents["User"].get().strip(), int(ents["Port"].get()),
                                pw.get() or None, key, ents["Notes"].get(), extra=extra)
                d.destroy(); self.refresh(); self._scan([name])
            except Exception as e: err.set(str(e))
        ttk.Button(f, text="Save to vault and scan", style="Accent.TButton", command=save).grid(row=12, column=1, sticky="e", pady=(8, 0))

    def _scan(self, names):
        if not names: return
        self.toast(f"Scanning {', '.join(names)}...")
        def run():
            out = {}
            for n in names:
                try: engine.scan_host(self.v, n); out[n] = "ok"
                except Exception as e:
                    logging.getLogger("patchpilot").warning("scan %s failed: %s", n, e); out[n] = f"FAILED ({e})"
            return out
        self.bg(run, lambda r, e: (self.toast("; ".join(f"{k}: {x}" for k, x in (r or {}).items()) or str(e)), self.refresh()))

    def discover(self):
        sel = [n for n in self.tree.selection() if self.v.host(n)["kind"] == "proxmox"]
        if not sel: messagebox.showinfo("PatchPilot", "Select a Proxmox host first."); return
        self.toast("Looking for LXC containers...")
        self.bg(lambda: engine.discover_lxc(self.v, sel[0]), lambda r, e: (
            self.toast(("; ".join(f"CT{x['vmid']} {x['name']}: {x['result']}" for x in r)) if r is not None else f"Discovery failed: {e}"), self.refresh()))

    def req_all(self):
        for n in self.tree.selection():
            r = engine.request_patch_all(self.v, n)
            self.toast("; ".join(f"{g}: {x}" for g, x in r.items()) or "No guests found. Use 'Discover LXC' first.")
        self.v.save(); self.refresh()

    def toggle_snap(self):
        for n in self.tree.selection():
            ex = self.v.host(n)["extra"]; ex["snapshot"] = not ex.get("snapshot", True)
            self.toast(f"{n}: pre-patch snapshots {'ON' if ex['snapshot'] else 'OFF'}")
        self.v.save()

    def scan_sel(self): self._scan(list(self.tree.selection()))
    def scan_all(self): self._scan(list(self.v.data["hosts"]))

    AUTO_HOURS = 6

    def auto_scan(self):
        self.after(self.AUTO_HOURS * 3600 * 1000, self.auto_scan)
        n0 = len(self.v.data["alerts"]); self._scan(list(self.v.data["hosts"]))
        def check():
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

    def remove(self):
        for n in self.tree.selection():
            if messagebox.askyesno("PatchPilot", f"Remove {n} and its stored credentials?"): del self.v.data["hosts"][n]
        self.v.save(); self.refresh()

    def approve(self):
        sel = self.pend.selection()
        if not sel or not messagebox.askyesno("PatchPilot", "Run this patch on the machine now?"): return
        self.toast("Patching...")
        self.bg(lambda: engine.approve(self.v, sel[0]), lambda r, e: (self.toast(f"Patch {r['status']}" if r else f"Error: {e}"), self.refresh()))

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
    setup_logging()
    try:
        a = App(smoke=True); a.update_idletasks(); a.update()
        ok = a.winfo_ismapped() and "demo" in a.tree.get_children()
        mcp_server.wait_ready(a.srv)
        tok = a.v.create_agent("ci", "*", 1)
        good = mcp_server.self_test(a.srv.url, tok); bad = mcp_server.self_test(a.srv.url, "pp_nope")
        a.destroy()
        res = "SMOKE OK" if ok and a.srv.error is None and good[0] and not bad[0] else f"SMOKE FAIL: window={ok} srv_error={a.srv.error} good={good} bad={bad}"
    except Exception as e:
        res = f"SMOKE FAIL: {e!r}"
    open(out, "w").write(res)
    raise SystemExit(0 if res == "SMOKE OK" else 1)


def main():
    smoke() if "--smoke" in sys.argv else (setup_logging(), App().mainloop())


if __name__ == "__main__":
    main()
