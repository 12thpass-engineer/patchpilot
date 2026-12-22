"""Tkinter desktop UI (stdlib only, so PyInstaller builds a single small .exe).
Secrets are typed into dialogs and go straight into the vault; they are never displayed."""
import os, queue, threading, tkinter as tk
from tkinter import ttk, messagebox, simpledialog, filedialog
from .vault import Vault, VaultError
from . import engine, mcp_server

DEFAULT_VAULT = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "PatchPilot", "vault.pp")


class App(tk.Tk):
    def __init__(self, smoke=False):
        super().__init__()
        self.title("PatchPilot"); self.geometry("980x600")
        self.q = queue.Queue(); self.v = None
        self.after(100, self.pump)
        if smoke:
            import tempfile
            self.v = Vault(os.path.join(tempfile.mkdtemp(), "v.pp")); self.v.create("smoke-test-passphrase")
            self.v.add_host("demo", "10.0.0.1", "debian", "root", password="x")
            self.build(); self.refresh()
        else:
            self.unlock_flow()

    # ---- helpers
    def pump(self):
        while not self.q.empty():
            self.q.get()()
        self.after(100, self.pump)

    def bg(self, fn, done):
        def w():
            try: r = fn(); self.q.put(lambda: done(r, None))
            except Exception as e: self.q.put(lambda e=e: done(None, e))
        threading.Thread(target=w, daemon=True).start()

    def unlock_flow(self):
        os.makedirs(os.path.dirname(DEFAULT_VAULT), exist_ok=True)
        self.v = Vault(DEFAULT_VAULT)
        new = not os.path.exists(DEFAULT_VAULT)
        pw = simpledialog.askstring("PatchPilot", ("Create master passphrase (12+ chars):" if new else "Master passphrase:"),
                                    show="*", parent=self)
        if not pw: self.destroy(); return
        try:
            self.v.create(pw) if new else self.v.unlock(pw)
        except VaultError as e:
            messagebox.showerror("PatchPilot", str(e)); self.destroy(); return
        self.build(); self.refresh(); self.after(60_000, self.auto_scan)
        try: self.srv = mcp_server.serve_in_thread(self.v)
        except Exception as e: messagebox.showerror('PatchPilot', f'MCP server failed: {e}')

    # ---- layout
    def build(self):
        bar = ttk.Frame(self); bar.pack(fill="x", padx=8, pady=6)
        for t, c in (("Add host", self.add_host), ("Scan selected", self.scan_sel), ("Scan all", self.scan_all),
                     ("Request patch", self.req_patch), ("Acknowledge alerts", self.ack_alerts), ("Remove", self.remove)):
            ttk.Button(bar, text=t, command=c).pack(side="left", padx=2)
        nb = ttk.Notebook(self); nb.pack(fill="both", expand=True, padx=8, pady=4)
        f1 = ttk.Frame(nb); nb.add(f1, text="Machines")
        cols = ("kind", "address", "updates", "security", "reboot", "scanned")
        self.tree = ttk.Treeview(f1, columns=cols, show="tree headings")
        self.tree.heading("#0", text="Name")
        for c in cols: self.tree.heading(c, text=c.title()); self.tree.column(c, width=100)
        self.tree.pack(fill="both", expand=True); self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_detail())
        self.detail = tk.Text(f1, height=10, state="disabled"); self.detail.pack(fill="x")
        f2 = ttk.Frame(nb); nb.add(f2, text="Approvals")
        self.pend = ttk.Treeview(f2, columns=("host", "cmd", "status"), show="headings")
        for c in ("host", "cmd", "status"): self.pend.heading(c, text=c.title())
        self.pend.pack(fill="both", expand=True)
        ttk.Button(f2, text="Approve and run selected", command=self.approve).pack(pady=4)
        f3 = ttk.Frame(nb); nb.add(f3, text="AI memory / audit")
        self.mem = tk.Text(f3, state="disabled"); self.mem.pack(fill="both", expand=True)
        f4 = ttk.Frame(nb); nb.add(f4, text="AI agents")
        ttk.Label(f4, text="MCP endpoint: http://127.0.0.1:8765/mcp   (header: Authorization: Bearer <token>)").pack(anchor="w", pady=4)
        self.agents = ttk.Treeview(f4, columns=("hosts", "expires"), show="tree headings")
        self.agents.heading("#0", text="Agent"); self.agents.heading("hosts", text="Hosts"); self.agents.heading("expires", text="Expires")
        self.agents.pack(fill="both", expand=True)
        b = ttk.Frame(f4); b.pack(pady=4)
        ttk.Button(b, text="New agent token", command=self.new_agent).pack(side="left", padx=2)
        ttk.Button(b, text="Revoke", command=self.revoke_agent).pack(side="left", padx=2)
        self.status = tk.StringVar(value="Locked vault: AES-256-GCM. AI tools never see credentials.")
        ttk.Label(self, textvariable=self.status).pack(fill="x", padx=8, pady=2)

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for n, h in self.v.data["hosts"].items():
            s = h["last_scan"]
            self.tree.insert("", "end", iid=n, text=n, values=(
                h["kind"], h["address"], len(s["updates"]) if s else "-", s["security_updates"] if s else "-",
                ("yes" if s.get("reboot_required") else "no") if s else "-",
                __import__("time").strftime("%m-%d %H:%M", __import__("time").localtime(s["t"])) if s else "never"))
        self.pend.delete(*self.pend.get_children())
        for k, p in self.v.data["pending"].items():
            self.pend.insert("", "end", iid=k, values=(p["host"], p["cmd"][:60], p["status"]))
        self.agents.delete(*self.agents.get_children())
        t = __import__("time")
        for h, a in self.v.data["agents"].items():
            self.agents.insert("", "end", iid=h, text=a["name"], values=("all" if a["hosts"] == "*" else ", ".join(a["hosts"]),
                                                                          t.strftime("%Y-%m-%d", t.localtime(a["expires"]))))
        al = [a for a in self.v.data["alerts"] if not a["ack"]][-30:]
        txt = "ALERTS (unacknowledged):\n" + "\n".join(f'[{a["level"].upper()}] {a["host"]}: {a["msg"]}' for a in al) + "\n\nAI memory:\n" + "\n".join("- " + m for m in self.v.data["memory"]) + "\n\nAudit (last 30):\n" + \
              "\n".join(f'{e["t"]} {e["e"]}' for e in self.v.data["audit"][-30:])
        self.mem.config(state="normal"); self.mem.delete("1.0", "end"); self.mem.insert("end", txt); self.mem.config(state="disabled")

    def show_detail(self):
        sel = self.tree.selection()
        if not sel: return
        s = self.v.host(sel[0])["last_scan"]
        lines = ["Not scanned yet."] if not s else [f"{k}: {s[k]}" for k in s if k not in ("updates", "t")] + \
            ["", "Pending updates:"] + [f'  {u["pkg"]} {u["old"]} -> {u["new"]}{"  [SECURITY]" if u.get("security") else ""}' for u in s["updates"]]
        self.detail.config(state="normal"); self.detail.delete("1.0", "end")
        self.detail.insert("end", "\n".join(lines)); self.detail.config(state="disabled")

    # ---- actions
    def add_host(self):
        d = tk.Toplevel(self); d.title("Add machine"); d.grab_set()
        ents = {}
        for i, (l, dv) in enumerate((("Name", ""), ("Address", ""), ("User", "root"), ("Port", "22"), ("Notes", ""))):
            ttk.Label(d, text=l).grid(row=i, column=0, sticky="e", padx=4, pady=2)
            e = ttk.Entry(d, width=34); e.insert(0, dv); e.grid(row=i, column=1, padx=4); ents[l] = e
        ttk.Label(d, text="Type").grid(row=5, column=0, sticky="e")
        kind = ttk.Combobox(d, values=["debian", "proxmox", "openwrt", "docker", "portainer"], state="readonly"); kind.set("debian"); kind.grid(row=5, column=1)
        ttk.Label(d, text="Password").grid(row=6, column=0, sticky="e")
        pw = ttk.Entry(d, width=34, show="*"); pw.grid(row=6, column=1)
        ttk.Label(d, text="Guest of Proxmox host (optional, for snapshots)").grid(row=10, column=0, columnspan=2)
        par = ttk.Entry(d, width=14); par.grid(row=11, column=0); vmid = ttk.Entry(d, width=8); vmid.grid(row=11, column=1, sticky="w")
        gt = ttk.Combobox(d, values=["ct", "vm"], state="readonly", width=4); gt.set("ct"); gt.grid(row=11, column=1, sticky="e")
        insecure = tk.BooleanVar()
        ttk.Checkbutton(d, text="Portainer: allow self-signed TLS (address = https://host:9443, password = API key)",
                        variable=insecure).grid(row=9, column=0, columnspan=2)
        keyvar = tk.StringVar()
        ttk.Button(d, text="Private key file...", command=lambda: keyvar.set(filedialog.askopenfilename() or "")).grid(row=7, column=0)
        ttk.Label(d, textvariable=keyvar).grid(row=7, column=1, sticky="w")

        def save():
            try:
                key = open(keyvar.get()).read() if keyvar.get() else None
                self.v.add_host(ents["Name"].get().strip(), ents["Address"].get().strip(), kind.get(), ents["User"].get().strip(),
                                int(ents["Port"].get()), pw.get() or None, key, ents["Notes"].get(),
                                extra={"tls_insecure": insecure.get(), **({"parent": par.get().strip(), "vmid": int(vmid.get()), "guest_type": gt.get()} if par.get().strip() and vmid.get().strip() else {})})
                d.destroy(); self.refresh()
            except Exception as e: messagebox.showerror("PatchPilot", str(e), parent=d)
        ttk.Button(d, text="Save to vault", command=save).grid(row=12, column=1, pady=8)

    def _scan(self, names):
        def run():
            out = {}
            for n in names:
                try: engine.scan_host(self.v, n); out[n] = "ok"
                except Exception as e: out[n] = f"FAILED: {e}"
            return out
        self.status.set(f"Scanning {', '.join(names)}...")
        self.bg(run, lambda r, e: (self.status.set("; ".join(f"{k}: {v}" for k, v in (r or {}).items()) or str(e)), self.refresh()))

    AUTO_HOURS = 6

    def auto_scan(self):
        """Background scan of every machine; new patches and security updates become alerts."""
        self.after(self.AUTO_HOURS * 3600 * 1000, self.auto_scan)
        n0 = len(self.v.data["alerts"])
        def done(r, e):
            new = self.v.data["alerts"][n0:]
            if any(a["level"] == "high" for a in new):
                self.bell(); messagebox.showwarning("PatchPilot", "\n".join(a["host"] + ": " + a["msg"] for a in new if a["level"] == "high"))
            self.refresh()
        self._scan(list(self.v.data["hosts"]))
        self.after(120_000, lambda: done(None, None))

    def ack_alerts(self):
        for a in self.v.data["alerts"]: a["ack"] = True
        self.v.save(); self.refresh()

    def scan_sel(self):
        if self.tree.selection(): self._scan(list(self.tree.selection()))

    def scan_all(self): self._scan(list(self.v.data["hosts"]))

    def req_patch(self):
        for n in self.tree.selection(): engine.request_patch(self.v, n)
        self.v.save(); self.refresh()

    def remove(self):
        for n in self.tree.selection():
            if messagebox.askyesno("PatchPilot", f"Remove {n} and its stored credentials?"): del self.v.data["hosts"][n]
        self.v.save(); self.refresh()

    def new_agent(self):
        name = simpledialog.askstring("PatchPilot", "Agent name (e.g. claude, codex):", parent=self)
        if not name: return
        hosts = simpledialog.askstring("PatchPilot", "Allowed hosts, comma separated, or * for all:", initialvalue="*", parent=self)
        days = simpledialog.askinteger("PatchPilot", "Valid for how many days?", initialvalue=30, minvalue=1, maxvalue=365, parent=self)
        if not hosts or not days: return
        tok = self.v.create_agent(name, "*" if hosts.strip() == "*" else [h.strip() for h in hosts.split(",")], days)
        self.clipboard_clear(); self.clipboard_append(tok)
        messagebox.showinfo("PatchPilot", f"Token for {name} (copied to clipboard, shown only once):\n\n{tok}")
        self.refresh()

    def revoke_agent(self):
        for h in self.agents.selection():
            self.v.revoke_agent(self.v.data["agents"][h]["name"])
        self.refresh()

    def approve(self):
        sel = self.pend.selection()
        if not sel or not messagebox.askyesno("PatchPilot", "Run this patch on the machine now?"): return
        self.status.set("Patching...")
        self.bg(lambda: engine.approve(self.v, sel[0]),
                lambda r, e: (self.status.set(f"Patch {r['status']}" if r else f"Error: {e}"), self.refresh()))


def smoke():
    """CI check: build the real window, render it, tear down. Result goes to a file (the exe has no console)."""
    out = os.environ.get("PATCHPILOT_SMOKE_OUT", "smoke.txt")
    try:
        a = App(smoke=True); a.update_idletasks(); a.update()
        ok = a.winfo_ismapped() and "demo" in a.tree.get_children()
        a.destroy(); res = "SMOKE OK" if ok else "SMOKE FAIL: window not shown"
    except Exception as e:
        res = f"SMOKE FAIL: {e!r}"
    open(out, "w").write(res)
    raise SystemExit(0 if res == "SMOKE OK" else 1)


def main():
    import sys
    smoke() if "--smoke" in sys.argv else App().mainloop()

if __name__ == "__main__": main()
