"""PatchPilot desktop shell (WebView2 via pywebview + authenticated local UI server + embedded MCP server).

Falls back cleanly to Microsoft Edge / Chrome --app mode (or system browser) if WebView2 is unavailable.
Secrets never leave the encrypted vault and are never returned to the UI or to AI tools.
"""
import json, logging, logging.handlers, os, re, shutil, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request, webbrowser
from . import engine, folders, mcp_server, theme, ui_server, words
if os.name != "nt": from . import unix

APPDIR = ui_server.APPDIR


def setup_logging():
    os.makedirs(APPDIR, exist_ok=True)
    for s in ("stdout", "stderr"):          # frozen --noconsole exe has no std streams
        if getattr(sys, s) is None:
            setattr(sys, s, open(os.devnull, "w"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    if not root.handlers:
        folders.log_to(theme.load_settings(APPDIR).get("log_dir") or APPDIR, APPDIR)
    logging.getLogger("patchpilot").info("PatchPilot starting")


def _launch_browser_fallback(url):
    """Fallback if pywebview/WebView2 cannot initialize: open in Edge/Chrome app mode or default browser."""
    if os.name != "nt": return unix.open_window(url)
    candidates = [
        os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", ""), "Google", "Chrome", "Application", "chrome.exe"),
        shutil.which("msedge") or "",
        shutil.which("chrome") or "",
    ]
    for exe in candidates:
        if exe and os.path.isfile(exe):
            try:
                subprocess.Popen([exe, f"--app={url}"])
                return True
            except OSError:
                continue
    webbrowser.open(url)
    return True


def close_warning(names):
    return (f"A patch, reboot or command is still running on {', '.join(names)}. Closing PatchPilot now cuts the connection in the "
            "middle of the work, which can leave updates half installed.\n\nClose anyway?")


class CloseGuard:
    """Asks before the window closes while a patch or reboot is running. The question is shown inside the app; if the page
    cannot show it, Windows asks instead, so the window can always be closed."""

    def __init__(self, ctrl, win):
        self.ctrl, self.win, self.force = ctrl, win, False
        self._asked = 0                          # when the page was asked and has not answered yet
        self._prompting = False
        win.events.closing += self.on_closing
        ctrl.on_quit = self.close_now

    def on_closing(self):
        """Runs on the window's own thread, so it must answer at once and never wait for the page. False = stay open."""
        names = [] if self.force else self.ctrl.running_requests()
        if not names:
            return True
        if self.ctrl.app_locked: names = ["one of your machines"]      # no names on a locked screen
        threading.Thread(target=self._ask, args=(names,), daemon=True).start()
        return False

    def _ask(self, names):
        shown = None
        if self._asked and time.time() - self._asked < 3:
            return                               # impatient second click: the question is on its way
        if not self._asked:
            self._asked = time.time()
            try:
                shown = self.win.evaluate_js(f"window.PP ? PP.confirmClose({json.dumps(names)}) : ''")
            except Exception as e:
                logging.getLogger("patchpilot").warning("could not ask inside the app: %s", e)
            self._asked = 0
        if shown != "shown" and self._system_prompt(names):
            self.close_now()

    def _system_prompt(self, names):
        if self._prompting:
            return False
        self._prompting = True
        try:
            if os.name != "nt": return unix.ask(self.win, close_warning(names))
            import ctypes
            # Yes/No, warning icon, "No" preselected, in front of other windows; 7 = No
            return ctypes.windll.user32.MessageBoxW(None, close_warning(names), "PatchPilot", 0x4 | 0x30 | 0x100 | 0x10000 | 0x40000) != 7
        except Exception:
            logging.getLogger("patchpilot").exception("could not ask before closing")
            return True                          # no way left to ask: never trap the user in an open window
        finally:
            self._prompting = False

    def close_now(self):
        self.force = True
        self.win.destroy()


def folder_picker(win):
    """Windows' own folder dialog, in front of our window. Gives "" when it was cancelled."""
    def pick(start):
        import webview
        kind = webview.FileDialog.FOLDER if hasattr(webview, "FileDialog") else webview.FOLDER_DIALOG
        got = win.create_file_dialog(kind, directory=start)
        return str(got[0]) if got else ""
    return pick


def _run_fallback_wait_window(url, ctrl):
    """Small minimal control window keeping the local MCP + UI servers alive when using browser fallback."""
    import tkinter as tk
    from tkinter import messagebox, ttk

    def leave():
        names = ctrl.running_requests()
        if not names or messagebox.askyesno("PatchPilot", close_warning(names), icon="warning", default="no", parent=root):
            root.destroy()

    root = tk.Tk()
    root.protocol("WM_DELETE_WINDOW", leave)
    root.title("PatchPilot")
    root.geometry("420x170")
    root.resizable(False, False)
    theme.apply(root, ctrl.settings.get("theme", "dark"))
    f = ttk.Frame(root, padding=20)
    f.pack(fill="both", expand=True)
    ttk.Label(f, text="PatchPilot is running in your browser", font=(theme.FONT, 12, "bold")).pack(anchor="w")
    ttk.Label(f, text="Keep this window open while using PatchPilot or connected AI apps.", style="Muted.TLabel", wraplength=370).pack(anchor="w", pady=(6, 14))
    bar = ttk.Frame(f)
    bar.pack(fill="x")
    ttk.Button(bar, text="Open UI again", style="Accent.TButton", command=lambda: _launch_browser_fallback(url)).pack(side="left")
    ttk.Button(bar, text="Quit PatchPilot", command=leave).pack(side="right")
    _launch_browser_fallback(url)
    root.mainloop()


def run_desktop():
    ctrl = ui_server.AppController()
    ui_srv = ui_server.serve_ui_in_thread(ctrl)
    if not ui_server.wait_ui_ready(ui_srv, timeout=12):
        raise RuntimeError(f"PatchPilot UI server failed to start: {ui_srv.error}")

    bg = theme.PALETTES.get(ctrl.settings.get("theme", "dark"), theme.PALETTES["dark"])["bg"]
    try:
        try:
            import webview
            win = webview.create_window(
                "PatchPilot",
                ui_srv.url,
                width=1160,
                height=740,
                min_size=(840, 540),
                background_color=bg,
            )
            if os.name != "nt": unix.adopt(win)
            CloseGuard(ctrl, win)
            ctrl.pick_folder = folder_picker(win)
            webview.start(**(unix.window_options() if os.name != "nt" else {}))
        except Exception as e:
            logging.getLogger("patchpilot").warning("pywebview unavailable (%s); using browser fallback", e)
            ctrl.pick_folder = None              # a browser cannot show it, so folders are typed there
            try: _run_fallback_wait_window(ui_srv.url, ctrl)
            except Exception:
                if os.name == "nt": raise
                unix.wait_in_browser(ui_srv.url, ctrl)
    finally:
        ui_srv.should_exit = True
        ctrl.shutdown()


def _http_req(url, method="GET", headers=None, body=None, timeout=10):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
        return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read().decode("utf-8", errors="replace")


# Opens every page and dialog; returns "ok" or the names of those that failed to draw.
PAGE_CHECK = """(function () {
  var bad = [];
  function check(name, open, sel) {
    try { open(); if (!document.querySelector(sel)) bad.push(name); } catch (e) { bad.push(name + " (" + e.message + ")"); }
  }
  ["home", "updates", "machines", "approvals", "ai", "schedule", "snapshots", "settings"].forEach(function (v) {
    check(v, function () { PP.go(v); }, "#viewRoot h1");
  });
  ["memory", "audit", "vault"].forEach(function (t) {
    check("settings/" + t, function () { PP.go("settings"); PP.setSettingsTab(t); }, "#viewRoot [data-key=" + t + "]");
  });
  check("activity, both views", function () { document.getElementById("btnLogToggle").click(); document.querySelector("[data-wv=both]").click(); }, "#logDrawer[data-view=both] .x-block");
  document.getElementById("btnLogClose").click();
  check("machine", function () { PP.go("machine-detail", "demo"); }, "#viewRoot #moreMenuBtn");
  check("machine/installed", function () { PP.setDetailTab("installed"); }, "#viewRoot [data-key=inst-none]");
  check("machine/checks", function () { PP.setDetailTab("checks"); }, "#viewRoot [data-key=checks] .switch");
  check("machine/safety", function () { PP.setDetailTab("safety"); }, "#hostNotesInput");
  check("folder", function () { PP.go("machines"); PP.newFolder(); }, "#folderName");
  check("add machine types", function () { PP.closeModal(); PP.openAddMachine(); document.querySelector("[data-cat=windows]").click(); }, "[data-type=windows-pc]");
  check("add machine", function () { PP.openAddMachineStep2("debian"); }, "#addHostForm");
  check("add windows over winrm", function () { PP.closeModal(); PP.openAddMachineStep2("windows-pc"); var c = document.getElementById("ah_conn"); c.value = "winrm"; c.dispatchEvent(new Event("change")); if (document.getElementById("ah_port").value !== "5986") throw new Error("port"); }, "#ah_setup");
  check("export", function () { PP.closeModal(); PP.exportBackup(); }, "#bx_pw2");
  check("import", function () { PP.importBackup(); }, "#bi_file");
  check("allowed devices", function () { PP.setNetwork(true); }, "#nw_list");
  check("change folders", function () { PP.closeModal(); PP.changeFolders(); }, "[data-browse=fl_vault]");
  check("guide from settings", function () { PP.closeModal(); PP.openGuide(); if (document.querySelectorAll(".guide-step").length !== 4) throw new Error("steps"); }, ".guide-title");
  document.getElementById("gd_other").click();
  check("edit machine", function () { PP.openEditMachine("demo"); }, "#editHostForm");
  check("new schedule", function () { PP.closeModal(); PP.newSchedule(); if (document.querySelectorAll(".day").length !== 7) throw new Error("days"); }, "#sc_save");
  check("connect app", function () { PP.closeModal(); PP.openConnectAiModal(); }, "#modal_connect .hello-wait");
  check("permissions", function () { PP.closeModal(); PP.go("ai"); document.querySelector("[aria-label='Permissions of demo-app']").click(); }, "#permBox [data-perm=command]");
  check("machines of an app", function () { if (!document.querySelector("input[name=perm_scope][value=all]").checked) throw new Error("choice"); }, "#perm_hosts input[value=demo]");
  PP.closeModal();
  return bad.length ? bad.join(", ") : "ok";
})()"""


def _first_start_check(win, ctrl, folder):
    """A new PC: walk through the whole guide in the real window, make a vault in a folder of its own and end at Home. "ok" or what went wrong."""
    now = "(function () { var t = document.querySelector('.guide-title'); return t && !document.getElementById('gd_next').disabled ? t.textContent : ''; })()"

    def at(title, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            if win.evaluate_js(now) == title:
                return
            time.sleep(0.1)
        raise AssertionError(f"'{title}' did not appear; on screen: {win.evaluate_js('document.body.innerText.slice(0, 250)')!r}")

    def click(id):
        win.evaluate_js(f"document.getElementById('{id}').click()")

    def get(js, what, timeout=15):
        """The first value of this expression that is not empty."""
        end = time.time() + timeout
        while time.time() < end:
            if got := win.evaluate_js(f"(function () {{ return {js}; }})()"):
                return got
            time.sleep(0.1)
        raise AssertionError(f"{what} did not appear; on screen: {win.evaluate_js('document.body.innerText.slice(0, 250)')!r}")
    try:
        for title in ("Welcome to PatchPilot", "How it works", "What it can do", "Working with AI apps"):
            at(title)
            click("gd_next")
        at("Set up PatchPilot")
        click("gd_custom")
        win.evaluate_js(f"document.getElementById('gd_vault').value = {json.dumps(folder)}")
        click("gd_next")
        at("Choose your master passphrase")
        win.evaluate_js("document.getElementById('gd_pw1').value = document.getElementById('gd_pw2').value = 'smoke-test-passphrase'")
        click("gd_next")
        at("Use PatchPilot with AI apps?", 20)
        if ctrl.srv is not None:
            return "the MCP server was on before anybody asked for it"
        click("gd_mcp")
        text = get("(document.querySelector('.invitation') || {}).textContent", "the invitation")
        bearer = f"{re.search(r'pp_[A-Za-z0-9_-]+', text)[0]}.{'k' * 32}"          # an app with a key of its own says hello
        if not mcp_server.self_test(ctrl.srv.url, bearer, ca=ctrl.srv.ca)[0]:
            return "the invitation did not work"
        who = get("document.getElementById('gd_connect_ok') && document.getElementById('gd_connect').innerText", "the question about the app")
        caller = ".exe on this PC" if os.name == "nt" else words.say(f"{unix.program_name(unix.me())} on this PC")
        if "says hello" not in who or caller not in who:
            return f"the window does not say who is calling: {who[:200]!r}"
        click("gd_connect_ok")
        get("document.getElementById('gd_connect').innerText.indexOf('is connected') >= 0", "the confirmation")
        app = next(iter(ctrl.v.data["agents"].values()))
        if not app["lock"]["key"] or not mcp_server.self_test(ctrl.srv.url, bearer, ca=ctrl.srv.ca)[0] or mcp_server.self_test(ctrl.srv.url, bearer.split(".")[0], ca=ctrl.srv.ca)[0]:
            return "the token is not tied to the app that said hello"
        click("gd_next")
        at("PatchPilot is ready")
        if ctrl.v.locked or not os.path.isfile(os.path.join(folder, folders.VAULT)):
            return "the vault is not in the chosen folder"
        got = _folder_dialog_check(ctrl, folder) if os.name == "nt" else _unix_dialog_check(win, ctrl, folder)
        if got != "ok":
            return got
        click("gd_other")
        end = time.time() + 6
        while time.time() < end:
            if win.evaluate_js("!document.getElementById('appShell').classList.contains('hidden') && Boolean(document.querySelector('#viewRoot h1'))") is True:
                return "ok"
            time.sleep(0.1)
        return "Home did not open after the guide"
    except AssertionError as e:
        return str(e)


def _unix_dialog_check(win, ctrl, folder):
    """The same for macOS and Linux."""
    got, opened = [], False
    t = threading.Thread(target=lambda: got.append(ctrl.browse(folder)), daemon=True)
    t.start()
    end = time.time() + 15
    while t.is_alive() and time.time() < end:
        t.join(0.7)
        opened = unix.answer_dialog(win) or opened
    if got and got[0] and os.path.samefile(got[0], folder) or unix.MAC and opened and got:      # there the test can only close it
        return "ok"
    return f"the folder dialog {'gave ' + repr(got) if opened else 'did not open'}"


def _folder_dialog_check(ctrl, folder):
    """Windows' own folder dialog opens at the folder asked for, and its button gives that folder back."""
    import ctypes
    from ctypes import wintypes
    user, got, found = ctypes.windll.user32, [], []
    t = threading.Thread(target=lambda: got.append(ctrl.browse(folder)), daemon=True)
    t.start()

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def look(hwnd, _):
        pid, name = wintypes.DWORD(), ctypes.create_unicode_buffer(64)
        user.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
        user.GetClassNameW(wintypes.HWND(hwnd), name, 64)
        if pid.value == os.getpid() and name.value == "#32770" and user.IsWindowVisible(wintypes.HWND(hwnd)):
            found.append(hwnd)
        return True
    opened, end = False, time.time() + 15
    while t.is_alive() and time.time() < end:
        found.clear()
        user.EnumWindows(look, 0)
        if found:
            opened = True
            t.join(0.7)                          # it needs a moment before it listens
            user.PostMessageW(wintypes.HWND(found[0]), 0x0111, 1, 0)      # its default button
        t.join(0.5)
    if got and got[0] and os.path.samefile(got[0], folder):      # Windows may spell it differently (RUNNER~1)
        return "ok"
    return f"the folder dialog {'gave ' + repr(got) if opened else 'did not open'}"


def _press_x(win):
    """What Windows sends when the user clicks the X, presses Alt+F4 or closes from the taskbar."""
    if os.name != "nt": return unix.press_close(win)
    import ctypes
    from ctypes import wintypes
    ctypes.windll.user32.PostMessageW(wintypes.HWND(win.native.Handle.ToInt64()), 0x0010, 0, 0)


def _close_check(win, ctrl):
    """Closing during a patch must ask, 'Keep open' must keep the window, 'Close anyway' must close it."""
    def until(js, timeout=6):
        end = time.time() + timeout
        while time.time() < end:
            if win.evaluate_js(js) is True:
                return True
            time.sleep(0.1)
        return False
    asked = "Boolean(document.getElementById('cfOk') && document.getElementById('cfOk').textContent === 'Close anyway')"
    aid = engine.request_patch(ctrl.v, "demo")
    ctrl.v.data["pending"][aid]["status"] = "running"
    _press_x(win)
    if not until(asked):
        return "closing during a patch did not ask"
    win.evaluate_js("document.getElementById('cfCancel').click()")
    if not until("document.getElementById('modalBackdrop').classList.contains('hidden')") or win.events.closed.is_set():
        return "'Keep open' did not keep the window open"
    _press_x(win)
    if not until(asked):
        return "closing a second time did not ask"
    win.evaluate_js("setTimeout(function () { document.getElementById('cfOk').click(); }, 100)")
    return "ok" if win.events.closed.wait(8) else "'Close anyway' did not close the window"


def smoke():
    """CI end-to-end check on the real local UI server, real MCP server, and real pywebview WebView2 window."""
    out = os.environ.get("PATCHPILOT_SMOKE_OUT", "smoke.txt")
    os.environ["PATCHPILOT_SMOKE_OUT"] = out
    setup_logging()

    # Safety watchdog so a stalled native window can never hang CI
    def watchdog():
        open(out, "w", encoding="utf-8").write("SMOKE FAIL: timed out waiting for desktop smoke test")
        os._exit(1)

    wd = threading.Timer(100.0, watchdog)
    wd.daemon = True
    wd.start()

    ctrl = None
    ui_srv = None
    try:
        from . import winrm
        winrm.self_check()                       # its parts must be inside the .exe
        tmp = tempfile.mkdtemp(prefix="pp-smoke-")
        ctrl = ui_server.AppController(vault_path=os.path.join(tmp, "v.pp"), appdir=tmp, smoke=True, enable_timers=False)
        ctrl.create_vault("smoke-test-passphrase")
        ctrl.v.add_host("demo", "10.0.0.1", "debian", "root", password="SMOKE-SECRET-VALUE")
        ctrl.v.create_agent("demo-app")
        mcp_ready = mcp_server.wait_ready(ctrl.srv, timeout=10)

        ui_srv = ui_server.serve_ui_in_thread(ctrl)
        ui_ready = ui_server.wait_ui_ready(ui_srv, timeout=10)

        hdr = {"X-PP-Token": ui_srv.token}
        unauth_code, _, _ = _http_req(f"{ui_srv.base_url}/api/state")
        idx_code, _, idx_html = _http_req(ui_srv.url)
        css_code, css_ct, _ = _http_req(f"{ui_srv.base_url}/assets/style.css")
        js_code, js_ct, _ = _http_req(f"{ui_srv.base_url}/assets/app.js")

        st_code, _, st_raw = _http_req(f"{ui_srv.base_url}/api/state", headers=hdr)
        st_json = json.loads(st_raw)
        demo_host = next((h for h in st_json["state"]["hosts"] if h["name"] == "demo"), None)
        no_secret = ("SMOKE-SECRET-VALUE" not in st_raw) and demo_host is not None and ("password" not in demo_host) and ("key_pem" not in demo_host)

        # Verify theme switch, edit host, memory add/delete, and live log feed
        th_code, _, th_raw = _http_req(f"{ui_srv.base_url}/api/settings", "POST", hdr, {"theme": "light"})
        theme_ok = th_code == 200 and json.loads(th_raw)["state"]["theme"] == "light"

        ed_code, _, ed_raw = _http_req(f"{ui_srv.base_url}/api/hosts/demo", "PUT", hdr, {"notes": "edited in smoke"})
        edit_ok = ed_code == 200 and any(h["notes"] == "edited in smoke" for h in json.loads(ed_raw)["state"]["hosts"])

        m1_code, _, m1_raw = _http_req(f"{ui_srv.base_url}/api/memory", "POST", hdr, {"text": "smoke note"})
        m2_code, _, m2_raw = _http_req(f"{ui_srv.base_url}/api/memory/0", "DELETE", hdr)
        mem_ok = m1_code == 200 and len(json.loads(m1_raw)["state"]["memory"]) == 1 and m2_code == 200 and len(json.loads(m2_raw)["state"]["memory"]) == 0

        ctrl.v.emit("demo", "smoke line")
        _, _, log_raw = _http_req(f"{ui_srv.base_url}/api/state", headers=hdr)
        logged = any("smoke line" in x["text"] for x in json.loads(log_raw)["state"]["logs"])

        # Verify MCP server auth
        tok = ctrl.v.create_agent("ci", "*", 1)
        good = mcp_server.self_test(ctrl.srv.url, tok, ca=ctrl.srv.ca)
        bad = mcp_server.self_test(ctrl.srv.url, "pp_nope", ca=ctrl.srv.ca)

        # Verify real pywebview desktop window loads and renders index.html + app.js inside WebView2
        wv_res = {"ok": False, "detail": "not run"}
        import webview

        # First as a new user on a PC without a vault, then with the vault from above
        new = ui_server.AppController(appdir=os.path.join(tmp, "new"), smoke=True, enable_timers=False)
        new.settings["onboarded"] = False
        new_srv = ui_server.serve_ui_in_thread(new)
        ui_server.wait_ui_ready(new_srv, timeout=10)
        win = webview.create_window("PatchPilot", new_srv.url, width=960, height=640)
        if os.name != "nt": unix.adopt(win)
        guard = CloseGuard(ctrl, win)
        new.pick_folder = ctrl.pick_folder = folder_picker(win)
        wv_done = threading.Event()

        def check_window(w):
            try:
                first = _first_start_check(w, new, os.path.join(tmp, "Chosen folder"))
                new_srv.should_exit = True
                new.shutdown()
                w.load_url(ui_srv.url)
                deadline = time.time() + (20 if os.name == "nt" else 45)
                ready = False
                while time.time() < deadline and not ready:
                    try:
                        ready = w.evaluate_js(
                            f"Boolean(location.port === '{ui_srv.port}' && document.title === 'PatchPilot' && window.PP && document.getElementById('appShell') && !document.getElementById('appShell').classList.contains('hidden'))"
                        )
                    except Exception as ex:
                        wv_res["detail"] = repr(ex)
                    time.sleep(0.25)
                if ready:
                    pages = w.evaluate_js(PAGE_CHECK)
                    if os.name != "nt" and pages == "ok":
                        import ssl
                        pages = w.evaluate_js(unix.LOOK_CHECK)
                        if len(ssl.create_default_context().get_ca_certs()) < 50: pages = "no certificates for the internet"
                        if shot := os.environ.get("PATCHPILOT_SMOKE_SHOT"): time.sleep(1); unix.picture(w, shot)
                    closing = _close_check(w, ctrl) if pages == "ok" else "not run"
                    wv_res["ok"] = first == pages == closing == "ok"
                    wv_res["detail"] = f"first start: {first}; pages: {pages}; closing: {closing}"
                else:
                    wv_res["detail"] = f"first start: {first}; the app did not load after it. {wv_res['detail']}"
            except Exception as ex:
                wv_res["detail"] = repr(ex)
            finally:
                wv_done.set()
                guard.force = True
                try:
                    w.destroy()
                except Exception:
                    pass

        webview.start(check_window, win, **(unix.window_options() if os.name != "nt" else {}))
        wv_done.wait(10)                         # the last check closes the window itself, so let it write its result

        # Locked vault => MCP 503
        ctrl.lock()
        locked = mcp_server.self_test(ctrl.srv.url, tok, ca=ctrl.srv.ca)

        all_ok = (
            mcp_ready
            and ctrl.srv.error is None
            and ui_ready
            and unauth_code == 403
            and idx_code == 200
            and "<title>PatchPilot</title>" in idx_html
            and css_code == 200
            and "text/css" in css_ct
            and js_code == 200
            and "javascript" in js_ct
            and st_code == 200
            and no_secret
            and theme_ok
            and edit_ok
            and mem_ok
            and logged
            and good[0]
            and ctrl.srv.url.startswith("https://")
            and not bad[0]
            and wv_res["ok"]
            and not locked[0]
            and "503" in locked[1]
        )
        res = (
            "SMOKE OK"
            if all_ok
            else (
                f"SMOKE FAIL: mcp_ready={mcp_ready} srv_err={ctrl.srv.error} ui_ready={ui_ready} "
                f"unauth={unauth_code} idx={idx_code} css=({css_code},{css_ct}) js=({js_code},{js_ct}) "
                f"no_secret={no_secret} theme={theme_ok} edit={edit_ok} mem={mem_ok} logged={logged} "
                f"good={good} bad={bad} webview={wv_res} locked={locked}"
            )
        )
    except Exception as e:
        import traceback
        res = f"SMOKE FAIL: {e!r} {traceback.format_exc()[-500:]}"
    finally:
        wd.cancel()
        if ui_srv is not None:
            ui_srv.should_exit = True
        if ctrl is not None:
            ctrl.shutdown()

    open(out, "w", encoding="utf-8").write(res)
    raise SystemExit(0 if res == "SMOKE OK" else 1)


def main():
    if os.name != "nt": unix.prepare()
    smoke() if "--smoke" in sys.argv else (setup_logging(), run_desktop())


if __name__ == "__main__":
    main()
