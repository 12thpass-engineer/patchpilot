"""PatchPilot desktop shell (WebView2 via pywebview + authenticated local UI server + embedded MCP server).

Falls back cleanly to Microsoft Edge / Chrome --app mode (or system browser) if WebView2 is unavailable.
Secrets never leave the encrypted vault and are never returned to the UI or to AI tools.
"""
import json, logging, logging.handlers, os, shutil, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request, webbrowser
from . import mcp_server, theme, ui_server

APPDIR = ui_server.APPDIR
VAULT = ui_server.VAULT_PATH
LOG = ui_server.LOG_PATH


def setup_logging():
    os.makedirs(APPDIR, exist_ok=True)
    for s in ("stdout", "stderr"):          # frozen --noconsole exe has no std streams
        if getattr(sys, s) is None:
            setattr(sys, s, open(os.devnull, "w"))
    h = logging.handlers.RotatingFileHandler(LOG, maxBytes=500_000, backupCount=2, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    if not root.handlers:
        root.addHandler(h)
    logging.getLogger("patchpilot").info("PatchPilot starting")


def _launch_browser_fallback(url):
    """Fallback if pywebview/WebView2 cannot initialize: open in Edge/Chrome app mode or default browser."""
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


def _run_fallback_wait_window(url, ctrl):
    """Small minimal control window keeping the local MCP + UI servers alive when using browser fallback."""
    import tkinter as tk
    from tkinter import ttk

    root = tk.Tk()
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
    ttk.Button(bar, text="Quit PatchPilot", command=root.destroy).pack(side="right")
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
            webview.create_window(
                "PatchPilot",
                ui_srv.url,
                width=1160,
                height=740,
                min_size=(840, 540),
                background_color=bg,
            )
            webview.start()
        except Exception as e:
            logging.getLogger("patchpilot").warning("pywebview unavailable (%s); using browser fallback", e)
            _run_fallback_wait_window(ui_srv.url, ctrl)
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
  ["home", "machines", "approvals", "ai", "snapshots", "settings"].forEach(function (v) {
    check(v, function () { PP.go(v); }, "#viewRoot h1");
  });
  ["memory", "audit", "vault"].forEach(function (t) {
    check("settings/" + t, function () { PP.go("settings"); PP.setSettingsTab(t); }, "#viewRoot [data-key=" + t + "]");
  });
  check("machine", function () { PP.go("machine-detail", "demo"); }, "#viewRoot #moreMenuBtn");
  check("machine/safety", function () { PP.setDetailTab("safety"); }, "#hostNotesInput");
  check("add machine", function () { PP.openAddMachineStep2("debian"); }, "#addHostForm");
  check("edit machine", function () { PP.openEditMachine("demo"); }, "#editHostForm");
  check("connect app", function () { PP.openConnectAiModal(); }, "#modal_create");
  PP.closeModal();
  return bad.length ? bad.join(", ") : "ok";
})()"""


def smoke():
    """CI end-to-end check on the real local UI server, real MCP server, and real pywebview WebView2 window."""
    out = os.environ.get("PATCHPILOT_SMOKE_OUT", "smoke.txt")
    os.environ["PATCHPILOT_SMOKE_OUT"] = out
    setup_logging()

    # Safety watchdog so a stalled native window can never hang CI
    def watchdog():
        open(out, "w", encoding="utf-8").write("SMOKE FAIL: timed out waiting for desktop smoke test")
        os._exit(1)

    wd = threading.Timer(40.0, watchdog)
    wd.daemon = True
    wd.start()

    ctrl = None
    ui_srv = None
    try:
        tmp = tempfile.mkdtemp(prefix="pp-smoke-")
        ctrl = ui_server.AppController(vault_path=os.path.join(tmp, "v.pp"), appdir=tmp, smoke=True, enable_timers=False)
        ctrl.create_vault("smoke-test-passphrase")
        ctrl.v.add_host("demo", "10.0.0.1", "debian", "root", password="SMOKE-SECRET-VALUE")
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
        good = mcp_server.self_test(ctrl.srv.url, tok)
        bad = mcp_server.self_test(ctrl.srv.url, "pp_nope")

        # Verify real pywebview desktop window loads and renders index.html + app.js inside WebView2
        wv_res = {"ok": False, "detail": "not run"}
        import webview

        win = webview.create_window("PatchPilot", ui_srv.url, width=960, height=640)

        def check_window(w):
            try:
                deadline = time.time() + 20
                while time.time() < deadline:
                    try:
                        ready = w.evaluate_js(
                            "Boolean(document.title === 'PatchPilot' && window.PP && document.getElementById('appShell') && !document.getElementById('appShell').classList.contains('hidden'))"
                        )
                        if ready:
                            blank = w.evaluate_js(PAGE_CHECK)
                            wv_res["ok"] = blank == "ok"
                            wv_res["detail"] = f"page check: {blank}"
                            break
                    except Exception as ex:
                        wv_res["detail"] = repr(ex)
                    time.sleep(0.25)
            finally:
                try:
                    w.destroy()
                except Exception:
                    pass

        webview.start(check_window, win)

        # Locked vault => MCP 503
        ctrl.lock()
        locked = mcp_server.self_test(ctrl.srv.url, tok)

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
    smoke() if "--smoke" in sys.argv else (setup_logging(), run_desktop())


if __name__ == "__main__":
    main()
