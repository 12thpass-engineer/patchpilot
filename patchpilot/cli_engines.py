"""Use an AI command-line tool that is already installed (Claude Code, Antigravity `agy`, Codex) as PatchPilot's built-in chat.
Each turn is one headless call with ONLY PatchPilot's MCP tools attached (no shell, no file access), so the chat cannot do
more than an external agent connected to the MCP server could. Context lives in PatchPilot (vault), not in the CLI session."""
import json, os, shutil, subprocess, sys, tempfile

SYSTEM = (
    "You are the assistant inside PatchPilot, an app that scans the owner's machines (Proxmox, OpenWrt, Debian, Ubuntu, Fedora, "
    "Docker) for updates and vulnerabilities and patches them. Use ONLY the patchpilot MCP tools. You can scan, queue patch and "
    "reboot requests (the owner approves them in the app) and read alerts. You cannot power off machines, delete files, run commands "
    "or see credentials; if asked, say so and call report_refused. Be brief and concrete."
)

ENGINES = {
    "claude": {"label": "Claude Code", "exe": "claude",
               "install": "PowerShell:  irm https://claude.ai/install.ps1 | iex\n(or:  winget install Anthropic.ClaudeCode)",
               "login": "Open a terminal and run:  claude   (follow the browser sign-in)"},
    "agy": {"label": "Antigravity CLI", "exe": "agy",
            "install": "PowerShell:  irm https://antigravity.google/cli/install.ps1 | iex\n(check antigravity.google/docs/cli if this has changed)",
            "login": "Open a terminal and run:  agy login"},
    "codex": {"label": "Codex CLI (experimental)", "exe": "codex",
              "install": "Terminal:  npm i -g @openai/codex\n(see the Codex docs if this has changed)",
              "login": "Open a terminal and run:  codex login"},
}


def _known_dirs(exe):
    home = os.path.expanduser("~")
    la, ap = os.environ.get("LOCALAPPDATA", ""), os.environ.get("APPDATA", "")
    d = [os.path.join(home, ".local", "bin"), os.path.join(la, "Programs", exe), os.path.join(la, "Microsoft", "WinGet", "Links"),
         os.path.join(ap, "npm"), os.path.join(la, "agy", "bin")]
    return [x for x in d if x and os.path.isdir(x)]


def find_cli(name):
    exe = ENGINES[name]["exe"]
    p = shutil.which(exe) or shutil.which(exe, path=os.pathsep.join(_known_dirs(exe)))
    return p


def _argv(path, args):
    if os.name == "nt" and path.lower().endswith((".cmd", ".bat")):
        return ["cmd", "/d", "/s", "/c", path] + args
    return [path] + args


def _flags():
    return {"creationflags": 0x08000000} if os.name == "nt" else {}      # CREATE_NO_WINDOW


def detect():
    """{engine: {label, path, version|None}} for every supported CLI that is installed."""
    out = {}
    for n, e in ENGINES.items():
        p = find_cli(n)
        ver = None
        if p:
            try:
                r = subprocess.run(_argv(p, ["--version"]), capture_output=True, text=True, timeout=15, **_flags())
                ver = (r.stdout or r.stderr).strip().splitlines()[0][:60] if (r.stdout or r.stderr).strip() else "?"
            except Exception:
                ver = "installed (version check failed)"
            out[n] = {"label": e["label"], "path": p, "version": ver}
    return out


def logged_in(name, path):
    """True/False where the CLI documents a status check (agy), else None (unknown until the first call)."""
    if name == "agy":
        try: return subprocess.run(_argv(path, ["login", "--status"]), capture_output=True, timeout=15, **_flags()).returncode == 0
        except Exception: return None
    return None


def build_prompt(history, message, notes=()):
    """Stateless turns: the app, not the CLI, keeps the conversation. `history` = [(role, text)], newest last."""
    hist = ""
    for role, text in history[-12:]:
        hist += f"{'Owner' if role == 'user' else 'Assistant'}: {text}\n"
    hist = hist[-6000:]
    mem = ("Saved notes:\n" + "\n".join("- " + n for n in notes[-20:]) + "\n\n") if notes else ""
    return f"{SYSTEM}\n\n{mem}Conversation so far:\n{hist or '(new conversation)'}\n\nOwner: {message}\nAssistant:"


def build_call(name, path, prompt, url, token, workdir):
    """-> (argv, env, cwd, stdin_text, parse(stdout)->text, cleanup()). Token travels by environment variable where the CLI
    supports expansion (Claude Code); otherwise in a temp config that is deleted right after the call."""
    env = dict(os.environ, PATCHPILOT_TOKEN=token)
    tmp = []
    if name == "claude":
        cfg = {"mcpServers": {"patchpilot": {"type": "http", "url": url, "headers": {"Authorization": "Bearer ${PATCHPILOT_TOKEN}"}}}}
        f = os.path.join(workdir, "claude-mcp.json"); open(f, "w").write(json.dumps(cfg)); tmp.append(f)
        args = ["-p", "--output-format", "json", "--strict-mcp-config", "--mcp-config", f, "--tools", "",
                "--allowedTools", "mcp__patchpilot", "--disallowedTools", "Bash,Edit,Write,NotebookEdit,WebFetch,WebSearch"]
        def parse(out):
            d = json.loads(out.strip().splitlines()[-1])
            if d.get("is_error"): raise RuntimeError(str(d.get("result"))[:500])
            return d.get("result", "")
        return _argv(path, args), env, workdir, prompt, parse, lambda: [os.remove(x) for x in tmp if os.path.exists(x)]
    if name == "agy":
        ws = os.path.join(workdir, "agy-workspace"); os.makedirs(os.path.join(ws, ".agents"), exist_ok=True)
        f = os.path.join(ws, ".agents", "mcp_config.json")
        open(f, "w").write(json.dumps({"mcpServers": {"patchpilot": {"serverUrl": url, "headers": {"Authorization": f"Bearer {token}"}}}})); tmp.append(f)
        settings = json.dumps({"permissions": {"allow": ["mcp(patchpilot/*)"]}})
        args = ["--output-format", "json", "--print-timeout", "0s", "--settings", settings, "-p=" + prompt]
        def parse(out):
            d = json.loads(out.strip().splitlines()[-1])
            if d.get("status") not in (None, "ok", "success", "completed"): raise RuntimeError(str(d)[:500])
            return d.get("response") or d.get("result") or str(d)
        return _argv(path, args), env, ws, None, parse, lambda: [os.remove(x) for x in tmp if os.path.exists(x)]
    if name == "codex":
        last = os.path.join(workdir, "codex-last.txt")
        args = ["exec", "--skip-git-repo-check", "--sandbox", "read-only", "-o", last,
                "-c", f'mcp_servers.patchpilot.url="{url}"', "-c", 'mcp_servers.patchpilot.bearer_token_env_var="PATCHPILOT_TOKEN"', "-"]
        def parse(out):
            return open(last).read().strip() if os.path.exists(last) else out.strip()
        return _argv(path, args), env, workdir, prompt, parse, lambda: [os.remove(last)] if os.path.exists(last) else None
    raise ValueError(name)


def run_turn(name, path, prompt, url, token, workdir, timeout=300, on_start=None):
    """Blocking call (run it in a thread). Returns the assistant's text or raises RuntimeError with a readable message."""
    os.makedirs(workdir, exist_ok=True)
    argv, env, cwd, stdin, parse, cleanup = build_call(name, path, prompt, url, token, workdir)
    try:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=env, cwd=cwd, text=True, encoding="utf-8", errors="replace", **_flags())
        if on_start: on_start(p)
        try: out, err = p.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            kill(p); raise RuntimeError(f"{ENGINES[name]['label']} did not answer within {timeout}s")
        if p.returncode != 0:
            hint = " It may not be signed in yet: " + ENGINES[name]["login"] if any(w in (err + out).lower() for w in ("login", "auth", "sign in", "credential")) else ""
            raise RuntimeError(f"{ENGINES[name]['label']} failed (exit {p.returncode}): {(err or out).strip()[-400:]}{hint}")
        try: return parse(out) or "(no answer)"
        except Exception as e: raise RuntimeError(f"could not read {ENGINES[name]['label']}'s answer: {e}") from None
    finally:
        cleanup()


def kill(p):
    try:
        if os.name == "nt": subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True, **_flags())
        else: p.kill()
    except Exception:
        pass
