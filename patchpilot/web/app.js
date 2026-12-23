/* PatchPilot Minimalist Web UI Controller */
(() => {
  const TOKEN = document.querySelector('meta[name="pp-token"]')?.content || "";

  const ui = {
    state: null,
    view: "home",            // home | machines | machine-detail | approvals | ai | snapshots | settings
    selectedHost: null,
    detailTab: "updates",    // updates | safety
    machineFilter: "all",    // all | attention
    machineSearch: "",
    expandedParents: new Set(),
    selectedHosts: new Set(),
    expandedCmds: new Set(),
    expandedOutputs: new Set(),
    showApprovalHistory: false,
    selectedSnaps: new Set(),
    snapDays: 7,
    settingsTab: "vault",    // vault | memory | audit
    logOpen: false,
    logFilter: "all",
    logFontSize: 12,
    logs: [],
    lastLogSeq: 0,
    moreMenuOpen: false,
    modal: null,
    lastRenderHash: "",
    lastActivityPing: 0,
  };

  // ---------- API Helper ----------
  async function api(method, path, body = null) {
    const opts = {
      method,
      headers: { "X-PP-Token": TOKEN },
    };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    if (data.state) applyState(data.state);
    return data;
  }

  // ---------- Formatting Helpers ----------
  const esc = (s) =>
    String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");

  const jsArg = (v) => esc(JSON.stringify(v));

  function relTime(epoch) {
    if (!epoch) return "never";
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - Number(epoch));
    if (diff < 60) return "just now";
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  }

  function fmtDate(epoch) {
    if (!epoch) return "";
    const d = new Date(Number(epoch) * 1000);
    return d.toLocaleDateString(undefined, { day: "2-digit", month: "short", year: "numeric" });
  }

  function fmtDateTime(epoch) {
    if (!epoch) return "";
    const d = new Date(Number(epoch) * 1000);
    return d.toLocaleString(undefined, { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
  }

  function fmtMins(secs) {
    const s = Math.max(0, Number(secs || 0));
    if (s <= 0) return "Expired";
    const m = Math.floor(s / 60);
    const r = s % 60;
    return m > 0 ? `${m}m ${String(r).padStart(2, "0")}s left` : `${r}s left`;
  }

  let toastTimer = null;
  function toast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3400);
  }

  async function copyText(text, label = "Copied") {
    try {
      await navigator.clipboard.writeText(text);
      toast(label);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      toast(label);
    }
  }

  function hostByName(name) {
    return (ui.state?.hosts || []).find((h) => h.name === name);
  }

  function hostCounts(h) {
    const s = h.last_scan;
    if (!s) return { scanned: false, updates: 0, sec: 0, vulns: 0, reboot: false };
    return {
      scanned: true,
      updates: (s.updates || []).length,
      sec: Number(s.security_updates || 0),
      vulns: Object.keys(s.vulns || {}).length,
      reboot: Boolean(s.reboot_required),
    };
  }

  // ---------- State Sync ----------
  function applyState(nextState) {
    if (!nextState) return;
    if (nextState.logs && nextState.logs.length) {
      if (ui.lastLogSeq === 0) {
        ui.logs = nextState.logs.slice(-500);
      } else {
        for (const item of nextState.logs) {
          if (item.seq > ui.lastLogSeq) ui.logs.push(item);
        }
        if (ui.logs.length > 500) ui.logs = ui.logs.slice(-500);
      }
      ui.lastLogSeq = nextState.log_seq || ui.lastLogSeq;
      renderLogs();
    } else if (nextState.log_seq === 0 && ui.logs.length > 0) {
      ui.logs = [];
      ui.lastLogSeq = 0;
      renderLogs();
    }

    const prevLocked = ui.state?.locked;
    ui.state = nextState;

    // Sync theme immediately
    const th = nextState.theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", th);
    const themeBtn = document.getElementById("btnThemeToggle");
    if (themeBtn) themeBtn.textContent = th === "dark" ? "Light" : "Dark";

    // Prune stale selections
    const validHosts = new Set((nextState.hosts || []).map((h) => h.name));
    for (const n of [...ui.selectedHosts]) if (!validHosts.has(n)) ui.selectedHosts.delete(n);

    const validSnaps = new Set((nextState.snapshots || []).filter((r) => r.ours).map((r) => `${r.guest}/${r.snap}`));
    for (const k of [...ui.selectedSnaps]) if (!validSnaps.has(k)) ui.selectedSnaps.delete(k);

    if (prevLocked === false && nextState.locked === true) {
      closeModal();
      ui.selectedHost = null;
      ui.view = "home";
    }

    renderChrome();

    // Avoid blowing away an actively focused text input during background polling
    const activeTag = document.activeElement?.tagName;
    const isTypingInCanvas =
      document.activeElement &&
      document.getElementById("viewRoot")?.contains(document.activeElement) &&
      (activeTag === "INPUT" || activeTag === "TEXTAREA" || activeTag === "SELECT");

    if (!isTypingInCanvas) {
      renderScreen(false);
    }
  }

  async function pollState() {
    try {
      const qs = ui.lastLogSeq ? `?since=${ui.lastLogSeq}` : "";
      await api("GET", `/api/state${qs}`);
    } catch {
      // Transient local hiccup; retry on next tick
    }
  }

  function schedulePoll() {
    const busy = (ui.state?.busy || []).length > 0;
    const hasPending = (ui.state?.pending || []).some((p) => p.status === "pending");
    const delay = busy ? 900 : hasPending ? 1500 : 2500;
    setTimeout(async () => {
      await pollState();
      schedulePoll();
    }, delay);
  }

  function pingActivity() {
    if (!ui.state || ui.state.locked) return;
    const now = Date.now();
    if (now - ui.lastActivityPing > 30000) {
      ui.lastActivityPing = now;
      fetch("/api/activity", { method: "POST", headers: { "X-PP-Token": TOKEN } }).catch(() => {});
    }
  }

  // ---------- Navigation ----------
  function go(view, hostName = null) {
    ui.view = view;
    ui.moreMenuOpen = false;
    if (hostName !== null) {
      ui.selectedHost = hostName;
      ui.detailTab = "updates";
    }
    renderChrome();
    renderScreen(true);
  }

  // ---------- Render Chrome (Sidebar, MCP pill, Busy state) ----------
  function renderChrome() {
    const st = ui.state;
    if (!st) return;

    const authLayer = document.getElementById("authLayer");
    const appShell = document.getElementById("appShell");

    if (st.locked || !st.onboarded) {
      appShell.classList.add("hidden");
      authLayer.classList.remove("hidden");
      document.getElementById("logDrawer").classList.add("hidden");
      ui.logOpen = false;
      return;
    }

    authLayer.classList.add("hidden");
    appShell.classList.remove("hidden");

    // MCP pill
    const dot = document.getElementById("mcpDot");
    const txt = document.getElementById("mcpText");
    if (st.mcp?.error) {
      dot.className = "dot dot-bad";
      txt.textContent = "MCP failed";
    } else if (st.mcp?.running) {
      dot.className = "dot dot-ok";
      txt.textContent = "MCP active · local";
    } else {
      dot.className = "dot dot-warn";
      txt.textContent = "MCP starting...";
    }

    // Active nav
    const navTarget = ui.view === "machine-detail" ? "machines" : ui.view;
    document.querySelectorAll("[data-nav]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.nav === navTarget);
    });

    // Badges
    document.getElementById("badgeMachines").textContent = String((st.hosts || []).length);
    const pendingN = (st.pending || []).filter((p) => p.status === "pending").length;
    const ab = document.getElementById("badgeApprovals");
    ab.textContent = String(pendingN);
    ab.classList.toggle("hidden", pendingN === 0);

    // Busy indicator
    const busy = st.busy || [];
    const bb = document.getElementById("busyBanner");
    const logDot = document.getElementById("logStatusDot");
    if (busy.length > 0) {
      bb.classList.remove("hidden");
      document.getElementById("busyText").textContent = busy[0];
      logDot.className = "dot dot-acc pulse";
    } else {
      bb.classList.add("hidden");
      logDot.className = "dot dot-ok";
    }
  }

  // ---------- Render Screens ----------
  function renderScreen(force = false) {
    const st = ui.state;
    if (!st) return;

    if (st.locked) {
      renderAuthScreen(force);
      return;
    }
    if (!st.onboarded) {
      renderOnboardingScreen(force);
      return;
    }

    const root = document.getElementById("viewRoot");
    const stateSnap = JSON.stringify([
      ui.view, ui.selectedHost, ui.detailTab, ui.machineFilter, ui.machineSearch,
      [...ui.expandedParents], [...ui.selectedHosts], [...ui.expandedCmds], [...ui.expandedOutputs],
      ui.showApprovalHistory, [...ui.selectedSnaps], ui.snapDays, ui.settingsTab, ui.moreMenuOpen,
      st.hosts, st.pending, st.agents, st.alerts, st.memory, st.audit, st.snapshots, st.snap_status, st.theme, st.autolock, st.mcp,
    ]);
    if (!force && stateSnap === ui.lastRenderHash) return;
    ui.lastRenderHash = stateSnap;

    const canvas = document.querySelector(".main-canvas");
    const prevScroll = canvas ? canvas.scrollTop : 0;

    if (ui.view === "home") root.innerHTML = viewHome();
    else if (ui.view === "machines") root.innerHTML = viewMachines();
    else if (ui.view === "machine-detail") root.innerHTML = viewMachineDetail();
    else if (ui.view === "approvals") root.innerHTML = viewApprovals();
    else if (ui.view === "ai") root.innerHTML = viewAi();
    else if (ui.view === "snapshots") root.innerHTML = viewSnapshots();
    else if (ui.view === "settings") root.innerHTML = viewSettings();

    if (canvas) canvas.scrollTop = prevScroll;
  }

  // ---------- Auth (Unlock / Create Vault) ----------
  function renderAuthScreen(force) {
    const el = document.getElementById("authLayer");
    const mode = ui.state.vault_exists ? "unlock" : "create";
    if (!force && el.dataset.mode === mode) return;
    el.dataset.mode = mode;

    el.innerHTML = `
      <div class="auth-box">
        <div class="auth-brand">
          <div class="brand-mark">PP</div>
          <h1 class="h1">PatchPilot</h1>
          <p class="sub">${mode === "create"
            ? "Create a master passphrase to encrypt your local vault."
            : "Enter your master passphrase to unlock the vault."}</p>
        </div>

        <form id="authForm" class="card card-pad form-stack">
          <div>
            <label class="field-label" for="pw1">Master passphrase</label>
            <input id="pw1" type="password" class="input" autocomplete="off" autofocus
              placeholder="${mode === "create" ? "At least 12 characters" : "Enter passphrase"}" />
          </div>
          ${mode === "create" ? `
            <div>
              <label class="field-label" for="pw2">Repeat passphrase</label>
              <input id="pw2" type="password" class="input" autocomplete="off" placeholder="Repeat passphrase" />
            </div>
            <p class="row-sub">
              Encrypted with AES-256-GCM (scrypt 128 MiB). Never sent anywhere, and AI tools never see your passwords or SSH keys. If forgotten, the vault cannot be recovered.
            </p>
          ` : `
            <p class="row-sub">Locks automatically when you are away. AI tools receive HTTP 503 while locked.</p>
          `}
          <div id="authErr" class="err-text"></div>
          <button id="authSubmit" type="submit" class="btn-acc" style="width:100%;">
            ${mode === "create" ? "Create vault and continue" : "Unlock vault"}
          </button>
        </form>
      </div>
    `;

    const form = document.getElementById("authForm");
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw1 = document.getElementById("pw1").value;
      const err = document.getElementById("authErr");
      const btn = document.getElementById("authSubmit");
      if (mode === "create") {
        const pw2 = document.getElementById("pw2").value;
        if (pw1.length < 12) {
          err.textContent = `${pw1.length}/12 characters. Please use at least 12.`;
          return;
        }
        if (pw1 !== pw2) {
          err.textContent = "The two passphrases do not match.";
          return;
        }
      }
      err.textContent = "Deriving key (a second or two)...";
      btn.disabled = true;
      try {
        await api("POST", mode === "create" ? "/api/vault/create" : "/api/vault/unlock", { passphrase: pw1 });
        el.dataset.mode = "";
      } catch (ex) {
        err.textContent = ex.message;
        btn.disabled = false;
      }
    });
  }

  // ---------- First-Time Onboarding: Connect AI App ----------
  function renderOnboardingScreen(force) {
    const el = document.getElementById("authLayer");
    if (!force && el.dataset.mode === "onboard") return;
    el.dataset.mode = "onboard";

    el.innerHTML = `
      <div class="auth-box wide">
        <div>
          <h1 class="h1">Connect your AI app</h1>
          <p class="sub">PatchPilot runs a private MCP server on this PC only. Create a token for Antigravity, Claude Code, or another MCP client — or skip and do this later in AI Access.</p>
        </div>
        <div class="card card-pad form-stack" id="onboardTokenBox">
          ${tokenFormHtml("onboard")}
        </div>
        <div class="btn-row" style="justify-content:flex-end;">
          <button id="btnFinishOnboard" class="btn-acc">Continue to Home →</button>
        </div>
      </div>
    `;
    wireTokenForm("onboard");
    document.getElementById("btnFinishOnboard").addEventListener("click", async () => {
      el.dataset.mode = "";
      await api("POST", "/api/settings", { onboarded: true });
      go("home");
    });
  }

  // ---------- 1. HOME (Calm, Minimalist Overview) ----------
  function viewHome() {
    const hosts = ui.state.hosts || [];
    const pending = (ui.state.pending || []).filter((p) => p.status === "pending");
    const alerts = (ui.state.alerts || []).filter((a) => !a.ack);

    let totalSec = 0;
    let attentionCount = 0;
    let latestScan = 0;
    for (const h of hosts) {
      const c = hostCounts(h);
      totalSec += c.sec;
      if (c.sec > 0 || c.reboot) attentionCount += 1;
      if (h.last_scan?.t && h.last_scan.t > latestScan) latestScan = h.last_scan.t;
    }

    const allClear = hosts.length > 0 && pending.length === 0 && alerts.length === 0 && attentionCount === 0;
    const headline =
      hosts.length === 0
        ? "Add your first machine"
        : allClear
        ? "Everything looks healthy"
        : attentionCount > 0
        ? `${attentionCount} machine${attentionCount === 1 ? "" : "s"} need attention`
        : `${pending.length + alerts.length} item${pending.length + alerts.length === 1 ? "" : "s"} waiting for you`;

    const dotClass =
      hosts.length === 0 ? "dot-muted" : allClear ? "dot-ok" : totalSec > 0 ? "dot-bad" : "dot-warn";

    const topHosts = hosts.filter((h) => !h.parent);

    return `
      <section class="page-hero">
        <div>
          <div class="hero-title-row">
            <span class="dot ${dotClass}"></span>
            <h1 class="h1">${esc(headline)}</h1>
          </div>
          <p class="sub">
            ${hosts.length} machine${hosts.length === 1 ? "" : "s"} · ${totalSec} security update${totalSec === 1 ? "" : "s"} · ${pending.length} waiting for approval${latestScan ? ` · last scan ${relTime(latestScan)}` : ""}
          </p>
        </div>
        <div class="btn-row">
          <button class="btn" onclick="PP.openAddMachine()">+ Add machine</button>
          ${hosts.length ? `<button class="btn-acc" onclick="PP.scanAll()">Scan all</button>` : ""}
        </div>
      </section>

      <section class="section">
        <div class="section-head">
          <h2 class="section-label">Needs your attention</h2>
          ${pending.length ? `<button class="link-btn" onclick="PP.go('approvals')">Open queue →</button>` : ""}
        </div>
        ${pending.length === 0 && alerts.length === 0 ? `
          <div class="card">
            <div class="empty-state">
              <div class="empty-title">Nothing waiting for you</div>
              <div class="empty-sub">${hosts.length ? "No pending approvals or unread alerts." : "Add a Proxmox host, Linux machine, OpenWrt router, or Docker host to begin."}</div>
            </div>
          </div>
        ` : `
          <div class="card">
            ${alerts.slice(0, 4).map((a) => `
              <div class="list-row">
                <div class="row-main">
                  <span class="dot ${a.level === "high" ? "dot-bad" : "dot-warn"}"></span>
                  <div class="row-text">
                    <div class="row-title">${esc(a.host === "*" ? "Security guardrail" : a.host)}</div>
                    <div class="row-sub">${esc(a.msg)}</div>
                  </div>
                </div>
                <div class="row-right">
                  ${a.host !== "*" && hostByName(a.host) ? `<button class="btn sm" onclick="PP.go('machine-detail', ${jsArg(a.host)})">Open</button>` : ""}
                  <button class="ghost-btn sm" onclick="PP.ackAlert(${a.idx})">Dismiss</button>
                </div>
              </div>
            `).join("")}
            ${pending.slice(0, 4).map((p) => `
              <div class="list-row">
                <div class="row-main">
                  <span class="dot ${p.action === "reboot" ? "dot-bad" : "dot-warn"}"></span>
                  <div class="row-text">
                    <div class="row-title">${esc(p.host)} · ${esc(p.action)} requested by ${esc(p.by)}</div>
                    <div class="row-sub">${p.warn ? esc(p.warn) : p.will_snapshot ? `Safety snapshot will be taken on ${esc(p.parent)} first` : esc(p.cmd.slice(0, 76))}</div>
                  </div>
                </div>
                <div class="row-right">
                  <span class="faint" style="font-size:12px;">${fmtMins(p.expires_in)}</span>
                  <button class="btn sm" onclick="PP.go('approvals')">Review</button>
                </div>
              </div>
            `).join("")}
          </div>
        `}
      </section>

      ${topHosts.length ? `
        <section class="section">
          <div class="section-head">
            <h2 class="section-label">Fleet summary</h2>
            <button class="link-btn" onclick="PP.go('machines')">All ${hosts.length} machines →</button>
          </div>
          <div class="card">
            ${topHosts.map((h) => {
              const kids = hosts.filter((c) => c.parent === h.name);
              const own = hostCounts(h);
              const groupSec = own.sec + kids.reduce((n, k) => n + hostCounts(k).sec, 0);
              const groupUpd = own.updates + kids.reduce((n, k) => n + hostCounts(k).updates, 0);
              const groupReb = own.reboot || kids.some((k) => hostCounts(k).reboot);
              const anyScan = own.scanned || kids.some((k) => hostCounts(k).scanned);
              const dot = !anyScan ? "dot-muted" : groupSec ? "dot-bad" : groupReb || groupUpd ? "dot-warn" : "dot-ok";
              const statusPill = !anyScan
                ? `<span class="faint" style="font-size:12px;">Not scanned</span>`
                : groupSec
                ? `<span class="pill pill-bad">${groupSec} security</span>`
                : groupReb
                ? `<span class="pill pill-warn">Reboot needed</span>`
                : groupUpd
                ? `<span class="muted" style="font-size:12px;">${groupUpd} updates</span>`
                : `<span class="muted" style="font-size:12px;">Up to date</span>`;
              return `
                <button class="list-row clickable" onclick="PP.go('machine-detail', ${jsArg(h.name)})">
                  <div class="row-main">
                    <span class="dot ${dot}"></span>
                    <div class="row-text">
                      <div class="row-title">
                        <span>${esc(h.name)}</span>
                        ${kids.length ? `<span class="muted" style="font-weight:400; font-size:12px;">+ ${kids.length} container${kids.length === 1 ? "" : "s"}</span>` : ""}
                      </div>
                      <div class="row-sub">${esc(h.label)} · ${esc(h.address)}</div>
                    </div>
                  </div>
                  <div class="row-right">
                    ${statusPill}
                    <span class="faint">›</span>
                  </div>
                </button>
              `;
            }).join("")}
          </div>
        </section>
      ` : ""}
    `;
  }

  // ---------- 2. MACHINES (Clean Airy List -> Click to Drill Down) ----------
  function viewMachines() {
    const hosts = ui.state.hosts || [];
    const q = ui.machineSearch.trim().toLowerCase();

    const matches = (h) => {
      const c = hostCounts(h);
      if (ui.machineFilter === "attention" && !(c.sec > 0 || c.reboot || c.updates > 0)) return false;
      if (q) {
        const hay = `${h.name} ${h.address} ${h.label} ${h.kind} ${h.notes}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    };

    const rows = [];
    hosts.filter((h) => !h.parent).forEach((p) => {
      const kids = hosts.filter((c) => c.parent === p.name);
      const visKids = kids.filter(matches);
      if (matches(p) || visKids.length) {
        rows.push({ h: p, kidsCount: kids.length, isChild: false });
        if (ui.expandedParents.has(p.name) || q || ui.machineFilter === "attention") {
          visKids.forEach((k) => rows.push({ h: k, kidsCount: 0, isChild: true }));
        }
      }
    });
    // Include any orphan hosts if present
    const placed = new Set(rows.map((r) => r.h.name));
    hosts.forEach((h) => {
      if (!placed.has(h.name) && matches(h)) rows.push({ h, kidsCount: 0, isChild: Boolean(h.parent) });
    });

    const selN = ui.selectedHosts.size;
    const selectedGuests = [...ui.selectedHosts].filter((n) => hostByName(n)?.parent);

    return `
      <div class="page-head">
        <div>
          <h1 class="h2">Machines</h1>
          <p class="sub">Click a machine for updates, CVEs, snapshots, and SSH key settings.</p>
        </div>
        <div class="btn-row">
          ${hosts.length ? `<button class="btn" onclick="PP.scanAll()">Scan all</button>` : ""}
          <button class="btn-acc" onclick="PP.openAddMachine()">+ Add machine</button>
        </div>
      </div>

      ${hosts.length ? `
        <div class="toolbar">
          <input id="machineSearchInput" class="input search-input" value="${esc(ui.machineSearch)}"
            oninput="PP.setSearch(this.value)" placeholder="Filter machines..." />
          <div class="seg">
            <button class="${ui.machineFilter === "all" ? "active" : ""}" onclick="PP.setMachineFilter('all')">All</button>
            <button class="${ui.machineFilter === "attention" ? "active" : ""}" onclick="PP.setMachineFilter('attention')">Updates &amp; alerts</button>
          </div>
        </div>
      ` : ""}

      ${selN > 0 ? `
        <div class="bulk-bar">
          <span style="font-size:12.5px; font-weight:600;">${selN} selected</span>
          <div class="btn-row">
            <button class="btn sm" onclick="PP.bulkAction('scan')">Scan</button>
            <button class="btn-acc sm" onclick="PP.bulkAction('patch')">Queue patch</button>
            <button class="btn sm" onclick="PP.bulkAction('reboot')">Reboot</button>
            ${selectedGuests.length ? `<button class="btn sm" onclick="PP.bulkAction('snap-on')">Snap ON</button><button class="btn sm" onclick="PP.bulkAction('snap-off')">Snap OFF</button>` : ""}
            <button class="btn-danger sm" onclick="PP.bulkAction('remove')">Remove</button>
            <button class="ghost-btn sm" onclick="PP.clearHostSelection()">Clear</button>
          </div>
        </div>
      ` : ""}

      <div class="card">
        ${rows.length === 0 ? `
          <div class="empty-state">
            <div class="empty-title">${hosts.length ? "No matching machines" : "No machines added yet"}</div>
            <div class="empty-sub">${hosts.length ? "Try clearing your search or filter." : "Click '+ Add machine' to add your first host."}</div>
          </div>
        ` : rows.map(({ h, kidsCount, isChild }) => {
          const c = hostCounts(h);
          const exp = ui.expandedParents.has(h.name);
          const dot = !c.scanned ? "dot-muted" : c.sec ? "dot-bad" : c.reboot || c.updates ? "dot-warn" : "dot-ok";
          const status = !c.scanned
            ? `<span class="faint" style="font-size:12px;">Not scanned</span>`
            : c.sec
            ? `<span class="pill pill-bad">${c.sec} security</span>`
            : c.reboot
            ? `<span class="pill pill-warn">Reboot</span>`
            : c.updates
            ? `<span class="muted" style="font-size:12px;">${c.updates} updates</span>`
            : `<span class="faint" style="font-size:12px;">Up to date</span>`;
          return `
            <div class="list-row hoverable ${isChild ? "indented" : ""}" style="cursor:pointer;" onclick="PP.go('machine-detail', ${jsArg(h.name)})">
              <div class="row-main">
                <input type="checkbox" ${ui.selectedHosts.has(h.name) ? "checked" : ""}
                  onclick="event.stopPropagation()" onchange="PP.toggleHostSel(${jsArg(h.name)}, this.checked)" />
                <span class="dot ${dot}"></span>
                <div class="row-text">
                  <div class="row-title">
                    <span>${esc(h.name)}</span>
                    ${h.vmid ? `<span class="faint" style="font-weight:400; font-size:12px;">CT ${h.vmid}</span>` : ""}
                    ${kidsCount ? `
                      <button class="chip-btn" onclick="event.stopPropagation(); PP.toggleParent(${jsArg(h.name)})">
                        ${kidsCount} container${kidsCount === 1 ? "" : "s"} ${exp ? "▾" : "▸"}
                      </button>
                    ` : ""}
                  </div>
                  <div class="row-sub">${esc(h.label)} · ${esc(h.address)}${h.last_scan?.t ? ` · ${relTime(h.last_scan.t)}` : ""}</div>
                </div>
              </div>
              <div class="row-right">
                ${status}
                <span class="faint">›</span>
              </div>
            </div>
          `;
        }).join("")}
      </div>
    `;
  }

  // ---------- 2b. MACHINE DETAIL PAGE ----------
  function viewMachineDetail() {
    const h = hostByName(ui.selectedHost);
    if (!h) {
      return `
        <div><button class="link-btn" onclick="PP.go('machines')">← Back to Machines</button></div>
        <div class="card"><div class="empty-state"><div class="empty-title">Machine not found</div></div></div>
      `;
    }

    const s = h.last_scan;
    const c = hostCounts(h);
    const kids = (ui.state.hosts || []).filter((x) => x.parent === h.name);
    const specs = [];
    if (s?.os) specs.push(s.os);
    else if (s?.release) specs.push(s.release.split("\n")[0]);
    else if (s?.docker) specs.push(`Docker ${s.docker}`);
    if (s?.kernel) specs.push(`kernel ${s.kernel}`);
    if (s?.cpus) specs.push(`${s.cpus} cores`);
    if (s?.disk) specs.push(`disk ${s.disk.split(/\s+/)[4] || s.disk}`);

    const updates = s?.updates || [];
    const vulns = s?.vulns || {};
    const sortedUpdates = [...updates].sort((a, b) => Number(Boolean(b.security)) - Number(Boolean(a.security)));

    return `
      <div>
        <button class="link-btn" onclick="PP.go('machines')">← Back to Machines</button>
      </div>

      <section class="page-hero">
        <div style="min-width:0;">
          <div class="hero-title-row">
            <h1 class="h1">${esc(h.name)}</h1>
            ${h.vmid ? `<span class="pill pill-neutral">CT ${h.vmid}</span>` : ""}
            ${c.reboot ? `<span class="pill pill-warn">Reboot needed</span>` : ""}
          </div>
          <p class="sub">${esc(h.label)} · ${esc(h.address)}${s?.t ? ` · scanned ${relTime(s.t)}` : " · not scanned yet"}</p>
          ${specs.length ? `<p class="row-sub" style="margin-top:4px;">${esc(specs.join(" · "))}</p>` : ""}
        </div>

        <div class="btn-row">
          <button class="btn" onclick="PP.scanHosts([${jsArg(h.name)}])">Scan</button>
          ${h.kind !== "portainer" ? `<button class="btn-acc" onclick="PP.requestPatch([${jsArg(h.name)}])">Queue patch</button>` : ""}
          <div class="dropdown">
            <button class="btn" onclick="event.stopPropagation(); PP.toggleMoreMenu()">More ▾</button>
            ${ui.moreMenuOpen ? `
              <div class="dropdown-menu" onclick="event.stopPropagation()">
                ${h.kind !== "portainer" ? `<button onclick="PP.patchNow([${jsArg(h.name)}])">Patch now (skip queue)</button>` : ""}
                ${!["portainer", "docker"].includes(h.kind) ? `<button onclick="PP.requestReboot([${jsArg(h.name)}])">Request reboot</button>` : ""}
                ${h.kind === "proxmox" ? `
                  <div class="dd-sep"></div>
                  <button onclick="PP.discoverLxc([${jsArg(h.name)}])">Find LXC containers</button>
                  <button onclick="PP.patchAllGuests(${jsArg(h.name)})">Queue patch all guests</button>
                ` : ""}
                <div class="dd-sep"></div>
                <button onclick="PP.openEditMachine(${jsArg(h.name)})">Edit machine</button>
                <button class="danger" onclick="PP.confirmRemove([${jsArg(h.name)}])">Remove machine</button>
              </div>
            ` : ""}
          </div>
        </div>
      </section>

      <div class="seg" style="align-self:flex-start;">
        <button class="${ui.detailTab === "updates" ? "active" : ""}" onclick="PP.setDetailTab('updates')">Updates (${updates.length})</button>
        <button class="${ui.detailTab === "safety" ? "active" : ""}" onclick="PP.setDetailTab('safety')">Safety &amp; Settings</button>
      </div>

      ${ui.detailTab === "updates" ? `
        ${!s ? `
          <div class="card"><div class="empty-state">
            <div class="empty-title">Not scanned yet</div>
            <div class="empty-sub">Click Scan above to inspect packages, specs, and known vulnerabilities.</div>
          </div></div>
        ` : sortedUpdates.length === 0 ? `
          <div class="card"><div class="empty-state">
            <div class="empty-title">Up to date</div>
            <div class="empty-sub">No pending updates found in the last scan.</div>
          </div></div>
        ` : `
          <div class="card">
            ${sortedUpdates.map((u) => {
              const ids = vulns[u.pkg] || [];
              return `
                <div class="list-row">
                  <div class="row-text">
                    <div class="row-title">
                      <span class="mono">${esc(u.pkg)}</span>
                      ${u.security ? `<span class="pill pill-bad">Security</span>` : ""}
                    </div>
                    <div class="row-sub mono">${esc(u.old || "?")} → ${esc(u.new || "?")}</div>
                  </div>
                  ${ids.length ? `
                    <div class="btn-row">
                      ${ids.slice(0, 3).map((id) => `<span class="pill pill-bad mono">${esc(id)}</span>`).join("")}
                    </div>
                  ` : ""}
                </div>
              `;
            }).join("")}
          </div>
        `}

        ${s?.containers && s.containers.length ? `
          <section class="section">
            <h3 class="section-label">Containers (${s.containers.length})</h3>
            <div class="card">
              ${s.containers.map((ct) => `
                <div class="list-row">
                  <div class="row-text">
                    <div class="row-title">${esc(ct.name)}</div>
                    <div class="row-sub mono">${esc(ct.image)}</div>
                  </div>
                  <span class="pill pill-neutral">${esc(ct.status || ct.endpoint || "")}</span>
                </div>
              `).join("")}
            </div>
          </section>
        ` : ""}

        ${h.kind === "proxmox" ? `
          <section class="section">
            <div class="section-head">
              <h3 class="section-label">LXC Containers (${kids.length})</h3>
              <div class="btn-row">
                <button class="link-btn" onclick="PP.discoverLxc([${jsArg(h.name)}])">Discover LXCs</button>
                ${kids.length ? `<button class="link-btn" onclick="PP.patchAllGuests(${jsArg(h.name)})">Queue patch all guests</button>` : ""}
              </div>
            </div>
            <div class="card">
              ${kids.length === 0 ? `
                <div class="empty-state">
                  <div class="empty-title">No LXC containers discovered yet</div>
                  <div class="empty-sub">Click Discover LXCs to add Debian/Ubuntu containers managed through this host.</div>
                </div>
              ` : kids.map((k) => {
                const kc = hostCounts(k);
                return `
                  <button class="list-row clickable" onclick="PP.go('machine-detail', ${jsArg(k.name)})">
                    <div class="row-text">
                      <div class="row-title">${esc(k.name)} <span class="faint" style="font-weight:400; font-size:12px;">CT ${k.vmid} · Snapshot ${k.snapshot ? "ON" : "OFF"}</span></div>
                    </div>
                    <div class="row-right">
                      <span class="${kc.sec ? "pill pill-bad" : "muted"}" style="font-size:12px;">
                        ${!kc.scanned ? "Not scanned" : kc.sec ? `${kc.sec} security` : kc.updates ? `${kc.updates} updates` : "Up to date"}
                      </span>
                      <span class="faint">›</span>
                    </div>
                  </button>
                `;
              }).join("")}
            </div>
          </section>
        ` : ""}
      ` : `
        <div class="form-stack">
          ${h.parent ? `
            <div class="card card-pad" style="display:flex; align-items:center; justify-content:space-between; gap:14px;">
              <div>
                <div style="font-weight:600;">Safety snapshot before patching</div>
                <div class="row-sub">Takes a Proxmox <span class="mono">pp-</span> snapshot on ${esc(h.parent)} before running upgrades.</div>
              </div>
              <button class="${h.snapshot ? "btn-acc" : "btn"}" onclick="PP.toggleHostSnapshot(${jsArg(h.name)}, ${!h.snapshot})">
                ${h.snapshot ? "Enabled" : "Off"}
              </button>
            </div>
          ` : ""}

          <div class="card card-pad" style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:14px;">
            <div>
              <div style="font-weight:600;">Authentication &amp; host key pinning</div>
              <div class="row-sub">
                ${h.auth_type === "pct"
                  ? `Reached via ${esc(h.parent)} (pct exec) — no separate container credentials stored.`
                  : h.fingerprint
                  ? `Pinned host key: <span class="mono">${esc(h.fingerprint)}</span>`
                  : "Host key will be pinned on first SSH connection."}
              </div>
            </div>
            ${h.auth_type === "password"
              ? `<button class="btn-acc" onclick="PP.adoptKey([${jsArg(h.name)}])">Switch to PatchPilot SSH key</button>`
              : `<span class="pill pill-ok">${h.auth_type === "key" ? "SSH key active" : h.auth_type === "pct" ? "Via Proxmox host" : "API key stored"}</span>`}
          </div>

          <div class="card card-pad form-stack">
            <div class="section-head">
              <div style="font-weight:600;">Notes</div>
              <button class="btn sm" onclick="PP.openEditMachine(${jsArg(h.name)})">Edit connection details</button>
            </div>
            <textarea id="hostNotesInput" class="textarea" placeholder="Add notes about maintenance windows, services, etc.">${esc(h.notes)}</textarea>
            <div style="display:flex; justify-content:flex-end;">
              <button class="btn sm" onclick="PP.saveHostNotes(${jsArg(h.name)})">Save notes</button>
            </div>
          </div>
        </div>
      `}
    `;
  }

  // ---------- 3. APPROVALS ----------
  function viewApprovals() {
    const all = ui.state.pending || [];
    const pending = all.filter((p) => p.status === "pending");
    const items = ui.showApprovalHistory ? all : pending;
    const finishedCount = all.length - pending.length;

    return `
      <div class="page-head">
        <div>
          <h1 class="h2">Approvals</h1>
          <p class="sub">Nothing runs until you approve it. Pending requests expire after 15 minutes.</p>
        </div>
        <div class="btn-row">
          ${finishedCount > 0 ? `
            <button class="ghost-btn" onclick="PP.toggleApprovalHistory()">
              ${ui.showApprovalHistory ? "Pending only" : `Show history (${finishedCount})`}
            </button>
            <button class="btn" onclick="PP.clearFinishedApprovals()">Clear finished</button>
          ` : ""}
          ${pending.length > 1 ? `<button class="btn-acc" onclick="PP.confirmApprove(${JSON.stringify(pending.map((p) => p.id)).replace(/"/g, "&quot;")})">Approve all (${pending.length})</button>` : ""}
        </div>
      </div>

      ${items.length === 0 ? `
        <div class="card"><div class="empty-state">
          <div class="empty-title">All caught up</div>
          <div class="empty-sub">No patches or reboots waiting for your approval.</div>
        </div></div>
      ` : `
        <div class="form-stack">
          ${items.map((p) => {
            const cmdOpen = ui.expandedCmds.has(p.id);
            const outOpen = ui.expandedOutputs.has(p.id);
            const badge = p.status === "pending"
              ? `<span class="faint" style="font-size:12px;">${fmtMins(p.expires_in)}</span>`
              : p.status === "done"
              ? `<span class="pill pill-ok">Completed</span>`
              : p.status === "failed"
              ? `<span class="pill pill-bad">Failed</span>`
              : `<span class="pill pill-neutral">${esc(p.status)}</span>`;
            return `
              <div class="approval-card">
                <div class="section-head">
                  <div>
                    <div class="row-title">
                      <span>${esc(p.host)}</span>
                      <span class="pill ${p.action === "reboot" ? "pill-bad" : "pill-neutral"}">${esc(p.action)}</span>
                      <span class="faint" style="font-size:12px; font-weight:400;">by ${esc(p.by)} · ${fmtDateTime(p.t)}</span>
                    </div>
                  </div>
                  ${badge}
                </div>

                ${p.warn ? `<div class="warn-box">${esc(p.warn)}</div>` : ""}
                ${p.will_snapshot && p.status === "pending" ? `<div class="info-box">Safety snapshot will be taken on ${esc(p.parent)} before patching.</div>` : ""}
                ${p.snapshot ? `
                  <div class="list-row" style="padding:8px 12px; background:var(--card2); border-radius:8px; border:none;">
                    <span class="row-sub">Rollback if needed: <span class="mono" style="color:var(--ink);">${esc(p.snapshot)}</span></span>
                    <button class="btn sm" onclick="PP.copy(${jsArg(p.snapshot)}, 'Copied rollback command')">Copy</button>
                  </div>
                ` : ""}

                <div class="btn-row">
                  <button class="link-btn" onclick="PP.toggleCmd('${esc(p.id)}')">${cmdOpen ? "Hide command ▾" : "View command ▸"}</button>
                  ${p.tail ? `<button class="link-btn" onclick="PP.toggleOut('${esc(p.id)}')">${outOpen ? "Hide output ▾" : "View output ▸"}</button>` : ""}
                </div>
                ${cmdOpen ? `<pre class="code-box">$ ${esc(p.cmd)}</pre>` : ""}
                ${outOpen && p.tail ? `<pre class="code-box">${esc(p.tail)}</pre>` : ""}

                ${p.status === "pending" ? `
                  <div class="btn-row" style="justify-content:flex-end;">
                    <button class="btn-danger" onclick="PP.rejectIds(['${esc(p.id)}'])">Reject</button>
                    <button class="btn-acc" onclick="PP.confirmApprove(['${esc(p.id)}'])">Approve &amp; run</button>
                  </div>
                ` : ""}
              </div>
            `;
          }).join("")}
        </div>
      `}
    `;
  }

  // ---------- 4. AI ACCESS ----------
  function viewAi() {
    const agents = ui.state.agents || [];
    const mcp = ui.state.mcp || {};
    return `
      <div class="page-head">
        <div>
          <h1 class="h2">AI Access</h1>
          <p class="sub">${mcp.running ? `Local MCP server running at <span class="mono">${esc(mcp.url)}</span>` : esc(mcp.error || "Starting local MCP server...")}</p>
        </div>
        <div class="btn-row">
          <button class="btn" onclick="PP.testMcp()">Test server</button>
          <button class="btn-acc" onclick="PP.openConnectAiModal()">+ Connect AI app</button>
        </div>
      </div>

      <div class="card">
        ${agents.length === 0 ? `
          <div class="empty-state">
            <div class="empty-title">No AI apps connected</div>
            <div class="empty-sub">Create a scoped token for Antigravity, Claude Code, or any Streamable HTTP MCP client.</div>
          </div>
        ` : agents.map((a) => `
          <div class="list-row">
            <div class="row-text">
              <div class="row-title">
                <span>${esc(a.name)}</span>
                ${a.expired ? `<span class="pill pill-bad">Expired</span>` : ""}
              </div>
              <div class="row-sub">
                ${a.hosts === "*" ? "All machines" : esc((a.hosts || []).join(", ") || "none")} · expires ${fmtDate(a.expires)}
              </div>
            </div>
            <div class="row-right">
              <div class="seg">
                ${[["readonly", "Read-only"], ["approve", "Ask me"], ["auto", "Full"]].map(([pol, lbl]) => `
                  <button class="${a.policy === pol ? "active" : ""}" onclick="PP.changePolicy(${jsArg(a.id)}, '${pol}')">${lbl}</button>
                `).join("")}
              </div>
              <button class="ghost-btn danger sm" onclick="PP.revokeAgent(${jsArg(a.id)}, ${jsArg(a.name)})">Revoke</button>
            </div>
          </div>
        `).join("")}
      </div>

      <div class="card card-pad">
        <div class="row-sub" style="line-height:1.6;">
          <strong style="color:var(--ink);">Hard safety limits:</strong> Even a Full token can only scan, patch, and reboot. AI tools can never power machines off, delete files, delete snapshots, run arbitrary commands, or read vault credentials.
        </div>
      </div>
    `;
  }

  // ---------- 5. SNAPSHOTS ----------
  function viewSnapshots() {
    const snaps = ui.state.snapshots || [];
    const ours = snaps.filter((s) => s.ours).length;
    const theirs = snaps.length - ours;

    return `
      <div class="page-head">
        <div>
          <h1 class="h2">Safety Snapshots</h1>
          <p class="sub">${ui.state.snap_status || "Find and prune PatchPilot pp- snapshots on Proxmox. Personal snapshots are never touched."}</p>
        </div>
        <div class="btn-row">
          <button class="btn-acc" onclick="PP.findSnapshots()">Find snapshots</button>
        </div>
      </div>

      ${snaps.length ? `
        <div class="toolbar">
          <div class="btn-row">
            <span class="muted" style="font-size:12.5px;">Older than</span>
            <input type="number" min="0" max="365" value="${ui.snapDays}" class="input" style="width:68px; padding:5px 8px;"
              onchange="PP.setSnapDays(this.value)" />
            <span class="muted" style="font-size:12.5px;">days</span>
            <button class="btn sm" onclick="PP.selectOldSnaps()">Select</button>
          </div>
          <div class="btn-row">
            <span class="muted" style="font-size:12px;">${ours} PatchPilot · ${theirs} protected</span>
            <button class="btn-danger sm" ${ui.selectedSnaps.size === 0 ? "disabled" : ""} onclick="PP.confirmDeleteSnaps()">
              Delete (${ui.selectedSnaps.size})
            </button>
          </div>
        </div>
      ` : ""}

      <div class="card">
        ${snaps.length === 0 ? `
          <div class="empty-state">
            <div class="empty-title">No snapshots loaded</div>
            <div class="empty-sub">Click 'Find snapshots' to query your Proxmox hosts.</div>
          </div>
        ` : snaps.map((r) => {
          const key = `${r.guest}/${r.snap}`;
          const age = r.t ? `${Math.max(0, Math.floor((Date.now() / 1000 - r.t) / 86400))}d ago` : "";
          return `
            <div class="list-row ${r.ours ? "" : "dimmed"}">
              <div class="row-main">
                ${r.ours
                  ? `<input type="checkbox" ${ui.selectedSnaps.has(key) ? "checked" : ""} onchange="PP.toggleSnapSel(${jsArg(key)}, this.checked)" />`
                  : `<span title="Protected personal snapshot" style="width:16px; text-align:center;">🔒</span>`}
                <div class="row-text">
                  <div class="row-title mono">${esc(r.snap)}</div>
                  <div class="row-sub">${esc(r.guest)} on ${esc(r.parent)}${r.t ? ` · ${fmtDateTime(r.t)}` : ""}</div>
                </div>
              </div>
              <div class="row-right">
                ${age ? `<span class="muted" style="font-size:12px;">${age}</span>` : ""}
                <span class="pill ${r.ours ? "pill-neutral" : "pill-ok"}">${r.ours ? "PatchPilot" : "Protected"}</span>
              </div>
            </div>
          `;
        }).join("")}
      </div>
    `;
  }

  // ---------- 6. SETTINGS ----------
  function viewSettings() {
    const st = ui.state;
    const mem = st.memory || [];
    const audit = st.audit || [];
    const alerts = st.alerts || [];

    return `
      <div>
        <h1 class="h2">Settings</h1>
        <p class="sub">Vault protection, shared AI memory, and audit trail.</p>
      </div>

      <div class="seg" style="align-self:flex-start;">
        <button class="${ui.settingsTab === "vault" ? "active" : ""}" onclick="PP.setSettingsTab('vault')">Vault &amp; App</button>
        <button class="${ui.settingsTab === "memory" ? "active" : ""}" onclick="PP.setSettingsTab('memory')">AI Memory (${mem.length})</button>
        <button class="${ui.settingsTab === "audit" ? "active" : ""}" onclick="PP.setSettingsTab('audit')">Audit &amp; Alerts</button>
      </div>

      ${ui.settingsTab === "vault" ? `
        <div class="card">
          <div class="list-row">
            <div class="row-text">
              <div class="row-title">Appearance</div>
              <div class="row-sub">Match Ronin Dark or Warm Paper Light</div>
            </div>
            <button class="btn sm" onclick="PP.toggleTheme()">Switch to ${st.theme === "dark" ? "Warm Light" : "Ronin Dark"}</button>
          </div>
          <div class="list-row">
            <div class="row-text">
              <div class="row-title">Auto-lock vault</div>
              <div class="row-sub">Lock automatically after idle minutes</div>
            </div>
            <div class="btn-row">
              ${[15, 30, 60, 0].map((m) => `
                <button class="${st.autolock === m ? "btn-acc" : "btn"} sm" onclick="PP.setAutolock(${m})">${m === 0 ? "Never" : `${m}m`}</button>
              `).join("")}
            </div>
          </div>
          <div class="list-row">
            <div class="row-text">
              <div class="row-title">Encrypted Vault</div>
              <div class="row-sub mono">${esc(st.vault_path)} · AES-256-GCM · scrypt 128 MiB</div>
            </div>
            <button class="btn sm" onclick="PP.lockVault()">Lock now</button>
          </div>
          <div class="list-row">
            <div class="row-text">
              <div class="row-title">Application Log</div>
              <div class="row-sub mono">${esc(st.log_path)}</div>
            </div>
            <button class="btn sm" onclick="PP.openLogFile()">Open log file</button>
          </div>
        </div>
      ` : ui.settingsTab === "memory" ? `
        <div class="form-stack">
          <div class="btn-row">
            <input id="newMemoryInput" class="input" style="flex:1;" placeholder="Add a shared note for your AI tools (remember / recall)..."
              onkeydown="if(event.key==='Enter'){event.preventDefault();PP.addMemory();}" />
            <button class="btn-acc" onclick="PP.addMemory()">Add note</button>
          </div>
          <div class="card">
            ${mem.length === 0 ? `
              <div class="empty-state">
                <div class="empty-title">No shared AI notes</div>
                <div class="empty-sub">Notes saved here or by AI tools via remember() persist across sessions.</div>
              </div>
            ` : mem.map((m) => `
              <div class="list-row">
                <div class="row-text">
                  <div style="font-size:13px;">${esc(m.text)}</div>
                </div>
                <button class="ghost-btn danger sm" onclick="PP.deleteMemory(${m.idx})">Remove</button>
              </div>
            `).join("")}
          </div>
        </div>
      ` : `
        <div class="form-stack">
          <section class="section">
            <div class="section-head">
              <h3 class="section-label">Alerts (${alerts.length})</h3>
              ${alerts.some((a) => !a.ack) ? `<button class="link-btn" onclick="PP.ackAlert(null)">Acknowledge all</button>` : ""}
            </div>
            <div class="card">
              ${alerts.length === 0 ? `
                <div class="empty-state"><div class="empty-sub">No alerts recorded.</div></div>
              ` : alerts.slice(0, 30).map((a) => `
                <div class="list-row ${a.ack ? "dimmed" : ""}">
                  <div class="row-main">
                    <span class="dot ${a.level === "high" ? "dot-bad" : a.level === "warn" || a.level === "medium" ? "dot-warn" : "dot-muted"}"></span>
                    <div class="row-text">
                      <div class="row-title">${esc(a.host === "*" ? "Guardrail" : a.host)} <span class="faint" style="font-size:12px; font-weight:400;">${fmtDateTime(a.t)}</span></div>
                      <div class="row-sub">${esc(a.msg)}</div>
                    </div>
                  </div>
                  ${!a.ack ? `<button class="ghost-btn sm" onclick="PP.ackAlert(${a.idx})">Dismiss</button>` : `<span class="faint" style="font-size:12px;">Read</span>`}
                </div>
              `).join("")}
            </div>
          </section>

          <section class="section">
            <h3 class="section-label">Vault Audit Trail (${audit.length})</h3>
            <div class="card">
              ${audit.length === 0 ? `
                <div class="empty-state"><div class="empty-sub">No audit entries yet.</div></div>
              ` : audit.slice(0, 80).map((e) => `
                <div class="list-row">
                  <div class="row-main">
                    <span class="mono faint" style="font-size:12px; width:108px; flex-shrink:0;">${fmtDateTime(e.t)}</span>
                    <span style="font-size:13px;">${esc(e.e)}</span>
                  </div>
                </div>
              `).join("")}
            </div>
          </section>
        </div>
      `}
    `;
  }

  // ---------- Token Form Component (used in Onboarding + Connect AI Modal) ----------
  function tokenFormHtml(prefix) {
    return `
      <div class="form-grid">
        <div>
          <label class="field-label" for="${prefix}_tool">AI app</label>
          <select id="${prefix}_tool" class="select">
            <option value="Antigravity">Antigravity</option>
            <option value="Claude Code">Claude Code</option>
            <option value="Other / generic">Other / generic</option>
          </select>
        </div>
        <div>
          <label class="field-label" for="${prefix}_days">Valid for (days)</label>
          <input id="${prefix}_days" type="number" min="1" max="365" value="90" class="input" />
        </div>
      </div>
      <div>
        <label class="field-label" for="${prefix}_scope">Machines it may use (* = all, or comma-separated names)</label>
        <input id="${prefix}_scope" type="text" value="*" class="input" />
      </div>
      <div>
        <label class="field-label" for="${prefix}_policy">Permission</label>
        <select id="${prefix}_policy" class="select">
          <option value="approve" selected>Ask me: every patch or reboot waits for my approval (default)</option>
          <option value="readonly">Read-only: scan and inspect only, no requests</option>
          <option value="auto">Full: patch and reboot without asking</option>
        </select>
      </div>
      <div class="btn-row">
        <button id="${prefix}_create" type="button" class="btn-acc">Create token and config</button>
        <button id="${prefix}_copy" type="button" class="btn hidden">Copy config</button>
      </div>
      <div id="${prefix}_result" class="hidden form-stack">
        <div id="${prefix}_status" class="row-sub"></div>
        <pre id="${prefix}_code" class="code-box"></pre>
        <div id="${prefix}_hint" class="row-sub"></div>
      </div>
    `;
  }

  function wireTokenForm(prefix) {
    let lastConfigs = null;
    const toolEl = document.getElementById(`${prefix}_tool`);
    const copyBtn = document.getElementById(`${prefix}_copy`);
    const resWrap = document.getElementById(`${prefix}_result`);
    const codeEl = document.getElementById(`${prefix}_code`);
    const hintEl = document.getElementById(`${prefix}_hint`);
    const statusEl = document.getElementById(`${prefix}_status`);

    function showSelected() {
      if (!lastConfigs) return;
      const entry = lastConfigs[toolEl.value] || lastConfigs["Other / generic"];
      codeEl.textContent = entry.text;
      hintEl.textContent = entry.hint + " (Shown only once — copy it now.)";
    }

    toolEl.addEventListener("change", showSelected);
    copyBtn.addEventListener("click", () => copyText(codeEl.textContent, "Copied MCP config"));

    let armedFull = false;
    const createBtn = document.getElementById(`${prefix}_create`);
    document.getElementById(`${prefix}_policy`).addEventListener("change", () => {
      armedFull = false;
      createBtn.textContent = "Create token and config";
    });
    createBtn.addEventListener("click", async () => {
      const policy = document.getElementById(`${prefix}_policy`).value;
      if (policy === "auto" && !armedFull) {
        armedFull = true;
        createBtn.textContent = "Confirm: allow Full patch & reboot";
        toast("Full permission lets this AI app patch and reboot without asking. Click again to confirm.");
        return;
      }
      armedFull = false;
      createBtn.textContent = "Create token and config";
      try {
        const r = await api("POST", "/api/agents", {
          tool: toolEl.value,
          hosts: document.getElementById(`${prefix}_scope`).value,
          days: Number(document.getElementById(`${prefix}_days`).value || 90),
          policy,
        });
        lastConfigs = r.result.configs;
        showSelected();
        resWrap.classList.remove("hidden");
        copyBtn.classList.remove("hidden");
        const ok = r.result.self_test?.ok;
        statusEl.innerHTML = ok
          ? `<span class="pill pill-ok">Connection self-test passed (${esc(r.result.self_test.detail)})</span>`
          : `<span class="pill pill-warn">Self-test: ${esc(r.result.self_test?.detail || "check live log")}</span>`;
        toast("Token created");
      } catch (ex) {
        toast(ex.message);
      }
    });
  }

  // ---------- Modals ----------
  function openModal(title, sub, html) {
    document.getElementById("modalTitle").textContent = title;
    document.getElementById("modalSub").textContent = sub || "";
    document.getElementById("modalBody").innerHTML = html;
    document.getElementById("modalBackdrop").classList.remove("hidden");
  }

  function closeModal() {
    document.getElementById("modalBackdrop").classList.add("hidden");
    document.getElementById("modalBody").innerHTML = "";
  }

  function openConfirm(title, bodyText, confirmLabel, danger, onConfirm) {
    openModal(
      title,
      "",
      `
        <div class="form-stack">
          <div style="font-size:13px; color:var(--muted); white-space:pre-line; line-height:1.55;">${esc(bodyText)}</div>
          <div class="btn-row" style="justify-content:flex-end; padding-top:6px;">
            <button id="cfCancel" class="btn">Cancel</button>
            <button id="cfOk" class="${danger ? "btn-danger" : "btn-acc"}">${esc(confirmLabel)}</button>
          </div>
        </div>
      `
    );
    document.getElementById("cfCancel").addEventListener("click", closeModal);
    document.getElementById("cfOk").addEventListener("click", async () => {
      closeModal();
      await onConfirm();
    });
  }

  function openAddMachine() {
    const types = ui.state?.types || [];
    openModal(
      "Add machine",
      "Step 1 of 2 · Choose the platform",
      `
        <div class="type-grid">
          ${types.map((t) => `
            <button class="type-card" onclick="PP.openAddMachineStep2('${esc(t.id)}')">
              <span class="type-title">${esc(t.title)}</span>
              <span class="type-desc">${esc(t.desc)}</span>
            </button>
          `).join("")}
        </div>
      `
    );
  }

  function openAddMachineStep2(typeId) {
    const t = (ui.state?.types || []).find((x) => x.id === typeId) || { id: "debian", kind: "debian", title: "Linux", desc: "" };
    const isPortainer = t.kind === "portainer";
    let keyPem = "";

    openModal(
      `Add ${t.title}`,
      t.desc,
      `
        <form id="addHostForm" class="form-stack">
          <div class="form-grid">
            <div>
              <label class="field-label" for="ah_name">Name</label>
              <input id="ah_name" class="input" required placeholder="e.g. pve-main" />
            </div>
            <div>
              <label class="field-label" for="ah_addr">${isPortainer ? "URL" : "Host / IP address"}</label>
              <input id="ah_addr" class="input" required value="${isPortainer ? "https://" : ""}" placeholder="${isPortainer ? "https://192.168.1.20:9443" : "192.168.1.10"}" />
            </div>
          </div>
          ${!isPortainer ? `
            <div class="form-grid">
              <div>
                <label class="field-label" for="ah_user">SSH user</label>
                <input id="ah_user" class="input" value="root" />
              </div>
              <div>
                <label class="field-label" for="ah_port">SSH port</label>
                <input id="ah_port" type="number" class="input" value="22" />
              </div>
            </div>
          ` : ""}
          <div>
            <label class="field-label" for="ah_pw">${isPortainer ? "API key" : "SSH password"}</label>
            <input id="ah_pw" type="password" class="input" autocomplete="off" />
          </div>
          ${!isPortainer ? `
            <div>
              <label class="field-label" for="ah_keyfile">Or choose an SSH private key file</label>
              <input id="ah_keyfile" type="file" class="input" />
              <div id="ah_keyname" class="row-sub" style="margin-top:4px;"></div>
            </div>
            <div>
              <label class="field-label" for="ah_notes">Notes (optional)</label>
              <input id="ah_notes" class="input" placeholder="e.g. Primary Proxmox hypervisor" />
            </div>
            <label class="checkbox-label">
              <input id="ah_adopt" type="checkbox" checked />
              <span>After the first scan, replace password with a PatchPilot Ed25519 SSH key (recommended)</span>
            </label>
          ` : `
            <label class="checkbox-label">
              <input id="ah_tls" type="checkbox" />
              <span>Allow a self-signed TLS certificate</span>
            </label>
          `}
          <div id="ah_msg" class="row-sub"></div>
          <div class="btn-row" style="justify-content:space-between; padding-top:4px;">
            <button type="button" class="ghost-btn" onclick="PP.openAddMachine()">← Back</button>
            <div class="btn-row">
              <button type="button" id="ah_test" class="btn">Test connection</button>
              <button type="submit" class="btn-acc">Save &amp; scan</button>
            </div>
          </div>
        </form>
      `
    );

    const kf = document.getElementById("ah_keyfile");
    if (kf) {
      kf.addEventListener("change", () => {
        const file = kf.files?.[0];
        if (!file) { keyPem = ""; return; }
        const reader = new FileReader();
        reader.onload = () => {
          keyPem = String(reader.result || "");
          document.getElementById("ah_keyname").textContent = `Loaded key: ${file.name}`;
        };
        reader.readAsText(file);
      });
    }

    const collectPayload = () => ({
      type_id: t.id,
      kind: t.kind,
      name: document.getElementById("ah_name").value.trim(),
      address: document.getElementById("ah_addr").value.trim(),
      user: document.getElementById("ah_user")?.value.trim() || "root",
      port: Number(document.getElementById("ah_port")?.value || 22),
      password: document.getElementById("ah_pw").value || "",
      key_pem: keyPem || "",
      notes: document.getElementById("ah_notes")?.value.trim() || "",
      adopt_key: Boolean(document.getElementById("ah_adopt")?.checked),
      tls_insecure: Boolean(document.getElementById("ah_tls")?.checked),
    });

    document.getElementById("ah_test").addEventListener("click", async () => {
      const msg = document.getElementById("ah_msg");
      msg.textContent = "Testing connection...";
      try {
        const res = await api("POST", "/api/hosts/test", collectPayload());
        const r = res.result;
        msg.innerHTML = r.ok
          ? `<span class="pill pill-ok">${esc(r.message)}${r.fingerprint ? ` · ${esc(r.fingerprint.slice(0, 22))}...` : ""}</span>`
          : `<span class="pill pill-bad">${esc(r.message)}</span>`;
      } catch (ex) {
        msg.innerHTML = `<span class="pill pill-bad">${esc(ex.message)}</span>`;
      }
    });

    document.getElementById("addHostForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const msg = document.getElementById("ah_msg");
      try {
        const r = await api("POST", "/api/hosts", collectPayload());
        closeModal();
        toast(`Added ${r.name} — scanning now`);
        go("machine-detail", r.name);
      } catch (ex) {
        msg.innerHTML = `<span class="pill pill-bad">${esc(ex.message)}</span>`;
      }
    });
  }

  function openEditMachine(name) {
    ui.moreMenuOpen = false;
    const h = hostByName(name);
    if (!h) return;
    const isPct = h.auth_type === "pct";
    const isPortainer = h.kind === "portainer";
    let keyPem = "";

    openModal(
      `Edit ${h.name}`,
      "Leave password / SSH key empty to keep current credentials",
      `
        <form id="editHostForm" class="form-stack">
          ${!isPct ? `
            <div class="form-grid">
              <div>
                <label class="field-label" for="eh_addr">${isPortainer ? "URL" : "Address"}</label>
                <input id="eh_addr" class="input" value="${esc(h.address)}" required />
              </div>
              ${!isPortainer ? `
                <div>
                  <label class="field-label" for="eh_port">Port</label>
                  <input id="eh_port" type="number" class="input" value="${h.port || 22}" />
                </div>
              ` : ""}
            </div>
            ${!isPortainer ? `
              <div>
                <label class="field-label" for="eh_user">SSH user</label>
                <input id="eh_user" class="input" value="${esc(h.user || "root")}" />
              </div>
            ` : ""}
            <div>
              <label class="field-label" for="eh_pw">New ${isPortainer ? "API key" : "SSH password"} (optional)</label>
              <input id="eh_pw" type="password" class="input" autocomplete="off" placeholder="Unchanged" />
            </div>
            ${!isPortainer ? `
              <div>
                <label class="field-label" for="eh_keyfile">Replace with SSH key file (optional)</label>
                <input id="eh_keyfile" type="file" class="input" />
              </div>
            ` : `
              <label class="checkbox-label">
                <input id="eh_tls" type="checkbox" ${h.tls_insecure ? "checked" : ""} />
                <span>Allow self-signed TLS certificate</span>
              </label>
            `}
          ` : ""}
          <div>
            <label class="field-label" for="eh_notes">Notes</label>
            <textarea id="eh_notes" class="textarea">${esc(h.notes)}</textarea>
          </div>
          <div id="eh_err" class="err-text"></div>
          <div class="btn-row" style="justify-content:flex-end;">
            <button type="button" class="btn" onclick="PP.closeModal()">Cancel</button>
            <button type="submit" class="btn-acc">Save changes</button>
          </div>
        </form>
      `
    );

    const kf = document.getElementById("eh_keyfile");
    if (kf) {
      kf.addEventListener("change", () => {
        const file = kf.files?.[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => { keyPem = String(reader.result || ""); };
        reader.readAsText(file);
      });
    }

    document.getElementById("editHostForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const payload = { notes: document.getElementById("eh_notes").value };
        if (!isPct) {
          payload.address = document.getElementById("eh_addr").value.trim();
          if (!isPortainer) {
            payload.user = document.getElementById("eh_user").value.trim();
            payload.port = Number(document.getElementById("eh_port").value || 22);
          } else {
            payload.tls_insecure = Boolean(document.getElementById("eh_tls")?.checked);
          }
          const pw = document.getElementById("eh_pw").value;
          if (pw) payload.password = pw;
          if (keyPem) { payload.key_pem = keyPem; payload.clear_password = true; }
        }
        await api("PUT", `/api/hosts/${encodeURIComponent(name)}`, payload);
        closeModal();
        toast(`Updated ${name}`);
      } catch (ex) {
        document.getElementById("eh_err").textContent = ex.message;
      }
    });
  }

  function openConnectAiModal() {
    openModal("Connect an AI app", "Each app gets its own expiring, scoped MCP token", `<div class="form-stack">${tokenFormHtml("modal")}</div>`);
    wireTokenForm("modal");
  }

  // ---------- Live Activity Log Drawer ----------
  function renderLogs() {
    const body = document.getElementById("logBody");
    if (!body) return;
    body.style.fontSize = `${ui.logFontSize}px`;
    const filtered = ui.logs.filter((l) => (ui.logFilter === "warn" ? l.level === "warn" || l.level === "bad" : true));
    body.innerHTML = filtered.length
      ? filtered
          .map(
            (l) =>
              `<div class="log-line"><span class="log-ts">${esc(l.ts)}</span> <span class="log-host">${esc(l.host.padEnd(10, " "))}</span> <span class="log-${esc(l.level)}">${esc(l.text)}</span></div>`
          )
          .join("")
      : `<div class="log-dim">patchpilot@local:~$ waiting for activity...</div>`;
    body.scrollTop = body.scrollHeight;
  }

  function toggleLogDrawer() {
    ui.logOpen = !ui.logOpen;
    document.getElementById("logDrawer").classList.toggle("hidden", !ui.logOpen);
    if (ui.logOpen) renderLogs();
  }

  // ---------- Public Action Bridge (window.PP) ----------
  window.PP = {
    go,
    closeModal,
    copy: copyText,
    openAddMachine,
    openAddMachineStep2,
    openEditMachine,
    openConnectAiModal,

    setSearch(val) {
      ui.machineSearch = val;
      renderScreen(true);
      const inp = document.getElementById("machineSearchInput");
      if (inp) { inp.focus(); inp.setSelectionRange(val.length, val.length); }
    },
    setMachineFilter(f) { ui.machineFilter = f; renderScreen(true); },
    toggleParent(name) {
      if (ui.expandedParents.has(name)) ui.expandedParents.delete(name);
      else ui.expandedParents.add(name);
      renderScreen(true);
    },
    toggleHostSel(name, on) {
      if (on) ui.selectedHosts.add(name);
      else ui.selectedHosts.delete(name);
      renderScreen(true);
    },
    clearHostSelection() { ui.selectedHosts.clear(); renderScreen(true); },
    setDetailTab(t) { ui.detailTab = t; renderScreen(true); },
    toggleMoreMenu() { ui.moreMenuOpen = !ui.moreMenuOpen; renderScreen(true); },

    async scanAll() {
      const names = (ui.state?.hosts || []).map((h) => h.name);
      if (!names.length) return;
      await this.scanHosts(names);
    },
    async scanHosts(names) {
      try {
        await api("POST", "/api/hosts/scan", { names });
        toast(`Scanning ${names.length} machine${names.length === 1 ? "" : "s"}...`);
      } catch (e) { toast(e.message); }
    },
    async requestPatch(names) {
      try {
        const r = await api("POST", "/api/approvals/request-patch", { names });
        if (r.result.errors?.length) toast(r.result.errors.join("; "));
        else toast(`Queued patch for ${r.result.queued.length} machine(s) → Approvals`);
      } catch (e) { toast(e.message); }
    },
    async requestReboot(names) {
      ui.moreMenuOpen = false;
      try {
        const r = await api("POST", "/api/approvals/request-reboot", { names });
        if (r.result.errors?.length) toast(r.result.errors.join("; "));
        else toast(`Queued reboot for ${r.result.queued.length} machine(s) → Approvals`);
      } catch (e) { toast(e.message); }
    },
    patchNow(names) {
      ui.moreMenuOpen = false;
      openConfirm(
        "Patch immediately?",
        `Patch ${names.join(", ")} right now without waiting in the Approvals queue?`,
        "Patch now",
        false,
        async () => {
          try {
            await api("POST", "/api/hosts/patch-now", { names });
            toast(`Patching ${names.join(", ")}...`);
          } catch (e) { toast(e.message); }
        }
      );
    },
    async discoverLxc(names) {
      ui.moreMenuOpen = false;
      try {
        await api("POST", "/api/hosts/discover", { names });
        toast("Discovering LXC containers...");
      } catch (e) { toast(e.message); }
    },
    async patchAllGuests(parentName) {
      ui.moreMenuOpen = false;
      try {
        const r = await api("POST", "/api/hosts/patch-all-guests", { name: parentName });
        const entries = Object.entries(r.result || {});
        toast(entries.length ? entries.map(([g, x]) => `${g}: ${x}`).join("; ") : "No guests found. Run Discover LXCs first.");
      } catch (e) { toast(e.message); }
    },
    async toggleHostSnapshot(name, enabled) {
      const apply = async () => {
        try {
          await api("POST", "/api/hosts/snapshot-policy", { names: [name], enabled });
          toast(`${name}: safety snapshots ${enabled ? "enabled" : "off"}`);
        } catch (e) { toast(e.message); }
      };
      if (!enabled) {
        openConfirm("Disable safety snapshots?", `Patch ${name} without taking a Proxmox safety snapshot first?\nOnly disable this if you have your own backups.`, "Turn off", true, apply);
      } else {
        await apply();
      }
    },
    async adoptKey(names) {
      try {
        await api("POST", "/api/hosts/adopt-key", { names });
        toast("Installing PatchPilot Ed25519 SSH key...");
      } catch (e) { toast(e.message); }
    },
    async saveHostNotes(name) {
      const notes = document.getElementById("hostNotesInput")?.value ?? "";
      try {
        await api("PUT", `/api/hosts/${encodeURIComponent(name)}`, { notes });
        toast("Notes saved");
      } catch (e) { toast(e.message); }
    },
    confirmRemove(names) {
      ui.moreMenuOpen = false;
      openConfirm(
        "Remove machine(s)?",
        `Remove ${names.join(", ")} and their stored vault credentials?`,
        "Remove",
        true,
        async () => {
          try {
            await api("POST", "/api/hosts/remove", { names });
            names.forEach((n) => ui.selectedHosts.delete(n));
            toast(`Removed ${names.join(", ")}`);
            if (ui.view === "machine-detail" && names.includes(ui.selectedHost)) go("machines");
          } catch (e) { toast(e.message); }
        }
      );
    },
    async bulkAction(kind) {
      const names = [...ui.selectedHosts];
      if (!names.length) return;
      if (kind === "scan") await this.scanHosts(names);
      else if (kind === "patch") await this.requestPatch(names);
      else if (kind === "reboot") await this.requestReboot(names);
      else if (kind === "snap-on") {
        await api("POST", "/api/hosts/snapshot-policy", { names, enabled: true });
        toast("Safety snapshots enabled");
      } else if (kind === "snap-off") {
        openConfirm("Disable safety snapshots?", `Turn off pre-patch snapshots for selected containers?`, "Turn off", true, async () => {
          await api("POST", "/api/hosts/snapshot-policy", { names, enabled: false });
          toast("Safety snapshots disabled");
        });
      } else if (kind === "remove") {
        this.confirmRemove(names);
      }
    },

    // Approvals
    toggleApprovalHistory() { ui.showApprovalHistory = !ui.showApprovalHistory; renderScreen(true); },
    toggleCmd(id) {
      if (ui.expandedCmds.has(id)) ui.expandedCmds.delete(id); else ui.expandedCmds.add(id);
      renderScreen(true);
    },
    toggleOut(id) {
      if (ui.expandedOutputs.has(id)) ui.expandedOutputs.delete(id); else ui.expandedOutputs.add(id);
      renderScreen(true);
    },
    confirmApprove(ids) {
      const list = (ui.state?.pending || []).filter((p) => ids.includes(p.id) && p.status === "pending");
      if (!list.length) return;
      const lines = list.map((p) => `${p.host}: ${p.action}${p.will_snapshot ? " (safety snapshot first)" : ""}`);
      const hasReboot = list.some((p) => p.action === "reboot");
      const warnLines = list.filter((p) => p.warn).map((p) => p.warn);
      let msg = `Run ${list.length} request(s) now?\n\n${lines.join("\n")}`;
      if (hasReboot) msg += "\n\nReboots interrupt everything running on those machines.";
      if (warnLines.length) msg += `\n${warnLines.join("\n")}`;
      openConfirm("Approve & run?", msg, "Approve & run", hasReboot, async () => {
        try {
          await api("POST", "/api/approvals/approve", { ids });
          toast(`Running ${list.length} approved request(s)...`);
        } catch (e) { toast(e.message); }
      });
    },
    async rejectIds(ids) {
      try {
        await api("POST", "/api/approvals/reject", { ids });
        toast("Request rejected");
      } catch (e) { toast(e.message); }
    },
    async clearFinishedApprovals() {
      try {
        await api("POST", "/api/approvals/clear-finished");
        toast("Cleared finished approvals");
      } catch (e) { toast(e.message); }
    },

    // AI Access
    async changePolicy(key, policy) {
      const run = async () => {
        try {
          await api("PUT", `/api/agents/${encodeURIComponent(key)}/policy`, { policy });
          toast(`Permission updated to ${policy === "auto" ? "Full" : policy === "approve" ? "Ask me" : "Read-only"}`);
        } catch (e) { toast(e.message); }
      };
      if (policy === "auto") {
        openConfirm("Grant Full permission?", "Full permission lets this AI app patch and reboot your machines without asking you first. Continue?", "Grant Full", true, run);
      } else {
        await run();
      }
    },
    revokeAgent(key, name) {
      openConfirm("Revoke AI app token?", `Revoke access for '${name}' immediately?`, "Revoke", true, async () => {
        try {
          await api("DELETE", `/api/agents/${encodeURIComponent(key)}`);
          toast(`Revoked ${name}`);
        } catch (e) { toast(e.message); }
      });
    },
    async testMcp() {
      try {
        const r = await api("POST", "/api/mcp/self-test");
        toast(r.result.ok ? `MCP server OK (${r.result.detail})` : `MCP test failed: ${r.result.detail}`);
      } catch (e) { toast(e.message); }
    },

    // Snapshots
    async findSnapshots() {
      try {
        await api("POST", "/api/snapshots/find");
        toast("Querying Proxmox snapshots...");
      } catch (e) { toast(e.message); }
    },
    setSnapDays(v) { ui.snapDays = Math.max(0, Number(v || 0)); },
    toggleSnapSel(key, on) {
      if (on) ui.selectedSnaps.add(key); else ui.selectedSnaps.delete(key);
      renderScreen(true);
    },
    selectOldSnaps() {
      const cutoff = Date.now() / 1000 - ui.snapDays * 86400;
      ui.selectedSnaps = new Set(
        (ui.state?.snapshots || [])
          .filter((r) => r.ours && r.t && r.t <= cutoff)
          .map((r) => `${r.guest}/${r.snap}`)
      );
      toast(`Selected ${ui.selectedSnaps.size} PatchPilot snapshot(s) older than ${ui.snapDays} day(s)`);
      renderScreen(true);
    },
    confirmDeleteSnaps() {
      const items = [...ui.selectedSnaps].map((k) => {
        const idx = k.indexOf("/");
        return [k.slice(0, idx), k.slice(idx + 1)];
      });
      if (!items.length) return;
      const preview = items.slice(0, 12).map(([g, s]) => `${g}: ${s}`).join("\n") + (items.length > 12 ? `\n... and ${items.length - 12} more` : "");
      openConfirm(
        `Delete ${items.length} safety snapshot(s)?`,
        `${preview}\n\nThis cannot be undone. Snapshots you created yourself are never touched.`,
        "Delete snapshots",
        true,
        async () => {
          try {
            await api("POST", "/api/snapshots/delete", { items });
            ui.selectedSnaps.clear();
            toast(`Deleting ${items.length} snapshot(s)...`);
          } catch (e) { toast(e.message); }
        }
      );
    },

    // Settings, Memory, Alerts
    setSettingsTab(t) { ui.settingsTab = t; renderScreen(true); },
    async toggleTheme() {
      const next = ui.state?.theme === "dark" ? "light" : "dark";
      await api("POST", "/api/settings", { theme: next });
    },
    async setAutolock(mins) {
      await api("POST", "/api/settings", { autolock: mins });
      toast(mins === 0 ? "Auto-lock disabled" : `Auto-lock set to ${mins} minutes`);
    },
    async lockVault() {
      await api("POST", "/api/vault/lock");
      toast("Vault locked");
    },
    async openLogFile() {
      await api("POST", "/api/system/open-log");
    },
    async ackAlert(idx) {
      await api("POST", "/api/alerts/ack", idx === null ? {} : { idx });
    },
    async addMemory() {
      const inp = document.getElementById("newMemoryInput");
      const text = inp?.value.trim() || "";
      if (!text) return;
      try {
        await api("POST", "/api/memory", { text });
        inp.value = "";
        toast("Memory note saved");
      } catch (e) { toast(e.message); }
    },
    async deleteMemory(idx) {
      try {
        await api("DELETE", `/api/memory/${idx}`);
        toast("Memory note removed");
      } catch (e) { toast(e.message); }
    },
  };

  // ---------- Wire Static Shell Events ----------
  document.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.addEventListener("click", () => go(btn.dataset.nav));
  });
  document.getElementById("mcpPillBtn").addEventListener("click", () => go("ai"));
  document.getElementById("btnQuickLock").addEventListener("click", () => window.PP.lockVault());
  document.getElementById("btnThemeToggle").addEventListener("click", () => window.PP.toggleTheme());
  document.getElementById("btnLogToggle").addEventListener("click", toggleLogDrawer);
  document.getElementById("btnLogClose").addEventListener("click", toggleLogDrawer);
  document.getElementById("btnLogSmaller").addEventListener("click", () => { ui.logFontSize = Math.max(10, ui.logFontSize - 1); renderLogs(); });
  document.getElementById("btnLogLarger").addEventListener("click", () => { ui.logFontSize = Math.min(18, ui.logFontSize + 1); renderLogs(); });
  document.getElementById("btnLogCopy").addEventListener("click", () => {
    copyText(ui.logs.map((l) => `${l.ts} ${l.host} ${l.text}`).join("\n"), "Copied live log");
  });
  document.getElementById("btnLogClear").addEventListener("click", async () => {
    await api("POST", "/api/logs/clear");
    ui.logs = [];
    renderLogs();
  });
  document.querySelectorAll(".log-filter").forEach((btn) => {
    btn.addEventListener("click", () => {
      ui.logFilter = btn.dataset.lf;
      document.querySelectorAll(".log-filter").forEach((b) => b.classList.toggle("active", b.dataset.lf === ui.logFilter));
      renderLogs();
    });
  });

  document.getElementById("btnModalClose").addEventListener("click", closeModal);
  document.getElementById("modalBackdrop").addEventListener("click", (e) => {
    if (e.target.id === "modalBackdrop") closeModal();
  });
  document.addEventListener("click", () => {
    if (ui.moreMenuOpen) { ui.moreMenuOpen = false; renderScreen(true); }
  });

  // Keyboard shortcuts & idle tracking
  document.addEventListener("pointerdown", pingActivity, { passive: true });
  document.addEventListener("keydown", (e) => {
    pingActivity();
    if (e.key === "Escape") { closeModal(); return; }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l" && ui.state && !ui.state.locked) {
      e.preventDefault();
      window.PP.lockVault();
    } else if ((e.ctrlKey || e.metaKey) && e.key === "`" && ui.state && !ui.state.locked) {
      e.preventDefault();
      toggleLogDrawer();
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && ui.state && !ui.state.locked) {
      e.preventDefault();
      go("machines");
      setTimeout(() => document.getElementById("machineSearchInput")?.focus(), 40);
    }
  });

  // Boot
  pollState().then(schedulePoll);
})();
