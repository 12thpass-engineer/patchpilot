/* PatchPilot Minimalist Web UI Controller */
(() => {
  const TOKEN = document.querySelector('meta[name="pp-token"]')?.content || "";
  const $ = (id) => document.getElementById(id);

  const ui = {
    state: null,
    view: "home",            // home | machines | machine-detail | approvals | ai | snapshots | settings
    selectedHost: null,
    detailTab: "updates",    // updates | installed | checks | safety
    stack: [],               // where "Back" goes: [{view, host, tab, scroll}]
    machineFilter: "all",    // all | attention
    machineSearch: "",
    visibleNames: [],        // machines currently listed (for "select all")
    expandedParents: new Set(),
    closedSections: new Set(), // folders the user has folded up
    addCategory: "linux",
    selectedHosts: new Set(),
    expandedCmds: new Set(),
    expandedOutputs: new Set(),
    expandedVulns: new Set(),
    notesDrafts: new Map(),  // machine -> unsaved notes text
    showApprovalHistory: false,
    approvedHere: new Set(), // requests approved in this session keep showing their result
    knownPending: null,      // ids already seen, so only new AI requests announce themselves
    selectedSnaps: new Set(),
    snapDays: 7,
    settingsTab: "vault",    // vault | memory | audit
    showAllAudit: false,
    logOpen: false,
    logAuto: false,          // the terminal opened by itself, so it also closes by itself
    logDismissed: false,     // closed by the user while work is running: stay closed until that work is over
    logTimer: null,
    workSeq: null,           // last work the server told us about
    sideInSplit: true,       // sidebar minimized while the window is split
    logFilter: "all",
    logFontSize: 12,
    logUnseenProblem: false,
    logs: [],
    jobs: new Map(),         // work the server told us about: who does what on which machines
    clearedJobs: 0,
    lastLogSeq: 0,
    moreMenuOpen: false,
    modalGuard: null,        // () => warning text when closing the dialog would lose something
    modalReturn: null,       // element that gets focus back when the dialog closes
    guide: null,             // the welcome guide while it is open: which step, and what was chosen so far
    lastRenderHash: "",
    lastViewKey: "",
    lastActivityPing: 0,
    lockedByUser: false,
    missedPolls: 0,
  };

  // ---------- API Helper ----------
  async function request(method, path, body) {
    const opts = { method, headers: { "X-PP-Token": TOKEN } };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    let resp;
    try {
      resp = await fetch(path, opts);
    } catch {
      throw new Error("PatchPilot is not responding. Close it and open it again.");
    }
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    if (data.state) applyState(data.state);
    return data;
  }

  // A double click must not add a machine twice or create two tokens: identical requests in flight are shared.
  const inflight = new Map();
  function api(method, path, body = null) {
    if (method === "GET") return request(method, path, body);
    const key = `${method} ${path} ${body === null ? "" : JSON.stringify(body)}`;
    if (!inflight.has(key)) {
      inflight.set(key, request(method, path, body).finally(() => inflight.delete(key)));
    }
    return inflight.get(key);
  }

  // Run a UI action; any failure is shown to the user instead of being lost.
  async function attempt(fn) {
    try {
      return await fn();
    } catch (e) {
      toast(e.message, "bad");
      return undefined;
    }
  }

  // Disable a button and say what is happening while its request runs.
  async function withBusy(btn, label, fn) {
    const html = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = `<span class="spin" aria-hidden="true"></span>${esc(label)}`;
    try {
      return await fn();
    } finally {
      btn.disabled = false;
      btn.innerHTML = html;
      if ($("viewRoot").contains(btn)) renderScreen(true);     // the action may have changed what this control says
    }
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
  const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
  const nowSec = () => Math.floor(Date.now() / 1000);

  const ICONS = {
    right: '<path d="m9 6 6 6-6 6"/>',
    down: '<path d="m6 9 6 6 6-6"/>',
    left: '<path d="m15 6-6 6 6 6"/>',
    close: '<path d="M6 6l12 12M18 6 6 18"/>',
    lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    folder: '<path d="M3 6.500A1.500 1.500 0 0 1 4.500 5h4.300l2.200 2.500h8.500A1.500 1.500 0 0 1 21 9v9a1.500 1.500 0 0 1-1.500 1.500h-15A1.500 1.500 0 0 1 3 18z"/>',
    check: '<path d="m5 12.500 4.500 4.500L19 7.500"/>',
    both: '<path d="M4 8.500h16M16.500 5 20 8.500 16.500 12M20 16H4M7.500 12.500 4 16l3.500 3.500"/>',
    chat: '<path d="M4 5.500h16v11H11l-4.500 3.800V16.500H4z"/><path d="M8 9.500h8M8 12.500h5"/>',
    search: '<circle cx="10.500" cy="10.500" r="6"/><path d="m15 15 5 5"/>',
    alert: '<path d="M12 4 2.800 19.500h18.400z"/><path d="M12 10v4.500M12 17h.01"/>',
    download: '<path d="M12 4v11M7.500 10.500 12 15l4.500-4.500M4.500 19.500h15"/>',
    undo: '<path d="M4 9.500h10.500a5 5 0 0 1 0 10H9"/><path d="M8 5.500 4 9.500l4 4"/>',
    terminal: '<rect x="3" y="4.500" width="18" height="15" rx="2"/><path d="m7 9.500 3 2.500-3 2.500M12.500 15H17"/>',
    box: '<path d="M4 8.500 6 4h12l2 4.500V20H4z"/><path d="M4 8.500h16M12 12v4.500M9.800 14.500 12 16.700l2.200-2.200"/>',
    eye: '<path d="M2.500 12S6 5.500 12 5.500 21.500 12 21.500 12 18 18.500 12 18.500 2.500 12 2.500 12z"/><circle cx="12" cy="12" r="2.800"/>',
    eyeOff: '<path d="M4 4l16 16M9.500 5.800A9.500 9.500 0 0 1 12 5.500c6 0 9.500 6.500 9.500 6.500a17 17 0 0 1-2.900 3.600M6.200 7.700A16.500 16.500 0 0 0 2.500 12S6 18.500 12 18.500a9.600 9.600 0 0 0 4-.9"/>',
  };
  // Generic drawings on purpose, no brand logos
  const MACHINE_ICONS = {
    server: ["Server", '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/>'],
    desktop: ["Desktop PC", '<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M8 20h8M12 16v4"/>'],
    laptop: ["Laptop", '<rect x="5" y="5" width="14" height="10" rx="1.5"/><path d="M2.5 19h19l-2-4h-15z"/>'],
    hypervisor: ["Virtualization", '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 12.5 9 5 9-5"/><path d="m3 17 9 5 9-5" opacity=".5"/>'],
    container: ["Container", '<path d="m12 3 8 4.5v9L12 21l-8-4.5v-9z"/><path d="m4 7.5 8 4.5 8-4.5M12 12v9"/>'],
    router: ["Router", '<rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 16.5h.01M10.5 16.5h.01M17 13V9M13.5 6.5a5 5 0 0 1 7 0"/>'],
    wifi: ["Access point", '<path d="M2.5 9.5a14 14 0 0 1 19 0M5.5 13a9.500 9.500 0 0 1 13 0M8.500 16.500a5 5 0 0 1 7 0"/><path d="M12 20h.01"/>'],
    network: ["Switch", '<rect x="2.5" y="8" width="19" height="8" rx="1.500"/><path d="M6 12h2M10 12h2M14 12h2M18 12h.500"/>'],
    shield: ["Firewall or filter", '<path d="M12 21.500s8-3.500 8-10V5.500l-8-3-8 3v6c0 6.500 8 10 8 10z"/><path d="m9 11.500 2 2 4-4"/>'],
    storage: ["Storage", '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 7h8M8 11h8M8 17h.01M12 17h4"/>'],
    database: ["Database", '<ellipse cx="12" cy="5.500" rx="8" ry="3"/><path d="M4 5.500v13c0 1.700 3.600 3 8 3s8-1.300 8-3v-13M4 12c0 1.700 3.600 3 8 3s8-1.300 8-3"/>'],
    board: ["Single-board computer", '<rect x="6" y="6" width="12" height="12" rx="1.500"/><rect x="10" y="10" width="4" height="4"/><path d="M9 6V3M15 6V3M9 21v-3M15 21v-3M6 9H3M6 15H3M21 9h-3M21 15h-3"/>'],
    cloud: ["Cloud server", '<path d="M7 18.500h10a4.500 4.500 0 0 0 .6-8.960A6 6 0 0 0 6.100 10.600 4 4 0 0 0 7 18.500z"/>'],
    globe: ["Website", '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.700 2.700 3.500 6 3.500 9s-.8 6.300-3.500 9c-2.700-2.700-3.500-6-3.500-9S9.300 5.700 12 3z"/>'],
    home: ["Smart home", '<path d="M3 11 12 4l9 7"/><path d="M5.500 9.500V20h13V9.500"/><path d="M12 13.500a1.800 1.800 0 0 1 1.800 1.800c0 1.400-1.800 2.700-1.800 2.700s-1.800-1.300-1.800-2.700a1.800 1.800 0 0 1 1.800-1.800z"/>'],
    media: ["Media", '<rect x="3" y="5" width="18" height="12" rx="1.500"/><path d="m10.500 8.500 4 2.500-4 2.500zM8 20.500h8"/>'],
    camera: ["Camera", '<path d="M3 8.500h3.500L8 6h8l1.500 2.500H21V19H3z"/><circle cx="12" cy="13.500" r="3.200"/>'],
    lab: ["Test machine", '<path d="M9.500 3h5M10.500 3v6L5 18.500A1.700 1.700 0 0 0 6.500 21h11a1.700 1.700 0 0 0 1.500-2.500L13.500 9V3M8 15h8"/>'],
  };
  const machineIcon = (h) => (MACHINE_ICONS[h.icon] ? h.icon : MACHINE_ICONS[h.auto_icon] ? h.auto_icon : "server");
  // The machine's picture with its state as a small dot. Decorative: the state is also written out in every row.
  const hostTile = (h, dotCls) => `<span class="host-tile" aria-hidden="true">${icon(machineIcon(h), 20)}${dotCls ? `<span class="dot ${dotCls}"></span>` : ""}</span>`;
  const icon = (name, size = 14) =>
    `<svg class="icon" aria-hidden="true" focusable="false" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] || MACHINE_ICONS[name][1]}</svg>`;
  const SPIN = '<span class="spin" aria-hidden="true"></span>';
  const dotHtml = (cls) => `<span class="dot ${cls}" aria-hidden="true"></span>`;

  function relTime(epoch) {
    if (!epoch) return "never";
    const diff = Math.max(0, nowSec() - Number(epoch));
    if (diff < 60) return "just now";
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  }
  // Live text: the ticker below keeps these current without redrawing the page.
  const relSpan = (epoch) => `<span data-rel="${Number(epoch) || 0}">${relTime(epoch)}</span>`;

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
  const expSpan = (p) => {
    const left = p.expAt - nowSec();
    return `<span class="small num nowrap ${left < 120 ? "warn-text strong" : "faint"}" data-exp="${p.expAt}">${fmtMins(left)}</span>`;
  };

  setInterval(() => {
    document.querySelectorAll("[data-rel]").forEach((el) => {
      const t = relTime(Number(el.dataset.rel));
      if (el.textContent !== t) el.textContent = t;
    });
    document.querySelectorAll("[data-exp]").forEach((el) => {
      const left = Number(el.dataset.exp) - nowSec();
      const t = fmtMins(left);
      if (el.textContent !== t) el.textContent = t;
      if (left < 120) { el.classList.remove("faint"); el.classList.add("warn-text", "strong"); }
    });
  }, 1000);

  // Plain-language next step for the errors people actually meet.
  function explain(msg) {
    const m = String(msg || "").toLowerCase();
    if (m.includes("host key changed")) return "This machine's identity key is different from the one PatchPilot saved. If you reinstalled it, remove it here and add it again. If you did not, another device may be using its address.";
    if (m.includes("authentication") || m.includes("permission denied") || m.includes("401")) return "The machine refused the login. Check the user name and the password or key.";
    if (m.includes("getaddrinfo") || m.includes("name or service")) return "That name was not found on your network. Try the IP address instead.";
    if (m.includes("certificate")) return "Its TLS certificate is not trusted. If it is self-signed, tick 'Allow a self-signed TLS certificate'.";
    if (/timed out|timeout|unable to connect|refused|unreachable|no route/.test(m)) return "PatchPilot could not reach it. Check that it is switched on and that the address and port are right.";
    return "";
  }

  // Confirmations fade out. Errors stay until dismissed, so they cannot be missed.
  function toast(msg, kind = "ok", action = null) {
    const box = $("toasts");
    const el = document.createElement("div");
    el.className = `toast ${kind === "bad" ? "bad" : ""}`;
    if (kind === "bad") el.setAttribute("role", "alert");
    const text = document.createElement("span");
    text.className = "toast-text";
    text.textContent = msg;
    el.append(text);
    if (action) {
      const b = document.createElement("button");
      b.className = "btn sm";
      b.textContent = action.label;
      b.addEventListener("click", () => { el.remove(); action.run(); });
      el.append(b);
    }
    const x = document.createElement("button");
    x.className = "icon-btn";
    x.setAttribute("aria-label", "Dismiss");
    x.innerHTML = icon("close");
    x.addEventListener("click", () => el.remove());
    el.append(x);
    [...box.children].filter((c) => c.firstChild.textContent === msg).forEach((c) => c.remove());
    box.append(el);
    while (box.children.length > 3) box.firstChild.remove();
    if (kind !== "bad") setTimeout(() => el.remove(), action ? 10000 : 4000);
  }

  async function copyText(text, label = "Copied") {
    try {
      await navigator.clipboard.writeText(text);
      toast(label);
      return true;
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ($("modalBackdrop").classList.contains("hidden") ? document.body : $("modalBody")).appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      toast(ok ? label : "Could not copy. Select the text and press Ctrl+C.", ok ? "ok" : "bad");
      return ok;
    }
  }

  // ---------- Machine status (one source of truth for every page) ----------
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
      vulns: Object.values(s.vulns || {}).reduce((n, ids) => n + ids.length, 0),
      reboot: Boolean(s.reboot_required),
    };
  }

  const openRequests = () => (ui.state?.pending || []).filter((p) => p.status === "pending");
  const requestFor = (name, action) =>
    (ui.state?.pending || []).find((p) => p.host === name && p.action === action && (p.status === "pending" || p.status === "running"));

  const WORKING = { patch: "Patching", reboot: "Rebooting", command: "Running a command" };
  function hostJob(h) {
    if (h.job) return h.job;
    const p = (ui.state?.pending || []).find((x) => x.host === h.name && x.status === "running");
    return p ? WORKING[p.action] || "Working" : "";
  }
  const requestTitle = (p) => ({ patch: "Patch", reboot: "Reboot", command: "Run a command on" }[p.action] || p.action) + ` ${p.host}`;
  const requestPhrase = (p) => requestTitle(p).replace(/^./, (c) => c.toLowerCase());

  // Problems with the system's own update check: then "no updates" would be a guess
  const unsure = (h) => (h.last_scan?.problems || []).some((p) => p.src === "system");
  const needsAttention = (h) => {
    const c = hostCounts(h);
    return Boolean(c.sec || c.reboot || h.scan_error || unsure(h));
  };

  // What a failed update check usually means, in front of the machine's own words
  function explainProblem(msg) {
    if (/enterprise\.proxmox\.com|enterprise\.proxmox/.test(msg)) return "This Proxmox uses the subscription package source without a subscription. Switch it to the no-subscription source to get all updates.";
    if (/resolv|timed out|unable to connect|could not connect|Operation not permitted|unexpected end of file|Failed to (download|send)|unreachable/i.test(msg)) return "This machine could not reach its update server.";
    if (/not signed|NO_PUBKEY|expired/i.test(msg)) return "A package source on this machine has a missing or expired signing key.";
    if (/neither apk nor opkg/.test(msg)) return "This router has no package manager, so only its firmware can be checked.";
    return "";
  }

  const SOURCES = {
    firmware: "Firmware", system: "System updates", docker: "Docker containers", podman: "Podman containers", apps: "Self-hosted apps", snap: "Snap apps",
    flatpak: "Flatpak apps", winget: "Windows apps", fwupd: "Device firmware", npm: "Global npm packages", pip: "Python packages",
  };
  const srcOf = (u) => u.src || "system";
  const patchable = (h) => (h.last_scan?.updates || []).filter((u) => (h.patch_parts || []).includes(srcOf(u)));
  const typeTitle = (label) => (ui.state?.types || []).find((t) => t.id === label)?.title || String(label || "").replace(/^./, (c) => c.toUpperCase());

  // When software on the machine was last updated: by PatchPilot, or as the machine itself remembers it
  function lastPatched(h) {
    const mine = h.last_patch?.t || 0, own = h.last_scan?.patched || 0;
    const t = Math.max(mine, own);
    return t ? { t, by: mine && own - mine < 900 ? "through PatchPilot" : "" } : null;
  }

  function describeHost(h) {
    const c = hostCounts(h);
    const parts = [];
    if (h.scan_error) parts.push("Last scan failed");
    if (c.sec) parts.push(plural(c.sec, "security update"));
    if (c.vulns) parts.push(plural(c.vulns, "known vulnerability", "known vulnerabilities"));
    if (c.reboot) parts.push("Reboot needed");
    if (unsure(h)) parts.push("Updates could not be checked fully");
    return parts.join(" · ");
  }

  // Worst news first. A machine that was never scanned, or whose scan failed, is never shown as fine.
  function statusOf(list) {
    const cs = list.map(hostCounts);
    const sum = (k) => cs.reduce((n, c) => n + Number(c[k]), 0);
    const job = list.map(hostJob).find(Boolean);
    const failed = list.filter((h) => h.scan_error).length;
    const unscanned = list.filter((h) => !h.last_scan && !h.scan_error).length;
    const sec = sum("sec"), upd = sum("updates"), reboot = cs.some((c) => c.reboot);
    const text = (t) => `<span class="small muted nowrap">${t}</span>`;
    if (job) return { dot: "dot-acc pulse", html: `<span class="status-text">${SPIN}${job}…</span>` };
    const pills = [];
    if (failed) pills.push(`<span class="pill pill-bad">${list.length > 1 ? `${failed} scan failed` : "Scan failed"}</span>`);
    if (sec) pills.push(`<span class="pill pill-bad">${sec} security</span>`);
    if (pills.length) return { dot: "dot-bad", html: pills.join("") };
    if (reboot) return { dot: "dot-warn", html: `<span class="pill pill-warn">Reboot needed</span>` };
    if (list.some(unsure)) return { dot: "dot-warn", html: `<span class="pill pill-warn">Check incomplete</span>` };
    if (upd) return { dot: "dot-warn", html: text(plural(upd, "update")) };
    if (unscanned) return { dot: "dot-muted", html: text(list.length > 1 ? `${unscanned} not scanned` : "Not scanned") };
    return { dot: "dot-ok", html: text("Up to date") };
  }

  const osRelease = (s) => {
    const raw = String(s?.os || s?.release || "");
    const m = raw.match(/(?:PRETTY_NAME|DISTRIB_DESCRIPTION)=["']?([^"'\n]+)/) || raw.match(/^NAME=["']?([^"'\n]+)/);
    return m ? m[1] : raw.split("\n")[0];
  };

  // ---------- DOM patching ----------
  // Update the page in place instead of rebuilding it, so background refreshes never drop keyboard focus,
  // swallow a click, close a selection or wipe text that is being typed.
  const keyOf = (n) => (n.nodeType === 1 ? n.getAttribute("data-key") || n.id || "" : "");
  const sameNode = (a, b) => a.nodeType === b.nodeType && a.nodeName === b.nodeName && keyOf(a) === keyOf(b);

  function patchNode(cur, want) {
    if (cur.nodeType !== 1) {
      if (cur.nodeValue !== want.nodeValue) cur.nodeValue = want.nodeValue;
      return;
    }
    for (const { name } of [...cur.attributes]) if (!want.hasAttribute(name)) cur.removeAttribute(name);
    for (const { name, value } of [...want.attributes]) if (cur.getAttribute(name) !== value) cur.setAttribute(name, value);
    if (cur.nodeName === "TEXTAREA") {
      if (cur.defaultValue !== want.defaultValue) {
        cur.defaultValue = want.defaultValue;
        if (cur !== document.activeElement) cur.value = want.defaultValue;
      }
      return;
    }
    if (cur.nodeName === "INPUT") {
      if (cur.type === "checkbox" || cur.type === "radio") cur.checked = want.hasAttribute("checked");
      else if (want.hasAttribute("value") && cur !== document.activeElement && cur.value !== want.getAttribute("value")) cur.value = want.getAttribute("value");
      return;
    }
    patchChildren(cur, want);
  }

  function patchChildren(parent, want) {
    const wanted = new Set([...want.childNodes].map(keyOf).filter(Boolean));
    let cur = parent.firstChild;
    const drop = () => { const next = cur.nextSibling; cur.remove(); cur = next; };
    for (const w of [...want.childNodes]) {
      while (cur && keyOf(cur) && !wanted.has(keyOf(cur))) drop();       // rows that no longer exist
      let hit = cur && sameNode(cur, w) ? cur : null;
      if (!hit && keyOf(w)) for (let s = cur; s && !hit; s = s.nextSibling) if (sameNode(s, w)) hit = s;
      if (!hit) { parent.insertBefore(w, cur); continue; }
      if (hit === cur) cur = cur.nextSibling;
      else parent.insertBefore(hit, cur);
      patchNode(hit, w);
    }
    while (cur) drop();
  }

  // ---------- State Sync ----------
  function applyState(nextState) {
    if (!nextState) return;
    if (nextState.logs && nextState.logs.length) {
      const first = ui.lastLogSeq === 0;
      const fresh = first ? nextState.logs.slice(-500) : nextState.logs.filter((l) => l.seq > ui.lastLogSeq);
      ui.logs = first ? fresh : ui.logs.concat(fresh).slice(-500);
      ui.lastLogSeq = nextState.log_seq || ui.lastLogSeq;
      if (fresh.length) {
        if (!first && !nextState.locked) reportProblems(fresh);
      }
    }

    const prevLocked = ui.state?.locked;
    const t = nowSec();
    for (const p of nextState.pending || []) p.expAt = t + p.expires_in;
    ui.state = nextState;
    if (!nextState.locked) announceRequests();

    // Sync theme immediately
    const th = nextState.theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", th);
    const themeBtn = $("btnThemeToggle");
    themeBtn.textContent = th === "dark" ? "Light" : "Dark";
    themeBtn.setAttribute("aria-label", `Switch to ${th === "dark" ? "light" : "dark"} theme`);

    // Prune stale selections (only while unlocked: a locked state carries no machine list)
    if (!nextState.locked) {
      const validHosts = new Set((nextState.hosts || []).map((h) => h.name));
      for (const n of [...ui.selectedHosts]) if (!validHosts.has(n)) ui.selectedHosts.delete(n);
      const validSnaps = new Set((nextState.snapshots || []).filter((r) => r.ours).map((r) => `${r.guest}/${r.snap}`));
      for (const k of [...ui.selectedSnaps]) if (!validSnaps.has(k)) ui.selectedSnaps.delete(k);
    }

    if (prevLocked === false && nextState.locked === true) {
      closeModal();
      Object.assign(ui, { selectedHost: null, view: "home", stack: [], knownPending: null, moreMenuOpen: false, lastViewKey: "", lastRenderHash: "" });
      ui.selectedHosts.clear();
      ui.notesDrafts.clear();
      $("viewRoot").innerHTML = "";
      $("toasts").innerHTML = "";
    }

    renderChrome();
    renderScreen();
  }

  // Background jobs report through the log, which is closed by default: bring failures to the user.
  function reportProblems(fresh) {
    const bad = fresh.filter((l) => l.level === "bad" && !/^(scan finished|ALERT )/.test(l.text));
    if (!bad.length) return;
    if (!ui.logOpen) ui.logUnseenProblem = true;
    const open = { label: "Open log", run: () => { if (!ui.logOpen) toggleLogDrawer(); } };
    ui.logAuto = false;      // something went wrong: leave the terminal open to read
    if (bad.length > 2) toast(`${bad.length} things went wrong in the background.`, "bad", open);
    else bad.forEach((l) => toast(`${l.host === "app" ? "" : `${l.host}: `}${l.text}`, "bad", open));
  }

  // An AI tool asked for something: say so wherever the user is, because requests expire in 15 minutes.
  function announceRequests() {
    const open = openRequests();
    if (ui.knownPending) {
      const fresh = open.filter((p) => !ui.knownPending.has(p.id) && p.by !== "you");
      if (fresh.length && ui.view !== "approvals") {
        const p = fresh[0];
        toast(
          fresh.length === 1 ? `${p.by} asks to ${requestPhrase(p)}.` : `${fresh.length} new requests are waiting for your approval.`,
          "ok",
          { label: "Review", run: () => go("approvals") }
        );
      }
    }
    ui.knownPending = new Set((ui.state.pending || []).map((p) => p.id));
  }

  async function pollState() {
    try {
      const qs = ui.lastLogSeq ? `?since=${ui.lastLogSeq}` : "";
      await api("GET", `/api/state${qs}`);
      ui.missedPolls = 0;
    } catch {
      ui.missedPolls += 1;
    }
    const lost = ui.missedPolls >= 3;
    $("connBanner").classList.toggle("hidden", !lost);
    if (lost) {
      $("mcpDot").className = "dot dot-bad";
      $("mcpText").textContent = "Not responding";
      const err = $("authErr");
      if (err && ui.state?.locked) { err.className = "err-text"; err.textContent = "PatchPilot is not responding. Close it and open it again."; }
    }
  }

  function schedulePoll() {
    const busy = (ui.state?.busy || []).length > 0;
    const delay = busy ? 900 : 1500;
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
  function show(view, host, tab, scroll) {
    Object.assign(ui, { view, selectedHost: host, detailTab: tab, moreMenuOpen: false });
    renderChrome();
    renderScreen(true);
    $("main").scrollTop = scroll;
    // The control that was used is gone, so continue reading from the new page.
    if (document.activeElement === document.body) $("main").focus({ preventScroll: true });
  }

  function go(view, hostName = null, topLevel = false) {
    if (ui.guide && !ui.state.locked) {          // for example "Review" in a message while the guide is open
      if (!ui.guide.read) { ui.state.onboarded = true; api("POST", "/api/settings", { onboarded: true }).catch(() => {}); }
      ui.guide = null;
      $("authLayer").dataset.mode = "";
      $("authLayer").innerHTML = "";
    }
    if (topLevel) ui.stack = [];
    else if (view !== ui.view || hostName !== ui.selectedHost) {
      ui.stack.push({ view: ui.view, host: ui.selectedHost, tab: ui.detailTab, scroll: $("main").scrollTop });
      ui.stack = ui.stack.slice(-20);
    }
    show(view, hostName, "updates", 0);
  }

  function back() {
    let p = ui.stack.pop();
    while (p && p.host && !hostByName(p.host)) p = ui.stack.pop();      // that machine was removed meanwhile
    if (p) show(p.view, p.host, p.tab, p.scroll);
    else if (ui.view === "machine-detail") show("machines", null, "updates", 0);
  }

  function backLabel() {
    const p = ui.stack.at(-1);
    return p?.host || { home: "Home", approvals: "Approvals" }[p?.view] || "Machines";
  }

  // ---------- Render Chrome (Sidebar, MCP pill, Busy state) ----------
  function renderChrome() {
    const st = ui.state;
    if (!st) return;
    const authLayer = $("authLayer");
    const appShell = $("appShell");
    const outside = Boolean(st.locked || !st.onboarded || ui.guide);
    authLayer.classList.toggle("hidden", !outside);
    appShell.classList.toggle("hidden", outside);
    $("skipLink").classList.toggle("hidden", outside);
    if (outside) {
      if (ui.logOpen) toggleLogDrawer();
      return;
    }
    authLayer.dataset.wasOpen = "1";

    // MCP pill
    const mcp = st.mcp || {};
    $("mcpDot").className = `dot ${mcp.enabled === false ? "dot-muted" : mcp.error ? "dot-bad" : mcp.running ? "dot-ok" : "dot-warn"}`;
    $("mcpText").textContent = mcp.enabled === false ? "MCP turned off" : mcp.error ? "MCP server failed" : mcp.running ? "MCP active · local" : "MCP starting…";

    // Active nav
    const navTarget = ui.view === "machine-detail" ? "machines" : ui.view;
    document.querySelectorAll("[data-nav]").forEach((btn) => {
      const on = btn.dataset.nav === navTarget;
      btn.classList.toggle("active", on);
      if (on) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });

    // Badges
    $("badgeMachines").textContent = String((st.hosts || []).length);
    const pendingN = openRequests().length;
    const ab = $("badgeApprovals");
    ab.textContent = String(pendingN);
    ab.setAttribute("aria-label", `${pendingN} waiting for approval`);
    ab.classList.toggle("hidden", pendingN === 0);

    // Busy indicator
    const busy = st.busy || [];
    $("busyBanner").classList.toggle("hidden", busy.length === 0);
    if (busy.length) {
      const label = busy.length > 1 ? `${busy[0]} (+${busy.length - 1} more)` : busy[0];
      if ($("busyText").textContent !== label) $("busyText").textContent = label;
      $("busyBanner").title = busy.join("\n");
    }
    $("logStatusDot").className = `dot ${ui.logUnseenProblem ? "dot-bad" : busy.length ? "dot-acc pulse" : "dot-ok"}`;
    $("logToggleText").textContent = ui.logUnseenProblem ? "Log: problem" : "Live log";
    $("termStatus").textContent = busy.length ? busy.join("  |  ") : "idle";
    renderSidebar();
    renderLogs();
    followWork(busy);
  }

  function renderSidebar() {
    const mini = ui.logOpen ? ui.sideInSplit : Boolean(ui.state?.sidebar_mini);
    $("appShell").classList.toggle("side-mini", mini);
    const label = mini ? "Expand sidebar" : "Minimize sidebar";
    $("btnSide").title = `${label} (Ctrl+B)`;
    $("btnSide").setAttribute("aria-label", label);
    $("btnSide").setAttribute("aria-expanded", String(!mini));
    document.querySelectorAll("[data-nav]").forEach((b) => { b.title = mini ? b.querySelector(".nav-label").textContent.trim() : ""; });
  }

  function toggleSidebar() {
    if (ui.logOpen) { ui.sideInSplit = !ui.sideInSplit; renderSidebar(); return; }
    ui.state.sidebar_mini = !ui.state.sidebar_mini;
    renderSidebar();
    attempt(() => api("POST", "/api/settings", { sidebar_mini: ui.state.sidebar_mini }));
  }

  // Split the window while work is running, and join it again a little after the last job.
  function followWork(busy) {
    const seq = ui.state.work_seq || 0;
    const started = ui.workSeq === null ? busy.length > 0 : seq !== ui.workSeq;
    ui.workSeq = seq;
    if (started && ui.state.split_view && !ui.logOpen && !ui.logDismissed) toggleLogDrawer(true);
    if (busy.length || started) { clearTimeout(ui.logTimer); ui.logTimer = null; }
    if (busy.length) return;
    ui.logDismissed = false;
    if (ui.logOpen && ui.logAuto && !ui.logTimer) ui.logTimer = setTimeout(joinAgain, 6000);
  }
  function joinAgain() {
    ui.logTimer = null;
    if (!ui.logOpen || !ui.logAuto) return;
    const d = $("logDrawer");
    if (d.matches(":hover") || d.contains(document.activeElement)) ui.logTimer = setTimeout(joinAgain, 2000);   // still being read
    else toggleLogDrawer();
  }

  // ---------- Render Screens ----------
  const VIEWS = {
    home: viewHome, machines: viewMachines, "machine-detail": viewMachineDetail, approvals: viewApprovals,
    ai: viewAi, snapshots: viewSnapshots, settings: viewSettings,
  };

  function renderScreen(force = false) {
    const st = ui.state;
    if (!st) return;
    if (!st.vault_exists) { if (st.vault_missing && !ui.guide) renderMissingScreen(); else renderGuide(); return; }
    if (st.locked) {
      if (ui.guide && !ui.guide.read && guideAt(ui.guide.step) < guideAt("connect")) ui.guide = null;      // a vault was opened or came back
      renderAuthScreen();
      return;
    }
    if (!st.onboarded || ui.guide) { renderGuide(); return; }

    const steady = (st.pending || []).map(({ expires_in, expAt, ...p }) => p);   // countdowns tick on their own
    const hash = JSON.stringify([
      ui.view, ui.selectedHost, ui.detailTab, ui.machineFilter, ui.machineSearch, [...ui.expandedParents], [...ui.selectedHosts], [...ui.closedSections],
      [...ui.expandedCmds], [...ui.expandedOutputs], [...ui.expandedVulns], [...ui.notesDrafts], ui.showApprovalHistory, [...ui.approvedHere],
      [...ui.selectedSnaps], ui.snapDays, ui.settingsTab, ui.showAllAudit, ui.moreMenuOpen, ui.stack.length,
      steady, st.hosts, st.groups, st.group_by, st.split_view, st.agents, st.alerts, st.memory, st.audit, st.snapshots, st.snap_status, st.theme, st.autolock, st.mcp_keep, st.mcp, st.busy, st.folders, st.vault_path, st.log_path,
    ]);
    if (!force && hash === ui.lastRenderHash) return;
    ui.lastRenderHash = hash;

    const root = $("viewRoot");
    const html = VIEWS[ui.view]();
    const viewKey = `${ui.view}|${ui.selectedHost || ""}`;
    if (viewKey !== ui.lastViewKey) {
      ui.lastViewKey = viewKey;
      root.innerHTML = html;
    } else {
      const tpl = document.createElement("template");
      tpl.innerHTML = html;
      patchChildren(root, tpl.content);
    }
    root.querySelectorAll("[data-some]").forEach((el) => { el.indeterminate = el.dataset.some === "1"; });
  }

  // ---------- Lock screen ----------
  function renderAuthScreen() {
    const el = $("authLayer");
    const mode = ui.state.mcp_open ? "unlock-mcp" : "unlock";
    if (el.dataset.mode === mode) return;
    el.dataset.mode = mode;
    const idleLock = el.dataset.wasOpen === "1" && !ui.lockedByUser && ui.state.autolock > 0;
    ui.lockedByUser = false;

    el.innerHTML = `
      <div class="auth-box">
        <div class="auth-brand">
          <div class="brand-mark" aria-hidden="true">PP</div>
          <h1 class="h1">PatchPilot</h1>
          <p class="sub">${idleLock
            ? `Locked after ${ui.state.autolock} minutes without activity. Enter your master passphrase to continue.`
            : "Enter your master passphrase to unlock the vault."}</p>
        </div>

        <form id="authForm" class="card card-pad form-stack" novalidate>
          <div>
            <label class="field-label" for="pw1">Master passphrase</label>
            <input id="pw1" type="password" class="input" autocomplete="off" />
          </div>
          <p class="row-sub">${mode === "unlock-mcp"
            ? `Only this window is locked. AI apps can keep using the MCP server ${ui.state.mcp_until ? `until ${fmtDateTime(ui.state.mcp_until)}` : "until PatchPilot is closed"}.`
            : "While the vault is locked, AI tools cannot scan or patch anything."}</p>
          <div id="authErr" class="err-text" role="alert"></div>
          <button id="authSubmit" type="submit" class="btn-acc" style="width:100%;">${mode === "unlock-mcp" ? "Unlock" : "Unlock vault"}</button>
          ${mode === "unlock-mcp" ? `<button id="authLockMcp" type="button" class="ghost-btn" style="width:100%;">Lock the MCP server too</button>` : ""}
        </form>
      </div>
    `;

    $("authLockMcp")?.addEventListener("click", (e) => attempt(() => withBusy(e.currentTarget, "Locking…", () => api("POST", "/api/vault/lock", { everything: true }))));
    const pw1El = $("pw1");
    const err = $("authErr");
    pw1El.focus();
    const caps = (e) => {
      if (!e.getModifierState) return;
      const on = e.getModifierState("CapsLock");
      if (on && !err.textContent) { err.className = "err-text"; err.textContent = "Caps Lock is on."; }
      else if (!on && err.textContent === "Caps Lock is on.") err.textContent = "";
    };
    $("authForm").addEventListener("keyup", caps);

    $("authForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw1 = pw1El.value;
      err.className = "err-text";
      err.textContent = "";
      if (!pw1) { fieldError("pw1", "Enter your master passphrase."); pw1El.focus(); return; }
      try {
        await withBusy($("authSubmit"), "Unlocking…", () => api("POST", "/api/vault/unlock", { passphrase: pw1 }));
        el.dataset.wasOpen = "1";
        if (el.dataset.mode === mode) { el.dataset.mode = ""; el.innerHTML = ""; $("main").focus({ preventScroll: true }); }
      } catch (ex) {
        err.textContent = /wrong passphrase/i.test(ex.message)
          ? "That passphrase did not open the vault. Check Caps Lock and keyboard layout, then try again."
          : ex.message;
        pw1El.focus();
        pw1El.select();
      }
    });
  }

  // ---------- Folder fields (used by the guide and by Settings) ----------
  const PLACES = [
    ["vault", "Vault", "The encrypted file with your machines and logins."],
    ["backups", "Backups", "New backup files are saved here."],
    ["log", "Log file", "What PatchPilot did, for finding mistakes. It holds no passwords."],
  ];
  const PLACE_NOTES = {
    cloud: { vault: "This folder is synced to the cloud. That is safe, because the vault is encrypted. Do not open it on two PCs at the same time." },
    network: { vault: "A network folder: PatchPilot can open the vault only while it is connected.", backups: "A network folder: it has to be connected when you export." },
    removable: { vault: "A removable drive: PatchPilot can open the vault only while it is plugged in.", backups: "A removable drive: it has to be plugged in when you export.", log: "A removable drive: without it, the log goes to the standard folder." },
  };

  // One folder: a field, a Browse button of its own fixed width, and below it what is wrong or worth knowing
  function placeField(id, label, value, note, placeholder = "") {
    const browse = ui.state.can_browse;
    return `
      <div class="place">
        <label class="field-label" for="${id}">${label}</label>
        <div class="place-row ${browse ? "" : "solo"}">
          <input id="${id}" class="input mono" value="${esc(value || "")}" placeholder="${esc(placeholder)}" spellcheck="false" autocomplete="off" />
          ${browse ? `<button type="button" class="btn" data-browse="${id}" aria-label="Browse: ${esc(label)}">Browse</button>` : ""}
        </div>
        <div id="${id}_err" class="field-err hidden" role="alert"></div>
        <div id="${id}_note" class="field-hint">${note}</div>
      </div>`;
  }
  const placeFields = (prefix, values) => PLACES.map(([id, label, note]) => placeField(`${prefix}_${id}`, label, values[id], note)).join("");

  function wireBrowse(root) {
    root.querySelectorAll("[data-browse]").forEach((b) => b.addEventListener("click", () => attempt(async () => {
      const inp = $(b.dataset.browse);
      const r = await withBusy(b, "Open", () => api("POST", "/api/folders/browse", { start: inp.value }));
      if (!r.path || !inp.isConnected) return;
      inp.value = r.path;
      ["input", "change"].forEach((ev) => inp.dispatchEvent(new Event(ev, { bubbles: true })));
      inp.focus();
    })));
  }

  // Ask about one folder, and say under its field what is wrong or worth knowing. Gives the full path, or null.
  async function checkPlace(prefix, id) {
    const field = `${prefix}_${id}`;
    const path = $(field).value.trim();
    if (!path) { fieldError(field, "Enter a folder."); return null; }
    try {
      const { result: r } = await api("POST", "/api/folders/look", { what: id, path });
      if (!$(field) || $(field).value.trim() !== path) return null;                  // edited meanwhile
      fieldError(field, r.taken ? "There is already a vault in this folder. Choose another one." : "");
      $(`${field}_note`).textContent = PLACE_NOTES[r.kind]?.[id] || (r.new ? "PatchPilot creates this folder." : PLACES.find((p) => p[0] === id)[2]);
      return r.taken ? null : r.path;
    } catch (ex) {
      if ($(field)) fieldError(field, ex.message);
      return null;
    }
  }
  const watchPlaces = (prefix) => PLACES.forEach(([id]) => $(`${prefix}_${id}`).addEventListener("change", () => checkPlace(prefix, id)));

  // All three at once: {vault, backups, log} as full paths, or null after moving to the first one that needs a change
  async function checkPlaces(prefix) {
    const found = await Promise.all(PLACES.map(([id]) => checkPlace(prefix, id)));
    const bad = found.indexOf(null);
    if (bad >= 0) { $(`${prefix}_${PLACES[bad][0]}`)?.focus(); return null; }
    return Object.fromEntries(PLACES.map(([id], i) => [id, found[i]]));
  }
  const usePlaces = (prefix, values) => PLACES.forEach(([id, , note]) => { $(`${prefix}_${id}`).value = values[id]; fieldError(`${prefix}_${id}`, ""); $(`${prefix}_${id}_note`).textContent = note; });

  // ---------- Welcome guide ----------
  // Opens by itself on a PC without a vault: four pages explain PatchPilot, four set it up. The first four can be read again from Settings.
  const GUIDE = [
    { id: "welcome", name: "Welcome", learn: true },
    { id: "how", name: "How it works", learn: true },
    { id: "features", name: "What it can do", learn: true },
    { id: "apps", name: "AI apps", learn: true },
    { id: "start", name: "New or import" },
    { id: "protect", name: "Passphrase" },
    { id: "connect", name: "First AI app" },
    { id: "ready", name: "Ready" },
  ];
  const guideAt = (id) => GUIDE.findIndex((s) => s.id === id);
  const newGuide = (step, read = false) => ({
    step, read, far: guideAt(step), back: false,
    start: "new", custom: false, places: null, openFrom: "", file: "", fileName: "", filePw: "", backup: null,
  });
  // Pages that are over: once there is a vault, it cannot be created again
  const guideOver = (id) => ui.state.vault_exists && ["start", "protect"].includes(id);
  const guideReach = (id) => {
    const g = ui.guide, s = GUIDE[guideAt(id)];
    if (g.read) return Boolean(s.learn);
    return !guideOver(id) && (s.learn || (id === "start" && !ui.state.vault_exists) || guideAt(id) <= g.far);
  };
  const guideBeside = (dir) => {
    for (let i = guideAt(ui.guide.step) + dir; GUIDE[i]; i += dir) if (!guideOver(GUIDE[i].id) && (!ui.guide.read || GUIDE[i].learn)) return GUIDE[i].id;
    return null;
  };

  function guideGo(id, force = false) {
    const g = ui.guide;
    if (!id || (!force && GUIDE_PAGES[g.step].leave && !GUIDE_PAGES[g.step].leave())) return;
    g.back = guideAt(id) < guideAt(g.step);
    g.step = id;
    g.far = Math.max(g.far, guideAt(id));
    if (id === "ready") api("POST", "/api/settings", { onboarded: true }).catch(() => {});      // closing the window here counts as done
    renderGuide();
  }

  function closeGuide(then) {
    const el = $("authLayer");
    ui.guide = null;
    el.dataset.mode = "";
    el.innerHTML = "";
    (then || (() => { renderChrome(); renderScreen(true); $("btnOpenGuide")?.focus(); }))();
  }

  const tile = (pic, title, text) => `
    <div class="tile"><span class="host-tile" aria-hidden="true">${icon(pic, 20)}</span><div class="row-text"><div class="row-title">${title}</div><div class="row-sub">${text}</div></div></div>`;
  const facts = (rows) => `<dl class="card facts">${rows.map(([k, v]) => `<div class="fact"><dt>${k}</dt><dd>${v}</dd></div>`).join("")}</dl>`;
  const guideBlock = (label, html) => `<section class="section"><h2 class="section-label">${label}</h2>${html}</section>`;
  const pwField = (id, label, hint = "", eye = false) => `
    <div>
      <label class="field-label" for="${id}">${label}</label>
      <div class="pw">
        <input id="${id}" type="password" class="input" autocomplete="off" />
        ${eye ? `<button type="button" class="icon-btn" data-eye aria-pressed="false" aria-label="Show what you type">${icon("eye", 17)}</button>` : ""}
      </div>
      <div id="${id}_err" class="field-err hidden" role="alert"></div>
      ${hint ? `<div id="${id}_hint" class="field-hint">${hint}</div>` : ""}
    </div>`;
  // One eye shows or hides every password field of the page
  function wireEye(root) {
    root.querySelector("[data-eye]")?.addEventListener("click", (e) => {
      const b = e.currentTarget, show = b.getAttribute("aria-pressed") !== "true";
      root.querySelectorAll(".pw input").forEach((i) => { i.type = show ? "text" : "password"; });
      b.setAttribute("aria-pressed", String(show));
      b.setAttribute("aria-label", show ? "Hide what you type" : "Show what you type");
      b.innerHTML = icon(show ? "eyeOff" : "eye", 17);
    });
  }
  const readFile = (f) => new Promise((ok, no) => {
    const r = new FileReader();
    r.onload = () => ok(String(r.result).split(",")[1] || "");
    r.onerror = () => no(new Error("The file could not be read"));
    r.readAsDataURL(f);
  });
  const backupSummary = (s) => `
    <div class="info-box">
      <div class="strong" style="color:inherit;">Made ${fmtDateTime(s.made)}${s.pc ? ` on ${esc(s.pc)}` : ""}</div>
      <div>${plural(s.hosts.length, "machine")}, ${plural(s.folders, "folder")}, ${plural(s.notes, "note")}</div>
      <div>AI apps: ${s.apps.length ? esc(s.apps.join(", ")) : "none"}</div>
    </div>`;

  const GUIDE_PAGES = {
    welcome: {
      title: "Welcome to PatchPilot",
      lead: "PatchPilot finds updates for the machines in your home lab and installs them when you say so. Your AI apps can help, without ever seeing a password.",
      body: () => `
        <div class="tiles three">
          ${tile("server", "All machines in one place", "Linux, Windows, Proxmox, Docker and routers, with their updates, security problems and restarts that are due.")}
          ${tile("chat", "Ask in plain words", "Connect Claude, Antigravity or another AI app, and ask it to check or update a machine.")}
          ${tile("shield", "You decide", "Each app may do only what you allow. Your logins stay in an encrypted vault.")}
        </div>
        ${guideBlock("Things you can ask", `
          <ul class="asks">
            <li>Which machines need security updates?</li>
            <li>Update nextcloud and check it.</li>
            <li>Which containers have no snapshot?</li>
          </ul>`)}
        ${ui.guide.read || ui.state.vault_exists ? "" : `
          <div class="card list-row wrap">
            <div class="row-text" style="flex:1 1 280px;">
              <div class="row-title">Already using PatchPilot on another PC?</div>
              <div class="row-sub">Bring your machines, logins and settings with you from a backup file.</div>
            </div>
            <button type="button" id="gd_import" class="btn">Import a configuration</button>
          </div>`}`,
      wire() { $("gd_import")?.addEventListener("click", () => { ui.guide.start = "import"; guideGo("start"); }); },
    },
    how: {
      title: "How it works",
      lead: "MCP (Model Context Protocol) is the common language AI apps use to work with other programs. PatchPilot speaks it, and only PatchPilot logs in to your machines.",
      body: () => `
        <div class="flow" role="img" aria-label="Your AI app talks to PatchPilot over MCP, with a token. PatchPilot talks to your machines over SSH or WinRM, with the login from the vault.">
          <div class="flow-node"><span class="host-tile">${icon("chat", 20)}</span><div class="row-title">Your AI app</div><div class="row-sub">Claude, Antigravity or another one</div></div>
          <div class="flow-link"><span>MCP</span>${icon("both", 26)}<span>token</span></div>
          <div class="flow-node us"><span class="host-tile">${icon("shield", 20)}</span><div class="row-title">PatchPilot</div><div class="row-sub">Checks, asks you, keeps the logins</div></div>
          <div class="flow-link"><span>SSH, WinRM</span>${icon("both", 26)}<span>login</span></div>
          <div class="flow-node"><span class="host-tile">${icon("server", 20)}</span><div class="row-title">Your machines</div><div class="row-sub">Servers, PCs and routers</div></div>
        </div>
        ${guideBlock("What happens when you ask", `
          <ol class="tiles two moves">
            ${[["You ask", "You write to your AI app: \u201cUpdate nextcloud.\u201d"],
              ["The app calls PatchPilot", "It uses PatchPilot's MCP server, with its own token."],
              ["PatchPilot checks", "May this app do that? If you chose \u201cAsk me\u201d, you see the command here and approve it first."],
              ["PatchPilot does the work", "It logs in, installs the updates and reports back to the app."]]
              .map(([t, d], i) => `<li class="tile"><span class="guide-num" aria-hidden="true">${i + 1}</span><div class="row-text"><div class="row-title">${t}</div><div class="row-sub">${d}</div></div></li>`).join("")}
          </ol>`)}
        <p class="row-sub guide-note">${icon("lock", 15)}<span>The AI app sees names, versions and results. It never sees your passwords or keys.</span></p>`,
    },
    features: {
      title: "What it can do",
      lead: "You can do all of this in this window. Most of it also works from your AI app, as far as you allow it.",
      body: () => `
        <div class="tiles two">
          ${tile("search", "Finds updates", "For the system, containers, apps and firmware, with the date each one came out.")}
          ${tile("alert", "Shows what is urgent", "Security updates, known vulnerabilities and restarts that are still due.")}
          ${tile("download", "Installs when you say so", "One machine or many, at once or after your approval.")}
          ${tile("undo", "Leaves a way back", "Proxmox containers get a snapshot before an update.")}
          ${tile("hypervisor", "Knows many systems", "Linux, Windows, Proxmox, Docker, OpenWrt, OPNsense, MikroTik and more.")}
          ${tile("terminal", "Shows the work live", "Who does what on which machine, simple or as a terminal.")}
          ${tile("lock", "Guards your logins", "An encrypted vault, with separate locks for this window and the MCP server.")}
          ${tile("box", "Moves with you", "One encrypted backup file takes everything to another PC.")}
        </div>`,
    },
    apps: {
      title: "Working with AI apps",
      lead: "Any app that supports MCP can use PatchPilot. Each one gets its own token, which you can limit or revoke at any time.",
      body: () => `
        ${guideBlock("How to connect one", facts([
          ["Claude Code", "Paste one command into a terminal."],
          ["Claude desktop app", "Paste a few lines into its settings."],
          ["Antigravity", "Paste a few lines into its settings."],
          ["Another MCP client", "Give it PatchPilot's address and the token."],
          ["Claude on phone or web", "Not possible: it connects from the internet, and PatchPilot is only in your network."],
        ]))}
        ${guideBlock("What it may do is up to you", `
          <div class="tiles three plain">
            ${[["Look only", "Sees machines, updates and snapshots. Changes nothing."],
              ["Ask me", "Updates and restarts wait until you approve them. This is the standard."],
              ["Automatic updates", "Installs updates and restarts machines without asking."]]
              .map(([t, d]) => `<div class="tile"><div class="row-text"><div class="row-title">${t}</div><div class="row-sub">${d}</div></div></div>`).join("")}
          </div>
          <p class="row-sub">Running commands and using admin rights are extra permissions. They stay off until you turn them on.</p>`)}`,
    },
    start: {
      title: "Set up PatchPilot",
      lead: "There is no PatchPilot vault on this PC yet. The vault is the encrypted file that holds your machines and logins.",
      form: true,
      body() {
        const g = ui.guide, st = ui.state;
        const std = st.standard_folders || {};
        const choice = (id, title, text, more = "") => `
          <div class="choice">
            <label><input type="radio" name="gd_start" value="${id}" ${g.start === id ? "checked" : ""} /><span class="row-text"><span class="row-title">${title}</span><span class="row-sub">${text}</span></span></label>
            ${more ? `<div class="choice-more ${g.start === id ? "" : "hidden"}" data-for="${id}">${more}</div>` : ""}
          </div>`;
        return `
          <fieldset class="choices">
            <legend class="section-label">Would you like to import a configuration?</legend>
            ${choice("new", "No, start fresh", "With an empty vault. You add your machines afterwards.")}
            ${choice("import", "Yes, from a backup file", "A .ppbackup file that PatchPilot exported, with its password.", `
              <div class="form-grid">
                <div>
                  <label class="field-label" for="gd_file">Backup file</label>
                  <input id="gd_file" type="file" accept=".ppbackup" class="input" />
                  <div id="gd_file_err" class="field-err hidden" role="alert"></div>
                  <div id="gd_file_hint" class="field-hint ${g.fileName ? "" : "hidden"}">Chosen: ${esc(g.fileName)}</div>
                </div>
                ${pwField("gd_filepw", "Password of this file")}
              </div>`)}
            ${choice("open", "Yes, a vault I already have", "For example on a USB drive, or in a folder you copied from another PC.", placeField("gd_open", "Folder with the file vault.pp", g.openFrom, "PatchPilot uses the vault where it is, and asks for its passphrase next.", "D:\\PatchPilot"))}
          </fieldset>
          <section id="gd_places" class="card ${g.start === "open" ? "hidden" : ""}">
            <div class="list-row">
              <div class="row-text">
                <h2 class="row-title" id="gd_customLabel">Customize folders</h2>
                <div class="row-sub">Choose where the vault, the backups and the log file are kept.</div>
              </div>
              <button type="button" id="gd_custom" class="switch" role="switch" aria-checked="${g.custom}" aria-labelledby="gd_customLabel" aria-controls="gd_placeBox"><span class="track" aria-hidden="true"></span><span class="switch-word">${g.custom ? "On" : "Off"}</span></button>
            </div>
            <div id="gd_placeBox" class="card-more form-stack ${g.custom ? "" : "hidden"}">
              ${placeFields("gd", g.places || std)}
              <div><button type="button" id="gd_std" class="btn sm">Use the standard folders</button></div>
            </div>
            <div id="gd_placeStd" class="card-more row-sub ${g.custom ? "hidden" : ""}">Standard: <span class="mono">${esc(std.vault || "")}</span>, and your Downloads folder for backups.</div>
          </section>`;
      },
      wire(page) {
        const g = ui.guide;
        $("gd_filepw").value = g.filePw;
        page.querySelectorAll("input[name=gd_start]").forEach((r) => r.addEventListener("change", () => {
          g.start = r.value;
          $("gd_err").textContent = "";
          page.querySelectorAll(".choice-more").forEach((m) => m.classList.toggle("hidden", m.dataset.for !== g.start));
          $("gd_places").classList.toggle("hidden", g.start === "open");
        }));
        $("gd_file").addEventListener("change", () => { g.file = ""; g.fileName = ""; $("gd_file_hint").classList.add("hidden"); fieldError("gd_file", ""); });
        $("gd_custom").addEventListener("click", (e) => {
          g.custom = !g.custom;
          e.currentTarget.setAttribute("aria-checked", String(g.custom));
          e.currentTarget.querySelector(".switch-word").textContent = g.custom ? "On" : "Off";
          $("gd_placeBox").classList.toggle("hidden", !g.custom);
          $("gd_placeStd").classList.toggle("hidden", g.custom);
          if (g.custom) $("gd_vault").focus();
        });
        $("gd_std").addEventListener("click", () => usePlaces("gd", ui.state.standard_folders));
        wireBrowse(page);
        watchPlaces("gd");
      },
      // What was typed is kept while going back and forth
      leave() {
        const g = ui.guide;
        g.filePw = $("gd_filepw").value;
        g.openFrom = $("gd_open").value;
        g.places = Object.fromEntries(PLACES.map(([id]) => [id, $(`gd_${id}`).value]));
        return true;
      },
      async submit(btn) {
        const g = ui.guide;
        this.leave();
        if (g.start === "open") {
          if (!g.openFrom.trim()) { fieldError("gd_open", "Enter the folder with your vault."); $("gd_open").focus(); return; }
          try { await withBusy(btn, "Opening…", () => api("POST", "/api/vault/open", { folder: g.openFrom })); } catch (ex) { fieldError("gd_open", ex.message); $("gd_open").focus(); }
          return;                                                // the lock screen takes over and asks for the passphrase
        }
        if (g.start === "import") {
          const f = $("gd_file").files[0];
          if (!f && !g.file) { fieldError("gd_file", "Choose a backup file."); $("gd_file").focus(); return; }
          if (f && f.size > 30e6) { fieldError("gd_file", "This is too large to be a PatchPilot backup."); $("gd_file").focus(); return; }
          if (!g.filePw) { fieldError("gd_filepw", "Enter the password of this file."); $("gd_filepw").focus(); return; }
          if (f) { g.file = await readFile(f); g.fileName = f.name; }
          try { g.backup = (await withBusy(btn, "Opening…", () => api("POST", "/api/backup/inspect", { file: g.file, password: g.filePw }))).result; }
          catch (ex) { const at = /password/i.test(ex.message) ? "gd_filepw" : "gd_file"; fieldError(at, ex.message); $(at).focus(); return; }
        }
        if (g.custom) {
          const full = await withBusy(btn, "Checking…", () => checkPlaces("gd"));
          if (!full) return;
          usePlaces("gd", full);
        }
        guideGo("protect");
      },
    },
    protect: {
      title: "Choose your master passphrase",
      get lead() {
        return `It encrypts the vault${ui.guide.start === "import" ? " on this PC, and may differ from the one on your other PC" : ""}. PatchPilot asks for it when it starts and after it locks.`;
      },
      form: true,
      next: () => (ui.guide.start === "import" ? "Import and create vault" : "Create vault"),
      body() {
        const g = ui.guide, folder = (g.custom && g.places?.vault) || ui.state.standard_folders?.vault || "";
        return `
          ${g.start === "import" && g.backup ? backupSummary(g.backup) : ""}
          <div class="form-grid">
            ${pwField("gd_pw1", "Master passphrase", "At least 12 characters. A few unrelated words work well.", true)}
            ${pwField("gd_pw2", "Repeat it")}
          </div>
          <div class="caution-box">Write it down somewhere safe. If you forget it, nobody can open the vault.</div>
          ${facts([["Vault file", `<span class="mono">${esc(`${folder.replace(/[\\/]+$/, "")}\\vault.pp`)}</span>`], ["Encryption", "AES-256-GCM. The key is made from your passphrase and is never stored."]])}`;
      },
      wire(page) {
        wireEye(page);
        const inp = $("gd_pw1"), hint = $("gd_pw1_hint"), text = hint.textContent;
        inp.addEventListener("input", () => { const n = inp.value.length; hint.textContent = n === 0 ? text : n < 12 ? `${n} of 12 characters` : "Long enough"; });
        page.addEventListener("keyup", (e) => {
          const on = e.getModifierState?.("CapsLock"), err = $("gd_err");
          if (on && !err.textContent) err.textContent = "Caps Lock is on.";
          else if (!on && err.textContent === "Caps Lock is on.") err.textContent = "";
        });
      },
      focus: "gd_pw1",
      async submit(btn) {
        const g = ui.guide, pw = $("gd_pw1").value;
        const errors = !pw ? [["gd_pw1", "Enter a passphrase."]]
          : pw.length < 12 ? [["gd_pw1", `That is ${plural(pw.length, "character")}. Use at least 12.`]]
          : pw !== $("gd_pw2").value ? [["gd_pw2", "The two passphrases do not match."]] : [];
        if (!showFieldErrors(errors)) return;
        const folders = g.custom ? g.places : { vault: "", backups: "", log: "" };
        const imported = g.start === "import";
        await withBusy(btn, imported ? "Importing…" : "Creating the vault…", () => (imported
          ? api("POST", "/api/backup/import", { file: g.file, password: g.filePw, mode: "replace", new_master: pw, folders })
          : api("POST", "/api/vault/create", { passphrase: pw, folders })));
        Object.assign(g, { file: "", filePw: "" });
        $("authLayer").dataset.wasOpen = "1";
        guideGo("connect");
      },
    },
    connect: {
      title: "Connect your first AI app",
      lead: "Choose the app and what it may do, then paste the result into the app. You can also do this later under AI Access.",
      next: () => "Skip for now",
      quiet: true,
      body: () => `
        <div class="card card-pad form-stack">${tokenFormHtml("guide")}</div>
        <div id="gd_guard" class="caution-box hidden" role="alert">You have not copied the config yet, and it is shown only once.</div>`,
      wire() {
        const next = $("gd_next");
        let warned = false;
        const form = wireTokenForm("guide", () => {
          next.textContent = "Continue";
          next.className = form.copied() ? "btn-acc" : "btn";
          if (form.copied()) $("gd_guard").classList.add("hidden");
        });
        this.leave = () => {
          if (!form.created() || form.copied() || warned) return true;
          warned = true;
          $("gd_guard").classList.remove("hidden");
          $("gd_guard").scrollIntoView({ block: "nearest" });
          next.textContent = "Continue without copying";
          return false;
        };
      },
      focus: "guide_tool",
    },
    ready: {
      title: "PatchPilot is ready",
      get lead() {
        return (ui.state.hosts || []).length
          ? "Your machines are here. Scan them to see what is new since the backup was made."
          : "Add your first machine. PatchPilot scans it right away and shows what needs updating.";
      },
      next: () => ((ui.state.hosts || []).length ? "Scan all machines" : "Add a machine"),
      other: "Go to Home",
      facts() {
        const st = ui.state, mcp = st.mcp || {}, n = (st.hosts || []).length;
        const apps = (st.agents || []).filter((a) => !a.expired).map((a) => a.name);
        return facts([
          ["Vault", `<span class="mono">${esc(st.vault_path)}</span>`],
          ["MCP server", mcp.error ? `Did not start: ${esc(mcp.error)}` : mcp.running ? `Running at <span class="mono">${esc(mcp.url)}</span>` : "Starting…"],
          ["AI apps", apps.length ? `${esc(apps.join(", "))}${ui.guide.backup?.apps.length ? ". Those from your backup have to be connected again on this PC." : ""}` : "None yet. Connect one under AI Access."],
          ["Machines", n ? `${n} from your backup` : "None yet"],
        ]);
      },
      body() {
        const lock = ui.state.autolock;
        return `
          <div id="gd_facts">${this.facts()}</div>
          ${guideBlock("Good to know", `
            <ul class="plain-list row-sub">
              <li>Keep PatchPilot open while AI apps should be able to use it.</li>
              <li>${lock ? `It locks after ${lock} minutes without use, and the MCP server locks with it. You can change both in Settings.` : "It does not lock by itself. You can change that in Settings."}</li>
              <li>This guide is in Settings if you want to read it again.</li>
            </ul>`)}`;
      },
      refresh() { const t = document.createElement("template"); t.innerHTML = this.facts(); patchChildren($("gd_facts"), t.content); },
    },
  };

  const finishGuide = (then) => attempt(async () => {
    await api("POST", "/api/settings", { onboarded: true });
    closeGuide(() => { go("home", null, true); then?.(); });
  });

  function renderGuide() {
    const el = $("authLayer"), st = ui.state;
    ui.guide ??= newGuide(st.vault_exists ? "connect" : "welcome");
    const g = ui.guide, p = GUIDE_PAGES[g.step], key = `guide:${g.read ? "read" : "setup"}:${g.step}`;
    const light = st.theme === "light";
    if (el.dataset.mode === key) {
      p.refresh?.();
      if ($("gd_theme").dataset.now !== st.theme) { $("gd_theme").dataset.now = st.theme; $("gd_theme").textContent = light ? "Dark theme" : "Light theme"; }
      return;
    }
    el.dataset.mode = key;
    if (!st.locked) el.dataset.wasOpen = "1";
    const steps = GUIDE.filter((s) => !g.read || s.learn), at = steps.findIndex((s) => s.id === g.step);
    const group = (label, list) => `
      <div class="guide-group">
        <div class="section-label">${label}</div>
        <ol>${list.map((s) => {
          const now = s.id === g.step, done = !now && (guideAt(s.id) < g.far || guideOver(s.id));
          return `<li><button type="button" class="guide-step ${now ? "now" : done ? "done" : ""}" data-step="${s.id}" ${now ? 'aria-current="step"' : guideReach(s.id) ? "" : "disabled"}><span class="guide-num" aria-hidden="true">${done ? icon("check", 13) : steps.indexOf(s) + 1}</span><span>${s.name}</span></button></li>`;
        }).join("")}</ol>
      </div>`;
    const last = at === steps.length - 1;
    const next = p.next ? p.next() : g.read ? (last ? "Close" : "Continue") : g.step === "apps" ? "Set it up" : "Continue";
    const other = p.other || (g.read ? (last ? "" : "Close") : GUIDE[guideAt(g.step)].learn && g.step !== "apps" ? (st.vault_exists ? "Back to setup" : "Skip to setup") : "");
    const page = `
      <div class="guide-page ${g.back ? "back" : ""}">
        <header class="guide-head">
          <p class="guide-count">Step ${at + 1} of ${steps.length}</p>
          <h1 class="guide-title" tabindex="-1">${p.title}</h1>
          <p class="guide-lead">${p.lead}</p>
        </header>
        ${p.body()}
        <div id="gd_err" class="err-text" role="alert"></div>
      </div>`;
    el.innerHTML = `
      <div class="guide">
        <aside class="guide-rail" aria-label="Steps">
          <div class="guide-brand"><span class="brand-mark" aria-hidden="true">PP</span><span class="row-text"><span class="brand-name">PatchPilot</span><span class="small muted">Welcome guide</span></span></div>
          ${group("Get to know it", steps.filter((s) => s.learn))}
          ${g.read ? "" : group("Set it up", steps.filter((s) => !s.learn))}
          <button type="button" id="gd_theme" class="ghost-btn" data-now="${esc(st.theme)}">${light ? "Dark theme" : "Light theme"}</button>
        </aside>
        <div class="guide-main">
          ${p.form ? `<form id="gd_form" class="guide-body" novalidate>${page}</form>` : `<div class="guide-body">${page}</div>`}
          <footer class="guide-foot">
            ${guideBeside(-1) ? `<button type="button" id="gd_back" class="btn">Back</button>` : "<span></span>"}
            <div class="btn-row">
              ${other ? `<button type="button" id="gd_other" class="${p.other ? "btn" : "ghost-btn"}">${other}</button>` : ""}
              <button id="gd_next" ${p.form ? 'type="submit" form="gd_form"' : 'type="button"'} class="${p.quiet ? "btn" : "btn-acc"}">${next}</button>
            </div>
          </footer>
        </div>
      </div>`;

    const body = el.querySelector(".guide-body"), btn = $("gd_next");
    const forward = async () => {
      if (btn.disabled) return;
      if (p.submit) {
        $("gd_err").textContent = "";
        try { await p.submit(btn); } catch (ex) { if ($("gd_err")) { $("gd_err").textContent = ex.message; $("gd_err").scrollIntoView({ block: "nearest" }); } }
      } else if (g.step === "ready") finishGuide(() => ((ui.state.hosts || []).length ? window.PP.scanAll() : openAddMachine()));
      else if (g.read && last) closeGuide();
      else guideGo(guideBeside(1));
    };
    if (p.form) body.addEventListener("submit", (e) => { e.preventDefault(); forward(); });
    else btn.addEventListener("click", forward);
    $("gd_back")?.addEventListener("click", () => guideGo(guideBeside(-1)));
    $("gd_other")?.addEventListener("click", () => (g.step === "ready" ? finishGuide() : g.read ? closeGuide() : guideGo(st.vault_exists ? GUIDE[Math.max(g.far, guideAt("connect"))].id : "start")));
    $("gd_theme").addEventListener("click", () => window.PP.toggleTheme());
    el.querySelectorAll("[data-step]").forEach((b) => b.addEventListener("click", () => { if (b.dataset.step !== g.step) guideGo(b.dataset.step); }));
    // Enter goes on while nothing else is selected
    el.querySelector(".guide-title").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); forward(); } });
    p.wire?.(body);
    ((p.focus && $(p.focus)) || el.querySelector(".guide-title")).focus({ preventScroll: true });
  }

  // The vault was in a folder of its own choice, and that folder is not there: never mistake this for a new PC
  function renderMissingScreen() {
    const el = $("authLayer");
    if (el.dataset.mode === "missing") return;
    el.dataset.mode = "missing";
    el.innerHTML = `
      <div class="auth-box wide">
        <div class="auth-brand">
          <div class="brand-mark" aria-hidden="true">PP</div>
          <h1 class="h1" tabindex="-1">Your vault is not there</h1>
          <p class="sub">Is it on a USB drive or in a network folder? Connect that, and PatchPilot notices by itself.</p>
        </div>
        <form id="ms_form" class="card card-pad form-stack" novalidate>
          <div><div class="field-label">PatchPilot looked for</div><div class="mono" style="overflow-wrap:anywhere;">${esc(ui.state.vault_path)}</div></div>
          ${placeField("ms_open", "Is it in another folder now?", "", "The folder with the file vault.pp.")}
          <div class="btn-row" style="justify-content:space-between;">
            <button type="button" id="ms_new" class="ghost-btn flush">Set up as new</button>
            <button id="ms_go" type="submit" class="btn-acc">Open it there</button>
          </div>
        </form>
      </div>`;
    wireBrowse(el);
    $("ms_form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const folder = $("ms_open").value.trim();
      if (!folder) { fieldError("ms_open", "Enter the folder with your vault."); $("ms_open").focus(); return; }
      try { await withBusy($("ms_go"), "Opening…", () => api("POST", "/api/vault/open", { folder })); } catch (ex) { if ($("ms_open")) { fieldError("ms_open", ex.message); $("ms_open").focus(); } }
    });
    $("ms_new").addEventListener("click", () => openConfirm("Set up PatchPilot as new?",
      "PatchPilot then makes a new, empty vault and no longer looks for the old one. The old vault is not deleted.",
      "Set up as new", false, () => { ui.guide = newGuide("start"); renderScreen(true); }));
    el.querySelector(".h1").focus({ preventScroll: true });
  }

  // ---------- 1. HOME (Calm, Minimalist Overview) ----------
  function viewHome() {
    const hosts = ui.state.hosts || [];
    const pending = openRequests();
    const needy = hosts.filter(needsAttention);
    const needyNames = new Set(needy.map((h) => h.name));
    const unscanned = hosts.filter((h) => !h.last_scan && !h.scan_error).length;
    const totalSec = hosts.reduce((n, h) => n + hostCounts(h).sec, 0);
    const latestScan = Math.max(0, ...hosts.map((h) => h.last_scan?.t || 0));

    // Unread notices that the machine rows do not already say. Notices about fixed problems stay in Settings > Audit.
    const seen = new Set();
    const notices = (ui.state.alerts || []).filter((a) => {
      if (a.ack) return false;
      if (a.host === "*") return true;
      const h = hostByName(a.host);
      if (a.level !== "info" || !h || needyNames.has(a.host) || seen.has(a.host) || !hostCounts(h).updates) return false;
      seen.add(a.host);
      return true;
    });

    const waiting = pending.length + notices.length;
    const [headline, dotClass] =
      hosts.length === 0 ? ["Add your first machine", "dot-muted"]
      : needy.length ? [`${plural(needy.length, "machine")} ${needy.length === 1 ? "needs" : "need"} attention`, totalSec || needy.some((h) => h.scan_error) ? "dot-bad" : "dot-warn"]
      : waiting ? [`${plural(waiting, "item")} waiting for you`, "dot-warn"]
      : unscanned ? [unscanned === hosts.length ? "Not scanned yet" : `${plural(unscanned, "machine")} not scanned yet`, "dot-muted"]
      : ["Everything looks healthy", "dot-ok"];

    const facts = [plural(hosts.length, "machine")];
    if (latestScan) facts.push(plural(totalSec, "security update"));
    facts.push(`${pending.length} waiting for approval`);
    if (unscanned) facts.push(`${unscanned} not scanned`);
    const scanningAll = hosts.length > 0 && hosts.every((h) => h.job);
    const topHosts = hosts.filter((h) => !h.parent || !hostByName(h.parent));
    const shown = needy.slice(0, 6);

    return `
      <section class="page-hero">
        <div>
          <div class="hero-title-row">
            ${dotHtml(dotClass)}
            <h1 class="h1">${esc(headline)}</h1>
          </div>
          ${hosts.length ? `<p class="sub">${facts.join(" · ")}${latestScan ? ` · last scan ${relSpan(latestScan)}` : ""}</p>` : ""}
        </div>
        ${hosts.length ? `
          <div class="btn-row">
            <button class="btn" onclick="PP.openAddMachine()">Add machine</button>
            <button class="btn-acc" ${scanningAll ? "disabled" : ""} onclick="PP.scanAll()">${scanningAll ? "Scanning…" : "Scan all"}</button>
          </div>
        ` : ""}
      </section>

      <section class="section" data-key="attention">
        <div class="section-head">
          <h2 class="section-label">Needs your attention</h2>
          ${pending.length ? `<button class="link-btn" onclick="PP.go('approvals')">Open approvals (${pending.length}) ${icon("right", 12)}</button>` : ""}
        </div>
        ${!waiting && !needy.length ? `
          <div class="card" data-key="calm">
            <div class="empty-state">
              ${!hosts.length ? `
                <div class="empty-title">No machines yet</div>
                <div class="empty-sub">Start with a Proxmox host, a Linux machine, an OpenWrt router or a Docker host. PatchPilot then finds the updates they need.</div>
                <div class="btn-row"><button class="btn-acc" onclick="PP.openAddMachine()">Add machine</button></div>
              ` : unscanned ? `
                <div class="empty-title">Nothing known yet</div>
                <div class="empty-sub">${unscanned === hosts.length ? "Scan your machines" : `Scan the remaining ${plural(unscanned, "machine")}`} to find out which updates they need.</div>
              ` : `
                <div class="empty-title">Nothing waiting for you</div>
                <div class="empty-sub">No approvals, failed scans, security updates or reboots.</div>
              `}
            </div>
          </div>
        ` : `
          <div class="card" data-key="list">
            ${pending.slice(0, 5).map((p) => `
              <div class="list-row row-link" data-key="p:${esc(p.id)}">
                <div class="row-main">
                  ${dotHtml(p.action === "reboot" ? "dot-bad" : "dot-warn")}
                  <button class="row-open" onclick="PP.go('approvals')">
                    <span class="row-title">${esc(p.by)} ${p.by === "you" ? "asked" : "asks"} to ${esc(requestPhrase(p))}</span>
                    <span class="row-sub">${p.action === "command" ? `<span class="mono">${esc(p.cmd.length > 90 ? `${p.cmd.slice(0, 90)}…` : p.cmd)}</span>` : p.warn ? esc(p.warn) : p.will_snapshot ? `Safety snapshot on ${esc(p.parent)} first` : "Waiting for your approval"}</span>
                  </button>
                </div>
                <div class="row-right">${expSpan(p)}<span class="btn sm" aria-hidden="true">Review</span></div>
              </div>
            `).join("")}
            ${pending.length > 5 ? `<div class="list-head" data-key="p:more">${plural(pending.length - 5, "more request")} under Approvals</div>` : ""}
            ${shown.map((h) => `
              <div class="list-row row-link" data-key="h:${esc(h.name)}">
                <div class="row-main">
                  ${hostTile(h, statusOf([h]).dot)}
                  <button class="row-open" onclick="PP.go('machine-detail', ${jsArg(h.name)})">
                    <span class="row-title">${esc(h.name)}</span>
                    <span class="row-sub">${esc(describeHost(h))}</span>
                  </button>
                </div>
                <div class="row-right">${hostJob(h) ? statusOf([h]).html : `<span class="btn sm" aria-hidden="true">Open</span>`}</div>
              </div>
            `).join("")}
            ${needy.length > shown.length ? `<div class="list-head" data-key="h:more"><button class="link-btn" onclick="PP.showAttention()">Show all ${needy.length} machines that need attention</button></div>` : ""}
            ${notices.slice(0, 5).map((a) => `
              <div class="list-row" data-key="a:${a.idx}">
                <div class="row-main">
                  ${dotHtml(a.level === "info" ? "dot-muted" : "dot-warn")}
                  <div class="row-text">
                    <div class="row-title">${esc(a.host === "*" ? "Blocked request" : a.host)} <span class="small faint" style="font-weight:400;">${relSpan(a.t)}</span></div>
                    <div class="row-sub">${esc(a.msg)}</div>
                  </div>
                </div>
                <div class="row-right">
                  <button class="ghost-btn sm" onclick="PP.ackAlert(${a.idx})">Dismiss</button>
                </div>
              </div>
            `).join("")}
            ${notices.length > 5 ? `<div class="list-head" data-key="a:more"><button class="link-btn" onclick="PP.openAudit()">${plural(notices.length - 5, "more notice")} in Settings</button></div>` : ""}
          </div>
        `}
      </section>

      ${topHosts.length ? `
        <section class="section" data-key="fleet">
          <div class="section-head">
            <h2 class="section-label">All machines</h2>
            <button class="link-btn" onclick="PP.go('machines')">Open list (${hosts.length}) ${icon("right", 12)}</button>
          </div>
          <div class="card">
            ${topHosts.map((h) => {
              const kids = hosts.filter((c) => c.parent === h.name);
              const s = statusOf([h, ...kids]);
              return `
                <div class="list-row row-link" data-key="${esc(h.name)}">
                  <div class="row-main">
                    ${hostTile(h, s.dot)}
                    <button class="row-open" onclick="PP.go('machine-detail', ${jsArg(h.name)})">
                      <span class="row-title">${esc(h.name)}${kids.length ? ` <span class="small muted" style="font-weight:400;">+ ${plural(kids.length, "container")}</span>` : ""}</span>
                      <span class="row-sub">${esc(typeTitle(h.label))} · ${esc(h.address)}</span>
                    </button>
                  </div>
                  <div class="row-right">${s.html}<span class="faint">${icon("right")}</span></div>
                </div>
              `;
            }).join("")}
          </div>
        </section>
      ` : ""}
    `;
  }

  // ---------- 2. MACHINES (folders -> list -> click to drill down) ----------
  const OWN_KEYS = ["opnsense", "pfsense", "mikrotik", "unifi"];      // they manage login keys in their own settings
  const CATEGORY_OF = (h) => ({ windows: "windows", openwrt: "network", opnsense: "network", pfsense: "network", mikrotik: "network", unifi: "network", proxmox: "virtual", docker: "virtual", portainer: "virtual" }[h.kind] || "linux");
  // A container lives in its host's folder unless it was put in one of its own
  const groupOf = (h) => h.group || (h.parent && hostByName(h.parent)?.group) || "";

  function machineSections(matches, filtering) {
    const st = ui.state, hosts = st.hosts || [], by = st.group_by || "folder";
    const keyOfHost = by === "type" ? CATEGORY_OF : by === "folder" ? groupOf : () => "";
    const defs = by === "type" ? (st.categories || []).map((c) => ({ id: c.id, title: c.title }))
      : by === "folder" && (st.groups || []).length ? [...st.groups.map((g) => ({ id: g, title: g, folder: true })), { id: "", title: "No folder" }]
      : [{ id: "", title: "", plain: true }];
    return defs.map((d) => {
      const mine = d.plain ? hosts : hosts.filter((h) => keyOfHost(h) === d.id);
      const names = new Set(mine.map((h) => h.name));
      const rows = [];
      mine.filter((h) => !h.parent || !names.has(h.parent)).forEach((p) => {
        const kids = mine.filter((c) => c.parent === p.name);
        const visKids = kids.filter(matches);
        if (!matches(p) && !visKids.length) return;
        const open = filtering ? visKids.length > 0 : ui.expandedParents.has(p.name);
        rows.push({ h: p, kids: kids.length, open, isChild: false });
        if (open) visKids.forEach((k) => rows.push({ h: k, kids: 0, isChild: true }));
      });
      return { ...d, mine, rows, open: filtering || !ui.closedSections.has(`${by}:${d.id}`), key: `${by}:${d.id}` };
    }).filter((s) => s.plain || s.rows.length || (s.folder && !filtering));
  }

  function machineRow({ h, kids, open, isChild }) {
    const s = statusOf([h]);
    const patched = lastPatched(h);
    return `
      <div class="list-row row-link ${isChild ? "indented" : ""}" data-key="${esc(h.name)}">
        <div class="row-main">
          <label class="check above"><input type="checkbox" aria-label="Select ${esc(h.name)}" ${ui.selectedHosts.has(h.name) ? "checked" : ""}
            onchange="PP.toggleHostSel(${jsArg(h.name)}, this.checked)" /></label>
          ${hostTile(h, s.dot)}
          <button class="row-open" onclick="PP.go('machine-detail', ${jsArg(h.name)})">
            <span class="row-title">${esc(h.name)}${h.vmid ? ` <span class="small faint" style="font-weight:400;">CT ${esc(h.vmid)}</span>` : ""}</span>
            <span class="row-sub">${esc(typeTitle(h.label))} · ${esc(h.address)}${patched ? ` · last patched ${relSpan(patched.t)}` : ""}</span>
          </button>
          ${kids ? `
            <button class="chip-btn above" aria-expanded="${open}" onclick="PP.toggleParent(${jsArg(h.name)})">
              ${plural(kids, "container")} ${icon(open ? "down" : "right", 12)}
            </button>
          ` : ""}
        </div>
        <div class="row-right">${s.html}<span class="faint">${icon("right")}</span></div>
      </div>
    `;
  }

  function viewMachines() {
    const hosts = ui.state.hosts || [];
    const q = ui.machineSearch.trim().toLowerCase();
    const filtering = Boolean(q) || ui.machineFilter === "attention";
    const by = ui.state.group_by || "folder";

    const matches = (h) => {
      if (ui.machineFilter === "attention" && !(needsAttention(h) || hostCounts(h).updates > 0)) return false;
      return !q || `${h.name} ${h.address} ${h.label} ${typeTitle(h.label)} ${h.notes} ${groupOf(h)}`.toLowerCase().includes(q);
    };

    const secs = machineSections(matches, filtering);
    const names = secs.filter((s) => s.open).flatMap((s) => s.rows.map((r) => r.h.name));
    ui.visibleNames = names;
    const selected = [...ui.selectedHosts];
    const selN = selected.length;
    const hiddenSel = selected.filter((n) => !names.includes(n)).length;
    const visSel = selN - hiddenSel;
    const hasGuests = selected.some((n) => hostByName(n)?.parent);
    const nothing = hosts.length && !secs.some((s) => s.rows.length) && filtering;

    return `
      <div class="page-head">
        <div>
          <h1 class="h2">Machines</h1>
          <p class="sub">Open a machine to see its updates, what is installed on it, and its login.</p>
        </div>
        ${hosts.length ? `
          <div class="btn-row">
            <button class="btn" onclick="PP.scanAll()">Scan all</button>
            <button class="btn-acc" onclick="PP.openAddMachine()">Add machine</button>
          </div>
        ` : ""}
      </div>

      ${hosts.length ? `
        <div class="toolbar" data-key="toolbar">
          <input id="machineSearchInput" type="search" class="input search-input" value="${esc(ui.machineSearch)}" aria-label="Filter machines"
            oninput="PP.setSearch(this.value)" placeholder="Filter by name, address or note" />
          <div class="seg" role="group" aria-label="Which machines to show">
            <button class="${ui.machineFilter === "all" ? "active" : ""}" aria-pressed="${ui.machineFilter === "all"}" onclick="PP.setMachineFilter('all')">All</button>
            <button class="${ui.machineFilter === "attention" ? "active" : ""}" aria-pressed="${ui.machineFilter === "attention"}" onclick="PP.setMachineFilter('attention')">With updates or problems</button>
          </div>
        </div>
        <div class="toolbar" data-key="arrange" style="margin-top:-12px;">
          <label class="checkbox-label muted" style="align-items:center; padding-left:8px;"><input type="checkbox" style="margin:0;" data-some="${visSel > 0 && visSel < names.length ? 1 : 0}"
            ${names.length && visSel === names.length ? "checked" : ""} onchange="PP.selectListed(this.checked)" /><span class="muted">${selN ? `${selN} selected` : `Select all (${names.length})`}</span></label>
          <div class="btn-row">
            <label class="small muted" for="groupBy">Arrange by</label>
            <select id="groupBy" class="select" style="width:auto; min-height:30px; padding:3px 8px;" onchange="PP.setGroupBy(this.value)">
              ${[["folder", "Folder"], ["type", "Type"], ["none", "Name only"]].map(([id, lbl]) => `<option value="${id}" ${by === id ? "selected" : ""}>${lbl}</option>`).join("")}
            </select>
            <button class="btn sm" onclick="PP.newFolder()">${icon("folder")} New folder</button>
          </div>
        </div>
      ` : ""}

      ${!hosts.length || nothing ? `
        <div class="card" data-key="empty">
          <div class="empty-state">
            <div class="empty-title">${!hosts.length ? "No machines yet" : q ? "No machine matches" : "No updates or problems"}</div>
            <div class="empty-sub">${!hosts.length ? "Add your first machine and PatchPilot checks it for updates right away." : q ? `Nothing found for "${esc(ui.machineSearch.trim())}".` : "Every scanned machine is up to date."}</div>
            <div class="btn-row">
              ${hosts.length ? `<button class="btn" onclick="PP.clearFilters()">Show all machines</button>` : `<button class="btn-acc" onclick="PP.openAddMachine()">Add machine</button>`}
            </div>
          </div>
        </div>
      ` : secs.map((s) => `
        <section class="card" data-key="sec:${esc(s.key)}" ${s.plain ? "" : `aria-label="${esc(s.title)}"`}>
          ${s.plain ? "" : `
            <div class="folder-head" data-key="head">
              <button class="folder-toggle" aria-expanded="${s.open}" onclick="PP.toggleSection(${jsArg(s.key)})">
                ${icon(s.open ? "down" : "right", 13)}${s.folder ? icon("folder", 16) : ""}
                <span class="strong">${esc(s.title)}</span><span class="small faint num">${s.mine.length}</span>
              </button>
              <div class="row-right">
                ${s.mine.length && !s.open ? statusOf(s.mine).html : ""}
                ${s.mine.length ? `<button class="ghost-btn sm" aria-label="Scan ${esc(s.title)}" onclick="PP.scanHosts(${jsArg(s.mine.map((h) => h.name))})">Scan</button>` : ""}
                ${s.folder ? `<button class="ghost-btn sm" aria-label="Edit folder ${esc(s.title)}" onclick="PP.editFolder(${jsArg(s.id)})">Edit</button>` : ""}
              </div>
            </div>
          `}
          ${!s.open ? "" : s.rows.length ? s.rows.map(machineRow).join("") : `<div class="list-head" data-key="none">Nothing in this folder yet. Select machines and choose Move to folder.</div>`}
        </section>
      `).join("")}

      ${selN > 0 ? `
        <div class="bulk-bar" data-key="bulk" role="region" aria-label="Actions for selected machines">
          <div class="btn-row">
            <span class="strong">${selN} selected${hiddenSel ? ` <span class="warn-text">(${hiddenSel} not in this list)</span>` : ""}</span>
            <button class="ghost-btn sm" onclick="PP.clearHostSelection()">Clear</button>
          </div>
          <div class="btn-row">
            <button class="btn sm" onclick="PP.bulkAction('scan')">Scan</button>
            <button class="btn-acc sm" onclick="PP.bulkAction('patch')">Queue patch</button>
            <button class="btn sm" onclick="PP.bulkAction('reboot')">Queue reboot</button>
            <button class="btn sm" onclick="PP.moveToFolder(${jsArg(selected)})">Move to folder</button>
            ${hasGuests ? `<button class="btn sm" onclick="PP.bulkAction('snap-on')">Snapshots on</button><button class="btn sm" onclick="PP.bulkAction('snap-off')">Snapshots off</button>` : ""}
            <button class="btn-danger sm" onclick="PP.bulkAction('remove')">Remove</button>
          </div>
        </div>
      ` : ""}
    `;
  }
  // ---------- 2b. MACHINE DETAIL PAGE ----------
  function viewMachineDetail() {
    const h = hostByName(ui.selectedHost);
    const backBtn = `<div data-key="back"><button class="link-btn" onclick="PP.back()">${icon("left", 13)} Back to ${esc(backLabel())}</button></div>`;
    if (!h) {
      return `${backBtn}<div class="card"><div class="empty-state"><h1 class="empty-title" style="margin:0;">This machine was removed</h1></div></div>`;
    }

    const s = h.last_scan;
    const c = hostCounts(h);
    const job = hostJob(h);
    const kids = (ui.state.hosts || []).filter((x) => x.parent === h.name);
    const canPatch = (h.patch_parts || []).length > 0;
    const patchReq = requestFor(h.name, "patch");
    const specs = [];
    if (osRelease(s)) specs.push(osRelease(s));
    if (s?.model) specs.push(s.model);
    if (s?.kernel) specs.push(/^build/.test(s.kernel) ? s.kernel : `kernel ${s.kernel}`);
    if (s?.cpus) specs.push(plural(Number(s.cpus) || 0, "core"));
    // scans from before v0.10 kept the raw lines of `free` and `df`
    const mem = Number(s?.mem_mb) || Number(String(s?.mem_mb || "").match(/Mem:\s+(\d+)/)?.[1]);
    if (mem) specs.push(mem < 1000 ? `${mem} MB memory` : `${Math.round(mem / 1024)} GB memory`);
    const disk = s?.disk_used ?? String(s?.disk || "").match(/(\d+)%/)?.[1];
    if (disk) specs.push(`disk ${disk}% full`);
    const patched = lastPatched(h);

    const vulns = s?.vulns || {};
    const updates = [...(s?.updates || [])].sort((a, b) => Number(Boolean(b.security)) - Number(Boolean(a.security)) || (b.released || 0) - (a.released || 0));
    const bySource = Object.keys(SOURCES).map((src) => [src, updates.filter((u) => srcOf(u) === src)]).filter(([, l]) => l.length);
    const apps = s?.apps || [], services = s?.services || [], containers = s?.containers || [];
    const scanFirst = !s || Boolean(h.scan_error);
    const patchFirst = !scanFirst && patchable(h).length > 0;
    const tab = (id, label) => `<button class="${ui.detailTab === id ? "active" : ""}" aria-pressed="${ui.detailTab === id}" onclick="PP.setDetailTab('${id}')">${label}</button>`;

    return `
      ${backBtn}

      <section class="page-hero" data-key="hero">
        <div style="min-width:0; flex:1 1 280px;">
          <div class="hero-title-row">
            <button class="host-tile big" title="Change icon" aria-label="Change icon of ${esc(h.name)}" onclick="PP.openEditMachine(${jsArg(h.name)})">${icon(machineIcon(h), 24)}</button>
            <h1 class="h1">${esc(h.name)}</h1>
            ${h.vmid ? `<span class="pill pill-neutral">CT ${esc(h.vmid)}</span>` : ""}
            ${c.reboot ? `<span class="pill pill-warn">Reboot needed</span>` : ""}
          </div>
          <p class="sub">${esc(typeTitle(h.label))} · ${esc(h.address)}${groupOf(h) ? ` · in ${esc(groupOf(h))}` : ""}${s?.t ? ` · scanned ${relSpan(s.t)}` : ""}</p>
          ${patched ? `<p class="sub">Last patched <span class="strong">${fmtDate(patched.t)}</span> (${relSpan(patched.t)}${patched.by ? `, ${patched.by}` : ""})</p>` : s ? `<p class="sub">Last patched: not known</p>` : ""}
          ${specs.length ? `<p class="row-sub" style="margin:4px 0 0;">${esc(specs.join(" · "))}</p>` : ""}
        </div>

        <div class="btn-row">
          <button class="${scanFirst ? "btn-acc" : "btn"}" ${job ? "disabled" : ""} onclick="PP.scanHosts([${jsArg(h.name)}])">${h.job ? "Scanning…" : "Scan"}</button>
          ${!canPatch ? "" : patchReq?.status === "pending"
            ? `<button class="btn-acc" onclick="PP.go('approvals')">Review waiting patch</button>`
            : `<button class="${patchFirst ? "btn-acc" : "btn"}" ${patchReq ? "disabled" : ""} onclick="PP.requestPatch([${jsArg(h.name)}])">${patchReq ? "Patching…" : "Queue patch"}</button>`}
          <div class="dropdown">
            <button id="moreMenuBtn" class="btn" aria-haspopup="menu" aria-expanded="${ui.moreMenuOpen}" onclick="event.stopPropagation(); PP.toggleMoreMenu()">More ${icon("down", 12)}</button>
            ${ui.moreMenuOpen ? `
              <div id="moreMenu" class="dropdown-menu" role="menu" aria-label="More actions" onclick="event.stopPropagation()">
                ${canPatch && !patchReq ? `<button role="menuitem" onclick="PP.patchNow([${jsArg(h.name)}])">Patch now (skip approval)</button>` : ""}
                ${!["portainer", "docker"].includes(h.kind) ? `<button role="menuitem" onclick="PP.requestReboot([${jsArg(h.name)}])">Queue reboot</button>` : ""}
                ${h.kind === "proxmox" ? `
                  <div class="dd-sep" role="separator"></div>
                  <button role="menuitem" onclick="PP.discoverLxc([${jsArg(h.name)}])">Find containers</button>
                  ${kids.length ? `<button role="menuitem" onclick="PP.patchAllGuests(${jsArg(h.name)})">Queue patch for all containers</button>` : ""}
                ` : ""}
                <div class="dd-sep" role="separator"></div>
                <button role="menuitem" onclick="PP.moveToFolder([${jsArg(h.name)}])">Move to folder</button>
                <button role="menuitem" onclick="PP.openEditMachine(${jsArg(h.name)})">Edit machine and icon</button>
                <button role="menuitem" class="danger" onclick="PP.confirmRemove([${jsArg(h.name)}])">Remove machine</button>
              </div>
            ` : ""}
          </div>
        </div>
      </section>

      ${h.scan_error && !job ? `
        <div class="warn-box" data-key="scan-error">
          <div class="strong" style="color:inherit;">Last scan failed ${relSpan(h.scan_error.t)}</div>
          ${explain(h.scan_error.msg) ? `<div>${esc(explain(h.scan_error.msg))}</div>` : ""}
          <div class="detail mono">${esc(h.scan_error.msg)}</div>
          <div class="btn-row">
            <button class="btn sm" onclick="PP.scanHosts([${jsArg(h.name)}])">Try again</button>
            ${h.auth_type === "pct" ? "" : `<button class="btn sm" onclick="PP.openEditMachine(${jsArg(h.name)})">Edit connection</button>`}
          </div>
        </div>
      ` : ""}

      ${h.access?.level === "user" && !job ? `<div class="caution-box" data-key="no-rights">${accessText(h)}</div>` : ""}

      <div class="seg" style="align-self:flex-start;" role="group" aria-label="Machine details" data-key="tabs">
        ${tab("updates", `Updates${s ? ` (${updates.length})` : ""}`)}
        ${tab("installed", "Installed")}
        ${(h.checks || []).length ? tab("checks", "What to scan") : ""}
        ${tab("safety", "Safety and login")}
      </div>

      ${ui.detailTab === "updates" ? `
        ${s?.vuln_lookup_error ? `
          <div class="caution-box" data-key="vuln-error">Known vulnerabilities could not be checked during the last scan, so none are listed below. Scan again when this PC is online.</div>
        ` : ""}
        ${(s?.problems || []).length ? `
          <div class="caution-box" data-key="problems">
            <div class="strong" style="color:inherit;">Not everything could be checked, so there may be more updates than shown here.</div>
            ${s.problems.map((p) => `<div style="margin-top:4px;"><span class="strong" style="color:inherit;">${esc(SOURCES[p.src] || "Check")}:</span> ${esc(explainProblem(p.msg) || p.msg)}${explainProblem(p.msg) ? `<div class="detail mono small">${esc(p.msg)}</div>` : ""}</div>`).join("")}
          </div>
        ` : ""}
        ${!s ? `
          <div class="card" data-key="updates"><div class="empty-state">
            <div class="empty-title">${h.job ? "Scanning now" : "Not scanned yet"}</div>
            <div class="empty-sub">${h.job ? "The first scan can take a minute. Results appear here when it is done." : "Scan this machine to list its updates and known vulnerabilities."}</div>
          </div></div>
        ` : updates.length === 0 ? `
          <div class="card" data-key="updates"><div class="empty-state">
            <div class="empty-title">${h.kind === "portainer" ? "No update check here" : unsure(h) ? "No updates found, but the check was incomplete" : "Up to date"}</div>
            <div class="empty-sub">${h.kind === "portainer" ? "Portainer is shown for inventory only. Add its Docker host to check for updates." : `The scan found no updates (${relSpan(s.t)}).`}</div>
          </div></div>
        ` : bySource.map(([src, list]) => `
          <section class="section" data-key="src:${src}">
            ${bySource.length > 1 || src !== "system" ? `
              <div class="section-head">
                <h2 class="section-label">${SOURCES[src]} (${list.length})</h2>
                ${(h.patch_parts || []).includes(src) ? "" : `<span class="small muted">For information, not installed by PatchPilot</span>`}
              </div>
            ` : ""}
            <div class="card">
              ${list.map((u) => {
                const ids = vulns[u.pkg] || [];
                const all = ui.expandedVulns.has(u.pkg);
                return `
                  <div class="list-row wrap" data-key="u:${esc(u.pkg)}">
                    <div class="row-text" style="flex:1 1 240px;">
                      <div class="row-title"><span class="${src === "system" && h.kind !== "windows" ? "mono" : ""}">${esc(u.pkg)}</span>${u.security ? `<span class="pill pill-bad">Security</span>` : ""}</div>
                      <div class="row-sub">${src === "docker" || src === "podman" ? "A newer image is available" : u.old ? `<span class="mono">${esc(u.old)} → ${esc(u.new || "?")}</span>` : `<span class="mono">${esc(u.new || "")}</span>`}${u.note ? ` · ${esc(u.note)}` : ""}</div>
                    </div>
                    ${ids.length ? `
                      <div class="btn-row">
                        ${(all ? ids : ids.slice(0, 3)).map((id) => `<span class="pill pill-bad mono">${esc(id)}</span>`).join("")}
                        ${ids.length > 3 ? `<button class="chip-btn" aria-expanded="${all}" onclick="PP.toggleVulns(${jsArg(u.pkg)})">${all ? "Show fewer" : `+${ids.length - 3} more`}</button>` : ""}
                      </div>
                    ` : ""}
                    ${u.released ? `<div class="release small" title="${esc(relTime(u.released))}"><span class="faint">Released</span> <span class="num">${fmtDate(u.released)}</span></div>` : ""}
                  </div>
                `;
              }).join("")}
            </div>
          </section>
        `).join("")}
        ${h.kind === "proxmox" ? `
          <section class="section" data-key="lxc">
            <div class="section-head">
              <h2 class="section-label">Containers on this host (${kids.length})</h2>
              ${kids.length ? `
                <div class="btn-row">
                  <button class="link-btn" onclick="PP.discoverLxc([${jsArg(h.name)}])">Find containers</button>
                  <button class="link-btn" onclick="PP.patchAllGuests(${jsArg(h.name)})">Queue patch for all</button>
                </div>
              ` : ""}
            </div>
            <div class="card">
              ${kids.length === 0 ? `
                <div class="empty-state">
                  <div class="empty-title">No containers found yet</div>
                  <div class="empty-sub">PatchPilot can add this host's containers and patch them through the host. They need no login of their own.</div>
                  <div class="btn-row"><button class="btn" onclick="PP.discoverLxc([${jsArg(h.name)}])">Find containers</button></div>
                </div>
              ` : kids.map((k) => {
                const ks = statusOf([k]);
                return `
                  <div class="list-row row-link" data-key="k:${esc(k.name)}">
                    <div class="row-main">
                      ${dotHtml(ks.dot)}
                      <button class="row-open" onclick="PP.go('machine-detail', ${jsArg(k.name)})">
                        <span class="row-title">${esc(k.name)}</span>
                        <span class="row-sub">CT ${esc(k.vmid)} · safety snapshots ${k.snapshot ? "on" : "off"}</span>
                      </button>
                    </div>
                    <div class="row-right">${ks.html}<span class="faint">${icon("right")}</span></div>
                  </div>
                `;
              }).join("")}
            </div>
          </section>
        ` : ""}
      ` : ui.detailTab === "installed" ? `
        ${!s ? `<div class="card" data-key="inst-none"><div class="empty-state"><div class="empty-title">Not scanned yet</div><div class="empty-sub">Scan this machine to see its containers, apps and services.</div></div></div>`
          : !containers.length && !apps.length && !services.length ? `
          <div class="card" data-key="inst-empty"><div class="empty-state">
            <div class="empty-title">Nothing listed</div>
            <div class="empty-sub">No containers or known apps were found. You can switch on more checks, such as running services, under What to scan.</div>
            <div class="btn-row"><button class="btn" onclick="PP.setDetailTab('checks')">What to scan</button></div>
          </div></div>` : ""}
        ${containers.length ? `
          <section class="section" data-key="inst-containers">
            <h2 class="section-label">Containers (${containers.length})</h2>
            <div class="card">
              ${containers.map((ct) => `
                <div class="list-row">
                  <div class="row-main">${icon("container", 18)}
                    <div class="row-text">
                      <div class="row-title">${esc(ct.name)}${updates.some((u) => u.pkg === ct.image) ? `<span class="pill pill-warn">New image</span>` : ""}</div>
                      <div class="row-sub mono">${esc(ct.image)}</div>
                    </div>
                  </div>
                  <span class="small muted">${esc(ct.status || ct.endpoint || "")}</span>
                </div>
              `).join("")}
            </div>
          </section>
        ` : ""}
        ${apps.length ? `
          <section class="section" data-key="inst-apps">
            <h2 class="section-label">Known apps (${apps.length})</h2>
            <div class="card">
              ${apps.map((a) => {
                const behind = updates.some((u) => u.src === "apps" && u.pkg === a.label);
                return `
                  <div class="list-row">
                    <div class="row-text">
                      <div class="row-title">${esc(a.label)}</div>
                      <div class="row-sub">Version <span class="mono">${esc(a.version)}</span>${behind ? ` · newest <span class="mono">${esc(a.latest)}</span>${a.released ? `, released ${fmtDate(a.released)}` : ""}` : ""}</div>
                    </div>
                    ${behind ? `<span class="pill pill-warn">Newer version</span>` : a.latest ? `<span class="small muted">Up to date</span>` : a.managed ? `<span class="small muted">Part of the system updates</span>` : `<span class="small muted">Newest version not known</span>`}
                  </div>
                `;
              }).join("")}
            </div>
          </section>
        ` : ""}
        ${services.length ? `
          <section class="section" data-key="inst-services">
            <h2 class="section-label">Running services (${services.length})</h2>
            <div class="card card-pad"><div class="btn-row">${services.map((x) => `<span class="pill pill-neutral">${esc(x)}</span>`).join("")}</div></div>
          </section>
        ` : ""}
      ` : ui.detailTab === "checks" ? `
        <div class="form-stack" data-key="checks">
          <p class="row-sub">The system itself is always checked. Choose what else to look at on this machine. Changes apply from the next scan.</p>
          ${[...new Set((h.checks || []).map((k) => k.category))].map((cat) => `
            <section class="section" data-key="cat:${esc(cat)}">
              <h2 class="section-label">${esc(cat)}</h2>
              <div class="card">
                ${h.checks.filter((k) => k.category === cat).map((k) => `
                  <div class="list-row" data-key="ck:${k.id}">
                    <div class="row-text">
                      <div class="row-title" id="ck_${k.id}">${esc(k.label)}</div>
                      <div class="row-sub">${esc(k.desc)}${k.there === false ? " · not found on this machine" : ""}</div>
                    </div>
                    <button class="switch" role="switch" aria-checked="${k.on && k.there !== false}" aria-labelledby="ck_${k.id}" ${k.there === false ? "disabled" : ""}
                      onclick="PP.setCheck(${jsArg(h.name)}, '${k.id}', ${!k.on})"><span class="track" aria-hidden="true"></span>${k.on && k.there !== false ? "On" : "Off"}</button>
                  </div>
                `).join("")}
              </div>
            </section>
          `).join("")}
        </div>
      ` : `
        <div class="form-stack" data-key="safety">
          ${h.parent ? `
            <div class="card card-pad" style="display:flex; align-items:center; justify-content:space-between; gap:14px;">
              <div>
                <div class="strong" id="snapLabel">Safety snapshot before patching</div>
                <div class="row-sub">Takes a Proxmox snapshot on ${esc(h.parent)} first, so a bad update can be rolled back.</div>
              </div>
              <button class="switch" role="switch" aria-checked="${h.snapshot}" aria-labelledby="snapLabel" onclick="PP.toggleHostSnapshot(${jsArg(h.name)}, ${!h.snapshot})">
                <span class="track" aria-hidden="true"></span>${h.snapshot ? "On" : "Off"}
              </button>
            </div>
          ` : ""}

          <div class="card card-pad form-stack">
            <div class="section-head">
              <div class="strong">Login</div>
              <span class="pill ${h.auth_type === "password" ? "pill-warn" : "pill-ok"}">${{ key: "SSH key", pct: "Through the Proxmox host", apikey: "API key", password: "Password" }[h.auth_type] || esc(h.auth_type)}</span>
            </div>
            <div class="row-sub">
              ${h.auth_type === "pct"
                ? `PatchPilot reaches this container through ${esc(h.parent)}. No separate login is stored.`
                : h.kind === "portainer"
                ? "The API key is stored in the encrypted vault."
                : h.fingerprint
                ? `Pinned identity key: <span class="mono">${esc(h.fingerprint)}</span>`
                : h.conn === "winrm" && h.port === 5985
                ? "Connected over WinRM. Every message is encrypted with the login."
                : "The machine's identity key is pinned the first time PatchPilot connects."}
            </div>
            ${h.kind === "portainer" ? "" : `
              <div class="section-head" data-key="rights">
                <div class="row-sub">${accessText(h)}</div>
                <button class="btn sm" onclick="PP.checkAccess(${jsArg(h.name)}, this)">Check rights</button>
              </div>
            `}
            ${h.auth_type === "pct" ? "" : `
              <div class="btn-row">
                ${h.auth_type === "password" && h.conn !== "winrm" && !OWN_KEYS.includes(h.kind) ? `<button class="btn-acc" onclick="PP.adoptKey([${jsArg(h.name)}])">Switch to an SSH key</button>` : ""}
                <button class="btn" onclick="PP.openEditMachine(${jsArg(h.name)})">Edit connection</button>
              </div>
              ${h.auth_type === "password" && h.conn !== "winrm" && !OWN_KEYS.includes(h.kind) ? `<div class="row-sub">Switching installs a key that only PatchPilot has, checks that it works, then forgets the password.</div>` : ""}
            `}
          </div>

          <div class="card card-pad form-stack">
            <label class="strong" for="hostNotesInput">Notes</label>
            <textarea id="hostNotesInput" class="textarea" placeholder="Maintenance windows, what runs here, who to tell…"
              oninput="PP.draftNotes(${jsArg(h.name)}, this.value)">${esc(ui.notesDrafts.get(h.name) ?? h.notes)}</textarea>
            <div class="btn-row" style="justify-content:flex-end;">
              ${ui.notesDrafts.has(h.name) ? `<span class="small warn-text">Not saved yet</span>` : ""}
              <button class="btn sm" onclick="PP.saveHostNotes(${jsArg(h.name)})">Save notes</button>
            </div>
          </div>
        </div>
      `}
    `;
  }

  function accessText(h) {
    const a = h.access, who = `<span class="strong">${esc(a?.user || h.user)}</span>`;
    return {
      root: `Logs in as ${who}: full admin rights.`,
      sudo: `Logs in as ${who}, which can use sudo without a password.`,
      user: `Logs in as ${who} without admin rights. Updates, reboots and admin commands need ${h.kind === "windows" ? "an administrator account" : "root, or a user that can use sudo without a password"}.`,
    }[a?.level] || "Admin rights not checked yet. The next scan checks them.";
  }

  // ---------- 3. APPROVALS ----------
  const STATUS_PILL = {
    running: `<span class="status-text">${SPIN}Running…</span>`,
    done: `<span class="pill pill-ok">Completed</span>`,
    failed: `<span class="pill pill-bad">Failed</span>`,
    expired: `<span class="pill pill-neutral">Expired</span>`,
  };

  function viewApprovals() {
    const all = ui.state.pending || [];
    const pending = openRequests();
    const running = all.filter((p) => p.status === "running");
    const finished = all.filter((p) => p.status !== "pending" && p.status !== "running");
    const recent = finished.filter((p) => ui.approvedHere.has(p.id));
    const older = finished.length - recent.length;
    const items = [...pending, ...running, ...(ui.showApprovalHistory ? finished : recent)];

    return `
      <div class="page-head">
        <div>
          <h1 class="h2">Approvals</h1>
          <p class="sub">Requests from "Ask me" apps wait here for you. They expire after 15 minutes.</p>
        </div>
        <div class="btn-row">
          ${older > 0 ? `<button class="ghost-btn" aria-pressed="${ui.showApprovalHistory}" onclick="PP.toggleApprovalHistory()">${ui.showApprovalHistory ? "Hide history" : `Show history (${older})`}</button>` : ""}
          ${finished.length ? `<button class="btn" onclick="PP.clearFinishedApprovals()">Clear finished</button>` : ""}
          ${pending.length > 1 ? `<button class="btn-acc" onclick="PP.confirmApprove(${jsArg(pending.map((p) => p.id))})">Approve all (${pending.length})</button>` : ""}
        </div>
      </div>

      ${items.length === 0 ? `
        <div class="card" data-key="empty"><div class="empty-state">
          <div class="empty-title">Nothing to approve</div>
          <div class="empty-sub">When an AI app asks to patch or reboot a machine or to run a command, the request shows up here.</div>
        </div></div>
      ` : `
        <div class="form-stack" data-key="items">
          ${items.map((p) => {
            const isCmd = p.action === "command";
            const cmdOpen = isCmd || ui.expandedCmds.has(p.id);        // a command is always shown: it is what gets approved
            const outOpen = ui.expandedOutputs.has(p.id);
            const retry = !isCmd && (p.status === "failed" || p.status === "expired") && hostByName(p.host) && !requestFor(p.host, p.action);
            const title = esc(requestTitle(p));
            return `
              <article class="approval-card" data-key="${esc(p.id)}" aria-label="${title}">
                <div class="section-head">
                  <div class="row-text">
                    <h2 class="row-title" style="margin:0;">${title}</h2>
                    <div class="row-sub">Requested by ${esc(p.by)} · ${fmtDateTime(p.t)}</div>
                  </div>
                  ${p.status === "pending" ? expSpan(p) : STATUS_PILL[p.status] || `<span class="pill pill-neutral">${esc(p.status)}</span>`}
                </div>

                ${isCmd ? `
                  <div class="row-sub" data-key="as">
                    Runs as <span class="strong">${esc(p.run_as)}</span>${p.admin ? ` <span class="pill pill-warn">Admin rights</span>` : ""}
                    ${p.reason ? `<br />Reason given by ${esc(p.by)}: ${esc(p.reason)}` : ""}
                  </div>
                ` : ""}
                ${p.warn && (p.status === "pending" || p.status === "running") ? `<div class="warn-box">${esc(p.warn)}</div>` : ""}
                ${p.status === "pending" && p.action === "patch" && p.parent ? (p.will_snapshot
                  ? `<div class="info-box">A safety snapshot is taken on ${esc(p.parent)} first.</div>`
                  : `<div class="caution-box">Safety snapshots are off for this container, so this patch cannot be rolled back.</div>`) : ""}
                ${p.status === "failed" && p.tail ? `<div class="warn-box">${esc(p.tail.trim().split("\n").pop().slice(0, 240))}</div>` : ""}
                ${p.snapshot ? `
                  <div class="list-row" style="padding:8px 12px; background:var(--card2); border-radius:8px; border:none;">
                    <span class="row-sub">To undo, run this on the Proxmox host: <span class="mono" style="color:var(--ink);">${esc(p.snapshot)}</span></span>
                    <button class="btn sm" onclick="PP.copy(${jsArg(p.snapshot)}, 'Copied rollback command')">Copy</button>
                  </div>
                ` : ""}

                <div class="btn-row">
                  ${isCmd ? "" : `<button class="link-btn" aria-expanded="${cmdOpen}" onclick="PP.toggleCmd(${jsArg(p.id)})">${icon(cmdOpen ? "down" : "right", 12)} ${cmdOpen ? "Hide command" : "Show command"}</button>`}
                  ${p.tail ? `<button class="link-btn" aria-expanded="${outOpen}" onclick="PP.toggleOut(${jsArg(p.id)})">${icon(outOpen ? "down" : "right", 12)} ${outOpen ? "Hide output" : "Show output"}</button>` : ""}
                </div>
                ${cmdOpen ? `<pre class="code-box" data-key="cmd">$ ${esc(p.cmd)}</pre>` : ""}
                ${outOpen && p.tail ? `<pre class="code-box" data-key="out">${esc(p.tail)}</pre>` : ""}

                ${p.status === "pending" ? `
                  <div class="btn-row" data-key="decide" style="justify-content:flex-end;">
                    <button class="btn-danger" aria-label="Reject: ${title}" onclick="PP.rejectIds([${jsArg(p.id)}])">Reject</button>
                    <button class="btn-acc" aria-label="Approve and run: ${title}" onclick="PP.confirmApprove([${jsArg(p.id)}])">Approve and run</button>
                  </div>
                ` : retry ? `
                  <div class="btn-row" data-key="retry" style="justify-content:flex-end;">
                    <button class="btn" onclick="PP.${p.action === "reboot" ? "requestReboot" : "requestPatch"}([${jsArg(p.host)}])">Queue again</button>
                  </div>
                ` : ""}
              </article>
            `;
          }).join("")}
        </div>
      `}
    `;
  }

  // ---------- 4. AI ACCESS ----------
  const PRESETS = {
    readonly: { patch: "off", reboot: "off", command: "off", admin: false, approve: false },
    approve: { patch: "ask", reboot: "ask", command: "off", admin: false, approve: false },
    auto: { patch: "auto", reboot: "auto", command: "off", admin: false, approve: false },
  };
  const presetOf = (p) => Object.keys(PRESETS).find((k) => Object.entries(PRESETS[k]).every(([f, x]) => p[f] === x)) || "custom";
  const LEVEL_WORD = { off: "off", ask: "ask me", auto: "automatic" };
  const permSummary = (p) => [["Updates", p.patch], ["Reboots", p.reboot], ["Commands", p.command]]
    .map(([what, lvl]) => `${what}: <span class="${lvl === "auto" ? "warn-text" : lvl === "ask" ? "strong" : ""}">${LEVEL_WORD[lvl]}</span>`).join(" · ");

  // Everything a permission set opens up beyond "ask me first", in plain words. Empty = nothing to warn about.
  function permRisks(p) {
    const out = [];
    if (p.command === "auto" && p.admin) out.push("It gets full control of these machines without asking: it can change or delete anything, stop services and power them off. On a Proxmox host that includes every VM and container.");
    else if (p.command === "auto") out.push("Commands run without asking you first.");
    else if (p.command === "ask" && p.admin) out.push("Commands with admin rights can change or delete anything. Read each one before you approve it.");
    if (p.patch === "auto" || p.reboot === "auto") out.push(`${p.patch === "auto" ? (p.reboot === "auto" ? "Updates and reboots" : "Updates") : "Reboots"} run without asking you first.`);
    if (p.approve) out.push("It can approve waiting requests, its own included, so \"Ask me\" can be answered by the app instead of you.");
    return out;
  }

  function viewAi() {
    const agents = ui.state.agents || [];
    const mcp = ui.state.mcp || {};
    const urls = mcp.lan_urls || [];
    const netApps = agents.filter((a) => a.perms.network && !a.expired).length;
    return `
      <div class="page-head">
        <div>
          <h1 class="h2">AI Access</h1>
          <p class="sub">Choose which AI apps may use PatchPilot, from where, and what each one may do.</p>
        </div>
        ${agents.length ? `<div class="btn-row"><button class="btn-acc" onclick="PP.openConnectAiModal()">Connect AI app</button></div>` : ""}
      </div>

      ${mcp.error ? `
        <div class="warn-box" data-key="mcp-error">
          <div class="strong" style="color:inherit;">The MCP server did not start, so AI apps cannot connect.</div>
          <div class="detail mono">${esc(mcp.error)}</div>
          <div>Close PatchPilot, make sure no second copy is running, then open it again.</div>
        </div>
      ` : ""}
      <div class="card" data-key="mcp">
        <div class="list-row wrap" data-key="master">
          <div class="row-text" style="flex:1 1 260px;">
            <div class="row-title" id="mcpLabel">MCP server</div>
            <div class="row-sub">${mcp.enabled === false ? "Turned off. No AI app can connect. Your apps and their permissions are kept." : "Lets the AI apps below use PatchPilot."}</div>
          </div>
          <button class="switch" role="switch" aria-checked="${mcp.enabled !== false}" aria-labelledby="mcpLabel" onclick="PP.setMcp(${mcp.enabled === false}, this)"><span class="track" aria-hidden="true"></span>${mcp.enabled === false ? "Off" : "On"}</button>
        </div>
        ${mcp.enabled === false ? "" : `
        <div class="list-row wrap" data-key="status">
          <div class="row-main">
            ${dotHtml(mcp.error ? "dot-bad" : mcp.running ? "dot-ok" : "dot-warn")}
            <div class="row-text">
              <div class="row-title">${mcp.error ? "MCP server failed" : mcp.running ? "MCP server is running" : "MCP server is starting…"}</div>
              <div class="row-sub">On this PC: <span class="mono">${esc(mcp.url || "")}</span></div>
            </div>
          </div>
          <div class="row-right">
            ${mcp.url ? `<button class="btn sm" onclick="PP.copy(${jsArg(mcp.url)}, 'Copied server address')">Copy address</button>` : ""}
            <button class="btn sm" onclick="PP.testMcp(this)">Test server</button>
          </div>
        </div>
        ${mcp.running ? `
        <div class="list-row wrap" data-key="cert">
          <div class="row-main" style="flex:1 1 260px;">
            ${dotHtml(mcp.trusted ? "dot-ok" : "dot-warn")}
            <div class="row-text">
              <div class="row-title">Certificate</div>
              <div class="row-sub">${mcp.trusted ? "This PC trusts PatchPilot's certificate." : "This PC does not trust PatchPilot's own certificate yet. Claude Code and apps that use the address need that. The Claude desktop app and Antigravity do not."}</div>
            </div>
          </div>
          <div class="row-right">
            <button class="btn sm" onclick="PP.showCert(this)">Show file</button>
            ${mcp.trusted ? `<button class="ghost-btn sm" onclick="PP.setTrust(false, this)">Stop trusting</button>` : `<button class="btn sm" onclick="PP.setTrust(true, this)">Trust on this PC</button>`}
          </div>
        </div>` : ""}
        <div class="list-row wrap" data-key="net">
          <div class="row-text" style="flex:1 1 260px;">
            <div class="row-title" id="netLabel">Use from other devices</div>
            <div class="row-sub">${mcp.lan
              ? urls.length ? `On your network: <span class="mono">${esc(urls[0])}</span>${urls.length > 1 ? `<br />Also: <span class="mono">${esc(urls.slice(1).join(", "))}</span>` : ""}` : "This PC has no local network address right now."
              : "Off. Only AI apps on this PC can connect."}</div>
            ${mcp.lan ? `<div class="row-sub">Allowed: <span class="mono">${esc((mcp.allow || []).join(", "))}</span></div>
            <div class="row-sub">${{ on: "Everyone else gets no answer (Windows Firewall).",
              old: "<strong>The Windows Firewall rules are for an older list.</strong> Choose Edit and Save to renew them.",
              disabled: "<strong>Windows Firewall is turned off</strong>, so a port scan can see that something is here. Others are still dropped without a word." }[mcp.firewall]
              || "Others are dropped without a word, but a port scan can see an open port. Choose Edit to make it silent."}</div>` : ""}
          </div>
          <div class="row-right">
            ${urls.length ? `<button class="btn sm" onclick="PP.copy(${jsArg(urls[0])}, 'Copied network address')">Copy address</button>` : ""}
            ${mcp.lan ? `<button class="btn sm" aria-label="Edit allowed addresses" onclick="PP.editNetwork()">Edit</button>` : ""}
            <button class="switch" role="switch" aria-checked="${Boolean(mcp.lan)}" aria-labelledby="netLabel" onclick="PP.setNetwork(${!mcp.lan}, this)"><span class="track" aria-hidden="true"></span>${mcp.lan ? "On" : "Off"}</button>
          </div>
        </div>
        ${mcp.lan ? `
          <div class="list-row" data-key="net-help">
            <ul class="plain-list row-sub">
              <li>${netApps ? `${plural(netApps, "app")} may connect from other devices.` : `No app may connect from other devices yet. Turn it on for an app under Permissions.`}</li>
              <li>Copy the certificate file (Show file, above) to each device once and let it trust the file. On Windows: open the file, choose Install Certificate, Current User, and the store "Trusted Root Certification Authorities".</li>
              <li>If Windows asks about the firewall, allow private networks. If a device still cannot connect, that is the first thing to check.</li>
              <li>PatchPilot must be open. ${ui.state.mcp_keep ? "The MCP server stays available for a while after the app locks" : "The MCP server locks together with the app"}; change that in Settings under Lock the MCP server.</li>
            </ul>
          </div>
        ` : ""}
        <div class="list-row wrap" data-key="http">
          <div class="row-text" style="flex:1 1 260px;">
            <div class="row-title" id="httpLabel">Old HTTP address</div>
            <div class="row-sub">${mcp.http_error ? `Did not start: ${esc(mcp.http_error)}` : mcp.http
              ? `<span class="mono">${esc(mcp.http_url || "")}</span> still works, on this PC only, for apps connected before HTTPS. Connect those apps again, then turn this off.`
              : "Off. Apps can connect over HTTPS only."}</div>
          </div>
          <button class="switch" role="switch" aria-checked="${Boolean(mcp.http)}" aria-labelledby="httpLabel" onclick="PP.setHttp(${!mcp.http}, this)"><span class="track" aria-hidden="true"></span>${mcp.http ? "On" : "Off"}</button>
        </div>`}
      </div>

      <section class="section" data-key="apps">
        <h2 class="section-label">Connected apps (${agents.length})</h2>
        <div class="card">
          ${agents.length === 0 ? `
            <div class="empty-state">
              <div class="empty-title">No AI apps connected</div>
              <div class="empty-sub">Connect Claude, Antigravity or any other MCP client. Each app gets its own token, which you can limit or revoke.</div>
              <div class="btn-row"><button class="btn-acc" onclick="PP.openConnectAiModal()">Connect AI app</button></div>
            </div>
          ` : agents.map((a) => {
            const daysLeft = Math.ceil((a.expires - nowSec()) / 86400);
            return `
              <div class="list-row wrap" data-key="${esc(a.id)}">
                <div class="row-text" style="flex:1 1 280px;">
                  <div class="row-title">
                    <span>${esc(a.name)}</span>
                    ${a.expired ? `<span class="pill pill-bad">Expired</span>` : daysLeft <= 7 ? `<span class="pill pill-warn">Expires in ${plural(daysLeft, "day")}</span>` : ""}
                    ${a.perms.admin ? `<span class="pill pill-warn">Admin rights</span>` : ""}
                    ${a.perms.approve ? `<span class="pill pill-warn">Can approve</span>` : ""}
                    ${a.perms.network ? `<span class="pill pill-neutral">Other devices</span>` : ""}
                  </div>
                  <div class="row-sub">${permSummary(a.perms)}</div>
                  <div class="row-sub">${a.hosts === "*" ? "All machines" : esc((a.hosts || []).join(", ") || "No machines")} · ${a.expired ? "expired" : "expires"} ${fmtDate(a.expires)}</div>
                </div>
                <div class="row-right">
                  ${a.expired ? `<span class="small muted">Revoke it and connect again</span>` : `<button class="btn sm" aria-label="Permissions of ${esc(a.name)}" onclick="PP.openPermissions(${jsArg(a.id)})">Permissions</button>`}
                  <button class="ghost-btn danger sm" aria-label="Revoke ${esc(a.name)}" onclick="PP.revokeAgent(${jsArg(a.id)}, ${jsArg(a.name)})">Revoke</button>
                </div>
              </div>
            `;
          }).join("")}
        </div>
      </section>

      <div class="card card-pad" data-key="limits">
        <div class="row-sub" style="line-height:1.65;">
          Every app can look: list machines, scan them and see snapshots. Everything else is off, asks you, or runs by itself, as you set it.<br />
          PatchPilot never gives an app your stored passwords and keys, and no app can change its own permissions.
        </div>
      </div>
    `;
  }

  // ---------- Permission editor (used by Permissions and Connect AI app) ----------
  // Draws into #id and keeps the choice in memory until it is saved. network: false leaves that row out (asked elsewhere).
  function permEditor(id, initial, { network = true, onChange = () => {} } = {}) {
    const p = { ...initial };
    const box = $(id);
    const level = (key, title, text) => `
      <div class="perm-row">
        <div class="row-text"><div class="strong" id="${id}_${key}">${title}</div><div class="row-sub">${text}</div></div>
        <div class="seg" role="group" aria-labelledby="${id}_${key}">
          ${[["off", "Off"], ["ask", "Ask me"], ["auto", "Automatic"]].map(([lvl, lbl]) => `<button type="button" data-perm="${key}" data-level="${lvl}" class="${p[key] === lvl ? "active" : ""} ${lvl === "auto" ? "risky" : ""}" aria-pressed="${p[key] === lvl}">${lbl}</button>`).join("")}
        </div>
      </div>`;
    const flag = (key, title, text, disabled = false) => `
      <div class="perm-row">
        <div class="row-text"><div class="strong" id="${id}_${key}">${title}</div><div class="row-sub">${text}</div></div>
        <button type="button" class="switch" role="switch" data-flag="${key}" aria-checked="${p[key]}" aria-labelledby="${id}_${key}" ${disabled ? "disabled" : ""}><span class="track" aria-hidden="true"></span>${p[key] ? "On" : "Off"}</button>
      </div>`;
    function draw() {
      const risks = permRisks(p);
      const tpl = document.createElement("template");
      tpl.innerHTML = `
        <div class="perm-row">
          <div class="row-text"><div class="strong" id="${id}_preset">Quick choice</div></div>
          <div class="seg" role="group" aria-labelledby="${id}_preset">
            ${[["readonly", "Look only"], ["approve", "Ask me"], ["auto", "Automatic updates"]].map(([k, lbl]) => `<button type="button" data-preset="${k}" class="${presetOf(p) === k ? "active" : ""}" aria-pressed="${presetOf(p) === k}">${lbl}</button>`).join("")}
          </div>
        </div>
        ${level("patch", "Install updates", "Patch machines and find new containers.")}
        ${level("reboot", "Reboot machines", "Restart only, never power off.")}
        ${level("command", "Run commands", "Any shell command, for everything PatchPilot has no button for.")}
        ${flag("admin", "Admin rights for commands", p.command === "off" ? "Turn on Run commands first." : "Commands may use root or sudo. When off, they run without admin rights, even where PatchPilot logs in as root.", p.command === "off")}
        ${flag("approve", "Approve requests", "The app may approve or reject waiting requests for you, for example when you tell it to from another device.")}
        ${network ? flag("network", "Use from other devices", ui.state?.mcp?.lan ? "The token also works from your local network." : "The token also works from your local network, once that is turned on under AI Access.") : ""}
        <div class="${risks.length ? "caution-box" : "hidden"}" data-key="risks" role="status">${risks.map((r) => `<div>${esc(r)}</div>`).join("")}</div>
      `;
      patchChildren(box, tpl.content);
    }
    box.classList.add("perm-editor");
    box.addEventListener("click", (e) => {
      const b = e.target.closest("button");
      if (!b || b.disabled) return;
      if (b.dataset.preset) Object.assign(p, PRESETS[b.dataset.preset]);
      else if (b.dataset.perm) p[b.dataset.perm] = b.dataset.level;
      else if (b.dataset.flag) p[b.dataset.flag] = !p[b.dataset.flag];
      if (p.command === "off") p.admin = false;
      draw();
      onChange(p);
    });
    draw();
    return p;
  }
  // ---------- 5. SNAPSHOTS ----------
  function viewSnapshots() {
    const snaps = ui.state.snapshots || [];
    const ours = snaps.filter((s) => s.ours).length;
    const theirs = snaps.length - ours;
    const status = ui.state.snap_status || "";
    const working = (ui.state.busy || []).some((b) => /snapshot/i.test(b));
    const hasProxmox = (ui.state.hosts || []).some((h) => h.kind === "proxmox");
    const failed = status.startsWith("Could not");
    const allSel = ours > 0 && ui.selectedSnaps.size === ours;

    return `
      <div class="page-head">
        <div>
          <h1 class="h2">Safety snapshots</h1>
          <p class="sub">See which VMs and containers have snapshots, and delete old ones that PatchPilot took before patching. Your own are never touched.</p>
        </div>
        ${hasProxmox && (snaps.length || status) ? `<div class="btn-row"><button class="btn" ${working ? "disabled" : ""} onclick="PP.findSnapshots()">${working ? "Working…" : "Refresh list"}</button></div>` : ""}
      </div>

      ${failed ? `<div class="warn-box" data-key="snap-error">${esc(status)}${explain(status) ? `<div>${esc(explain(status))}</div>` : ""}</div>` : ""}

      ${ours ? `
        <div class="toolbar" data-key="toolbar">
          <div class="btn-row">
            <label class="small muted" for="snapDays">Older than</label>
            <input id="snapDays" type="number" min="0" max="365" value="${ui.snapDays}" class="input" style="width:72px;" oninput="PP.setSnapDays(this.value)" />
            <span class="small muted">days</span>
            <button class="btn sm" onclick="PP.selectOldSnaps()">Select these</button>
          </div>
          <button class="btn-danger sm" ${ui.selectedSnaps.size === 0 || working ? "disabled" : ""} onclick="PP.confirmDeleteSnaps()">Delete selected (${ui.selectedSnaps.size})</button>
        </div>
      ` : ""}

      <div class="card" data-key="list">
        ${snaps.length === 0 ? `
          <div class="empty-state">
            ${!hasProxmox ? `
              <div class="empty-title">No Proxmox host yet</div>
              <div class="empty-sub">Safety snapshots are taken on Proxmox before a container is patched. Add your Proxmox host to use them.</div>
              <div class="btn-row"><button class="btn-acc" onclick="PP.openAddMachine()">Add machine</button></div>
            ` : working ? `
              <div class="empty-title">${SPIN} Looking for snapshots…</div>
              <div class="empty-sub">PatchPilot is asking your Proxmox hosts.</div>
            ` : status && !failed ? `
              <div class="empty-title">No snapshots found</div>
              <div class="empty-sub">There is nothing to clean up.</div>
            ` : `
              <div class="empty-title">Snapshots are not loaded yet</div>
              <div class="empty-sub">PatchPilot looks them up on your Proxmox hosts when you ask.</div>
              <div class="btn-row"><button class="btn-acc" onclick="PP.findSnapshots()">Find snapshots</button></div>
            `}
          </div>
        ` : `
          <div class="list-row list-head" data-key="head">
            <div class="row-main">
              ${ours ? `<label class="check"><input type="checkbox" aria-label="Select all PatchPilot snapshots" data-some="${ui.selectedSnaps.size > 0 && !allSel ? 1 : 0}" ${allSel ? "checked" : ""} onchange="PP.selectAllSnaps(this.checked)" /></label>` : ""}
              <span>${ours} by PatchPilot · ${theirs} protected${status && !failed && !/^Deleted/.test(status) ? ` · ${esc(status)}` : ""}</span>
            </div>
          </div>
          ${snaps.map((r) => {
            const key = `${r.guest}/${r.snap}`;
            return `
              <div class="list-row ${r.ours ? "" : "dimmed"}" data-key="${esc(key)}">
                <div class="row-main">
                  ${r.ours
                    ? `<label class="check"><input type="checkbox" aria-label="Select ${esc(r.snap)} of ${esc(r.guest)}" ${ui.selectedSnaps.has(key) ? "checked" : ""} onchange="PP.toggleSnapSel(${jsArg(key)}, this.checked)" /></label>`
                    : `<span class="check faint" style="cursor:default;">${icon("lock")}</span>`}
                  <div class="row-text">
                    <div class="row-title mono">${esc(r.snap)}</div>
                    <div class="row-sub">${esc(r.guest)} on ${esc(r.parent)}${r.t ? ` · ${fmtDateTime(r.t)}` : ""}</div>
                  </div>
                </div>
                <div class="row-right">
                  ${r.t ? `<span class="small muted">${relSpan(r.t)}</span>` : ""}
                  ${r.ours ? "" : `<span class="pill pill-ok">Protected</span>`}
                </div>
              </div>
            `;
          }).join("")}
        `}
      </div>
    `;
  }

  // ---------- Backup dialogs ----------
  function openExport() {
    openModal("Export an encrypted backup", "The file holds your stored logins, so it is always encrypted.", `
      <form id="bxForm" class="form-stack" novalidate>
        <div><label class="field-label" for="bx_master">Your master passphrase</label>
          <input id="bx_master" type="password" class="input" autocomplete="off" /></div>
        <div class="form-grid">
          <div><label class="field-label" for="bx_pw">New password for this file</label>
            <input id="bx_pw" type="password" class="input" autocomplete="off" /></div>
          <div><label class="field-label" for="bx_pw2">Repeat it</label>
            <input id="bx_pw2" type="password" class="input" autocomplete="off" /></div>
        </div>
        ${placeField("bx_dir", "Save in folder", ui.state.backup_dir, "The usual folder for this is in Settings under Folders.")}
        <div class="caution-box">Without this password nobody can open the file, not even you. Use at least 12 characters.</div>
        <div id="bx_err" class="err-text" role="alert"></div>
        <div class="btn-row" style="justify-content:flex-end;"><button id="bx_go" type="submit" class="btn-acc">Export</button></div>
      </form>`);
    wireBrowse($("bxForm"));
    $("bxForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const v = (id) => $(id).value;
      const stop = (id, msg) => { fieldError(id, msg); $(id).focus(); };
      if (!v("bx_master")) return stop("bx_master", "Enter your master passphrase.");
      if (v("bx_pw").length < 12) return stop("bx_pw", "Use at least 12 characters.");
      if (v("bx_pw") !== v("bx_pw2")) return stop("bx_pw2", "The two passwords do not match.");
      $("bx_err").textContent = "";
      try {
        const r = await withBusy($("bx_go"), "Encrypting…", () => api("POST", "/api/backup/export", { master: v("bx_master"), password: v("bx_pw"), folder: v("bx_dir") }));
        openModal("Backup saved", "", `<div class="form-stack">
          <div class="info-box"><span class="mono" style="overflow-wrap:anywhere;">${esc(r.path)}</span></div>
          <p class="row-sub" style="margin:0;">Copy it to another drive or PC. A backup on the same drive is lost together with the drive.</p>
          <div class="btn-row" style="justify-content:flex-end;"><button class="btn" onclick="PP.showBackup()">Show file</button><button class="btn-acc" onclick="PP.closeModal()">Done</button></div></div>`);
      } catch (ex) { if ($("bx_err")) $("bx_err").textContent = ex.message; }
      return undefined;
    });
  }

  // Into the vault that is open. On a new PC the welcome guide does this.
  function openImport() {
    let file = "", seen = null;
    openModal("Import a backup", "Choose a .ppbackup file that PatchPilot exported.", `
      <form id="biForm" class="form-stack" novalidate>
        <div><label class="field-label" for="bi_file">Backup file</label><input id="bi_file" type="file" accept=".ppbackup" class="input" /></div>
        <div><label class="field-label" for="bi_pw">Password of this file</label><input id="bi_pw" type="password" class="input" autocomplete="off" /></div>
        <div id="bi_more" class="form-stack hidden"></div>
        <div id="bi_err" class="err-text" role="alert"></div>
        <div class="btn-row" style="justify-content:flex-end;"><button id="bi_go" type="submit" class="btn-acc">Open backup</button></div>
      </form>`);
    const again = () => { seen = null; $("bi_more").classList.add("hidden"); $("bi_go").textContent = "Open backup"; $("bi_err").textContent = ""; };
    $("bi_pw").addEventListener("input", again);
    $("bi_file").addEventListener("change", again);
    $("biForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const stop = (id, msg) => { fieldError(id, msg); $(id).focus(); };
      const password = $("bi_pw").value;
      $("bi_err").textContent = "";
      try {
        if (!seen) {
          const f = $("bi_file").files[0];
          if (!f) return stop("bi_file", "Choose a backup file.");
          if (f.size > 30e6) return stop("bi_file", "This is too large to be a PatchPilot backup.");
          if (!password) return stop("bi_pw", "Enter the password of this file.");
          file = await readFile(f);
          seen = (await withBusy($("bi_go"), "Opening…", () => api("POST", "/api/backup/inspect", { file, password }))).result;
          const s = seen;
          $("bi_more").innerHTML = `
            ${backupSummary(s)}
            <fieldset class="fieldset">
              <legend class="field-label">How to import</legend>
              <label class="checkbox-label"><input type="radio" name="bi_mode" value="add" checked /><span>Add what is missing here: machines, folders and notes. Nothing here changes.</span></label>
              <label class="checkbox-label"><input type="radio" name="bi_mode" value="replace" /><span>Replace everything here with the backup, also AI apps and settings. Your master passphrase stays.</span></label>
            </fieldset>
            ${s.apps.length ? `<p class="row-sub" style="margin:0;">AI apps on another PC have to be connected again there.</p>` : ""}`;
          $("bi_more").classList.remove("hidden");
          $("bi_go").textContent = "Import";
          $("bi_go").focus();
          return undefined;
        }
        const body = { file, password, mode: document.querySelector("input[name=bi_mode]:checked").value };
        const n = (ui.state.hosts || []).length;
        if (body.mode === "replace" && $("bi_go").dataset.sure !== "1") {
          $("bi_go").dataset.sure = "1";
          $("bi_go").textContent = "Yes, replace everything";
          $("bi_err").textContent = `This removes the ${plural(n, "machine")} stored here now. A copy of the vault is kept beside it.`;
          return undefined;
        }
        const r = (await withBusy($("bi_go"), "Importing…", () => api("POST", "/api/backup/import", body))).result;
        closeModal();
        toast(`${plural(r.added, "machine")} imported${r.skipped.length ? `, ${r.skipped.length} already here` : ""}`);
      } catch (ex) { if ($("bi_err")) $("bi_err").textContent = ex.message; else toast(ex.message, "bad"); }
      return undefined;
    });
    $("biForm").addEventListener("change", (e) => { if (e.target.name === "bi_mode") { delete $("bi_go").dataset.sure; $("bi_go").textContent = "Import"; $("bi_err").textContent = ""; } });
  }

  // Moves the vault, and chooses where new backups and the log go
  function openFolders() {
    openModal("Change folders", "The vault moves to its new folder. The old file is removed only after the new one has been checked.", `
      <form id="flForm" class="form-stack" novalidate>
        ${placeFields("fl", ui.state.folders)}
        <div id="fl_err" class="err-text" role="alert"></div>
        <div class="btn-row" style="justify-content:space-between;">
          <button type="button" id="fl_std" class="ghost-btn flush">Use the standard folders</button>
          <button id="fl_go" type="submit" class="btn-acc">Save</button>
        </div>
      </form>`, dirtyGuard("flForm"));
    trackDirty("flForm");
    wireBrowse($("flForm"));
    watchPlaces("fl");
    $("fl_std").addEventListener("click", () => { usePlaces("fl", ui.state.standard_folders); $("flForm").dataset.dirty = "1"; });
    $("flForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("fl_err").textContent = "";
      try {
        const r = await withBusy($("fl_go"), "Saving…", async () => {
          const full = await checkPlaces("fl");
          if (!full) return null;
          const changed = Object.fromEntries(Object.entries(full).filter(([id, path]) => path !== ui.state.folders[id]));
          return Object.keys(changed).length ? api("POST", "/api/folders", changed) : {};
        });
        if (!r) return;
        closeModal();
        if (r.left?.length) toast(`Saved, but the old vault file is still there: ${r.left.join(", ")}. Delete it yourself.`, "bad");
        else toast("Folders saved");
      } catch (ex) { if ($("fl_err")) $("fl_err").textContent = ex.message; else toast(ex.message, "bad"); }
    });
  }

  // Which devices may reach the MCP server; also turns the access on
  function openNetwork() {
    const mcp = ui.state.mcp || {};
    openModal(mcp.lan ? "Allowed devices" : "Use from other devices", "Only these addresses can reach the MCP server. This PC always can.", `
      <form id="nwForm" class="form-stack" novalidate>
        <div><label class="field-label" for="nw_list">Allowed addresses</label>
          <textarea id="nw_list" class="textarea mono" spellcheck="false" placeholder="10.0.0.8">${esc((mcp.allow || []).join("\n"))}</textarea>
          <div class="field-hint">One per line. Write 10.0.0.8 for one device, or 10.0.0.0/24 for a whole network. Give the device a fixed address in your router, so it does not change.</div></div>
        <label class="checkbox-label"><input id="nw_silent" type="checkbox" checked /><span>Give everyone else no answer at all, so a port scan finds nothing. This sets Windows Firewall rules; Windows asks for administrator approval.</span></label>
        <p class="row-sub" style="margin:0;">Allowed devices still need a token that may be used from other devices, and must trust PatchPilot's certificate once.</p>
        <div id="nw_err" class="err-text" role="alert"></div>
        <div class="btn-row" style="justify-content:flex-end;"><button id="nw_go" type="submit" class="btn-acc">${mcp.lan ? "Save" : "Turn on"}</button></div>
      </form>`);
    $("nwForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const allow = $("nw_list").value.split(/[\s,;]+/).filter(Boolean);
      if (!allow.length) { fieldError("nw_list", "Enter at least one address."); $("nw_list").focus(); return; }
      $("nw_err").textContent = "";
      try {
        await withBusy($("nw_go"), $("nw_silent").checked ? "Answer Windows…" : "Saving…", () => api("POST", "/api/mcp/network", { enabled: true, allow, silent: $("nw_silent").checked }));
        closeModal();
        toast("Only the allowed addresses can reach the MCP server");
      } catch (ex) { if ($("nw_err")) $("nw_err").textContent = ex.message; else toast(ex.message, "bad"); }
    });
  }

  const KEEP = [[0, "Together with the app"], [30, "30 minutes after the app"], [60, "1 hour after the app"], [240, "4 hours after the app"], [480, "8 hours after the app"], [1440, "1 day after the app"], [10080, "7 days after the app"], [-1, "Only when PatchPilot closes"]];

  // ---------- 6. SETTINGS ----------
  function viewSettings() {
    const st = ui.state;
    const mem = st.memory || [];
    const audit = st.audit || [];
    const alerts = st.alerts || [];
    const unread = alerts.filter((a) => !a.ack).length;
    const tab = (id, label) => `<button class="${ui.settingsTab === id ? "active" : ""}" aria-pressed="${ui.settingsTab === id}" onclick="PP.setSettingsTab('${id}')">${label}</button>`;
    const auditShown = ui.showAllAudit ? audit : audit.slice(0, 50);
    const alertsShown = ui.showAllAudit ? alerts : alerts.slice(0, 20);

    return `
      <div>
        <h1 class="h2">Settings</h1>
        <p class="sub">Appearance, vault protection, notes for your AI apps, and what has happened.</p>
      </div>

      <div class="seg" style="align-self:flex-start;" role="group" aria-label="Settings section" data-key="tabs">
        ${tab("vault", "Vault and app")}
        ${tab("memory", `AI notes (${mem.length})`)}
        ${tab("audit", `Alerts and audit${unread ? ` (${unread} unread)` : ""}`)}
      </div>

      ${ui.settingsTab === "vault" ? `
        <div class="card" data-key="vault">
          <div class="list-row wrap">
            <div class="row-text"><div class="row-title">Theme</div></div>
            <div class="seg" role="group" aria-label="Theme">
              ${[["dark", "Ronin dark"], ["light", "Warm light"]].map(([id, lbl]) => `<button class="${st.theme === id ? "active" : ""}" aria-pressed="${st.theme === id}" onclick="PP.setTheme('${id}')">${lbl}</button>`).join("")}
            </div>
          </div>
          <div class="list-row wrap">
            <div class="row-text">
              <div class="row-title" id="splitLabel">Split view while working</div>
              <div class="row-sub">Shows the live terminal on the right half while scans, patches or AI apps are at work</div>
            </div>
            <button class="switch" role="switch" aria-checked="${st.split_view}" aria-labelledby="splitLabel" onclick="PP.setSplit(${!st.split_view})"><span class="track" aria-hidden="true"></span>${st.split_view ? "On" : "Off"}</button>
          </div>
          <div class="list-row wrap">
            <div class="row-text">
              <div class="row-title">Lock the app automatically</div>
              <div class="row-sub">When you have not used PatchPilot for this long. Opening it again needs your master passphrase.</div>
            </div>
            <div class="seg" role="group" aria-label="Lock automatically after">
              ${[15, 30, 60, 0].map((m) => `<button class="${st.autolock === m ? "active" : ""} ${m === 0 ? "risky" : ""}" aria-pressed="${st.autolock === m}" onclick="PP.setAutolock(${m})">${m === 0 ? "Never" : `${m} min`}</button>`).join("")}
            </div>
          </div>
          <div class="list-row wrap">
            <div class="row-text" style="flex:1 1 260px;">
              <div class="row-title" id="keepLabel">Lock the MCP server</div>
              <div class="row-sub">${st.mcp_keep
                ? "AI apps go on working while this window is locked. Requests that ask you wait until you unlock it. Running work is finished before the MCP server locks."
                : "The MCP server locks together with the app, so AI apps stop working then. Running work is finished first."}</div>
            </div>
            <select class="select" style="width:auto;" aria-labelledby="keepLabel" onchange="PP.setKeep(Number(this.value), this)">
              ${KEEP.map(([m, lbl]) => `<option value="${m}" ${st.mcp_keep === m ? "selected" : ""}>${lbl}</option>`).join("")}
            </select>
          </div>
          <div class="list-row">
            <div class="row-text">
              <div class="row-title">Lock now</div>
              <div class="row-sub">Ctrl+L does the same.</div>
            </div>
            <button class="btn sm" onclick="PP.lockVault()">Lock</button>
          </div>
        </div>
        <div class="card" data-key="folders">
          <div class="list-row">
            <div class="row-text">
              <div class="row-title">Folders</div>
              <div class="row-sub">Where PatchPilot keeps the vault, new backups and the log.</div>
            </div>
            <div class="row-right">
              <button class="btn sm" onclick="PP.openLogFile()">Open log</button>
              <button class="btn sm" onclick="PP.changeFolders()">Change</button>
            </div>
          </div>
          <dl class="facts">
            ${[["Vault", st.vault_path], ["Backups", st.folders?.backups], ["Log file", st.log_path]].map(([k, v]) => `<div class="fact"><dt>${k}</dt><dd class="mono">${esc(v)}</dd></div>`).join("")}
          </dl>
        </div>
        <div class="card" data-key="backup">
          <div class="list-row wrap">
            <div class="row-text" style="flex:1 1 260px;">
              <div class="row-title">Backup</div>
              <div class="row-sub">Save machines, logins, folders, notes, AI apps and settings to one encrypted file, or bring them in from another PC. Only PatchPilot can open the file, and only with its password.</div>
            </div>
            <div class="row-right">
              <button class="btn sm" onclick="PP.exportBackup()">Export</button>
              <button class="btn sm" onclick="PP.importBackup()">Import</button>
            </div>
          </div>
        </div>
        <div class="card" data-key="guide">
          <div class="list-row">
            <div class="row-text">
              <div class="row-title">Welcome guide</div>
              <div class="row-sub">How PatchPilot works with AI apps, what it can do and what you can ask.</div>
            </div>
            <button id="btnOpenGuide" class="btn sm" onclick="PP.openGuide()">Open</button>
          </div>
        </div>
        <div class="card card-pad" data-key="keys">
          <div class="strong">Keyboard shortcuts</div>
          <dl class="shortcuts">
            <dt><kbd>Ctrl K</kbd></dt><dd>Find a machine</dd>
            <dt><kbd>Ctrl \`</kbd></dt><dd>Show or hide the live log</dd>
            <dt><kbd>Ctrl B</kbd></dt><dd>Minimize or expand the sidebar</dd>
            <dt><kbd>Ctrl L</kbd></dt><dd>Lock the vault</dd>
            <dt><kbd>Alt ←</kbd></dt><dd>Go back</dd>
            <dt><kbd>Esc</kbd></dt><dd>Close a menu or dialog</dd>
          </dl>
        </div>
        ${st.version ? `<p class="small faint" style="margin:0;" data-key="version">PatchPilot ${esc(st.version)}</p>` : ""}
      ` : ui.settingsTab === "memory" ? `
        <div class="form-stack" data-key="memory">
          <div>
            <label class="field-label" for="newMemoryInput">New note</label>
            <div style="display:flex; gap:8px;">
              <input id="newMemoryInput" class="input" placeholder="e.g. Patch the router only after 23:00"
                onkeydown="if(event.key==='Enter' &amp;&amp; !event.isComposing){event.preventDefault();PP.addMemory();}" />
              <button class="btn-acc" onclick="PP.addMemory()">Add note</button>
            </div>
            <div class="field-hint">Every connected AI app can read these notes and add its own. Do not put passwords here.</div>
          </div>
          <div class="card">
            ${mem.length === 0 ? `
              <div class="empty-state">
                <div class="empty-title">No notes yet</div>
                <div class="empty-sub">Write down anything your AI apps should know, such as when a machine may be patched.</div>
              </div>
            ` : mem.map((m) => `
              <div class="list-row" data-key="m:${m.idx}:${esc(m.text)}">
                <div class="row-text"><div style="overflow-wrap:anywhere;">${esc(m.text)}</div></div>
                <button class="ghost-btn danger sm" aria-label="Remove note: ${esc(m.text.slice(0, 60))}" onclick="PP.deleteMemory(${m.idx})">Remove</button>
              </div>
            `).join("")}
          </div>
        </div>
      ` : `
        <div class="form-stack" data-key="audit" style="gap:26px;">
          <section class="section">
            <div class="section-head">
              <h2 class="section-label">Alerts (${alerts.length})</h2>
              ${unread ? `<button class="link-btn" onclick="PP.ackAlert(null)">Mark all as read</button>` : ""}
            </div>
            <div class="card">
              ${alerts.length === 0 ? `
                <div class="empty-state"><div class="empty-sub">No alerts so far.</div></div>
              ` : alertsShown.map((a) => `
                <div class="list-row ${a.ack ? "dimmed" : ""}" data-key="al:${a.idx}">
                  <div class="row-main">
                    ${dotHtml(a.ack ? "dot-muted" : a.level === "high" ? "dot-bad" : a.level === "warn" || a.level === "medium" ? "dot-warn" : "dot-muted")}
                    <div class="row-text">
                      <div class="row-title">${esc(a.host === "*" ? "Blocked request" : a.host)} <span class="small faint" style="font-weight:400;">${fmtDateTime(a.t)}</span></div>
                      <div class="row-sub">${esc(a.msg)}</div>
                    </div>
                  </div>
                  ${!a.ack ? `<button class="ghost-btn sm" onclick="PP.ackAlert(${a.idx})">Mark as read</button>` : ""}
                </div>
              `).join("")}
            </div>
          </section>

          <section class="section">
            <h2 class="section-label">Audit trail</h2>
            <div class="card">
              ${audit.length === 0 ? `
                <div class="empty-state"><div class="empty-sub">Nothing recorded yet.</div></div>
              ` : auditShown.map((e) => `
                <div class="list-row" style="padding-top:9px; padding-bottom:9px;">
                  <div class="row-main">
                    <span class="small faint num nowrap" style="width:112px; flex-shrink:0;">${fmtDateTime(e.t)}</span>
                    <span style="font-size:13px; overflow-wrap:anywhere;">${esc(e.e)}</span>
                  </div>
                </div>
              `).join("")}
            </div>
            ${auditShown.length < audit.length || alertsShown.length < alerts.length
              ? `<div><button class="btn sm" onclick="PP.showAllAudit()">Show older entries</button></div>` : ""}
          </section>
        </div>
      `}
    `;
  }

  // ---------- Token form (used by the welcome guide and by Connect AI app) ----------

  function tokenFormHtml(prefix) {
    const hosts = ui.state?.hosts || [];
    return `
      <div id="${prefix}_form" class="form-stack">
        <div class="form-grid">
          <div>
            <label class="field-label" for="${prefix}_tool">AI app</label>
            <select id="${prefix}_tool" class="select">
              <option value="Antigravity">Antigravity</option>
              <option value="Claude Code">Claude Code</option>
              <option value="Claude desktop app">Claude desktop app</option>
              <option value="Other / generic">Another MCP client</option>
            </select>
          </div>
          <div>
            <label class="field-label" for="${prefix}_days">Valid for (days)</label>
            <input id="${prefix}_days" type="number" min="1" max="365" value="90" class="input" />
          </div>
        </div>
        <div>
          <label class="field-label" for="${prefix}_where">Where it runs</label>
          <select id="${prefix}_where" class="select">
            <option value="here" selected>On this PC</option>
            <option value="network">On another device in my network</option>
          </select>
          <div id="${prefix}_netoff" class="caution-box hidden" role="status" style="margin-top:8px;">Access from other devices is still off. Turn it on at the top of AI Access before you use this app.</div>
        </div>
        <div>
          <label class="field-label" for="${prefix}_policy">What it may do</label>
          <select id="${prefix}_policy" class="select">
            <option value="approve" selected>Ask me: updates and reboots wait for my approval</option>
            <option value="readonly">Look only: scan and see, no changes</option>
            <option value="auto">Automatic updates: patch and reboot without asking</option>
            <option value="custom">Choose each permission, including commands…</option>
          </select>
          <div id="${prefix}_perms" class="hidden" style="margin-top:8px;"></div>
          <div id="${prefix}_full" class="caution-box hidden" role="alert" style="margin-top:8px;">Updates and reboots run without asking you first.</div>
        </div>
        ${hosts.length ? `
          <fieldset class="fieldset">
            <legend class="field-label">Machines it may use</legend>
            <label class="checkbox-label"><input type="radio" name="${prefix}_scope" value="all" checked /><span>All machines, including ones you add later</span></label>
            <label class="checkbox-label"><input type="radio" name="${prefix}_scope" value="some" /><span>Only the ones I choose</span></label>
            <div id="${prefix}_hosts" class="pick-list hidden">
              ${hosts.map((h) => `<label class="checkbox-label" ${h.parent ? 'style="padding-left:22px;"' : ""}><input type="checkbox" value="${esc(h.name)}" /><span>${esc(h.name)}</span></label>`).join("")}
            </div>
          </fieldset>
        ` : `<p class="row-sub" style="margin:0;">It may use every machine you add. To limit it, add your machines first and connect the app under AI Access.</p>`}
        <div id="${prefix}_err" class="field-err hidden" role="alert"></div>
        <div class="btn-row"><button id="${prefix}_create" type="button" class="btn-acc">Create token</button></div>
      </div>
      <div id="${prefix}_result" class="hidden form-stack">
        <div id="${prefix}_status"></div>
        <div id="${prefix}_trust" class="card list-row wrap hidden">
          <div class="row-text" style="flex:1 1 240px;">
            <div class="row-title">First, trust PatchPilot's certificate</div>
            <div class="row-sub">This app checks it, and this PC does not know it yet. Windows asks you to confirm; its window can open behind this one.</div>
          </div>
          <button id="${prefix}_trustgo" type="button" class="btn">Trust on this PC</button>
        </div>
        <div id="${prefix}_hint" class="row-sub"></div>
        <pre id="${prefix}_code" class="code-box" tabindex="0"></pre>
        <div class="caution-box">This is shown only once. Copy it now.</div>
        <div class="btn-row"><button id="${prefix}_copy" type="button" class="btn-acc">Copy config</button></div>
      </div>
    `;
  }

  function wireTokenForm(prefix, onChange = () => {}) {
    const f = (name) => $(`${prefix}_${name}`);
    let created = false, copied = false, armedFull = false;
    const some = () => document.querySelector(`input[name="${prefix}_scope"]:checked`)?.value === "some";
    const fail = (msg) => { f("err").textContent = msg; f("err").classList.toggle("hidden", !msg); };

    document.querySelectorAll(`input[name="${prefix}_scope"]`).forEach((r) =>
      r.addEventListener("change", () => { f("hosts").classList.toggle("hidden", !some()); fail(""); }));
    const disarm = () => { armedFull = false; f("create").textContent = "Create token"; };
    let custom = null;
    f("policy").addEventListener("change", () => {
      const pick = f("policy").value;
      if (pick === "custom" && !custom) custom = permEditor(`${prefix}_perms`, { ...PRESETS.approve, network: false }, { network: false, onChange: disarm });
      f("perms").classList.toggle("hidden", pick !== "custom");
      f("full").classList.toggle("hidden", pick !== "auto");
      disarm();
    });
    f("where").addEventListener("change", () => {
      f("netoff").classList.toggle("hidden", f("where").value !== "network" || Boolean(ui.state?.mcp?.lan));
      disarm();
    });
    const chosen = () => ({ ...(f("policy").value === "custom" ? custom : PRESETS[f("policy").value]), network: f("where").value === "network" });

    f("create").addEventListener("click", async () => {
      const perms = chosen();
      const days = Number(f("days").value);
      const hosts = some() ? [...f("hosts").querySelectorAll("input:checked")].map((c) => c.value) : "*";
      fail("");
      if (!Number.isInteger(days) || days < 1 || days > 365) { fail("Enter how many days the token stays valid, from 1 to 365."); f("days").focus(); return; }
      if (hosts !== "*" && !hosts.length) { fail("Choose at least one machine, or pick All machines."); return; }
      if (permRisks(perms).length && !armedFull) {
        armedFull = true;
        f("create").textContent = "Yes, allow this and create the token";
        if (f("policy").value !== "custom") fail(permRisks(perms).join(" "));
        return;
      }
      try {
        const r = await withBusy(f("create"), "Creating…", () => api("POST", "/api/agents", { tool: f("tool").value, hosts, days, perms }));
        created = true;
        const cfg = r.result.configs[f("tool").value] || r.result.configs["Other / generic"];
        const test = r.result.self_test || {};
        f("code").textContent = cfg.text;
        f("hint").textContent = cfg.hint;
        f("status").innerHTML = test.ok
          ? `<div class="info-box">Token created. The connection test passed.</div>`
          : `<div class="caution-box">Token created, but the connection test failed: ${esc(test.detail || "see the live log")}</div>`;
        f("trust").classList.toggle("hidden", perms.network || ui.state.mcp?.trusted || !["Claude Code", "Other / generic"].includes(f("tool").value));
        f("form").classList.add("hidden");
        f("result").classList.remove("hidden");
        f("copy").focus();
        onChange();
      } catch (ex) {
        fail(ex.message);
      }
    });
    f("trustgo").addEventListener("click", () => attempt(async () => {
      await withBusy(f("trustgo"), "Answer Windows…", () => api("POST", "/api/mcp/trust", { enabled: true }));
      f("trust")?.classList.add("hidden");
      toast("This PC now trusts PatchPilot's certificate");
    }));
    f("copy").addEventListener("click", async () => {
      if (!(await copyText(f("code").textContent, "Config copied"))) return;
      copied = true;
      f("copy").textContent = "Copy again";
      onChange();
    });
    return { created: () => created, copied: () => copied };
  }

  // ---------- Modals ----------
  function openModal(title, sub, html, guard = null) {
    const back = $("modalBackdrop");
    if (back.classList.contains("hidden")) ui.modalReturn = document.activeElement;
    $("modalTitle").textContent = title;
    $("modalSub").textContent = sub || "";
    $("modalBody").innerHTML = html;
    $("modalBody").scrollTop = 0;
    $("modalGuard").classList.add("hidden");
    ui.modalGuard = guard;
    back.classList.remove("hidden");
    // Everything behind the dialog is out of reach for mouse, Tab and screen readers.
    ["appShell", "logDrawer", "authLayer"].forEach((x) => { $(x).inert = true; });
    const first = $("modalBody").querySelector("[data-autofocus]") || $("modalBody").querySelector("input, select, textarea, button");
    (first || $("btnModalClose")).focus();
  }

  function closeModal() {
    if ($("modalBackdrop").classList.contains("hidden")) return;
    $("modalBackdrop").classList.add("hidden");
    $("modalBody").innerHTML = "";
    ui.modalGuard = null;
    ["appShell", "logDrawer", "authLayer"].forEach((x) => { $(x).inert = false; });
    const ret = ui.modalReturn;
    ui.modalReturn = null;
    if (ret && ret !== document.body && ret.isConnected) ret.focus({ preventScroll: true });
    else $("main").focus({ preventScroll: true });
  }

  // Esc, X, Cancel and a click outside all come here, so typed text or an uncopied token is not lost by accident.
  function requestCloseModal() {
    const warning = ui.modalGuard ? ui.modalGuard() : "";
    if (!warning) { closeModal(); return; }
    $("modalGuardText").textContent = warning;
    $("modalGuard").classList.remove("hidden");
    $("modalGuardKeep").focus();
  }

  const dirtyGuard = (formId) => () => ($(formId)?.dataset.dirty ? "Close without saving? What you typed will be lost." : "");
  function trackDirty(formId) {
    $(formId).addEventListener("input", () => { $(formId).dataset.dirty = "1"; });
  }

  function openConfirm(title, bodyText, confirmLabel, danger, onConfirm, cancelLabel = "Cancel") {
    openModal(
      title,
      "",
      `
        <div class="form-stack">
          <div style="color:var(--muted); white-space:pre-line; line-height:1.6; overflow-wrap:anywhere;">${esc(bodyText)}</div>
          <div class="btn-row" style="justify-content:flex-end; padding-top:6px;">
            <button id="cfCancel" class="btn" ${danger ? "data-autofocus" : ""}>${esc(cancelLabel)}</button>
            <button id="cfOk" class="${danger ? "btn-danger" : "btn-acc"}" ${danger ? "" : "data-autofocus"}>${esc(confirmLabel)}</button>
          </div>
        </div>
      `
    );
    $("cfCancel").addEventListener("click", closeModal);
    $("cfOk").addEventListener("click", () => {
      closeModal();
      attempt(onConfirm);
    });
  }

  // Error text directly under the field it belongs to; it clears as soon as the field is edited.
  function fieldError(id, msg) {
    const inp = $(id);
    if (!inp) return;
    let e = $(`${id}_err`);
    if (!e) {
      e = document.createElement("div");
      e.id = `${id}_err`;
      e.className = "field-err";
      inp.insertAdjacentElement("afterend", e);
    }
    e.textContent = msg;
    e.classList.toggle("hidden", !msg);
    if (msg) {
      inp.setAttribute("aria-invalid", "true");
      inp.setAttribute("aria-describedby", e.id);
      inp.addEventListener("input", () => fieldError(id, ""), { once: true });
    } else {
      inp.removeAttribute("aria-invalid");
      inp.removeAttribute("aria-describedby");
    }
  }

  // Show every problem at once and move to the first one.
  function showFieldErrors(errors) {
    errors.forEach(([id, msg]) => fieldError(id, msg));
    if (errors.length) $(errors[0][0]).focus();
    return errors.length === 0;
  }

  // Reads a private key file; rejects files that cannot be one before they reach the vault.
  function wireKeyFile(inputId, onKey) {
    const inp = $(inputId);
    if (!inp) return;
    inp.addEventListener("change", () => {
      fieldError(inputId, "");
      const file = inp.files?.[0];
      if (!file) { onKey("", ""); return; }
      const reader = new FileReader();
      reader.onload = () => {
        const text = String(reader.result || "");
        if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) { onKey(text, file.name); return; }
        inp.value = "";
        onKey("", "");
        fieldError(inputId, /^PuTTY-User-Key-File/.test(text)
          ? "This is a PuTTY key (.ppk). Export it as an OpenSSH key in PuTTYgen, then choose that file."
          : /^(ssh-|ecdsa-)/.test(text)
          ? "This is the public key (.pub). Choose the private key file next to it."
          : "This file is not an SSH private key.");
      };
      reader.readAsText(file);
    });
  }

  const portError = (id) => {
    const n = Number($(id)?.value || 22);
    return Number.isInteger(n) && n >= 1 && n <= 65535 ? [] : [[id, "Use a port from 1 to 65535."]];
  };

  const resultBox = (ok, message, extra = "") =>
    `<div class="${ok ? "info-box" : "warn-box"}">${esc(message)}${extra}</div>`;

  function openAddMachine() {
    const types = ui.state?.types || [];
    openModal(
      "Add machine",
      "Step 1 of 2: what kind of machine is it?",
      `<div id="addTypes" class="form-stack"></div>`
    );
    const box = $("addTypes");
    const draw = () => {
      const cat = (ui.state.categories || []).find((x) => x.id === ui.addCategory) || ui.state.categories[0];
      const tpl = document.createElement("template");
      tpl.innerHTML = `
        <div class="cat-row" role="group" aria-label="Kind of machine">
          ${ui.state.categories.map((x) => `<button type="button" class="cat-btn ${x.id === cat.id ? "active" : ""}" aria-pressed="${x.id === cat.id}" data-cat="${x.id}">${icon({ linux: "server", windows: "desktop", network: "router", virtual: "hypervisor" }[x.id] || "server", 22)}<span>${esc(x.title)}</span></button>`).join("")}
        </div>
        <p class="row-sub">${esc(cat.desc)}</p>
        <div class="type-grid">
          ${types.filter((t) => t.cat === cat.id).map((t) => `
            <button type="button" class="type-card" data-key="${t.id}" data-type="${t.id}">
              <span class="type-title">${icon(t.icon, 18)} ${esc(t.title)}</span>
              <span class="type-desc">${esc(t.desc)}</span>
            </button>
          `).join("")}
        </div>
      `;
      patchChildren(box, tpl.content);
    };
    box.addEventListener("click", (e) => {
      const b = e.target.closest("button");
      if (b?.dataset.cat) { ui.addCategory = b.dataset.cat; draw(); }
      else if (b?.dataset.type) openAddMachineStep2(b.dataset.type);
    });
    draw();
    box.querySelector(".cat-btn.active").focus();
  }

  const WINDOWS_SETUP = "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0\nSet-Service sshd -StartupType Automatic\nStart-Service sshd";
  const WINRM_SETUP = "Enable-PSRemoting -Force -SkipNetworkProfileCheck\nif (-not (Get-ChildItem WSMan:\\localhost\\Listener | Where-Object Keys -contains 'Transport=HTTPS')) { $c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\\LocalMachine\\My -NotAfter (Get-Date).AddYears(10); New-Item WSMan:\\localhost\\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force }\nNew-NetFirewallRule -DisplayName 'WinRM HTTPS for PatchPilot' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow -RemoteAddress 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
  const WINDOWS_WAYS = {
    ssh: { port: 22, setup: WINDOWS_SETUP, text: "PatchPilot connects over SSH, which Windows includes but does not switch on. Open PowerShell as administrator on that PC and run:" },
    winrm: { port: 5986, setup: WINRM_SETUP, text: "PatchPilot connects over WinRM, Windows' own remote management, encrypted on port 5986. Open Windows PowerShell as administrator on that PC and run:" },
  };
  const folderSelect = (id, current) => `
    <label class="field-label" for="${id}">Folder</label>
    <select id="${id}" class="select"><option value="">No folder</option>${(ui.state.groups || []).map((g) => `<option value="${esc(g)}" ${g === current ? "selected" : ""}>${esc(g)}</option>`).join("")}</select>`;

  function openAddMachineStep2(typeId) {
    const t = (ui.state?.types || []).find((x) => x.id === typeId) || { id: "debian", kind: "debian", title: "Linux", desc: "" };
    const isPortainer = t.kind === "portainer";
    const isWindows = t.kind === "windows";
    const ownKeys = ["opnsense", "pfsense", "mikrotik", "unifi"].includes(t.kind);
    const howTo = {
      opnsense: "In OPNsense, open System > Settings > Administration. Under Secure Shell, switch on the server, allow root login and allow password login. Limit it to your LAN.",
      pfsense: "In pfSense, open System > Advanced > Admin Access and switch on Secure Shell. Use the admin account.",
      mikrotik: "SSH is on by default (IP > Services). Use a user in the group full. RouterOS 7 is needed.",
      unifi: "In the UniFi console settings, switch on SSH and set a password. The user is root.",
    }[t.kind];
    let keyPem = "";

    openModal(
      t.id === "linux" ? "Add Linux machine" : `Add ${t.title}`,
      "Step 2 of 2: how to reach it. The login is stored only in your encrypted vault.",
      `
        <form id="addHostForm" class="form-stack" novalidate>
          ${howTo ? `<div class="info-box">${esc(howTo)}</div>` : ""}
          ${isWindows ? `
            <div class="card card-pad form-stack" style="gap:8px;">
              <div>
                <label class="field-label" for="ah_conn">Connect with</label>
                <select id="ah_conn" class="select">
                  <option value="ssh">SSH: can switch from your password to a key</option>
                  <option value="winrm">WinRM: often already on in companies and on servers</option>
                </select>
              </div>
              <div class="strong">Prepare that PC once</div>
              <div id="ah_waytext" class="row-sub">${WINDOWS_WAYS.ssh.text}</div>
              <pre id="ah_setup" class="code-box" tabindex="0">${esc(WINDOWS_SETUP)}</pre>
              <div id="ah_http" class="row-sub hidden">If that PC already answers on port 5985, skip this and enter 5985 below. Messages are encrypted there too.</div>
              <div class="btn-row"><button type="button" id="ah_copysetup" class="btn sm">Copy commands</button><span class="row-sub">Use an administrator account and its password. A PIN does not work.</span></div>
            </div>
          ` : ""}
          <div class="form-grid">
            <div>
              <label class="field-label" for="ah_name">Name</label>
              <input id="ah_name" class="input" placeholder="e.g. ${{ windows: "office-pc", openwrt: "router", opnsense: "firewall", pfsense: "firewall", mikrotik: "router", unifi: "gateway", proxmox: "pve-main" }[t.kind] || "web-server"}" autocomplete="off" />
            </div>
            <div>
              <label class="field-label" for="ah_addr">${isPortainer ? "Portainer address" : "IP address or host name"}</label>
              <input id="ah_addr" class="input" autocomplete="off" spellcheck="false" placeholder="${isPortainer ? "https://192.168.1.20:9443" : "e.g. 192.168.1.10"}" />
            </div>
          </div>
          ${!isPortainer ? `
            <div class="form-grid">
              <div>
                <label class="field-label" for="ah_user">${isWindows ? "Windows user name" : "SSH user"}</label>
                <input id="ah_user" class="input" value="${isWindows ? "" : t.kind === "mikrotik" || t.kind === "pfsense" ? "admin" : "root"}" autocomplete="off" spellcheck="false" />
              </div>
              <div>
                <label class="field-label" for="ah_port" id="ah_portlabel">SSH port</label>
                <input id="ah_port" type="number" min="1" max="65535" class="input" value="22" />
              </div>
            </div>
          ` : ""}
          <div>
            <label class="field-label" for="ah_pw">${isPortainer ? "API key" : isWindows ? "Windows password" : "SSH password"}</label>
            <input id="ah_pw" type="password" class="input" autocomplete="off" />
          </div>
          ${!isPortainer ? `
            <div id="ah_keyrow">
              <label class="field-label" for="ah_keyfile">Or an SSH private key file</label>
              <input id="ah_keyfile" type="file" class="input" />
            </div>
            <label id="ah_adopt_row" class="checkbox-label ${ownKeys ? "hidden" : ""}">
              <input id="ah_adopt" type="checkbox" ${ownKeys ? "" : "checked"} />
              <span>After the first scan, replace the password with an SSH key that only PatchPilot has (recommended)</span>
            </label>
            <div>
              <label class="field-label" for="ah_notes">Notes (optional)</label>
              <input id="ah_notes" class="input" placeholder="e.g. Main Proxmox host" />
            </div>
          ` : `
            <label class="checkbox-label">
              <input id="ah_tls" type="checkbox" />
              <span>Allow a self-signed TLS certificate</span>
            </label>
          `}
          ${(ui.state.groups || []).length ? `<div>${folderSelect("ah_group", "")}</div>` : ""}
          <div id="ah_msg" role="status"></div>
          <div class="btn-row" style="justify-content:space-between; padding-top:4px;">
            <button type="button" id="ah_back" class="ghost-btn flush">${icon("left", 13)} Back</button>
            <div class="btn-row">
              <button type="button" id="ah_test" class="btn">Test connection</button>
              <button type="submit" id="ah_save" class="btn-acc">Save and scan</button>
            </div>
          </div>
        </form>
      `,
      dirtyGuard("addHostForm")
    );
    trackDirty("addHostForm");
    $("ah_back").addEventListener("click", openAddMachine);
    const conn = () => $("ah_conn")?.value || "ssh";
    $("ah_copysetup")?.addEventListener("click", () => copyText(WINDOWS_WAYS[conn()].setup, "Commands copied"));
    $("ah_conn")?.addEventListener("change", () => {
      const way = WINDOWS_WAYS[conn()], rm = conn() === "winrm";
      $("ah_waytext").textContent = way.text;
      $("ah_setup").textContent = way.setup;
      $("ah_port").value = way.port;
      $("ah_portlabel").textContent = rm ? "WinRM port" : "SSH port";
      $("ah_http").classList.toggle("hidden", !rm);
      $("ah_keyrow").classList.toggle("hidden", rm);
      $("ah_adopt_row").classList.toggle("hidden", rm || Boolean(keyPem));
      $("ah_msg").innerHTML = "";
    });
    wireKeyFile("ah_keyfile", (pem) => {
      keyPem = pem;
      $("ah_adopt_row").classList.toggle("hidden", Boolean(pem) || ownKeys);    // a key is already in use, nothing to replace
      if (pem) fieldError("ah_pw", "");
    });

    const collectPayload = () => ({
      type_id: t.id,
      kind: t.kind,
      conn: conn(),
      name: $("ah_name").value.trim(),
      address: $("ah_addr").value.trim(),
      user: $("ah_user")?.value.trim() || (isWindows ? "" : "root"),
      group: $("ah_group")?.value || "",
      port: Number($("ah_port")?.value || 22),
      password: $("ah_pw").value || "",
      key_pem: conn() === "winrm" ? "" : keyPem || "",
      notes: $("ah_notes")?.value.trim() || "",
      adopt_key: conn() !== "winrm" && !keyPem && Boolean($("ah_adopt")?.checked),
      tls_insecure: Boolean($("ah_tls")?.checked),
    });

    const problems = (p, needName) => {
      const errors = [];
      if (needName && !p.name) errors.push(["ah_name", "Give this machine a name."]);
      else if (needName && hostByName(p.name)) errors.push(["ah_name", `You already have a machine named ${p.name}.`]);
      if (!p.address) errors.push(["ah_addr", isPortainer ? "Enter the Portainer address." : "Enter its IP address or host name."]);
      else if (isPortainer && !/^https?:\/\/.+/i.test(p.address)) errors.push(["ah_addr", "Start the address with https:// or http://."]);
      if (isWindows && !p.user) errors.push(["ah_user", "Enter the name of an administrator on that PC."]);
      if (!isPortainer) errors.push(...portError("ah_port"));
      if (!p.password && !p.key_pem) errors.push(["ah_pw", isPortainer ? "Enter the API key." : p.conn === "winrm" ? "Enter the Windows password." : "Enter the password, or choose a key file below."]);
      return errors;
    };

    $("ah_test").addEventListener("click", async () => {
      const payload = collectPayload();
      if (!showFieldErrors(problems(payload, false))) return;
      let html;
      $("ah_msg").innerHTML = "";
      try {
        const { result: r } = await withBusy($("ah_test"), "Testing…", () => api("POST", "/api/hosts/test", payload));
        html = r.ok
          ? resultBox(true, "Connection works.", r.fingerprint ? `<div class="mono small">Identity key: ${esc(r.fingerprint)}</div>` : "")
          : resultBox(false, explain(r.message) || "The connection failed.", `<div class="detail mono">${esc(r.message)}</div>`);
      } catch (ex) {
        html = resultBox(false, ex.message);
      }
      if ($("ah_msg")) $("ah_msg").innerHTML = html;
    });

    $("addHostForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = collectPayload();
      if (!showFieldErrors(problems(payload, true))) return;
      try {
        const r = await withBusy($("ah_save"), "Saving…", () => api("POST", "/api/hosts", payload));
        closeModal();
        toast(`Added ${r.name}. Scanning it now.`);
        go("machine-detail", r.name);
      } catch (ex) {
        if ($("ah_msg")) $("ah_msg").innerHTML = resultBox(false, ex.message);
      }
    });
  }

  function openEditMachine(name) {
    closeMoreMenu();
    const h = hostByName(name);
    if (!h) return;
    const isPct = h.auth_type === "pct";
    const isPortainer = h.kind === "portainer";
    let keyPem = "";

    openModal(
      `Edit ${h.name}`,
      isPct ? `Reached through ${h.parent}, so it has no login of its own.` : `Leave the ${isPortainer ? "API key" : "password and key"} empty to keep the current one.`,
      `
        <form id="editHostForm" class="form-stack" novalidate>
          ${!isPct ? `
            <div class="form-grid">
              <div>
                <label class="field-label" for="eh_addr">${isPortainer ? "Portainer address" : "IP address or host name"}</label>
                <input id="eh_addr" class="input" value="${esc(h.address)}" autocomplete="off" spellcheck="false" />
              </div>
              ${!isPortainer ? `
                <div>
                  <label class="field-label" for="eh_port">${h.kind === "windows" ? "Port" : "SSH port"}</label>
                  <input id="eh_port" type="number" min="1" max="65535" class="input" value="${esc(h.port || 22)}" />
                </div>
              ` : ""}
            </div>
            ${!isPortainer ? `
              ${h.kind === "windows" ? `
                <div>
                  <label class="field-label" for="eh_conn">Connect with</label>
                  <select id="eh_conn" class="select"><option value="ssh" ${h.conn !== "winrm" ? "selected" : ""}>SSH</option><option value="winrm" ${h.conn === "winrm" ? "selected" : ""}>WinRM</option></select>
                </div>` : ""}
              <div class="field-hint" style="margin-top:-6px;">Changing the address or port also clears the pinned identity key. The next connection pins the new one.</div>
              <div>
                <label class="field-label" for="eh_user">${h.kind === "windows" ? "Windows user name" : "SSH user"}</label>
                <input id="eh_user" class="input" value="${esc(h.user || "root")}" autocomplete="off" spellcheck="false" />
              </div>
            ` : ""}
            <div>
              <label class="field-label" for="eh_pw">New ${isPortainer ? "API key" : h.kind === "windows" ? "Windows password" : "SSH password"} (optional)</label>
              <input id="eh_pw" type="password" class="input" autocomplete="off" />
            </div>
            ${!isPortainer ? `
              <div>
                <label class="field-label" for="eh_keyfile">New SSH private key file (optional)</label>
                <input id="eh_keyfile" type="file" class="input" />
              </div>
            ` : `
              <label class="checkbox-label">
                <input id="eh_tls" type="checkbox" ${h.tls_insecure ? "checked" : ""} />
                <span>Allow a self-signed TLS certificate</span>
              </label>
            `}
          ` : ""}
          <fieldset class="fieldset">
            <legend class="field-label">Icon</legend>
            <div id="eh_icons" class="icon-grid">
              <button type="button" data-icon="" class="icon-pick ${MACHINE_ICONS[h.icon] ? "" : "active"}" aria-pressed="${!MACHINE_ICONS[h.icon]}">${icon(MACHINE_ICONS[h.auto_icon] ? h.auto_icon : "server", 20)}<span>Automatic</span></button>
              ${Object.entries(MACHINE_ICONS).map(([id, [label]]) => `<button type="button" data-icon="${id}" class="icon-pick ${h.icon === id ? "active" : ""}" aria-pressed="${h.icon === id}">${icon(id, 20)}<span>${label}</span></button>`).join("")}
            </div>
          </fieldset>
          ${(ui.state.groups || []).length ? `<div>${folderSelect("eh_group", h.group)}</div>` : ""}
          <div>
            <label class="field-label" for="eh_notes">Notes</label>
            <textarea id="eh_notes" class="textarea">${esc(ui.notesDrafts.get(h.name) ?? h.notes)}</textarea>
          </div>
          <div id="eh_msg" role="status"></div>
          <div class="btn-row" style="justify-content:flex-end;">
            <button type="button" class="btn" onclick="PP.closeModal()">Cancel</button>
            <button type="submit" id="eh_save" class="btn-acc">Save changes</button>
          </div>
        </form>
      `,
      dirtyGuard("editHostForm")
    );
    trackDirty("editHostForm");
    wireKeyFile("eh_keyfile", (pem) => { keyPem = pem; });
    $("eh_conn")?.addEventListener("change", (e) => { $("eh_port").value = WINDOWS_WAYS[e.target.value].port; });
    let picked = MACHINE_ICONS[h.icon] ? h.icon : "";
    $("eh_icons").addEventListener("click", (e) => {
      const b = e.target.closest("[data-icon]");
      if (!b) return;
      picked = b.dataset.icon;
      $("editHostForm").dataset.dirty = "1";
      $("eh_icons").querySelectorAll("[data-icon]").forEach((x) => { x.classList.toggle("active", x === b); x.setAttribute("aria-pressed", String(x === b)); });
    });

    $("editHostForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = { notes: $("eh_notes").value, icon: picked };
      if (!isPct) {
        payload.address = $("eh_addr").value.trim();
        const errors = payload.address ? [] : [["eh_addr", "Enter its address."]];
        if (isPortainer) payload.tls_insecure = Boolean($("eh_tls")?.checked);
        else {
          errors.push(...portError("eh_port"));
          payload.user = $("eh_user").value.trim() || "root";
          payload.port = Number($("eh_port").value || 22);
          if ($("eh_conn")) payload.conn = $("eh_conn").value;
        }
        if (!showFieldErrors(errors)) return;
        const pw = $("eh_pw").value;
        if (pw) payload.password = pw;
        if (keyPem) { payload.key_pem = keyPem; payload.clear_password = true; }
      }
      try {
        await withBusy($("eh_save"), "Saving…", async () => {
          await api("PUT", `/api/hosts/${encodeURIComponent(name)}`, payload);
          if ($("eh_group") && $("eh_group").value !== h.group) await api("POST", "/api/groups/move", { names: [name], name: $("eh_group").value });
        });
        ui.notesDrafts.delete(name);
        closeModal();
        renderScreen();
        toast(`Saved ${name}`, "ok", isPct ? null : { label: "Scan now", run: () => window.PP.scanHosts([name]) });
      } catch (ex) {
        if ($("eh_msg")) $("eh_msg").innerHTML = resultBox(false, ex.message);
      }
    });
  }

  function openConnectAiModal() {
    let form = null;
    openModal(
      "Connect an AI app",
      "Each app gets its own token, which you can limit or revoke at any time.",
      `<div class="form-stack">${tokenFormHtml("modal")}</div>`,
      () => (form?.created() && !form.copied() ? "You have not copied the config yet, and it is shown only once." : "")
    );
    form = wireTokenForm("modal");
  }

  // ---------- Live Activity Log Drawer ----------
  const logVisible = (l) => ui.logFilter !== "warn" || l.level === "warn" || l.level === "bad";
  const JOB_WORD = { waiting: "waiting", running: "running", done: "done", failed: "failed" };
  const logText = (l) => `<span class="log-ts">${esc(l.ts)}</span> <span class="log-${esc(l.level)}">${esc(l.text)}</span>`;

  // The log as blocks: one per piece of work (executor => machines), plus blocks for what the app itself says
  function logBlocks() {
    const out = [], byJob = new Map();
    const block = (j) => {
      if (!byJob.has(j.id)) { const b = { key: `j${j.id}`, job: j, hosts: new Map(j.hosts.map((x) => [x.name, []])) }; byJob.set(j.id, b); out.push(b); }
      return byJob.get(j.id);
    };
    for (const l of ui.logs.filter(logVisible)) {
      const j = l.job && ui.jobs.get(l.job);
      if (j) { const b = block(j); if (!b.hosts.has(l.host)) b.hosts.set(l.host, []); b.hosts.get(l.host).push(l); continue; }
      if (!out.length || out.at(-1).job) out.push({ key: `a${l.seq}`, lines: [] });
      out.at(-1).lines.push(l);
    }
    if (ui.logFilter === "all") for (const j of ui.jobs.values()) if (!j.end) block(j);
    return out;
  }
  const jobState = (j, name) => j.hosts.find((x) => x.name === name)?.status || "done";
  const jobCount = (j) => `${j.hosts.filter((x) => x.status === "done" || x.status === "failed").length}/${j.hosts.length}`;

  function hackerHtml() {
    const lines = (list, cls = "") => list.map((l) => `<div class="log-line ${cls}" data-key="l${l.seq}">${logText(l)}</div>`).join("");
    const state = (s) => `<span class="x-${s}">[${JOB_WORD[s]}]</span>`;
    return logBlocks().map((b) => {
      if (!b.job) return `<div class="x-block" data-key="${b.key}"><div class="x-head"><span class="x-by">patchpilot</span></div>${lines(b.lines)}</div>`;
      const j = b.job, hosts = [...b.hosts].filter(([, l]) => ui.logFilter === "all" || l.length);
      const detail = j.detail && j.action !== "Scanning" ? `<div class="log-line log-dim">$ ${esc(j.detail)}</div>` : "";
      const who = `<span class="x-by">${esc(j.by)}</span> <span class="log-dim">=&gt;</span>`;
      if (hosts.length === 1) {
        const [name, list] = hosts[0];
        return `<div class="x-block" data-key="${b.key}"><div class="x-head">${who} <span class="x-host">${esc(name)}</span> <span class="log-dim">${esc(j.action.toLowerCase())}</span> ${state(jobState(j, name))}</div>${detail}${lines(list)}</div>`;
      }
      return `<div class="x-block" data-key="${b.key}"><div class="x-head">${who} <span class="log-dim">${esc(j.action.toLowerCase())}</span>${j.hosts.length ? ` <span class="${j.end ? "log-dim" : ""}">${jobCount(j)}</span>` : ""}</div>${detail}
        ${hosts.map(([name, list]) => `<div class="x-dev" data-key="d${esc(name)}"><div><span class="log-dim" aria-hidden="true">└─</span> <span class="x-host">${esc(name)}</span> ${state(jobState(j, name))}</div>${lines(list, "in")}</div>`).join("")}</div>`;
    }).join("") || `<div class="log-dim">&gt; ${ui.logFilter === "warn" ? "No warnings." : "Nothing yet. Scans and patches show up here as they run."}</div>`;
  }

  function simpleHtml() {
    const list = [...ui.jobs.values()].filter((j) => !j.end || j.id > ui.clearedJobs).sort((a, b) => Number(Boolean(a.end)) - Number(Boolean(b.end)) || b.id - a.id).slice(0, 20);
    const last = (j, name) => ui.logs.findLast((l) => l.job === j.id && l.host === name && l.level !== "dim" && !/^(\$|scanning )/.test(l.text))?.text || "";
    const mark = { waiting: '<span class="dot dot-muted" aria-hidden="true"></span>', running: SPIN, done: '<span class="dot dot-ok" aria-hidden="true"></span>', failed: '<span class="dot dot-bad" aria-hidden="true"></span>' };
    return list.map((j) => `
      <section class="card work-card" data-key="w${j.id}">
        <div class="work-head"><div><span class="strong">${esc(j.by)}</span> <span class="muted">· ${esc(j.action)}</span></div>
          <span class="small muted">${j.end ? relSpan(j.end) : j.hosts.length > 1 ? `${jobCount(j)} done` : "now"}</span></div>
        ${j.hosts.map((x) => `
          <div class="work-dev" data-key="${esc(x.name)}">${mark[x.status]}
            <div class="row-text"><span>${esc(x.name)}</span>${last(j, x.name) ? `<span class="row-sub">${esc(last(j, x.name).slice(0, 160))}</span>` : ""}</div>
            <span class="small ${x.status === "failed" ? "work-bad" : "muted"}">${{ waiting: "Waiting", running: "Working…", done: "Done", failed: "Failed" }[x.status]}</span></div>`).join("")}
      </section>`).join("") || `<div class="empty-state"><div class="empty-title">Nothing is running</div><div class="empty-sub">Scans, patches and what your AI apps do show up here.</div></div>`;
  }

  // Both panes are updated in place, so scrolling, selecting and reading are not disturbed. Follows the end only if the reader is there.
  function renderLogs(toEnd = false) {
    if (!ui.logOpen || !ui.state) return;
    for (const j of ui.state.jobs || []) ui.jobs.set(j.id, j);
    while (ui.jobs.size > 150) ui.jobs.delete(ui.jobs.keys().next().value);
    const view = ui.state.work_view || "hacker";
    $("logDrawer").dataset.view = view;
    document.querySelectorAll("[data-wv]").forEach((b) => { b.classList.toggle("active", b.dataset.wv === view); b.setAttribute("aria-pressed", String(b.dataset.wv === view)); });
    const fill = (el, html) => { const t = document.createElement("template"); t.innerHTML = html; patchChildren(el, t.content); };
    if (view !== "hacker") fill($("simplePane"), simpleHtml());
    if (view === "simple") return;
    const body = $("logBody");
    const atEnd = toEnd === true || body.scrollHeight - body.scrollTop - body.clientHeight < 24;
    body.style.fontSize = `${ui.logFontSize}px`;
    fill(body, hackerHtml());
    if (atEnd) body.scrollTop = body.scrollHeight;
  }
  function toggleLogDrawer(auto = false) {
    ui.logOpen = !ui.logOpen;
    ui.logAuto = ui.logOpen && auto === true;
    ui.sideInSplit = true;
    clearTimeout(ui.logTimer);
    ui.logTimer = null;
    $("logDrawer").classList.toggle("hidden", !ui.logOpen);
    $("appShell").classList.toggle("log-open", ui.logOpen);
    $("toasts").classList.toggle("beside-log", ui.logOpen);
    $("btnLogToggle").setAttribute("aria-expanded", String(ui.logOpen));
    if (ui.logOpen) {
      ui.logUnseenProblem = false;
      renderChrome();
      renderLogs(true);
    } else {
      ui.logDismissed = (ui.state?.busy || []).length > 0;
      renderSidebar();
    }
  }

  function closeMoreMenu(refocus = false) {
    if (!ui.moreMenuOpen) return;
    ui.moreMenuOpen = false;
    renderScreen();
    if (refocus) $("moreMenuBtn")?.focus();
  }

  const sayQueued = (r, what) => {
    const { queued = [], errors = [] } = r.result || {};
    if (queued.length) toast(`${what} queued for ${plural(queued.length, "machine")}.`, "ok", { label: "Review", run: () => go("approvals") });
    if (errors.length) toast(errors.join("\n"), "bad");
  };

  // When one machine has updates from several places, ask which of them to install.
  function choosePatch(names, label, run) {
    const h = names.length === 1 ? hostByName(names[0]) : null;
    const found = h ? (h.patch_parts || []).filter((p) => patchable(h).some((u) => srcOf(u) === p)) : [];
    if (!h || !found.length || (found.length === 1 && found[0] === h.patch_parts[0])) return run(null);
    openModal(`What should be updated on ${h.name}?`, "", `
      <div class="form-stack">
        <div class="fieldset">
          ${found.map((p) => `<label class="checkbox-label"><input type="checkbox" value="${p}" checked /><span>${SOURCES[p]} <span class="muted">(${plural(patchable(h).filter((u) => srcOf(u) === p).length, "update")})</span></span></label>`).join("")}
        </div>
        <div id="partErr" class="field-err hidden" role="alert">Choose at least one.</div>
        <div class="btn-row" style="justify-content:flex-end;"><button id="partCancel" class="btn">Cancel</button><button id="partOk" class="btn-acc">${esc(label)}</button></div>
      </div>
    `);
    $("partCancel").addEventListener("click", closeModal);
    $("partOk").addEventListener("click", () => {
      const parts = [...$("modalBody").querySelectorAll("input:checked")].map((x) => x.value);
      if (!parts.length) { $("partErr").classList.remove("hidden"); return; }
      closeModal();
      run(parts);
    });
    return undefined;
  }

  // Folder dialogs: one text field, saved with Enter or the button
  function askFolderName(title, label, value, extra, save) {
    openModal(title, "", `
      <form id="folderForm" class="form-stack" novalidate>
        <div><label class="field-label" for="folderName">Name</label><input id="folderName" class="input" maxlength="40" value="${esc(value)}" placeholder="e.g. Living room, Production, Media" autocomplete="off" /></div>
        <div class="btn-row" style="justify-content:space-between;"><div class="btn-row">${extra}</div>
          <div class="btn-row"><button type="button" id="folderCancel" class="btn">Cancel</button><button type="submit" id="folderSave" class="btn-acc">${label}</button></div></div>
      </form>
    `);
    $("folderCancel").addEventListener("click", closeModal);
    $("folderForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = $("folderName").value.trim();
      if (!name) { fieldError("folderName", "Give the folder a name."); $("folderName").focus(); return; }
      try { await withBusy($("folderSave"), "Saving…", () => save(name)); closeModal(); }
      catch (ex) { fieldError("folderName", ex.message); }
    });
  }

  const toggleIn = (set, key) => { if (set.has(key)) set.delete(key); else set.add(key); renderScreen(); };

  // ---------- Public Action Bridge (window.PP) ----------
  window.PP = {
    go,
    back,
    closeModal: requestCloseModal,
    copy: copyText,
    openAddMachine,
    openAddMachineStep2,
    openEditMachine,
    openConnectAiModal,

    setSearch(val) { ui.machineSearch = val; renderScreen(); },
    setMachineFilter(f) { ui.machineFilter = f; renderScreen(); },
    clearFilters() { ui.machineFilter = "all"; ui.machineSearch = ""; renderScreen(); $("machineSearchInput")?.focus(); },
    showAttention() { ui.machineFilter = "attention"; ui.machineSearch = ""; go("machines"); },
    openAudit() { ui.settingsTab = "audit"; go("settings"); },
    toggleParent(name) { toggleIn(ui.expandedParents, name); },
    toggleVulns(pkg) { toggleIn(ui.expandedVulns, pkg); },
    toggleSection(key) { toggleIn(ui.closedSections, key); },
    setGroupBy(by) { return attempt(() => api("POST", "/api/settings", { group_by: by })); },
    newFolder(names = []) {
      askFolderName("New folder", "Create folder", "", "", async (name) => {
        await api("POST", "/api/groups/add", { name, names });
        if ((ui.state.group_by || "folder") !== "folder") await api("POST", "/api/settings", { group_by: "folder" });
        ui.selectedHosts.clear();
        renderScreen();
        toast(names.length ? `Moved ${plural(names.length, "machine")} to ${name}` : `Folder ${name} created`);
      });
    },
    editFolder(old) {
      const i = ui.state.groups.indexOf(old);
      askFolderName("Edit folder", "Save", old, `
        <button type="button" id="folderUp" class="btn sm" ${i === 0 ? "disabled" : ""}>Move up</button>
        <button type="button" id="folderDown" class="btn sm" ${i === ui.state.groups.length - 1 ? "disabled" : ""}>Move down</button>
        <button type="button" id="folderDelete" class="btn-danger sm">Delete</button>`, async (name) => {
        if (name !== old) await api("POST", "/api/groups/rename", { name: old, new: name });
      });
      const move = (step) => attempt(async () => { await api("POST", "/api/groups/order", { name: old, step }); closeModal(); });
      $("folderUp").addEventListener("click", () => move(-1));
      $("folderDown").addEventListener("click", () => move(1));
      $("folderDelete").addEventListener("click", () => openConfirm(`Delete the folder ${old}?`, "Its machines stay in PatchPilot, outside of any folder.", "Delete folder", true, async () => {
        await api("POST", "/api/groups/delete", { name: old });
        toast(`Folder ${old} deleted`);
      }));
    },
    moveToFolder(names) {
      closeMoreMenu();
      const groups = ui.state.groups || [];
      if (!groups.length) { this.newFolder(names); return; }
      openModal(`Move ${names.length === 1 ? names[0] : plural(names.length, "machine")} to`, "", `
        <div class="form-stack"><div id="folderList" class="fieldset">
          ${groups.map((g) => `<button type="button" class="btn" style="justify-content:flex-start;" data-folder="${esc(g)}">${icon("folder", 16)} ${esc(g)}</button>`).join("")}
          <button type="button" class="ghost-btn" style="justify-content:flex-start;" data-folder="">No folder</button>
          <button type="button" class="ghost-btn" style="justify-content:flex-start;" data-new="1">New folder…</button>
        </div></div>`);
      $("folderList").addEventListener("click", (e) => {
        const b = e.target.closest("button");
        if (!b) return;
        closeModal();
        if (b.dataset.new) { this.newFolder(names); return; }
        attempt(async () => {
          await api("POST", "/api/groups/move", { names, name: b.dataset.folder });
          ui.selectedHosts.clear();
          renderScreen();
          toast(b.dataset.folder ? `Moved to ${b.dataset.folder}` : "Taken out of the folder");
        });
      });
    },
    setCheck(name, id, on) {
      return attempt(async () => {
        await api("PUT", `/api/hosts/${encodeURIComponent(name)}`, { checks: { [id]: on } });
        toast(on ? "On from the next scan" : "Off from the next scan", "ok", { label: "Scan now", run: () => window.PP.scanHosts([name]) });
      });
    },
    toggleHostSel(name, on) {
      if (on) ui.selectedHosts.add(name);
      else ui.selectedHosts.delete(name);
      renderScreen();
    },
    selectListed(on) {
      ui.visibleNames.forEach((n) => (on ? ui.selectedHosts.add(n) : ui.selectedHosts.delete(n)));
      renderScreen(true);
    },
    clearHostSelection() {
      ui.selectedHosts.clear();
      renderScreen();
      $("main").focus({ preventScroll: true });
    },
    setDetailTab(t) { ui.detailTab = t; renderScreen(); },
    toggleMoreMenu() {
      if (ui.moreMenuOpen) { closeMoreMenu(true); return; }
      ui.moreMenuOpen = true;
      renderScreen();
      $("moreMenu")?.querySelector("button")?.focus();
    },

    scanAll() { return this.scanHosts((ui.state?.hosts || []).map((h) => h.name)); },
    scanHosts(names) {
      if (!names.length) return undefined;
      return attempt(async () => {
        await api("POST", "/api/hosts/scan", { names });
        toast(names.length === 1 ? `Scanning ${names[0]}…` : `Scanning ${names.length} machines…`);
      });
    },
    requestPatch(names) {
      return choosePatch(names, "Queue patch", (parts) => attempt(async () => sayQueued(await api("POST", "/api/approvals/request-patch", { names, parts }), "Patch")));
    },
    requestReboot(names) {
      closeMoreMenu();
      return attempt(async () => sayQueued(await api("POST", "/api/approvals/request-reboot", { names }), "Reboot"));
    },
    patchNow(names) {
      closeMoreMenu();
      const guests = names.map(hostByName).filter((h) => h?.parent);
      const snap = guests.length ? (guests.every((h) => h.snapshot) ? "\nA safety snapshot is taken first." : "\nSafety snapshots are off, so this cannot be rolled back.") : "";
      const h = hostByName(names[0]);
      const router = { openwrt: "\nOpenWrt advises against upgrading all packages at once: it can fill a small router's storage or break it.",
        opnsense: "\nYour internet connection can drop, and OPNsense may restart by itself. Download a configuration backup first.",
        mikrotik: "\nThe router restarts by itself, so the network is down for a minute or two. Make a backup first." }[h?.kind] || "";
      choosePatch(names, "Continue", (parts) => openConfirm("Patch now?", `Install ${parts ? parts.map((p) => SOURCES[p].toLowerCase()).join(" and ") : "all system updates"} on ${names.join(", ")} right away, without the approval step.${snap}${router}`, "Patch now", Boolean(router), async () => {
        await api("POST", "/api/hosts/patch-now", { names, parts });
        toast(`Patching ${names.join(", ")}…`);
      }));
    },
    discoverLxc(names) {
      closeMoreMenu();
      return attempt(async () => {
        await api("POST", "/api/hosts/discover", { names });
        toast("Looking for containers…");
      });
    },
    patchAllGuests(parentName) {
      closeMoreMenu();
      return attempt(async () => {
        const r = await api("POST", "/api/hosts/patch-all-guests", { name: parentName });
        const entries = Object.entries(r.result || {});
        const errors = entries.filter(([, x]) => x.startsWith("error"));
        const skipped = entries.filter(([, x]) => x.startsWith("skipped")).length;
        const queued = entries.length - errors.length - skipped;
        if (queued) toast(`Patch queued for ${plural(queued, "container")}${skipped ? `, ${skipped} without known updates skipped` : ""}.`, "ok", { label: "Review", run: () => go("approvals") });
        else if (!errors.length) toast(entries.length ? "No container has known updates. Scan them first." : "No containers yet. Use Find containers first.");
        if (errors.length) toast(errors.map(([g, x]) => `${g}: ${x}`).join("\n"), "bad");
      });
    },
    toggleHostSnapshot(name, enabled) {
      const apply = async () => {
        await api("POST", "/api/hosts/snapshot-policy", { names: [name], enabled });
        toast(`Safety snapshots ${enabled ? "on" : "off"} for ${name}`);
      };
      if (enabled) return attempt(apply);
      openConfirm("Turn off safety snapshots?", `${name} will be patched without a Proxmox snapshot, so a bad update cannot be rolled back.\nOnly do this if you have your own backups.`, "Turn off", true, apply);
      return undefined;
    },
    adoptKey(names) {
      return attempt(async () => {
        await api("POST", "/api/hosts/adopt-key", { names });
        toast("Installing the SSH key…");
      });
    },
    draftNotes(name, text) {
      if (text === (hostByName(name)?.notes ?? "")) ui.notesDrafts.delete(name);
      else ui.notesDrafts.set(name, text);
      renderScreen();
    },
    saveHostNotes(name) {
      const notes = $("hostNotesInput")?.value ?? "";
      return attempt(async () => {
        await api("PUT", `/api/hosts/${encodeURIComponent(name)}`, { notes });
        ui.notesDrafts.delete(name);
        renderScreen();
        toast("Notes saved");
      });
    },
    confirmRemove(names) {
      closeMoreMenu();
      // Containers are only reachable through their host, so they cannot stay behind without it.
      const kids = (ui.state?.hosts || []).filter((h) => h.parent && names.includes(h.parent) && !names.includes(h.name)).map((h) => h.name);
      const all = [...names, ...kids];
      openConfirm(
        all.length === 1 ? `Remove ${names[0]}?` : `Remove ${all.length} machines?`,
        `PatchPilot forgets ${names.join(", ")} and the stored login.${kids.length ? `\n\nThese containers are managed through it and are removed too: ${kids.join(", ")}.` : ""}\n\nNothing changes on the machines themselves.`,
        "Remove",
        true,
        async () => {
          await api("POST", "/api/hosts/remove", { names: all });
          all.forEach((n) => ui.notesDrafts.delete(n));
          toast(all.length === 1 ? `Removed ${all[0]}` : `Removed ${all.length} machines`);
          if (ui.view === "machine-detail" && all.includes(ui.selectedHost)) go("machines", null, true);
        }
      );
    },
    bulkAction(kind) {
      const names = [...ui.selectedHosts];
      if (!names.length) return undefined;
      if (kind === "scan") return this.scanHosts(names);
      if (kind === "patch") return this.requestPatch(names);
      if (kind === "reboot") return this.requestReboot(names);
      if (kind === "remove") return this.confirmRemove(names);
      const guests = names.filter((n) => hostByName(n)?.parent);
      const apply = (enabled) => async () => {
        await api("POST", "/api/hosts/snapshot-policy", { names: guests, enabled });
        toast(`Safety snapshots ${enabled ? "on" : "off"} for ${plural(guests.length, "container")}`);
      };
      if (kind === "snap-on") return attempt(apply(true));
      openConfirm("Turn off safety snapshots?", `These containers will be patched without a snapshot: ${guests.join(", ")}.`, "Turn off", true, apply(false));
      return undefined;
    },

    // Approvals
    toggleApprovalHistory() { ui.showApprovalHistory = !ui.showApprovalHistory; renderScreen(); },
    toggleCmd(id) { toggleIn(ui.expandedCmds, id); },
    toggleOut(id) { toggleIn(ui.expandedOutputs, id); },
    confirmApprove(ids) {
      const list = openRequests().filter((p) => ids.includes(p.id));
      if (!list.length) { toast("That request is no longer waiting.", "bad"); return; }
      const hasReboot = list.some((p) => p.action === "reboot");
      const lines = list.map((p) => `• ${requestTitle(p)}${p.action === "command" ? ` as ${p.run_as}:\n   ${p.cmd}` : p.will_snapshot ? " (safety snapshot first)" : ""}`);
      const warnings = list.filter((p) => p.warn).map((p) => `${p.host}: ${p.warn}`);
      if (hasReboot && !warnings.length) warnings.push("Rebooting interrupts everything running on that machine.");
      openConfirm(
        list.length === 1 ? "Run this now?" : `Run these ${list.length} requests now?`,
        lines.join("\n") + (warnings.length ? `\n\n${warnings.join("\n")}` : ""),
        "Approve and run",
        hasReboot || list.some((p) => p.admin),
        async () => {
          const run = list.map((p) => p.id);
          run.forEach((id) => ui.approvedHere.add(id));
          await api("POST", "/api/approvals/approve", { ids: run });
          toast(run.length === 1 ? `Started on ${list[0].host}` : `Started ${run.length} requests`);
        }
      );
    },
    rejectIds(ids) {
      return attempt(async () => {
        await api("POST", "/api/approvals/reject", { ids });
        toast("Request rejected");
      });
    },
    clearFinishedApprovals() {
      return attempt(async () => {
        await api("POST", "/api/approvals/clear-finished");
        toast("Finished requests cleared");
      });
    },

    // AI Access
    openPermissions(key) {
      const agent = (ui.state?.agents || []).find((a) => a.id === key);
      if (!agent) return;
      let armed = false, changed = false;
      openModal(
        `Permissions of ${agent.name}`,
        `${agent.hosts === "*" ? "Applies to all machines" : `Applies to ${agent.hosts.join(", ")}`}. Changes work at once, also for a connected app.`,
        `
          <div class="form-stack">
            <div id="permBox"></div>
            <div id="permMsg" role="status"></div>
            <div class="btn-row" style="justify-content:flex-end;">
              <button id="permCancel" class="btn">Cancel</button>
              <button id="permSave" class="btn-acc">Save permissions</button>
            </div>
          </div>
        `,
        () => (changed ? "Close without saving? The permissions stay as they were." : "")
      );
      const old = permRisks(agent.perms);
      const p = permEditor("permBox", agent.perms, { onChange: () => { changed = true; armed = false; $("permSave").textContent = "Save permissions"; } });
      $("permCancel").addEventListener("click", requestCloseModal);
      $("permSave").addEventListener("click", async () => {
        if (permRisks(p).some((r) => !old.includes(r)) && !armed) {
          armed = true;
          $("permSave").textContent = "Yes, allow this";
          return;
        }
        try {
          await withBusy($("permSave"), "Saving…", () => api("PUT", `/api/agents/${encodeURIComponent(key)}/perms`, { perms: p }));
          closeModal();
          toast(`Permissions of ${agent.name} saved`);
        } catch (ex) {
          if ($("permMsg")) $("permMsg").innerHTML = resultBox(false, ex.message);
        }
      });
    },
    setMcp(on, btn) {
      const run = async () => {
        await withBusy(btn, on ? "Turning on…" : "Turning off…", () => api("POST", "/api/mcp/enabled", { enabled: on }));
        toast(on ? "The MCP server is on" : "The MCP server is off");
      };
      if (on) return attempt(run);
      openConfirm("Turn off the MCP server?", "No AI app can use PatchPilot until you turn it on again. Work that is already running is finished.\n\nPatchPilot itself keeps working, and your apps and their permissions are kept.", "Turn off", false, run);
      return undefined;
    },
    setNetwork(on, btn) {
      const run = async () => {
        await withBusy(btn, on ? "Turning on…" : "Turning off…", () => api("POST", "/api/mcp/network", { enabled: on }));
        toast(on ? "Other devices can now reach the MCP server" : "Only this PC can reach the MCP server now");
      };
      if (!on) return attempt(run);
      openNetwork();
      return undefined;
    },
    editNetwork() { openNetwork(); },
    changeFolders() { openFolders(); },
    openGuide() { ui.guide = newGuide("welcome", true); renderChrome(); renderScreen(true); },
    exportBackup() { openExport(); },
    importBackup() { openImport(); },
    showBackup() { return attempt(() => api("POST", "/api/backup/show")); },
    setKeep(mins, sel) {
      const run = async () => {
        await api("POST", "/api/settings", { mcp_keep: mins });
        toast(mins ? "Saved. The app and the MCP server now lock separately" : "Saved. The app and the MCP server lock together");
      };
      if (!mins) return attempt(run);
      sel.value = String(ui.state.mcp_keep || 0);      // shows the new choice once it is confirmed
      openConfirm("Keep the MCP server open longer?", "When the app locks, this window needs your master passphrase, but the vault stays open in this PC's memory so AI apps can go on working.\n\nApps can then do whatever their permissions allow without you. Anything set to Ask me waits until you unlock.", "Save", false, run);
      return undefined;
    },
    setHttp(on, btn) {
      const run = async () => {
        await withBusy(btn, on ? "Turning on…" : "Turning off…", () => api("POST", "/api/mcp/http", { enabled: on }));
        toast(on ? "The old HTTP address works again on this PC" : "PatchPilot now answers over HTTPS only");
      };
      if (on) return attempt(run);
      openConfirm("Turn off the old HTTP address?", "Apps you connected before version 0.13 stop working until you connect them again under Connect AI app.", "Turn off", false, run);
      return undefined;
    },
    setTrust(on, btn) {
      const run = async () => {
        await withBusy(btn, "Answer Windows…", () => api("POST", "/api/mcp/trust", { enabled: on }));
        toast(on ? "This PC now trusts PatchPilot's certificate" : "This PC no longer trusts PatchPilot's certificate");
      };
      openConfirm(
        on ? "Trust PatchPilot's certificate?" : "Stop trusting the certificate?",
        on ? "PatchPilot adds its own certificate to the trusted certificates of your Windows account. It is limited to this PC's names and private network addresses, so it cannot be used for websites. Its key stays in your encrypted vault.\n\nWindows then asks you to confirm. Its window can open behind this one."
          : "Apps that use the HTTPS address, such as Claude Code, cannot connect until you trust it again.\n\nWindows asks you to confirm. Its window can open behind this one.",
        on ? "Continue" : "Stop trusting",
        false,
        run
      );
    },
    showCert(btn) { return attempt(() => withBusy(btn, "Opening…", () => api("POST", "/api/mcp/show-certificate"))); },
    checkAccess(name, btn) {
      return attempt(async () => {
        await withBusy(btn, "Checking…", () => api("POST", "/api/hosts/check-access", { name }));
        toast(`Checked the login on ${name}`);
      });
    },    revokeAgent(key, name) {
      openConfirm(`Revoke ${name}?`, "Its token stops working immediately. To use the app again, connect it again.", "Revoke", true, async () => {
        await api("DELETE", `/api/agents/${encodeURIComponent(key)}`);
        toast(`Revoked ${name}`);
      });
    },
    testMcp(btn) {
      return attempt(async () => {
        const { result: r } = await withBusy(btn, "Testing…", () => api("POST", "/api/mcp/self-test"));
        if (r.ok) toast("The MCP server answers correctly");
        else toast(`The MCP server test failed: ${r.detail}`, "bad");
      });
    },

    // Snapshots
    findSnapshots() { return attempt(() => api("POST", "/api/snapshots/find")); },
    setSnapDays(v) { ui.snapDays = Math.min(365, Math.max(0, Math.floor(Number(v) || 0))); },
    toggleSnapSel(key, on) {
      if (on) ui.selectedSnaps.add(key); else ui.selectedSnaps.delete(key);
      renderScreen();
    },
    selectAllSnaps(on) {
      ui.selectedSnaps = new Set(on ? (ui.state?.snapshots || []).filter((r) => r.ours).map((r) => `${r.guest}/${r.snap}`) : []);
      renderScreen(true);
    },
    selectOldSnaps() {
      const cutoff = nowSec() - ui.snapDays * 86400;
      ui.selectedSnaps = new Set(
        (ui.state?.snapshots || []).filter((r) => r.ours && r.t && r.t <= cutoff).map((r) => `${r.guest}/${r.snap}`)
      );
      renderScreen();
      toast(ui.selectedSnaps.size
        ? `Selected ${plural(ui.selectedSnaps.size, "snapshot")} older than ${plural(ui.snapDays, "day")}`
        : `No PatchPilot snapshot is older than ${plural(ui.snapDays, "day")}`);
    },
    confirmDeleteSnaps() {
      const items = [...ui.selectedSnaps].map((k) => {
        const idx = k.indexOf("/");
        return [k.slice(0, idx), k.slice(idx + 1)];
      });
      if (!items.length) return;
      const preview = items.slice(0, 12).map(([g, s]) => `${g}: ${s}`).join("\n") + (items.length > 12 ? `\n... and ${items.length - 12} more` : "");
      openConfirm(
        `Delete ${plural(items.length, "safety snapshot")}?`,
        `${preview}\n\nThis cannot be undone. Snapshots you made yourself are never touched.`,
        `Delete ${plural(items.length, "snapshot")}`,
        true,
        async () => {
          await api("POST", "/api/snapshots/delete", { items });
          ui.selectedSnaps.clear();
          renderScreen();
          toast(`Deleting ${plural(items.length, "snapshot")}…`);
        }
      );
    },

    // Settings, Notes, Alerts
    setSettingsTab(t) { ui.settingsTab = t; renderScreen(); },
    showAllAudit() { ui.showAllAudit = true; renderScreen(); },
    setSplit(on) { return attempt(() => api("POST", "/api/settings", { split_view: on })); },
    setTheme(theme) { return attempt(() => api("POST", "/api/settings", { theme })); },
    toggleTheme() { return this.setTheme(ui.state?.theme === "dark" ? "light" : "dark"); },
    setAutolock(mins) {
      const run = async () => {
        await api("POST", "/api/settings", { autolock: mins });
        toast(mins === 0 ? "PatchPilot no longer locks by itself" : `Locks after ${mins} minutes without activity`);
      };
      if (mins !== 0) return attempt(run);
      openConfirm("Never lock automatically?", "PatchPilot stays open until you lock it or close it. Anyone at this PC could use it, and AI apps keep their access.", "Never lock", true, run);
      return undefined;
    },
    lockVault() {
      const run = async () => {
        ui.lockedByUser = true;
        await api("POST", "/api/vault/lock");
      };
      if (ui.state?.mcp_keep && ui.state.mcp?.enabled !== false) return attempt(run);      // only the window locks, connections stay open
      const active = (ui.state?.hosts || []).filter((h) => Object.values(WORKING).includes(hostJob(h))).map((h) => h.name);
      if (!active.length) return attempt(run);
      openConfirm("Lock while work is running?", `Locking cuts the connection to ${active.join(", ")} in the middle of a patch, reboot or command. That can leave updates half installed.`, "Lock anyway", true, run);
      return undefined;
    },
    // The desktop window calls this when it is closed during a patch. Any answer but "shown" makes Windows ask instead,
    // for example because another dialog with typed text is open.
    confirmClose(names) {
      const title = "Close while work is running?";
      if (modalOpen()) return $("modalTitle").textContent === title ? "shown" : "busy";
      openConfirm(
        title,
        `PatchPilot is still working on ${names.join(", ")}. Closing cuts the connection in the middle of the work. That can leave updates half installed.`,
        "Close anyway",
        true,
        () => api("POST", "/api/system/quit"),
        "Keep open"
      );
      return "shown";
    },
    openLogFile() {
      return attempt(async () => {
        const r = await api("POST", "/api/system/open-log");
        if (r.opened === false) toast("There is no log file yet.", "bad");
      });
    },
    ackAlert(idx) { return attempt(() => api("POST", "/api/alerts/ack", idx === null ? {} : { idx })); },
    addMemory() {
      const inp = $("newMemoryInput");
      const text = inp?.value.trim() || "";
      if (!text) { inp?.focus(); return undefined; }
      return attempt(async () => {
        await api("POST", "/api/memory", { text });
        inp.value = "";
        inp.focus();
        toast("Note added");
      });
    },
    deleteMemory(idx) {
      const text = (ui.state?.memory || [])[idx]?.text;
      return attempt(async () => {
        await api("DELETE", `/api/memory/${idx}`);
        toast("Note removed", "ok", text ? { label: "Undo", run: () => attempt(() => api("POST", "/api/memory", { text })) } : null);
      });
    },
  };

  // ---------- Wire Static Shell Events ----------
  document.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.addEventListener("click", () => go(btn.dataset.nav, null, true));
  });
  $("skipLink").addEventListener("click", (e) => { e.preventDefault(); $("main").focus(); });
  $("mcpPillBtn").addEventListener("click", () => go("ai", null, true));
  $("btnQuickLock").addEventListener("click", () => window.PP.lockVault());
  $("btnThemeToggle").addEventListener("click", () => window.PP.toggleTheme());
  $("btnSide").addEventListener("click", toggleSidebar);
  document.querySelectorAll("[data-wv]").forEach((b) => b.addEventListener("click", () => {
    ui.state.work_view = b.dataset.wv;
    renderLogs(true);
    attempt(() => api("POST", "/api/settings", { work_view: b.dataset.wv }));
  }));
  $("logDrawer").addEventListener("pointerdown", () => { ui.logAuto = false; });      // using it means: keep it open
  $("btnLogToggle").addEventListener("click", () => toggleLogDrawer());
  $("btnLogClose").addEventListener("click", () => { toggleLogDrawer(); $("btnLogToggle").focus(); });
  $("btnLogSmaller").addEventListener("click", () => { ui.logFontSize = Math.max(10, ui.logFontSize - 1); $("logBody").style.fontSize = `${ui.logFontSize}px`; });
  $("btnLogLarger").addEventListener("click", () => { ui.logFontSize = Math.min(18, ui.logFontSize + 1); $("logBody").style.fontSize = `${ui.logFontSize}px`; });
  $("btnLogCopy").addEventListener("click", () => {
    const lines = ui.logs.filter(logVisible);
    copyText(lines.map((l) => `${l.ts} ${ui.jobs.get(l.job) ? `${ui.jobs.get(l.job).by} => ` : ""}${l.host} ${l.text}`).join("\n"), `Copied ${plural(lines.length, "log line")}`);
  });
  $("btnLogClear").addEventListener("click", () => attempt(async () => {
    await api("POST", "/api/logs/clear");
    ui.logs = [];
    ui.clearedJobs = Math.max(0, ...ui.jobs.keys());
    renderLogs();
  }));
  document.querySelectorAll(".log-filter").forEach((btn) => {
    btn.addEventListener("click", () => {
      ui.logFilter = btn.dataset.lf;
      document.querySelectorAll(".log-filter").forEach((b) => {
        b.classList.toggle("active", b.dataset.lf === ui.logFilter);
        b.setAttribute("aria-pressed", String(b.dataset.lf === ui.logFilter));
      });
      renderLogs();
    });
  });

  $("btnModalClose").addEventListener("click", requestCloseModal);
  $("modalGuardKeep").addEventListener("click", () => { $("modalGuard").classList.add("hidden"); $("modalBody").querySelector("input, button")?.focus(); });
  $("modalGuardClose").addEventListener("click", closeModal);
  // Only a press that starts and ends on the backdrop closes it: dragging a text selection out of a field must not.
  let pressedBackdrop = false;
  $("modalBackdrop").addEventListener("pointerdown", (e) => { pressedBackdrop = e.target.id === "modalBackdrop"; });
  $("modalBackdrop").addEventListener("click", (e) => {
    if (e.target.id === "modalBackdrop" && pressedBackdrop) requestCloseModal();
  });
  document.addEventListener("click", () => closeMoreMenu());

  // Keyboard shortcuts & idle tracking
  const modalOpen = () => !$("modalBackdrop").classList.contains("hidden");

  function menuKeys(e) {
    const items = [...($("moreMenu")?.querySelectorAll("button") || [])];
    const i = items.indexOf(document.activeElement);
    const to = { ArrowDown: (i + 1) % items.length, ArrowUp: (i - 1 + items.length) % items.length, Home: 0, End: items.length - 1 }[e.key];
    if (to !== undefined) { e.preventDefault(); items[to]?.focus(); }
    else if (e.key === "Tab") closeMoreMenu(true);
  }

  document.addEventListener("pointerdown", pingActivity, { passive: true });
  document.addEventListener("wheel", pingActivity, { passive: true });
  document.addEventListener("mouseup", (e) => {
    if (e.button !== 3 || !ui.state || ui.state.locked || modalOpen()) return;
    e.preventDefault();
    if (ui.guide) $("gd_back")?.click();
    else back();
  });
  document.addEventListener("keydown", (e) => {
    pingActivity();
    if (e.key === "Escape") {
      if (modalOpen()) requestCloseModal();
      else if (ui.guide?.read) closeGuide();
      else closeMoreMenu(true);
      return;
    }
    if (ui.moreMenuOpen) menuKeys(e);
    if (!ui.state || ui.state.locked || !ui.state.onboarded) return;
    const ctrl = e.ctrlKey || e.metaKey;
    if (ctrl && e.key.toLowerCase() === "l") {
      e.preventDefault();
      window.PP.lockVault();
      return;
    }
    if (modalOpen() || ui.guide) return;
    if (ctrl && e.key === "`") {
      e.preventDefault();
      toggleLogDrawer();
    } else if (ctrl && e.key.toLowerCase() === "b") {
      e.preventDefault();
      toggleSidebar();
    } else if (ctrl && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (ui.view !== "machines") go("machines", null, true);
      $("machineSearchInput")?.focus();
    } else if (e.altKey && e.key === "ArrowLeft") {
      e.preventDefault();
      back();
    }
  });

  // Boot
  pollState().then(schedulePoll);
})();
