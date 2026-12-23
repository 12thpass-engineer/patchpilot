# PatchPilot (v0.8)

Windows-first patching & vulnerability control center: AI agents (Antigravity, Claude Code, Codex) talk to a local MCP server while SSH keys and passwords stay inside an encrypted vault and never reach the AI.

## Design
- **Minimalist Desktop UI (WebView2 + Ronin Dark / Warm Light):** Calm Home overview ("Needs your attention" + Fleet summary), drill-down Machines & Detail pages, focused Approvals queue with 15-minute expiry countdowns, AI Access management, Proxmox safety Snapshots cleanup, Settings (Vault, editable AI Memory, Audit Log), and an on-demand Live Activity Log drawer.
- **Vault:** AES-256-GCM + scrypt (128 MiB) single encrypted file (`%APPDATA%\PatchPilot\vault.pp`) with owner-only NTFS ACLs and rolling `.bak`.
- **MCP Server (`http://127.0.0.1:8765/mcp`):** Streamable HTTP with per-app SHA-256-hashed bearer tokens, host scoping, expiry, and `readonly` / `approve` / `auto` policies. Hard limits prevent power-off, file deletion, snapshot deletion, arbitrary commands, or credential access.
- **Platforms:** Proxmox + LXC discovery (patched & snapshotted via parent `pct`), Debian/Ubuntu (`apt` + OSV CVE lookup), Fedora (`dnf`), OpenWrt (`opkg`), Docker Compose hosts, and Portainer (read-only inventory).

## Build & Run
Built automatically via GitHub Actions (`.github/workflows/build.yml`) with pytest, source smoke test, PyInstaller `--onefile`, and built-exe WebView2 smoke test:

    pip install -e .
    python run_gui.py
