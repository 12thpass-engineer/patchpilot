# PatchPilot (v0.15)

Scans and patches Linux (Debian, Ubuntu, Fedora, RHEL family, Arch, openSUSE, Alpine), Windows (Windows Update and winget, over SSH or WinRM), OpenWrt (apk and opkg, plus new firmware releases), OPNsense, MikroTik RouterOS 7, pfSense and UniFi gateways (these two check-only) and Proxmox with its containers. Optional per machine: Docker, Podman, Snap, Flatpak, known self-hosted apps, services, device firmware, npm and pip. Every update shows its release date where the source publishes one, and a check that did not work is always reported, never shown as "up to date".

Windows-first patching & vulnerability control center: AI agents (Antigravity, Claude Code, Codex) talk to a local MCP server while SSH keys and passwords stay inside an encrypted vault and never reach the AI.

## Design
- **Minimalist Desktop UI (WebView2 + Ronin Dark / Warm Light):** Calm Home overview ("Needs your attention" + Fleet summary), drill-down Machines & Detail pages, focused Approvals queue with 15-minute expiry countdowns, AI Access management, Proxmox safety Snapshots cleanup, Settings (Vault, editable AI Memory, Audit Log), and an on-demand Live Activity Log drawer.
- **Vault:** AES-256-GCM + scrypt (128 MiB) single encrypted file (`%APPDATA%\PatchPilot\vault.pp`) with owner-only NTFS ACLs and rolling `.bak`.
- **MCP Server (`https://127.0.0.1:8780/mcp`):** Streamable HTTP over TLS 1.2+ with PatchPilot's own certificate (CA key inside the vault, CA limited to this PC's names and private addresses). This PC only by default. `PatchPilot.exe --link` connects apps that start their MCP servers themselves, such as the Claude desktop app, without trusting anything. A plain HTTP address on this PC can be kept for apps connected before v0.13. Tokens: with per-app SHA-256-hashed bearer tokens, machine scoping and expiry. The owner sets for each app: install updates, reboot and run commands (each off / ask me / automatic), admin rights for commands, approving requests, and use from other devices. Permissions are checked on every request. Off by default: commands, admin rights, approvals and network access. Stored passwords and keys are never available to an app.
- **Local network (optional):** a switch opens the MCP server to a list of addresses the owner enters; each token must also be allowed. Everyone else is dropped before a byte is sent, and Windows Firewall rules (set by the app, administrator approval needed) make the port silent to scans.
- **First start:** on a PC without a vault a welcome guide opens: four pages explain how PatchPilot works with MCP and AI apps and what it can do, four set it up (start fresh, import a backup or open an existing vault; own folders for the vault, backups and log; passphrase; first AI app). Settings opens the explanation again and moves the folders later.
- **Files:** `%APPDATA%\PatchPilot` by default. The vault, backups and the log can live elsewhere (`folders.py`); if the vault's drive is not there, PatchPilot says so instead of starting over. `PATCHPILOT_DIR` gives the whole app another folder, for example to try things out beside the real setup.
- **Two locks:** the window locks after a time without use; the MCP server can lock with it, a set time later, or only when PatchPilot closes.
- **Backup:** one encrypted `.ppbackup` file (AES-256-GCM, scrypt, own password) to keep or to move to another PC. No unencrypted export. HTTPS only; each device must trust the certificate once.
- **Platforms:** Proxmox + LXC discovery (patched & snapshotted via parent `pct`), Debian/Ubuntu (`apt` + OSV CVE lookup), Fedora (`dnf`), OpenWrt (`opkg`), Docker Compose hosts, and Portainer (read-only inventory).

## Build & Run
Built automatically via GitHub Actions (`.github/workflows/build.yml`) with pytest, source smoke test, PyInstaller `--onefile`, and built-exe WebView2 smoke test:

    pip install -e .
    python run_gui.py
