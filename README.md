# PatchPilot (v0.1 core)
Windows-first tool: AI agents (Claude, Antigravity, ChatGPT) talk to a local MCP server; credentials stay in an encrypted vault and never reach the AI.

## Design
- Vault: scrypt + AES-256-GCM single file; hosts, SSH secrets, shared AI memory, audit log.
- MCP tools expose metadata and scan results only. `request_patch` only queues; you approve via `patchpilot approve <id>` (15 min expiry).
- SSH host keys pinned on first use; changes are refused.
- Platforms: Debian/Ubuntu LXC+VMs (apt), Proxmox (apt dist-upgrade), OpenWrt (opkg), Docker hosts (container inventory; compose update needs per-stack path, next step).

## Run
    pip install -e .
    patchpilot init
    patchpilot add-host pve 192.168.1.10 proxmox root
    patchpilot scan pve
MCP: open PatchPilot.exe, unlock, AI agents tab -> New agent token. Point the AI client at http://127.0.0.1:8765/mcp with header "Authorization: Bearer <token>".

## Next
Tray/GUI (Tauri or PySide) + PyInstaller .exe, DPAPI-wrapped passphrase, CVE feeds (Debian tracker, OpenWrt, Docker image digests), Portainer/Proxmox API connectors, pre-patch snapshots (vzdump), scheduled scans + alerts, remote/phone mode.
