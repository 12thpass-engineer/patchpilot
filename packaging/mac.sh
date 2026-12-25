#!/bin/bash
# Builds dist/PatchPilot.app. "mac.sh dmg <name>" then packs it into a disk image.
set -euo pipefail
if [ "${1:-}" = dmg ]; then
  rm -rf build/dmg; mkdir -p build/dmg; cp -R dist/PatchPilot.app build/dmg/; ln -s /Applications build/dmg/Applications
  for i in 1 2 3 4; do hdiutil create -quiet -volname PatchPilot -srcfolder build/dmg -ov -format UDZO "dist/$2" && exit 0; sleep 5; done; exit 1
fi
version=$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)
pyinstaller --noconfirm --log-level WARN --windowed --onedir --name PatchPilot --icon packaging/icon.png --osx-bundle-identifier io.patchpilot.app \
  --collect-all mcp --collect-all uvicorn --collect-all spnego --collect-data webview --collect-data certifi --hidden-import webview.platforms.cocoa \
  --add-data "patchpilot/web:patchpilot/web" run_gui.py
info=dist/PatchPilot.app/Contents/Info.plist
put() { /usr/libexec/PlistBuddy -c "Delete :$1" $info 2>/dev/null || true; /usr/libexec/PlistBuddy -c "Add :$1 $2 $3" $info; }
put CFBundleShortVersionString string "$version"; put CFBundleVersion string "$version"; put LSMinimumSystemVersion string 12.0
put NSLocalNetworkUsageDescription string "PatchPilot connects to the machines you add, to scan and patch them."
put NSDownloadsFolderUsageDescription string "PatchPilot saves your encrypted backups here."
put NSAppTransportSecurity dict ""; /usr/libexec/PlistBuddy -c "Add :NSAppTransportSecurity:NSAllowsLocalNetworking bool true" $info
codesign --force --deep --sign - dist/PatchPilot.app
codesign --verify --deep --strict dist/PatchPilot.app
du -sh dist/PatchPilot.app
