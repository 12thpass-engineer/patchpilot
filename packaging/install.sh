#!/bin/sh
# Puts PatchPilot into the menu of this account. Nothing outside your home folder is changed. "./install.sh remove" takes it away again;
# your vault in ~/.local/share/PatchPilot stays.
set -e
here=$(cd "$(dirname "$0")" && pwd); to="$HOME/.local/opt/patchpilot"; menu="$HOME/.local/share/applications/PatchPilot.desktop"
if [ "$1" = remove ]; then rm -rf "$to" "$menu"; echo "PatchPilot was removed. Your vault is still there."; exit 0; fi
[ "$here" = "$to" ] && { echo "PatchPilot is already installed. Run this from a newly unpacked folder to update it."; exit 0; }
mkdir -p "$(dirname "$to")" "$(dirname "$menu")"
rm -rf "$to.new"; cp -R "$here" "$to.new"; rm -rf "$to"; mv "$to.new" "$to"
sed -e "s|@APP@|$to/PatchPilot|" -e "s|@ICON@|$to/patchpilot.png|" > "$menu" <<'EOF'
[Desktop Entry]
Type=Application
Name=PatchPilot
Comment=Scan and patch the machines of your home lab
Exec="@APP@"
Icon=@ICON@
Terminal=false
Categories=System;
StartupWMClass=PatchPilot
EOF
echo "Done. You find PatchPilot in your menu now, or start $to/PatchPilot"
