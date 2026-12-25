#!/bin/bash
# Runs inside a fresh Linux: installs PatchPilot the way a person would and lets it check itself in a real window.
# Usage: linux_box.sh deb|tar   (the files are in /pp)
set -e
if [ "$1" = deb ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq; apt-get install -y -qq --no-install-recommends /pp/PatchPilot-linux.deb xvfb xauth > /tmp/apt.txt 2>&1 || { tail -20 /tmp/apt.txt; exit 1; }
  useradd -m owner; app=/opt/patchpilot/PatchPilot; test "$(readlink -f /usr/bin/patchpilot)" = $app
else
  for i in 1 2 3; do dnf makecache -q > /dev/null 2>&1 && break; sleep 5; done      # its servers are sometimes busy
  dnf install -y -q xorg-x11-server-Xvfb xorg-x11-xauth mesa-libEGL mesa-libGL mesa-dri-drivers gtk3 nss libglvnd-opengl libwayland-server libwayland-client libwayland-cursor libwayland-egl fontconfig alsa-lib tar xz which findutils > /tmp/dnf.txt 2>&1 || { tail -20 /tmp/dnf.txt; exit 1; }
  useradd -m owner; cd /home/owner; tar xJf /pp/PatchPilot-linux.tar.xz; chown -R owner PatchPilot
  su owner -c './PatchPilot/install.sh'; rm -rf PatchPilot; app=/home/owner/.local/opt/patchpilot/PatchPilot; test -f /home/owner/.local/share/applications/PatchPilot.desktop
fi
cd /tmp; su owner -c "PATCHPILOT_SMOKE_OUT=/tmp/smoke-box.txt timeout 150 xvfb-run -a -s '-screen 0 1280x900x24' $app --smoke" > /tmp/out.txt 2>&1 || true
cat /tmp/smoke-box.txt 2>/dev/null || { echo "no result"; tail -30 /tmp/out.txt; }
echo; grep -q '^SMOKE OK' /tmp/smoke-box.txt || { grep -E 'Error|undefined|cannot open' /tmp/out.txt | sort -u | head -20; exit 1; }
