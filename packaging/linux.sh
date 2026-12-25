#!/bin/bash
# Builds PatchPilot for Linux: dist/PatchPilot-linux.deb (Debian, Ubuntu, Mint) and dist/PatchPilot-linux.tar.xz (everything else)
set -euo pipefail
# Usage: linux.sh app (only dist/PatchPilot), then linux.sh pack
version=$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)
app=dist/PatchPilot
if [ "$1" = app ]; then
pyinstaller --noconfirm --log-level WARN --onedir --name PatchPilot --collect-all mcp --collect-all uvicorn --collect-all spnego --collect-data webview --collect-data certifi \
  --hidden-import webview.platforms.qt --hidden-import qtpy --hidden-import PySide6.QtWebEngineWidgets --hidden-import PySide6.QtWebEngineCore --hidden-import PySide6.QtWebChannel --hidden-import PySide6.QtNetwork \
  --exclude-module gi --exclude-module PyQt5 --exclude-module PyQt6 --add-data "patchpilot/web:patchpilot/web" run_gui.py
q=$app/_internal/PySide6/Qt
rm -rf $q/qml $q/translations/qtwebengine_locales/[!e]*.pak $q/resources/*devtools* $q/resources/*debug*      # not used by a window that shows one page in English
for x in Quick3D 3D Multimedia SpatialAudio TextToSpeech Charts Graphs DataVisualization Designer Location Sensors RemoteObjects Scxml StateMachine Test ShaderTools Pdf VirtualKeyboard; do rm -f $q/lib/libQt6$x*; done
rm -rf $q/plugins/{multimedia,designer,sensors,geoservices,position,qmltooling,assetimporters,sceneparsers,geometryloaders,renderers,texttospeech,sqldrivers,virtualkeyboard}
# These belong to the system: its graphics drivers and desktop are newer than the copies from the PC that builds this, and must not get old ones
for x in stdc++ gcc_s gbm X11 X11-xcb Xau Xcursor Xdmcp Xext Xfixes Xi Xinerama Xrandr Xrender xcb-glx xcb-randr xcb-render xcb-shape xcb-shm xcb-sync xcb-xfixes xcb-xkb expat z zstd tinfo \
  fontconfig freetype harfbuzz fribidi graphite2 png16 brotlicommon brotlidec glib-2.0 gobject-2.0 gio-2.0 gmodule-2.0 gthread-2.0 gtk-3 gdk-3 gdk_pixbuf-2.0 cairo cairo-gobject pango-1.0 pangocairo-1.0 pangoft2-1.0 \
  atk-1.0 atk-bridge-2.0 atspi epoxy dbus-1 systemd selinux udev mount blkid pcre pcre2-8 asound cups avahi-client avahi-common gnutls gcrypt gpg-error tasn1 p11-kit nettle hogweed idn2 unistring gmp pixman-1 thai datrie \
  jpeg bsd md cap lz4 uuid; do rm -f $app/_internal/lib$x.so.*; done
rm -f $q/lib/libQt6{QuickControls2,QuickDialogs2,QuickTimeline,QuickParticles,QuickVectorImage,QuickTest,Labs,WaylandCompositor,WebView}*
find $app -xtype l -delete
du -sh $app; ls $app/_internal/*.so* | xargs -n1 basename | xargs; exit 0
fi

# The tar.xz: unpack anywhere; install.sh adds it to the menu of this account
cp packaging/icon.png $app/patchpilot.png; cp packaging/install.sh packaging/README.txt $app/; chmod +x $app/install.sh
tar -C dist -c PatchPilot | xz -T0 -6 > dist/PatchPilot-linux.tar.xz

# The .deb
d=build/deb; rm -rf $d; mkdir -p $d/DEBIAN $d/opt $d/usr/bin $d/usr/share/applications $d/usr/share/icons/hicolor/1024x1024/apps
cp -r $app $d/opt/patchpilot; rm $d/opt/patchpilot/install.sh $d/opt/patchpilot/README.txt $d/opt/patchpilot/patchpilot.png
ln -s /opt/patchpilot/PatchPilot $d/usr/bin/patchpilot
cp packaging/icon.png $d/usr/share/icons/hicolor/1024x1024/apps/patchpilot.png
sed -e 's|@APP@|/opt/patchpilot/PatchPilot|' -e 's|@ICON@|patchpilot|' packaging/PatchPilot.desktop > $d/usr/share/applications/PatchPilot.desktop
cat > $d/DEBIAN/control <<EOF
Package: patchpilot
Version: $version
Architecture: amd64
Maintainer: PatchPilot <noreply@localhost>
Installed-Size: $(du -sk $d/opt | cut -f1)
Depends: libc6 (>= 2.35), ca-certificates, libegl1, libgl1, libglx-mesa0, libgl1-mesa-dri, libopengl0, libfontconfig1, libfreetype6, libx11-6, libx11-xcb1, libxcb1, libdbus-1-3, libglib2.0-0 | libglib2.0-0t64, libgbm1, libdrm2, libwayland-server0, libwayland-client0, libwayland-cursor0, libwayland-egl1, libasound2 | libasound2t64, libudev1, libexpat1, libstdc++6, zlib1g, libxcb-glx0, libxcb-randr0, libxcb-render0, libxcb-shape0, libxcb-shm0, libxcb-sync1, libxcb-xfixes0, libxcb-xkb1, libxi6, libxrender1, libxrandr2, libxext6, libxfixes3, libxcursor1, libxinerama1
Recommends: xdg-utils, pkexec | policykit-1, fonts-dejavu-core
Section: admin
Priority: optional
Description: Scans and patches the machines of a home lab
EOF
dpkg-deb --root-owner-group -Zxz --build $d dist/PatchPilot-linux.deb > /dev/null
ls -l dist/*.deb dist/*.tar.xz
