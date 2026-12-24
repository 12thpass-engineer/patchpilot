#!/bin/bash
# Boots real OPNsense (live CD, SSH on port 2201) and MikroTik RouterOS (port 2202) for tests/test_real_systems.py
set -e
sudo apt-get update -qq; sudo apt-get install -y -qq --no-install-recommends qemu-system-x86 unzip >/dev/null 2>&1; sudo chmod 666 /dev/kvm
(curl -sfL https://download.mikrotik.com/routeros/7.18.2/chr-7.18.2.img.zip -o m.zip && unzip -q m.zip
 qemu-system-x86_64 -enable-kvm -m 256 -drive file=chr-7.18.2.img,format=raw,if=virtio -nic user,model=virtio,hostfwd=tcp::2202-:22 -display none -daemonize) &
B=https://pkg.opnsense.org/releases; V=$(curl -s $B/ | grep -oE 'href="[0-9]+\.[0-9]+/"' | tr -d 'href="/' | sort -V | tail -1); echo "OPNsense $V"
curl -sfL $B/$V/OPNsense-$V-dvd-amd64.iso.bz2 | bunzip2 > o.iso
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 6000 -cdrom o.iso -nic user,model=virtio,net=192.168.1.0/24,host=192.168.1.2,dhcpstart=192.168.1.50,hostfwd=tcp::2201-192.168.1.1:22 -nic user,model=virtio,net=10.9.0.0/24 -display none -daemonize 2>/dev/null
wait