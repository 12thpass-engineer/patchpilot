#!/bin/bash
# Boots an older release of a real Linux (SSH on port 2203, user "pat", key in vm_key) for tests/test_real_systems.py, so that there are updates
# to install and a newer kernel to restart into. The system's own automatic updates are kept quiet: the test plays their part when it wants to.
set -e
case $1 in
  debian) U=https://cloud.debian.org/images/cloud/bookworm/20250316-2053/debian-12-genericcloud-amd64-20250316-2053.qcow2;;
  ubuntu) U=https://cloud-images.ubuntu.com/releases/noble/release-20250403/ubuntu-24.04-server-cloudimg-amd64.img;;
  rocky) U=https://dl.rockylinux.org/vault/rocky/9.6/images/x86_64/Rocky-9-GenericCloud-Base-9.6-20250531.0.x86_64.qcow2;;
esac
curl -sfL --retry 3 "$U" -o vm.img & pid=$!
sudo apt-get update -qq; sudo apt-get install -y -qq --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils >/dev/null 2>&1; sudo chmod 666 /dev/kvm
wait $pid; qemu-img resize -q vm.img 12G
ssh-keygen -q -t ed25519 -N '' -f vm_key
cat > user-data <<EOF
#cloud-config
bootcmd: [[systemctl, mask, --now, apt-daily.timer, apt-daily-upgrade.timer]]
users: [{name: pat, sudo: "ALL=(ALL) NOPASSWD:ALL", shell: /bin/bash, ssh_authorized_keys: ["$(cat vm_key.pub)"]}]
EOF
cloud-localds seed.img user-data
qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 4096 -drive file=vm.img,if=virtio,cache=unsafe -drive file=seed.img,format=raw,if=virtio -nic user,model=virtio,hostfwd=tcp::2203-:22 -display none -daemonize
