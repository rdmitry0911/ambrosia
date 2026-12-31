#!/usr/bin/env bash
# Boots a guest with the `virt` build of Ambrosia on QEMU's stock `virt`
# machine (no vmapple, no patched QEMU):
#
#   scripts/run-virt.sh [-t|-h] [-c CPUS] [-m GIB] [-b BUNDLE] -e ECID VMDIR
#
# VMDIR holds disk.img and aux.img.trimmed (aux.img without its first
# 16 KiB). -t runs under TCG (the default), -h under HVF; the serial log goes
# to VMDIR/serial.log and QEMU's monitor to VMDIR/monitor.sock; SSH is
# forwarded from 127.0.0.1:10022.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
accel=tcg cpus=1 gib=3 bundle= ecid= qemu=${QEMU:-qemu-system-aarch64}
while getopts "thc:m:b:e:" o; do
    case $o in
    t) accel=tcg ;; h) accel=hvf ;; c) cpus=$OPTARG ;; m) gib=$OPTARG ;;
    b) bundle=$OPTARG ;; e) ecid=$OPTARG ;; *) exit 2 ;;
    esac
done
shift $((OPTIND - 1)); vm=${1:?VMDIR}
[ -n "$ecid" ] || { echo "-e ECID" >&2; exit 2; }
python3 "$here/scripts/virt-cfg.py" "$vm/cfg.bin" --ecid "$ecid" --ram-size $((gib << 30)) --cpus "$cpus"
if [ "$accel" = tcg ]; then
    accel_args=(-accel tcg,thread=${TCG_THREAD:-multi},tb-size=1024 -cpu max,sme=off,cntfrq=24000000${CPU_EXTRA:-})
else
    accel_args=(-accel hvf -cpu host)
fi
args=(
    -M virt,highmem=off,gic-version=3,its=off "${accel_args[@]}"
    -smp "$cpus" -m "${gib}G" -display none -monitor unix:"$vm/monitor.sock",server=on,wait=off
    -serial file:"$vm/serial.log"
    -global virtio-mmio.force-legacy=false
    -device loader,file="$here/target/ambrosia-virt.bin",addr=0x40200000,cpu-num=0
    -device loader,file="$vm/cfg.bin",addr=0x40300000,force-raw=on
    # the firmware's view of the disks: read-only, on virtio-mmio
    -drive if=none,id=fwroot,file="$vm/disk.img",format=raw,readonly=on,file.locking=off
    -device virtio-blk-device,drive=fwroot,serial=root
    -drive if=none,id=fwaux,file="$vm/aux.img.trimmed",format=raw,readonly=on,file.locking=off
    -device virtio-blk-device,drive=fwaux,serial=aux
    # macOS's: on PCIe
    -drive if=none,id=root,file="$vm/disk.img",format=raw,file.locking=off,cache=unsafe${SNAPSHOT:+,snapshot=on}
    -device virtio-blk-pci,drive=root
    # the aux disk for macOS too, as its util storage (NVRAM, EAN, panic log):
    # modern-only and with max_discard_sectors 2, which the configuration's
    # patches to AppleVirtIOStorage take for Apple's aux variant
    -drive if=none,id=auxpci,file="$vm/aux.img.trimmed",format=raw,file.locking=off,cache=unsafe${SNAPSHOT:+,snapshot=on}
    -device virtio-blk-pci,drive=auxpci,disable-legacy=on,max-discard-sectors=2
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:10022-:22
    -device virtio-net-pci,netdev=n0,ctrl_vq=off,ctrl_rx=off,ctrl_vlan=off,ctrl_rx_extra=off,ctrl_mac_addr=off,ctrl_guest_offloads=off,mq=off,guest_announce=off
    -device qemu-xhci -device usb-kbd -device usb-tablet
)
[ -z "$bundle" ] || args+=(-device loader,file="$bundle",addr=0x60000000,force-raw=on)
# extra QEMU arguments, word-split: QEMU_EXTRA="-d int -D /tmp/q.log"
# shellcheck disable=SC2206
extra=(${QEMU_EXTRA:-})
exec "$qemu" "${args[@]}" "${extra[@]}"
