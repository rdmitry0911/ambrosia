#!/usr/bin/env bash
# Boots a macOS guest on QEMU's stock virt machine through stock AAVMF and
# Ambrosia's UEFI application: usage, run-virt-uefi.sh [-t|-h] [-c CPUS]
# [-m GIB] -a AAVMF_DIR -s ESP_IMG VMDIR. VMDIR has disk.img and
# aux.img.trimmed; ESP_IMG is the FAT image make-esp.py --image writes
# (QEMU's vvfat won't do: macOS's boot stops in an interrupt storm as it
# finds a vvfat disk). AAVMF_DIR has AAVMF_CODE*.fd and
# AAVMF_VARS.fd, copied to VMDIR/vars.fd on the first run. -t runs under
# TCG, -h (the default) under HVF; the serial log, AAVMF's and Ambrosia's,
# goes to VMDIR/serial.log and the monitor to VMDIR/monitor.sock; SSH is
# forwarded from 127.0.0.1:10022. SNAPSHOT=1 keeps the disks unchanged.
set -euo pipefail
accel=hvf cpus=1 gib=3 aavmf= esp=
while getopts thc:m:a:s: o; do
  case $o in
    t) accel=tcg ;; h) accel=hvf ;; c) cpus=$OPTARG ;; m) gib=$OPTARG ;;
    a) aavmf=$OPTARG ;; s) esp=$OPTARG ;; *) exit 2 ;;
  esac
done
shift $((OPTIND - 1)); vm=${1:?VMDIR}
[ -n "$aavmf" ] && [ -n "$esp" ] || { echo "-a AAVMF_DIR -s ESP_IMG" >&2; exit 2; }
code=$(ls "$aavmf"/AAVMF_CODE*.fd | head -1)
[ -f "$vm/vars.fd" ] || cp "$aavmf/AAVMF_VARS.fd" "$vm/vars.fd"
if [ "$accel" = tcg ]; then
    accel_args=(-accel tcg,thread=multi,tb-size=1024 -cpu max,sme=off,pauth-impdef=on,cntfrq=24000000)
else
    accel_args=(-accel hvf -cpu host)
fi
snap=${SNAPSHOT:+,snapshot=on}
args=(
    # msi=gicv2m: PCIe devices signal MSIs to a GICv2m frame, as macOS's do
    # to Virtualization.framework's (the configuration patches the one check
    # that tells the two apart). With INTx alone, macOS takes a device's line
    # as interrupt-base + slot where QEMU swizzles slot % 4: slots 4 and up
    # get none, or storm another device's line.
    # highmem for RAM alone: the ECAM and the PCIe window stay below 4 GiB,
    # where the device tree Ambrosia builds has them
    -M virt,highmem=on,highmem-ecam=off,highmem-mmio=off,gic-version=3,msi=gicv2m "${accel_args[@]}"
    -smp "$cpus" -m "${gib}G" -display none -monitor unix:"$vm/monitor.sock",server=on,wait=off
    -serial file:"$vm/serial.log"
    -drive if=pflash,format=raw,readonly=on,file="$code"
    -drive if=pflash,format=raw,file="$vm/vars.fd"
    # the ESP on virtio-mmio, which AAVMF finds in QEMU's device tree and
    # macOS never sees: on PCIe it would take a slot from macOS's devices
    -drive if=none,id=esp,format=raw,readonly=on,file="$esp"
    -device virtio-blk-device,drive=esp,bootindex=0
    -drive if=none,id=root,file="$vm/disk.img",format=raw,file.locking=off,cache=unsafe$snap
    -device virtio-blk-pci,drive=root
    # the aux disk, the firmware's and macOS's util storage: modern-only and
    # with max_discard_sectors 2, which the configuration's patches to
    # AppleVirtIOStorage take for Apple's aux variant
    -drive if=none,id=aux,file="$vm/aux.img.trimmed",format=raw,file.locking=off,cache=unsafe$snap
    -device virtio-blk-pci,drive=aux,disable-legacy=on,max-discard-sectors=2
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:10022-:22
    -device virtio-net-pci,netdev=n0,romfile=,ctrl_vq=off,ctrl_rx=off,ctrl_vlan=off,ctrl_rx_extra=off,ctrl_mac_addr=off,ctrl_guest_offloads=off,mq=off,guest_announce=off
    -device qemu-xhci -device usb-kbd -device usb-tablet
)
# shellcheck disable=SC2206
extra=(${QEMU_EXTRA:-})
exec qemu-system-aarch64 "${args[@]}" "${extra[@]}"
