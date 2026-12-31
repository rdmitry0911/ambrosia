#!/usr/bin/env python3
"""Lays out an ESP directory for the UEFI build, as OpenCore lays out its own:

  ESP/EFI/BOOT/BOOTAA64.EFI     the application
  ESP/EFI/OC/config.plist       the configuration, in OpenCore's form
  ESP/EFI/OC/Kexts/<name>.kext  each kext

The configuration is an Ambrosia one: its `BootArgs` move to `NVRAM` > `Add` >
the Apple boot variable GUID > `boot-args`, each `BundlePath` loses its
`Kexts/`, and `--ecid` goes to `Misc` > `Security` > `ApECID`.

  make-esp.py ESP --efi ambrosia.efi --config config.plist --ecid N
              [--image ESP.img] KEXT...
"""
import argparse, os, plistlib, shutil

p = argparse.ArgumentParser()
p.add_argument("esp")
p.add_argument("--efi", required=True)
p.add_argument("--config", required=True)
p.add_argument("--ecid", type=lambda v: int(v, 0), required=True)
p.add_argument("--image", help="also write a FAT image of ESP here")
p.add_argument("kexts", nargs="*")
a = p.parse_intermixed_args()

c = plistlib.load(open(a.config, "rb"))
args = c.pop("BootArgs", None)
if args is not None:
    c.setdefault("NVRAM", {}).setdefault("Add", {}).setdefault(
        "7C436110-AB2A-4BBB-A880-FE41995C9F82", {})["boot-args"] = args
for k in c.get("Kernel", {}).get("Add", []):
    bp = k["BundlePath"]
    k["BundlePath"] = bp[len("Kexts/"):] if bp.startswith("Kexts/") else bp
    k.setdefault("PlistPath", "Contents/Info.plist")
c.setdefault("Misc", {}).setdefault("Security", {})["ApECID"] = a.ecid

oc = os.path.join(a.esp, "EFI", "OC")
shutil.rmtree(a.esp, ignore_errors=True)
os.makedirs(os.path.join(oc, "Kexts"))
os.makedirs(os.path.join(a.esp, "EFI", "BOOT"))
shutil.copy(a.efi, os.path.join(a.esp, "EFI", "BOOT", "BOOTAA64.EFI"))
plistlib.dump(c, open(os.path.join(oc, "config.plist"), "wb"))
for k in a.kexts:
    shutil.copytree(k, os.path.join(oc, "Kexts", os.path.basename(k.rstrip("/"))))

if a.image:
    # A FAT32 image of the directory, for QEMU (vvfat won't do: macOS stops
    # in an interrupt storm as it finds a vvfat disk). On macOS with hdiutil
    # and newfs_msdos, elsewhere with mkfs.fat and mtools.
    import subprocess, sys
    img = a.image
    with open(img, "wb") as f:
        f.truncate(64 << 20)
    if sys.platform == "darwin":
        dev = subprocess.check_output(
            ["hdiutil", "attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount", img],
            text=True).split()[0]
        try:
            subprocess.check_call(["newfs_msdos", "-F", "32", "-v", "ESP", dev], stdout=subprocess.DEVNULL)
        finally:
            subprocess.check_call(["hdiutil", "detach", dev], stdout=subprocess.DEVNULL)
        out = subprocess.check_output(
            ["hdiutil", "attach", "-imagekey", "diskimage-class=CRawDiskImage", img], text=True)
        dev, mnt = out.split()[0], out.split("\t")[-1].strip()
        try:
            subprocess.check_call(["cp", "-R", os.path.join(a.esp, "EFI"), mnt + "/"])
        finally:
            subprocess.check_call(["hdiutil", "detach", dev], stdout=subprocess.DEVNULL)
    else:
        subprocess.check_call(["mkfs.fat", "-F", "32", "-n", "ESP", img], stdout=subprocess.DEVNULL)
        subprocess.check_call(["mcopy", "-s", "-i", img, os.path.join(a.esp, "EFI"), "::/"],
                              env=dict(os.environ, MTOOLS_SKIP_CHECK="1"))
