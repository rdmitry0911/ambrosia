#!/usr/bin/env python3
"""Writes the 64 KiB config block the `virt` build reads (machine.rs: RAM +
3 MiB, put there with -device loader), in the layout of QEMU's vmapple
config block (hw/vmapple/cfg.c; its offset comments after cpu_ids are off:
cpu_ids is 0x200 bytes, so serial is at 0x500).

  virt-cfg.py OUT --ecid N --ram-size BYTES [--cpus N] [--rnd N]
              [--serial S] [--model M] [--soc-name S]
"""
import argparse, os, struct

p = argparse.ArgumentParser()
p.add_argument("out")
p.add_argument("--ecid", type=lambda v: int(v, 0), required=True)
p.add_argument("--ram-size", type=lambda v: int(v, 0), required=True)
p.add_argument("--cpus", type=int, default=1)
p.add_argument("--rnd", type=lambda v: int(v, 0), default=None)
p.add_argument("--serial", default="1234")
p.add_argument("--model", default="VM0001")
p.add_argument("--soc-name", default="Apple M1 (Virtual)")
a = p.parse_args()

b = bytearray(0x10000)
struct.pack_into("<IIIIII", b, 0x00, 2, a.cpus, 1, 1, 0x20, 0)
struct.pack_into("<QQ", b, 0x18, a.ecid, a.ram_size)
rnd = a.rnd if a.rnd is not None else struct.unpack("<I", os.urandom(4))[0]
struct.pack_into("<IIIIII", b, 0x28, 0, 1, 1, 0, rnd, 0)
for i in range(a.cpus):
    struct.pack_into("<I", b, 0x100 + 4 * i, i)
for off, s in ((0x500, a.serial), (0x520, "D/A"), (0x540, a.model), (0x584, a.soc_name)):
    e = s.encode()
    assert len(e) < 32, s
    b[off:off + len(e)] = e
struct.pack_into("<I", b, 0x580, 1)
open(a.out, "wb").write(b)
