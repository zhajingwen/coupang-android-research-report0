#!/usr/bin/env python3
"""Full per-write trace of the 32-byte `enc` buffer (offline, Unicorn).

For one 32-byte input, records every store that touches the enc buffer:
  (pc, offset, old_byte, new_byte)
which is the raw material for reading the data-dependent tail by inspection
or for fitting its compare/select rules.

Usage: python writes.py SO snapenc.json HEX32 [--limit N]
"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_full
from unicorn import *
from unicorn.arm64_const import *


def run(so, snap, inp, limit=20000, variant="A"):
    orc = enc_full.EncOracle(so, snap, variant=variant)
    emu, uc, buflo = orc._build()
    uc.mem_write(buflo, bytes(inp))
    log = []
    out = {}

    def rd(addr, size):
        try:
            return bytes(uc.mem_read(addr, size))
        except UcError:
            return None

    def hw(uc_, ac, ad, size, value, u):
        if buflo <= ad < buflo + 32 and len(log) < limit:
            pc = uc_.reg_read(UC_ARM64_REG_PC)
            before = rd(ad, 1)
            after = (value & 0xFF) if size == 1 else None
            off = ad - buflo
            log.append((pc, off, before[0] if before else None, after, size))

    def hf(uc_, ac, ad, s, v, u):
        orc._mapat(uc_, ad, 0x1000)
        try:
            uc_.mem_write(ad & ~0xFFF, b"\0" * 0x1000)
        except UcError:
            pass
        return True

    uc.hook_add(UC_HOOK_MEM_WRITE, hw)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, hf)
    try:
        uc.emu_start(0x15e834, 0x1234000, count=1200000)
    except UcError:
        pass
    return log, out


if __name__ == "__main__":
    so, snap, hexin = sys.argv[1], sys.argv[2], sys.argv[3]
    lim = 20000
    if "--limit" in sys.argv:
        lim = int(sys.argv[sys.argv.index("--limit") + 1])
    log, _ = run(so, snap, bytes.fromhex(hexin), limit=lim)
    print("# writes:", len(log))
    for pc, off, old, new, size in log:
        ch = "*" if (new is not None and old is not None and old != new) else " "
        print("%#x off=%2d %s %02x->%s sz=%d" % (pc, off, ch, old, ("--" if new is None else "%02x" % new), size))
