#!/usr/bin/env python3
"""Which buffer bytes does the bucket block read, per position?

Windows: reset (0x15f6a0) -> store (0x1604c4). Records every READ from the 32-byte enc buffer
inside that window: (pc, offset, size, value), grouped per position, together with k/dec.
"""
import sys, os, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_full
from unicorn import *
from unicorn.arm64_const import *

X = lambda i: getattr(sys.modules["unicorn.arm64_const"], "UC_ARM64_REG_X%d" % i)


def run(so, snap, inp, limit=8):
    orc = enc_full.EncOracle(so, snap, variant="A")
    emu, uc, buflo = orc._build()
    uc.mem_write(buflo, bytes(inp))
    per = []
    cur = {"on": False, "reads": [], "dec": 0, "s60": None, "v": None}

    def hc(u, addr, size, ud):
        if addr == 0x15F6A0:
            cur.update(on=True, reads=[], dec=0, s60=None, v=None)
        elif addr == 0x15FE6C and cur["on"]:
            cur["dec"] += 1
        elif addr == 0x1604C4 and cur["on"] and len(per) < limit:
            cur["v"] = u.reg_read(X(10)) & 0xFFFFFFFF
            cur["k"] = u.reg_read(X(8))
            per.append(dict(cur))
            cur["on"] = False

    def hr(u, ac, ad, size, value, ud):
        if cur["on"] and buflo <= ad < buflo + 32:
            cur["reads"].append((u.reg_read(UC_ARM64_REG_PC), ad - buflo, size, bytes(u.mem_read(ad, size))))
        return True

    def hf(u, ac, ad, s, v, ud):
        orc._mapat(u, ad, 0x1000)
        try:
            u.mem_write(ad & ~0xFFF, b"\0" * 0x1000)
        except UcError:
            pass
        return True

    uc.hook_add(UC_HOOK_CODE, hc)
    uc.hook_add(UC_HOOK_MEM_READ, hr)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, hf)
    try:
        uc.emu_start(0x15E834, 0x1234000, count=1200000)
    except UcError:
        pass
    return per


if __name__ == "__main__":
    per = run(sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3]))
    for p in per:
        print("v=%2d k=%d dec=%d reads=%d" % (p["v"], p["k"], p["dec"], len(p["reads"])))
        print("   ", " ".join("%#x@%d=%s" % (pc, off, val.hex()) for pc, off, sz, val in p["reads"][:12]))
