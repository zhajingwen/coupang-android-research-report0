#!/usr/bin/env python3
"""Bucket recurrence from registers only: reset value (0x15f6a0), decrement (0x15fe6c), store k (0x1604c4)."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_full
from unicorn import *
from unicorn.arm64_const import *

X = lambda i: getattr(sys.modules["unicorn.arm64_const"], "UC_ARM64_REG_X%d" % i)


def run(so, snap, inp, limit=34):
    orc = enc_full.EncOracle(so, snap, variant="A")
    emu, uc, buflo = orc._build()
    uc.mem_write(buflo, bytes(inp))
    rows = []
    cur = {"reset": 0, "dec": 0, "s60": None}

    def hc(u, addr, size, ud):
        if addr == 0x15F6A0:
            cur["reset"] += 1
            cur["s60"] = u.reg_read(X(9))          # value stored into [sp,0x74]
        elif addr == 0x15FE6C:
            cur["dec"] += 1
        elif addr == 0x1604C4 and len(rows) < limit:
            buf = bytes(u.mem_read(buflo, 32))
            v = u.reg_read(X(10)) & 0xFFFFFFFF
            rows.append({"v": v, "k": u.reg_read(X(8)), "reset": cur["reset"],
                         "dec": cur["dec"], "s60": cur["s60"],
                         "bv": buf[v] if v < 32 else None,
                         "prev": buf[v - 1] if 0 < v < 32 else None,
                         "nxt": buf[v + 1] if v + 1 < 32 else None})
            cur["reset"] = cur["dec"] = 0; cur["s60"] = None

    def hf(u, ac, ad, s, v, ud):
        orc._mapat(u, ad, 0x1000)
        try:
            u.mem_write(ad & ~0xFFF, b"\0" * 0x1000)
        except UcError:
            pass
        return True

    uc.hook_add(UC_HOOK_CODE, hc)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, hf)
    try:
        uc.emu_start(0x15E834, 0x1234000, count=1200000)
    except UcError:
        pass
    return rows


if __name__ == "__main__":
    rows = run(sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3]))
    print(" v  k  s60 dec  bv prev nxt")
    for r in rows:
        print("%2d %2d  %3s %2d  %02x %02x  %02x" % (
            r["v"], r["k"], r["s60"], r["dec"], r["bv"] or 0, r["prev"] or 0, r["nxt"] or 0))
