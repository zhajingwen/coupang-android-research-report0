#!/usr/bin/env python3
"""Per-position bucket recurrence: reset (0x15f6a0) + N decrements (0x15fe6c) -> store (0x1604c4)."""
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
    cur = {"reset": 0, "dec": 0, "s60": None, "sp": None}

    def rd32(off):
        return int.from_bytes(uc.mem_read(cur["sp"] + off, 4), "little")

    def hc(u, addr, size, ud):
        if addr == 0x1617FC and cur["sp"] is None:
            cur["sp"] = u.reg_read(UC_ARM64_REG_SP)
        elif addr == 0x15F6A0:
            cur["reset"] += 1
            if cur["sp"] is not None:
                cur["s60"] = rd32(0x60)
        elif addr == 0x15FE6C:
            cur["dec"] += 1
        elif addr == 0x1604C4 and len(rows) < limit:
            buf = bytes(u.mem_read(buflo, 32))
            v = u.reg_read(X(10)) & 0xFFFFFFFF
            rows.append({"v": v, "k": u.reg_read(X(8)), "reset": cur["reset"],
                         "dec": cur["dec"], "s60": cur["s60"],
                         "bv": buf[v] if v < 32 else None,
                         "prev": buf[v - 1] if 0 < v < 32 else None})
            cur["reset"] = cur["dec"] = 0; cur["s60"] = None

    def hf(u, ac, ad, s, v, ud):
        orc._mapat(u, ad, 0x1000)
        try:
            u.mem_write(ad & ~0xFFF, b"\0" * 0x1000)
        except UcError:
            pass
        return True

    u = uc
    u.hook_add(UC_HOOK_CODE, hc)
    u.hook_add(UC_HOOK_MEM_UNMAPPED, hf)
    try:
        u.emu_start(0x15E834, 0x1234000, count=1200000)
    except UcError:
        pass
    return rows


if __name__ == "__main__":
    rows = run(sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3]))
    print(" v  k reset dec s60  bv prev")
    for r in rows:
        print("%2d %2d  %3d  %3d %3s  %02x %02x" % (
            r["v"], r["k"], r["reset"], r["dec"],
            "-" if r["s60"] is None else r["s60"],
            r["bv"] or 0, r["prev"] or 0))
