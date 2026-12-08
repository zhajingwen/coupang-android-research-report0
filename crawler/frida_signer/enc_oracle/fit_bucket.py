#!/usr/bin/env python3
"""Collect (v, s60, dec, bytes) rows for the first builder sweep and test candidate rules."""
import sys, os, json, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_full
from unicorn import *
from unicorn.arm64_const import *

X = lambda i: getattr(sys.modules["unicorn.arm64_const"], "UC_ARM64_REG_X%d" % i)
S8 = lambda a: a - 256 if a > 127 else a


def rows_for(orc, inp):
    emu, uc, buflo = orc._build()
    uc.mem_write(buflo, bytes(inp))
    rows = []
    cur = {"reset": 0, "dec": 0, "s60": None}

    def hc(u, addr, size, ud):
        if addr == 0x15F6A0:
            cur["reset"] += 1
            cur["s60"] = u.reg_read(X(9))
        elif addr == 0x15FE6C:
            cur["dec"] += 1
        elif addr == 0x1604C4 and len(rows) < 29:
            buf = bytes(u.mem_read(buflo, 32))
            v = u.reg_read(X(10)) & 0xFFFFFFFF
            rows.append(dict(v=v, k=u.reg_read(X(8)), s60=cur["s60"], dec=cur["dec"],
                             buf=list(buf)))
            cur["reset"] = cur["dec"] = 0
            cur["s60"] = None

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


def main(n=12):
    orc = enc_full.EncOracle("libs_all/lib/arm64-v8a/libcdssdk.so", "snapenc.json")
    rnd = random.Random(11)
    ins = [bytes(rnd.randrange(256) for _ in range(32)) for _ in range(n)]
    ins += [bytes.fromhex(x) for x in [
        "a7e60003888fc9bfbc14b6bbef14644d9b3d11d7f7e488f1e27c3f8e34e17116",
        "86493e49b318628b25195473898bd3d0c573c918d0223c8cc6ef4373b4a33bbb"]]
    data = []
    for inp in ins:
        data += rows_for(orc, inp)
    json.dump(data, open("bucket_rows.json", "w"))
    print("rows:", len(data))
    # quick feature check for s60 and dec
    def feats(r):
        b = r["buf"]; v = r["v"]
        bv, pv, nx = b[v], b[v - 1], (b[v + 1] if v + 1 < 32 else None)
        s = lambda x: (x - 256 if x > 127 else x)
        return dict(v=v, bv=bv, pv=pv, nx=nx,
                    gt_prev=s(bv) > s(pv), lt_prev=s(bv) < s(pv), eq_prev=bv == pv,
                    gt_next=(nx is not None and s(bv) > s(nx)),
                    eq_next=(nx is not None and bv == nx))
    from collections import Counter
    c = Counter((feats(r)["gt_prev"], feats(r)["eq_next"], r["dec"]) for r in data)
    print("dec by (gt_prev, eq_next):")
    for k, v in sorted(c.items()):
        print("  ", k, v)
    c2 = Counter((feats(r)["gt_prev"], feats(r)["eq_next"], r["s60"]) for r in data)
    print("s60 by (gt_prev, eq_next):")
    for k, v in sorted(c2.items()):
        print("  ", k, v)


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 12)
