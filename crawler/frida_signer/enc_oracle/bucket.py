#!/usr/bin/env python3
"""Log the gather's index-array builder (`idx[bucket(v)] = v`) and the bucket state.

At 0x1604ac..0x1604c4:
    w8 = [sp,0x108]        ; bucket k
    x9 = [sp,0xa8]         ; index array
    w10 = [sp,0xfc]        ; source counter v
    str w10,[x9,x8,lsl 2]  ; idx[k] = v      <- 0x1604c4

Usage: python bucket.py SO snapenc.json HEX32
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_full
from unicorn import *
from unicorn.arm64_const import *

X = lambda i: getattr(sys.modules["unicorn.arm64_const"], "UC_ARM64_REG_X%d" % i)
STORE = 0x1604C4


def capture(so, snap, inp):
    orc = enc_full.EncOracle(so, snap, variant="A")
    emu, uc, buflo = orc._build()
    uc.mem_write(buflo, bytes(inp))
    events = []
    cur = {"rows": []}
    live = [False]

    def hc(uc_, addr, size, u):
        if addr == 0x1617FC:
            cur["rows"] = []
            live[0] = True
        elif addr == STORE:
            k = uc_.reg_read(X(8))
            v = uc_.reg_read(X(10)) & 0xFFFFFFFF
            cur.setdefault("bases", set()).add(uc_.reg_read(X(9)))
            if cur.get("near") is None:
                cur["near"] = bytes(uc_.mem_read(uc_.reg_read(X(9)), 64))
            cur["rows"].append({
                "v": v, "k": k,
                "bufv": uc_.mem_read(buflo + (v & 31), 1)[0] if (v & 31) == v else None,
                "buf": bytes(uc_.mem_read(buflo, 32)),
            })
        elif addr == 0x1603E4:
            cur.setdefault("gbase", set()).add(uc_.reg_read(X(9)))
        elif addr == 0x16192C and live[0]:
            events.append({"rows": cur["rows"], "bases": sorted(cur.get("bases", [])),
                           "gbase": sorted(cur.get("gbase", [])), "near": cur.get("near")})
            live[0] = False

    def hf(uc_, ac, ad, s, v, u):
        orc._mapat(uc_, ad, 0x1000)
        try:
            uc_.mem_write(ad & ~0xFFF, b"\0" * 0x1000)
        except UcError:
            pass
        return True

    uc.hook_add(UC_HOOK_CODE, hc)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, hf)
    try:
        uc.emu_start(0x15E834, 0x1234000, count=1200000)
    except UcError:
        pass
    return events


if __name__ == "__main__":
    ev = capture(sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3]))
    print("gather-builder events:", len(ev))
    for i, e in enumerate(ev):
        if not e["rows"]:
            continue
        print("== gather %d" % i)
        print("   v :", [r["v"] for r in e["rows"]])
        print("   k :", [r["k"] for r in e["rows"]])
        print("   bv:", ["%02x" % r["bufv"] if r["bufv"] is not None else "--" for r in e["rows"]])
        # keep-last per bucket
        last = {}
        for r in e["rows"]:
            last[r["k"]] = r["v"]
        print("   idx(bucket->last v):", dict(sorted(last.items())))
        print("   builder base(s):", [hex(b) for b in e.get("bases", [])],
              " gather base(s):", [hex(b) for b in e.get("gbase", [])])
        print("   idxarr words :", [int.from_bytes(e["near"][i*4:(i+1)*4],"little") for i in range(8)] if e.get("near") else None)
        print("   buf:", e["rows"][-1]["buf"].hex())
