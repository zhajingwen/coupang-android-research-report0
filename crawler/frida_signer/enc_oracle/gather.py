#!/usr/bin/env python3
"""Log every gather step of `enc`'s compaction pass (offline Unicorn).

The gather triple is
    0x1603e4  ldrsw x8,[x9,x8,lsl 2]   ; x8 = idxarr[src]
    0x1603f0  ldrb  w8,[x0,x8]         ; w8 = buf[idxarr[src]]
    0x160400  strb  w8,[x0,x10]        ; buf[dst] = w8
We capture (src, idx, dst, value) for each gather, plus the raw index array, so the
data-dependent index rule can be fitted across many inputs.
"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_full
from unicorn import *
from unicorn.arm64_const import *

X = lambda i: getattr(sys.modules["unicorn.arm64_const"], "UC_ARM64_REG_X%d" % i)


def capture(so, snap, inp, maxins=1200000, max_gathers=12):
    orc = enc_full.EncOracle(so, snap, variant="A")
    emu, uc, buflo = orc._build()
    uc.mem_write(buflo, bytes(inp))
    gathers = []          # each: list of dict(src,idx,dst,value)
    cur = None
    state = {"idx": None, "src": None, "bufbase": None, "idxbase": None}
    last_write_pc = {"v": None}

    def hc(uc_, addr, size, u):
        if addr == 0x1603e4:
            state["src"] = uc_.reg_read(X(8)) & 0xFFFFFFFF
            state["idxbase"] = uc_.reg_read(X(9))
            state["bufbase"] = uc_.reg_read(X(0))
        elif addr == 0x1603f0:
            state["idx"] = uc_.reg_read(X(8)) & 0xFFFFFFFF
        elif addr == 0x160400:
            if len(gathers) >= max_gathers:
                return
            if not gathers or gathers[-1].get("done"):
                gathers.append({"rows": []})
            g = gathers[-1]
            dst = uc_.reg_read(X(10))
            val = uc_.reg_read(X(8)) & 0xFF
            g["rows"].append({"src": state["src"], "idx": state["idx"],
                              "dst": dst, "val": val})
            if len(g["rows"]) >= 31:
                g["done"] = True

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
        uc.emu_start(0x15e834, 0x1234000, count=maxins)
    except UcError:
        pass
    out = {"buf": buflo}
    return gathers, out


if __name__ == "__main__":
    so, snap, hexin = sys.argv[1], sys.argv[2], sys.argv[3]
    gs, meta = capture(so, snap, bytes.fromhex(hexin))
    print("gathers:", len(gs), "buf", hex(meta["buf"]))
    for k, g in enumerate(gs):
        print("== gather %d (%d rows)" % (k, len(g["rows"])))
        print("  src:", [r["src"] for r in g["rows"]])
        print("  idx:", [r["idx"] for r in g["rows"]])
        print("  dst:", [r["dst"] for r in g["rows"]])
        print("  val:", " ".join("%02x" % r["val"] for r in g["rows"]))
