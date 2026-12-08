#!/usr/bin/env python3
"""Per-pass ground-truth tracer for `enc` (offline, Unicorn, no device).

Builds the same deterministic emulation as enc_full.EncOracle, but instead of only
reading the final output it snapshots the 32-byte enc buffer at every interesting
stage PC. This turns the shipped .so into a labelled dataset generator:
   D      = enc_prefix(input)
   p1..p4 = tail pass inputs/outputs
   final  = enc(input)

Usage:
  python trace_passes.py SO snapenc.json ROWS.json [OUT.json]
ROWS.json is a list of {"in": hex32} or passes.json-like rows.
"""
import sys, os, json, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_full, enc_prefix
from unicorn import *
from unicorn.arm64_const import *

FIRSTXF = 0x15e834
CALLOFF = 0x127d28
ENC_WIN = (0x15e000, 0x164000)

# stage PCs from ROUNDS.md / TAIL-ANALYSIS.md
STAGES = [
    ("pm",    0x1618f8),   # pass-1 pairwise max store
    ("p2",    0x162450),   # pass-2 rewrite
    ("p3",    0x160414),   # pass-3 gather/store
    ("p4",    0x162be0),   # pass-4 reducing rewrite
]


def trace(so, snap, inputs, variant="A", maxins=1200000):
    orc = enc_full.EncOracle(so, snap, variant=variant)
    out = []
    for inp in inputs:
        emu, uc, buflo = orc._build()
        uc.mem_write(buflo, bytes(inp))
        seen = {name: [] for name, _ in STAGES}
        pc2name = {pc: name for name, pc in STAGES}
        done = [False]

        def hc(uc_, addr, size, u, buflo=buflo, seen=seen, pc2name=pc2name):
            name = pc2name.get(addr)
            if name is not None and len(seen[name]) < 4:
                try:
                    seen[name].append(bytes(uc_.mem_read(buflo, 32)).hex())
                except UcError:
                    pass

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
            uc.emu_start(FIRSTXF, 0x1234000, count=maxins)
        except UcError:
            pass
        out.append({"in": bytes(inp).hex(), "stages": seen})
    return out


if __name__ == "__main__":
    so, snap, rows = sys.argv[1], sys.argv[2], sys.argv[3]
    variant = sys.argv[4] if len(sys.argv) > 4 else "A"
    R = json.load(open(rows))
    ins = [bytes.fromhex(r["in"]) for r in R[: int(os.environ.get("N", "5"))]]
    res = trace(so, snap, ins, variant=variant)
    for r in res:
        print("in", r["in"])
        print("  D   (prefix)", enc_prefix.enc_prefix(bytes.fromhex(r["in"])).hex())
        for name, _ in STAGES:
            print("  %-7s" % name, r["stages"][name])
    if len(sys.argv) > 5:
        json.dump(res, open(sys.argv[5], "w"))
