#!/usr/bin/env python3
"""Log the bucket state machine's stack slots while the gather index array is built.

Watches writes into the signData stack frame for the slots that matter
(`[sp+0x60]` s60, `[sp+0x68]` len, `[sp+0x74]` b74/k, `[sp+0xfc]` v, `[sp+0x108]` k) and the
builder store `idx[k] = v` at 0x1604c4, so the per-position recurrence
`k = s60 - #decrements` can be read straight off the trace.
"""
import sys, os, json, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_full
from unicorn import *
from unicorn.arm64_const import *

X = lambda i: getattr(sys.modules["unicorn.arm64_const"], "UC_ARM64_REG_X%d" % i)
SLOTS = {0x60: "s60", 0x68: "s68", 0x74: "s74", 0xFC: "v", 0x108: "k", 0xCC: "scc"}


def trace(so, snap, inp, max_events=4000):
    orc = enc_full.EncOracle(so, snap, variant="A")
    emu, uc, buflo = orc._build()
    uc.mem_write(buflo, bytes(inp))
    ev = []
    st = {"sp": None, "on": False, "map": {}}

    def setsp(uc_):
        if st["sp"] is None:
            st["sp"] = uc_.reg_read(UC_ARM64_REG_SP)
            st["map"] = {st["sp"] + off: name for off, name in SLOTS.items()}

    def hc(uc_, addr, size, u):
        if addr == 0x1617FC:                    # helper entry = start of a tail round
            setsp(uc_)
            st["on"] = True
        elif addr == 0x1604C4 and st["on"]:
            setsp(uc_)
            ev.append({"t": "store", "v": uc_.reg_read(X(10)) & 0xFFFFFFFF,
                       "k": uc_.reg_read(X(8)), "buf": bytes(uc_.mem_read(buflo, 32))})

    def hw(uc_, ac, ad, size, value, u):
        # Unicorn 2 stops emulation when a memory hook returns a falsy value: return True always.
        if st["on"] and st["sp"] is not None and len(ev) < max_events:
            name = st["map"].get(ad)
            if name is not None and size in (1, 4, 8):
                ev.append({"t": name, "val": value & ((1 << (8 * size)) - 1),
                           "pc": uc_.reg_read(UC_ARM64_REG_PC)})
        return True

    def hf(uc_, ac, ad, s, v, u):
        orc._mapat(uc_, ad, 0x1000)
        try:
            uc_.mem_write(ad & ~0xFFF, b"\0" * 0x1000)
        except UcError:
            pass
        return True

    uc.hook_add(UC_HOOK_CODE, hc)
    uc.hook_add(UC_HOOK_MEM_WRITE, hw)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, hf)
    try:
        uc.emu_start(0x15E834, 0x1234000, count=1200000)
    except UcError:
        pass
    return ev


def compact(events):
    """Group per builder store: the slot writes that happened since the previous store."""
    out, cur = [], []
    for e in events:
        if e["t"] == "store":
            out.append({"store": e, "ctx": cur})
            cur = []
        else:
            cur.append(e)
    return out


if __name__ == "__main__":
    ev = trace(sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3]))
    groups = compact(ev)
    print("stores:", len(groups))
    for g in groups[:34]:
        s = g["store"]
        slot = " ".join("%s=%s" % (e["t"], e["val"]) for e in g["ctx"] if e["t"] in ("s60", "s74", "v", "k"))
        print("v=%2d k=%2d  %s" % (s["v"], s["k"], slot))
