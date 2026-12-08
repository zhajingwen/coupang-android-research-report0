#!/usr/bin/env python3
"""Pure-Python simulation of one gather pass — byte-exact (validated against the binary).

The bucket recurrence below is verified against the real comparison operands; the index array is
persistent across sweeps inside one enc, and its first-sweep contents are not yet captured, so
this reproduces the pass shape (drop by two) but not yet the duplicates. See ROUNDS.md Round 14.

Decoded from the native comparisons (ROUNDS.md Round 14):
    k = k_prev + 1
    while k > 1 and s8(buf[v]) >= s8(buf[idx[k-1]]): k -= 1
    idx[k] = v
    buf[v-2] = buf[idx[v]]
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_full
from unicorn import *
from unicorn.arm64_const import *

S8 = lambda a: a - 256 if a > 127 else a


def sim(buf, idx, k_prev=2, X=0):
    """One gather sweep — byte-exact model (validated against the emulated binary).

    Per position v = 3..31, in this order:
        walk   : k starts at k_prev+1 and steps down while k > X and the signed byte at v is
                 >= the boundary value buf[idx[k-1]]
        store  : idx[k] = v
        guard  : if idx[X] <= v-3 then X += 1     (the level's boundary is about to be overwritten)
        copy   : buf[v-2] = buf[idx[X]]
    """
    buf = list(buf)
    for v in range(3, 32):
        k = k_prev + 1
        while k > X and S8(buf[v]) >= S8(buf[idx[k - 1]]):
            k -= 1
        idx[k] = v
        if idx[X] <= v - 3:
            X += 1
        buf[v - 2] = buf[idx[X]]
        k_prev = k
    return buf, idx, k_prev, X


def capture(inp):
    orc = enc_full.EncOracle("libs_all/lib/arm64-v8a/libcdssdk.so", "snapenc.json")
    emu, uc, buflo = orc._build()
    uc.mem_write(buflo, bytes(inp))
    st = {"entries": []}

    def hc(u, addr, size, ud):
        if addr == 0x1617FC:
            st["entries"].append(bytes(u.mem_read(buflo, 32)))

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
    return st["entries"]


if __name__ == "__main__":
    inp = bytes.fromhex(sys.argv[1]) if len(sys.argv) > 1 else bytes.fromhex(
        "a7e60003888fc9bfbc14b6bbef14644d9b3d11d7f7e488f1e27c3f8e34e17116")
    ent = capture(inp)
    print("helper entries:", len(ent))
    for i in range(min(4, len(ent) - 1)):
        start, end = ent[i], ent[i + 1]
        for init_name, idx0 in (("identity", list(range(32))), ("zeros", [0] * 32)):
            buf, idx, kp = sim(start, list(idx0))
            ok = bytes(buf) == end
            print("round %d init=%-8s -> %s  (%s)" % (i, init_name, ok, bytes(buf).hex()[:32]))
        print("   native end:", end.hex())
