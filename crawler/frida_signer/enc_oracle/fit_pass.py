#!/usr/bin/env python3
"""Brute-force the gather-sweep loop variants against native sweeps."""
import sys, os, json, itertools
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_full
from unicorn import *
from unicorn.arm64_const import *

X = lambda i: getattr(sys.modules["unicorn.arm64_const"], "UC_ARM64_REG_X%d" % i)
S8 = lambda a: a - 256 if a > 127 else a


def native_sweeps(orc, inp, nsweep=4):
    emu, uc, buflo = orc._build()
    uc.mem_write(buflo, bytes(inp))
    st = {"sweeps": [], "cur": None, "buf": None, "arr": None, "kprev": None, "vals": []}

    def hc(u, addr, size, ud):
        if addr == 0x15F6A0:
            if st["cur"] is None:
                st["cur"] = dict(buf=bytes(u.mem_read(buflo, 32)), arr=None, vals=[])
        elif addr == 0x1604C4 and st["cur"] is not None and st["cur"]["arr"] is None:
            p = u.reg_read(X(9))
            st["cur"]["arr"] = [int.from_bytes(u.mem_read(p + 4 * i, 4), "little") for i in range(32)]
        elif addr == 0x160400 and st["cur"] is not None:
            st["cur"]["vals"].append((u.reg_read(X(10)), u.reg_read(X(8)) & 0xFF))
            if len(st["cur"]["vals"]) == 29:
                st["cur"]["after"] = bytes(u.mem_read(buflo, 32))
                st["sweeps"].append(st["cur"])
                st["cur"] = None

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
    return st["sweeps"][:nsweep]


def sim(buf, idx, kprev, bound, ge, guard_first, X0):
    buf = list(buf)
    X = X0
    for v in range(3, 32):
        if guard_first and idx[X] <= v - 3:
            X += 1
        k = kprev + 1
        while True:
            lim = {"1": 1, "X": X, "X1": X + 1}[bound]
            if k <= lim:
                break
            t = S8(buf[idx[k - 1]])
            ok = (S8(buf[v]) >= t) if ge else (S8(buf[v]) > t)
            if not ok:
                break
            k -= 1
        idx[k] = v
        if not guard_first and idx[X] <= v - 3:
            X += 1
        buf[v - 2] = buf[idx[X]]
        kprev = k
    return buf, idx, kprev, X


if __name__ == "__main__":
    orc = enc_full.EncOracle("libs_all/lib/arm64-v8a/libcdssdk.so", "snapenc.json")
    ins = [bytes.fromhex(x) for x in [
        "a7e60003888fc9bfbc14b6bbef14644d9b3d11d7f7e488f1e27c3f8e34e17116",
        "86493e49b318628b25195473898bd3d0c573c918d0223c8cc6ef4373b4a33bbb"]]
    data = []
    for inp in ins:
        for s in native_sweeps(orc, inp):
            data.append(dict(start=s["buf"].hex(), arr=s["arr"],
                             vals=[v for d, v in s["vals"]], after=s["after"].hex()))
    print("native sweeps:", len(data))
    best = []
    for bound, ge, gf, X0 in itertools.product(("1", "X", "X1"), (True, False), (True, False), (0, 1)):
        ok = 0
        for s in data:
            buf, idx, kp, Xn = sim(bytes.fromhex(s["start"]), list(s["arr"]), 2, bound, ge, gf, X0)
            ok += (bytes(buf).hex() == s["after"])
        best.append((ok, bound, ge, gf, X0))
    best.sort(reverse=True)
    for b in best[:6]:
        print("sweeps=%d/%d bound=%s ge=%s guard_first=%s X0=%d" % (b[0], len(data), b[1], b[2], b[3], b[4]))
