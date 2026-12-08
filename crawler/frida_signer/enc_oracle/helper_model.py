#!/usr/bin/env python3
"""Validate a hand-decoded helper (0x1617fc) against the emulated binary.

Helper @0x1617fc(buf, len) as decoded from the native listing:
  tmp1[i] = buf[i]                       if i even
          = smax(tmp1[i-1], buf[i])      if i odd          (pairwise max, odd slots)
  tmp2[j] = buf[j]                       if (j+1) even
          = smax(tmp2[j+1], buf[j])      if (j+1) odd      (suffix max, even slots)
  buf[k]  = smax(tmp2[k], tmp1[k+1])     k = 0..len-2
  buf[len-1] = 6
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enc_full
from unicorn import *
from unicorn.arm64_const import *

X = lambda i: getattr(sys.modules["unicorn.arm64_const"], "UC_ARM64_REG_X%d" % i)
S8 = lambda v: v - 256 if v > 127 else v


def smax(a, b):
    return a if S8(a) >= S8(b) else b


def helper(buf, length):
    b = list(buf[:length])
    n = length
    t1 = [0] * n
    for i in range(n):
        t1[i] = b[i] if (i & 1) == 0 else smax(t1[i - 1], b[i])
    t2 = [0] * n
    for j in range(n - 1, -1, -1):
        t2[j] = b[j] if ((j + 1) & 1) == 0 else smax(t2[j + 1], b[j])
    out = [smax(t2[k], t1[k + 1]) for k in range(n - 1)]
    out.append(6)
    return bytes(out)


def run(so, snap, inp):
    orc = enc_full.EncOracle(so, snap, variant="A")
    emu, uc, buflo = orc._build()
    uc.mem_write(buflo, bytes(inp))
    st = {"entry": None, "len": None, "done": None, "calls": 0}

    def hc(uc_, addr, size, u):
        if addr == 0x1617fc and st["calls"] == 0:
            st["len"] = uc_.reg_read(X(1))
            st["entry"] = bytes(uc_.mem_read(buflo, 32))
        elif addr == 0x16192c and st["entry"] is not None and st["done"] is None:
            st["done"] = bytes(uc_.mem_read(buflo, 32))
            st["calls"] = 1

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
        uc.emu_start(0x15e834, 0x1234000, count=1200000)
    except UcError:
        pass
    return st


if __name__ == "__main__":
    st = run(sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3]))
    print("len:", st["len"])
    print("entry:", st["entry"][: st["len"]].hex() if st["entry"] else None)
    print("native:", st["done"][: st["len"]].hex() if st["done"] else None)
    model = helper(st["entry"], st["len"])
    print("model :", model.hex())
    print("MATCH:", model == st["done"][: st["len"]])
