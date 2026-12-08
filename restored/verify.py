#!/usr/bin/env python3
"""Verification suite for the reconstructed `enc` / `s1` algorithm.

Checks, in increasing scope:
  1. prefix        12 captured oracle states  (pure Python)
  2. merge_stage   every native call of helper 0x1617fc vs the pure-Python model
  3. enc           3 reference signings + 20 fresh (in -> enc) pairs  (Unicorn)
  4. s1            3 real (encA, encB, s1) triples: seam + CRC32 + SHA-256
  5. M             all 14 fixtures whose M was captured at the SHA-256 input

    python restored/verify.py [--fast]
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ORACLE = os.path.normpath(os.path.join(HERE, "..", "crawler", "frida_signer", "enc_oracle"))
REPO = os.path.normpath(os.path.join(HERE, ".."))
sys.path.insert(0, ORACLE)
sys.path.insert(0, HERE)

import enc as E  # noqa: E402
import enc_full  # noqa: E402

ROWS = []


def check(name, ok, detail):
    ROWS.append((name, ok, detail))
    print(("  PASS  " if ok else "  FAIL  ") + name.ljust(34) + detail)


def t_prefix():
    import enc_prefix
    vecs = json.load(open(os.path.join(ORACLE, "prefix_vectors.json")))
    ok = sum(E.prefix(bytes.fromhex(v["in"])).hex() == v["state289"] for v in vecs)
    check("prefix vs 12 oracle states", ok == len(vecs), "%d/%d" % (ok, len(vecs)))


def t_merge_stage(per_input=3):
    """Hook helper 0x1617fc in the emulator and compare every call to merge_stage()."""
    from unicorn import UcError, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED
    from unicorn.arm64_const import UC_ARM64_REG_X1, UC_ARM64_REG_X0
    import enc_full as ef

    orc = E.enc_ref and ef.EncOracle(E.SO, os.path.join(ORACLE, "snapenc.json"))
    vecs = json.load(open(os.path.join(ORACLE, "passes.json")))[:per_input]
    total = good = 0
    for v in vecs:
        emu, uc, buflo = orc._build()
        uc.mem_write(buflo, bytes.fromhex(v["in"]))
        calls, cur = [], {}

        def hc(uc_, addr, size, u):
            if addr == 0x1617FC:
                cur.clear()
                cur["len"] = uc_.reg_read(UC_ARM64_REG_X1)
                cur["entry"] = bytes(uc_.mem_read(buflo, 32))
                cur["buf"] = uc_.reg_read(UC_ARM64_REG_X0)
            elif addr == 0x16192C and cur:
                cur["exit"] = bytes(uc_.mem_read(buflo, 32))
                calls.append(dict(cur))

        def hf(uc_, ac, ad, s, vv, u):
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
        for c in calls:
            if c["buf"] != buflo:      # second enc block writes a different buffer
                continue
            total += 1
            good += E.merge_stage(bytearray(c["entry"]), c["len"]) == c["exit"][: c["len"]]
    check("merge_stage vs native helper", good == total, "%d/%d calls" % (good, total))


def t_enc():
    for snap, label in (("snapenc.json", "reference"), ("val_pairs.json", "fresh")):
        rows = json.load(open(os.path.join(ORACLE, snap)))[: 20 if snap == "val_pairs.json" else 3]
        ok = 0
        for r in rows:
            out = E.enc_ref(bytes.fromhex(r["in"]), "A")
            ok += out is not None and out.hex() == r["encout"]
        check("enc(A) %s signings" % label, ok == len(rows), "%d/%d" % (ok, len(rows)))


def t_s1():
    import s1_assemble
    ok = all(
        __import__("hashlib").sha256(
            s1_assemble.assemble_M(bytes.fromhex(a), bytes.fromhex(b), "/v3/ablist")
        ).hexdigest() == s
        for a, b, s in s1_assemble._VECTORS
    )
    n = len(s1_assemble._VECTORS)
    check("s1 seam+CRC+SHA256", ok, "%d/%d" % (n, n))


def t_M():
    """Fixtures carry real 70-byte M buffers: check the parts that are derivable.

    seam[2:6] = crc32_le(encA ‖ encB) is checked for every fixture; s1 = SHA256(M)
    for every fixture. seam[0:2] is capture-family dependent (see ALGORITHM.md §5),
    so it is reported rather than asserted.
    """
    import hashlib
    import zlib
    rows = json.load(open(os.path.join(REPO, "fixtures", "s1_cascade_vectors.json")))
    crc_ok = sha_ok = 0
    for r in rows:
        M = bytes.fromhex(r["M"])
        encA, seam, encB = M[:32], M[32:38], M[38:70]
        crc_ok += seam[2:6] == zlib.crc32(encA + encB).to_bytes(4, "little")
        sha_ok += hashlib.sha256(M).hexdigest() == r["s1"]
    check("M fixtures: seam[2:6]=crc32", crc_ok == len(rows), "%d/%d" % (crc_ok, len(rows)))
    check("M fixtures: s1=SHA256(M)", sha_ok == len(rows), "%d/%d" % (sha_ok, len(rows)))


if __name__ == "__main__":
    t_prefix()
    t_merge_stage()
    t_enc()
    t_s1()
    t_M()
    bad = [n for n, ok, _ in ROWS if not ok]
    print("\n%s  (%d checks)" % ("ALL CHECKS PASS" if not bad else "FAILURES: " + ", ".join(bad),
                                 len(ROWS)))
    sys.exit(0 if not bad else 1)
