#!/usr/bin/env python3
"""`enc` — reconstructed implementation of Coupang's libcdssdk.so byte encoder.

Three layers, each labelled with how it was recovered and how it is verified:

  prefix()        pure Python. 10 straight-line rounds, 60/60 byte-exact on device.
  merge_stage()   pure Python. Native helper @0x1617fc, decoded from the aarch64
                  listing and validated 9/9 against the emulated binary per input.
  enc_ref()       reference. Runs the shipped .so itself (Unicorn) for the
                  data-dependent tail (9 merge stages + gather + keyed rounds),
                  byte-exact against the device (23/23 + 20/20).

  sign()          full x-cp-s `s1` from public request data (path, c3, partial).

Nothing here needs a device, Frida, or the network: the .so plus the two captured
snapshots (snapenc.json entry context, dataseg.json runtime data segment) are enough.
"""
import os
import sys
import hashlib
import zlib

_HERE = os.path.dirname(os.path.abspath(__file__))
_ORACLE = os.path.normpath(os.path.join(_HERE, "..", "crawler", "frida_signer", "enc_oracle"))
SO = os.path.join(_ORACLE, "libs_all", "lib", "arm64-v8a", "libcdssdk.so")
_e = None


def _oracle():
    """Import the sibling oracle package lazily (it pulls in Unicorn)."""
    global _e
    if _e is None:
        if _ORACLE not in sys.path:
            sys.path.insert(0, _ORACLE)
        import enc_prefix, enc_input, s1_assemble, enc_full
        _e = dict(prefix=enc_prefix, input=enc_input, s1=s1_assemble, full=enc_full)
    return _e


# --------------------------------------------------------------------------- prefix
def prefix(data: bytes) -> bytes:
    """10 straight-line rounds: enc input (32 B) -> state after round 9 (`state289`)."""
    return _oracle()["prefix"].enc_prefix(data)


def _smax(a, b):
    sa = a - 256 if a > 127 else a
    sb = b - 256 if b > 127 else b
    return a if sa >= sb else b


def merge_stage(buf: bytearray, length: int) -> bytearray:
    """Native helper @0x1617fc, decoded byte-exact (validated 9/9 per signing).

    tmp1[i] = buf[i]                     (i even)
            = smax(tmp1[i-1], buf[i])    (i odd)      pairwise max, odd slots
    tmp2[j] = buf[j]                     ((j+1) even)
            = smax(tmp2[j+1], buf[j])    ((j+1) odd)  suffix max, even slots
    buf[k]  = smax(tmp2[k], tmp1[k+1])   (k < len-1)
    buf[len-1] = 0x06                                terminator

    Which is one odd-even compare-exchange/merge sweep followed by the literal
    0x06 sentinel that shows up in the low-entropy tail output. The native code
    mallocs both temporaries and frees them; the effect is purely on `buf`.
    """
    n = length
    b = list(buf[:n])
    t1 = [0] * n
    for i in range(n):
        t1[i] = b[i] if (i & 1) == 0 else _smax(t1[i - 1], b[i])
    t2 = [0] * n
    for j in range(n - 1, -1, -1):
        t2[j] = b[j] if ((j + 1) & 1) == 0 else _smax(t2[j + 1], b[j])
    out = bytearray(buf)
    for k in range(n - 1):
        out[k] = _smax(t2[k], t1[k + 1])
    out[n - 1] = 0x06
    return out


# --------------------------------------------------------------------------- reference
_ORACLES = {}


def enc_ref(data: bytes, variant: str = "A") -> bytes:
    """Reference `enc`: the shipped .so executed under Unicorn (device-free, deterministic).

    variant "A" is the first enc block (round schedule 3,8,1,5,9,4,7,2,0,6) and
    "B" the second (7,2,9,0,3,1,4,8).
    """
    o = _oracle()["full"]
    if variant not in _ORACLES:
        snap = "snapenc.json" if variant == "A" else "snapenc_B.json"
        _ORACLES[variant] = o.EncOracle(SO, os.path.join(_ORACLE, snap), variant=variant)
    return _ORACLES[variant].enc(bytes(data))


# --------------------------------------------------------------------------- s1
def enc_input_A(path: str, c3, variant=None) -> bytes:
    f = _oracle()["input"].enc_input_A
    return f(path, c3) if variant is None else f(path, c3, variant=variant)


def enc_input_B(partial: str, variant=None) -> bytes:
    f = _oracle()["input"].enc_input_B
    return f(partial) if variant is None else f(partial, variant=variant)


def seam(encA: bytes, encB: bytes, path: str) -> bytes:
    return _oracle()["s1"].build_seam(encA, encB, path)


def assemble_M(encA: bytes, encB: bytes, path: str) -> bytes:
    return _oracle()["s1"].assemble_M(encA, encB, path)


def sign(path: str, c3, partial: str) -> bytes:
    """`s1` = SHA256( enc(A) ‖ seam ‖ enc(B) ), fully offline."""
    inp = _oracle()["input"]
    v = inp.variant_for_c3(c3)
    a = enc_ref(enc_input_A(path, c3, variant=v), "A")
    b = enc_ref(enc_input_B(partial, variant=v), "B")
    return hashlib.sha256(assemble_M(a, b, path)).digest()
