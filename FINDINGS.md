# Coupang `x-cp-s` token reverse-engineering — findings summary

> **English** | [中文](FINDINGS.zh-CN.md)

**Goal:** reverse the `s1` signature inside the Coupang Android app's (`com.coupang.mobile`
9.5.1) `x-cp-s` request header and reproduce it in **pure Python**. The native
implementation lives in `libcdssdk.so` (ARM64, OLLVM control-flow flattening + string
encryption + stripped).

**Environment:** emulator-5554; Frida 17.27.5 (frida-compile bundling frida-java-bridge);
rizin for disassembly.

---

> **Scope note (2026-12-06):** this document is the **protocol-layer signing** result.
> **Reading product data (PDP / recommendation streams / …) does NOT depend on signing** —
> the 403 on those routes is an **L5 gateway path-template matching defect** (adding a
> `;matrix` mid-segment turns 403→200, zero signature, device-independent), which is
> **orthogonal** to the signing work here. See [`docs/PDP-ROUTING-BYPASS.md`](docs/PDP-ROUTING-BYPASS.md).
> Do not conflate the two: the signing chain is a protocol-RE result; data reach comes
> from the routing defect (closed by a single gateway-normalization fix).

## One-line conclusion

**`s1` is a keyless 3-stage SHA-256 cascade over public request data only — no device
key / keystore / ECDH / AES-GCM.** This overturns the deliverables' earlier "s1 is
device-bound" assumption. The entire `s1` algorithm structure is 100% reversed; every
link except the single `enc` byte transform (which has a device/emulator oracle) is
reproduced in pure Python and verified byte-exact.

**Live validity (not just fixture matching):** offline-minted `x-cp-s`+`X-Signature` are
accepted by the Coupang gateway. After extracting 5 one-time credentials
(`pcid/c4/c7/s6/coupang-app`) from one capture, `crawler/live_fetch.py` mints fresh
tokens for **any path** on the fly — the original `home/main`, a hand-edited `&curPage=4`,
and server-driven `nextUrl` pagination all returned **HTTP 200 RET0000** (2026-12-05, via
KR proxy). See [`docs/ENDPOINT-LIVE-TEST.md`](docs/ENDPOINT-LIVE-TEST.md) and
[`tools/grab_credential.md`](tools/grab_credential.md). `pcid`'s exact position =
`coupang-app.split('|')[12]` (a digit string).

---

## Full `s1` structure (all reversed)

```
s1   = SHA256(M)
M    = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]          # 70 bytes
seam = [encB[2], encB[3] ^ (len(path) ^ 0x0d)] + CRC32_le(enc(A) ‖ enc(B))
A    = enc_input_A(path, c3)                        # pure Python ✅
B    = enc_input_B(partial)                         # pure Python ✅
enc  = device-free reproduction ✅ (Unicorn emulation of the shipped .so, see enc_full.py;
       the 10-round prefix is ported to pure Python, the data-dependent tail still runs
       inside the emulation — a byte-exact pure-Python tail port is an optional nicety,
       not a prerequisite for offline signing)
```

No device key, no device randomness. `c4/c7/s6` are device-provisioned values but do
**not** participate in `s1`.

---

## Per-component status & evidence

| Component | Rule | Verification | Deliverable |
|---|---|---|---|
| **Cascade structure** | `s1=SHA256(M)`, `M=enc(A)‖seam‖enc(B)` | SHA256(M)==s1 14/14 | `crawler/s1_cascade.py` |
| **enc input A** | `nz((SHA256(path)^0xbf) ^ repeat4(ASCII(c3 last 4 digits)))` | byte-exact 2/2 offline + 6/6 live | `enc_oracle/enc_input.py` |
| **enc input B** | `s1o=SHA256(partial)`; `encB[i]=nzxor(s1o[i],s1o[31])` | 9/9 live + 3/3 self-test | `enc_oracle/enc_input.py` |
| **6-byte seam** | `[encB[2], encB[3]^(len(path)^0x0d)] + CRC32_le(encA‖encB)` (the old `encB[2]^0x07` was a len-10 path coincidence) | 6/6 | `enc_oracle/s1_assemble.py` |
| **Assembly + SHA** | assemble M → SHA256 rebuilds s1 | rebuild s1 from real enc outputs 1/1 | `enc_oracle/s1_assemble.py` |
| **enc prefix (10 rounds)** | see below | 60/60 live + 12/12 offline | `enc_oracle/enc_prefix.py` |
| **enc tail** | 5-pass value-coalescing reduction (see below) | structure fully reversed; pass 1 closed-form 31/32×3 | `enc_oracle/ROUNDS.md` |

**Run the self-tests** (all pass):
```
python3 -I enc_oracle/enc_input.py    # 3/3
python3 -I enc_oracle/s1_assemble.py  # 1/1
python3 -I enc_oracle/enc_prefix.py   # 12/12
```

---

## Key RE methodology (reusable)

1. **Locate the SHA core:** the SDK self-obfuscates (2287 runtime-decrypted strings) and
   the SHA-256 constant table has no static `adrp` reference. Use Frida
   `MemoryAccessMonitor` to **watch the K-table memory page** to catch the SHA256 core
   (`fcn.00165e78`), then hook per-threadId to recover the 3-stage cascade.
2. **enc's chosen-plaintext oracle:** hook `0x15e834` (input filled, before rounds begin)
   to overwrite the buffer with a chosen input, read `enc` output at `0x127d28` →
   deterministic oracle for round-by-round diffing.
3. **The "4th hash" isn't a hash:** enc input A's producer is the OLLVM-flattened byte
   loop `0x1630b8`, decoded to `dst[i]=nz(src0[i]^src2[i&3])` (a 4-byte key broadcast);
   the key = **the last 4 digits (ASCII) of the c3 ms timestamp**.
4. **Isolating the tail's net effect:** a full Stalker write trace (3232 writes) found
   **only ~40 writes actually mutate the 32-byte buffer** — the rest are scratch on temp
   buffers → the tail's real transform is a fixed 5-pass pipeline.

---

## `enc` prefix (10 rounds, fully ported)

A **no-zero rule `if b==0: b=1`** is applied after every round (this is why no `s1`
segment ever contains a 0 byte):

| # | Operation |
|---|---|
| 0 | swap bytes[0]↔bytes[31] |
| 1 | `s[i] ^= K1[i]` (fixed key) |
| 2 | `s[i] ^= K2[i]` (00..1f ramp) |
| 3 | `s[i] = S1[s[i]]` (position-independent SBOX) |
| 4 | `s[i] = s[i] ^ s[i-1]` (XOR diffusion chain) |
| 5 | `s[i] = (s[i]+s[i-1])&0xff` (ADD diffusion chain) |
| 6 | swap adjacent pairs 0↔1, 2↔3, … |
| 7 | `s[i] = S2[s[i]]` (position-independent SBOX) |
| 8 | `s[i] ^= 0xff` |
| 9 | `s[i] = (s[i]+FIB[i])&0xff` (Fibonacci mod 256) |

Constants/tables in `enc_oracle/decoded_params.json`.

---

## `enc` tail (structure fully reversed, byte-exact port in progress)

The tail is a **monotone "value-coalescing" reduction**, lowering the distinct-value
count of the 32-byte buffer each pass: **32 → 22 → 12 → 6 → 4**.

| Pass | PC | Operation | Status |
|---|---|---|---|
| pm_in | — | swap bytes[30]↔[31] of D | ✅ |
| **pass 1** | `0x1618f8` | `new[i]=max_signed(x[i],x[i+1])` (forward signed pairwise-max) | ✅ **closed form, 31/32×3 verified** |
| pass 2 | `0x162450` | global sort/gather + coalesce | ⬜ |
| pass 3 | `0x160414` | run-fill smoothing (`buf[dst]=buf[src]` index propagation) | ⬜ |
| pass 4 | `0x162be0` | reducing relabel → 4 values | ⬜ |
| — | — | literal 0x06 fill + CRC32 | — |

- Pass 1 is a clean local closed form (cracked).
- **Passes 2-4 are bound to one OLLVM reversal-sort global machine** (`0x162cd8`'s
  `buf[i]⇄buf[N-1-i]` ~185 times + the 8-way relocated jump table `0x363420`). The
  scratch buffer is confirmed a **fixed mask** (`06 18 60 80` 2-bit windows),
  input-independent.
- A full byte-exact port = exactly reproducing that deterministic sort network's
  compare-exchange sequence → next step is a tracer to capture its (i,j) pairs and rebuild
  the permutation.

**Signing path (closed, device-free):** `enc` runs in a **Unicorn emulation of the
shipped `.so`** (`enc_full.py`, no device, no Frida) + inputs/seam/assembly/SHA all pure
Python = **an end-to-end `s1` generator, fully off-device**. For the `home/main` route
`SHA256(M)==s1` is **16/16** (`crawler/verify_s1_e2e.py`). The earlier `enc(B)` "~21%
off-by-one byte" residual was diagnosed as an oracle **extraction-point bug** (the Unicorn
write-hook read before the store committed, missing the last write) — a one-line fix,
**not** an algorithm gap and **not** device-bound. See
[`docs/HOME-MAIN-BREAKTHROUGH.md`](docs/HOME-MAIN-BREAKTHROUGH.md) §8. A pure-Python
byte-exact tail port (dropping even the `.so`) is now an optional nicety, off the critical
path.

---

## Interview talking points

1. **Overturned a wrong model:** live testing proved `s1` has no device key and depends
   only on public request data (path, c3 timestamp, c1..c8 partial).
2. **Broke the obfuscation:** on an OLLVM-flattened + string-encrypted + stripped binary,
   used dynamic memory monitoring to locate the statically-unreferenced SHA core, and a
   chosen-plaintext oracle to recover the enc prefix and both input producers by
   round-by-round diffing.
3. **The "4th hash" misdirection:** the hash-looking enc input was actually a timestamp
   last-4-digits broadcast + a self-hash last-byte broadcast — recognizing this avoided
   wasting time in the wrong direction.
4. **Structural characterization of the tail:** even unported, a 3200+-write obfuscated
   tail was reduced to 5 nameable value-coalescing passes + one sort machine, with a
   closed form for pass 1.

---

*Evidence/traces: `enc_oracle/ROUNDS.md` (full reversing log), `*.json` (live capture
traces), `enc_oracle/*.py` (pure-Python deliverables + self-tests). Raw device
identifiers (FCM token, UUIDs, sid, raw partial) are never written to deliverable files;
only derived/hashed data is committed.*
