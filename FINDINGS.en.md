**English** | [中文](FINDINGS.md)

# Coupang `x-cp-s` Token Reversing — Findings Summary

**Target**: reverse the `s1` signature inside the `x-cp-s` request header of the Coupang Android app
(`com.coupang.mobile` 9.5.1) and implement **pure-Python** generation. The native implementation lives in
`libcdssdk.so` (ARM64, OLLVM control-flow flattening + string encryption + stripped).

**Environment**: emulator-5554; Frida 17.27.5 (frida-compile bundling frida-java-bridge); rizin disassembly.

---

## One-line conclusion

**`s1` is a keyless three-segment SHA-256 cascade that depends only on public request data — unrelated to
device keys / keystore / ECDH / AES-GCM.** This overturns the delivery document's earlier assumption that
"s1 is device-bound". The entire algorithmic structure of `s1` is 100% reversed; apart from `enc`, a single
byte transform (which already has a device oracle), every stage has been reproduced in pure Python and
verified byte-for-byte.

**Live validity (not just fixture matching)**: an offline-minted `x-cp-s` + `X-Signature` is accepted by the
Coupang gateway. After extracting 5 one-time credentials (`pcid/c4/c7/s6/coupang-app`) from a single capture,
`crawler/live_fetch.py` mints a brand-new token on the spot for **any path** — the original `home/main`, a
hand-edited `&curPage=4`, and server-side `nextUrl` pagination all measured **HTTP 200 RET0000** (2026-12-05,
via a KR proxy). See `docs/ENDPOINT-LIVE-TEST.en.md` and `tools/grab_credential.md`. Exact `pcid` location =
`coupang-app.split('|')[12]` (a digit string).

---

## Full `s1` structure (everything reversed)

```
s1   = SHA256(M)
M    = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]          # 70 bytes
seam = [encB[2], encB[2]^0x07] + CRC32_le(enc(A) ‖ enc(B))
A    = enc_input_A(path, c3)                        # pure Python ✅
B    = enc_input_B(partial)                         # pure Python ✅
enc  = reproduced device-free ✅ (Unicorn emulation of the shipped .so, see enc_full.py; the 10-round prefix is ported to pure Python; the data-dependent tail still runs inside the emulation —
       a byte-level pure-Python port is an optional optimization, not a prerequisite for offline signing)
```

No device key, no device randomness. `c4/c7/s6` are device provision values but **do not participate** in `s1`.

---

## Component status and evidence

| Component | Rule | Verification | Deliverable |
|---|---|---|---|
| **Cascade structure** | `s1=SHA256(M)`, `M=enc(A)‖seam‖enc(B)` | SHA256(M)==s1 14/14 | `crawler/s1_cascade.py` |
| **enc input A** | `nz((SHA256(path)^0xbf) ^ repeat4(ASCII(last 4 of c3)))` | byte-exact 2/2 offline + 6/6 live | `enc_oracle/enc_input.py` |
| **enc input B** | `s1o=SHA256(partial)`; `encB[i]=nzxor(s1o[i],s1o[31])` | 9/9 live + 3/3 self-test | `enc_oracle/enc_input.py` |
| **6-byte seam** | `[encB[2], encB[2]^0x07] + CRC32_le(encA‖encB)` | 6/6 | `enc_oracle/s1_assemble.py` |
| **Assembly + SHA** | M assembly → SHA256 rebuilds s1 | s1 rebuilt from real enc output 1/1 | `enc_oracle/s1_assemble.py` |
| **enc prefix (10 rounds)** | see below | 60/60 live + 12/12 offline | `enc_oracle/enc_prefix.py` |
| **enc tail** | 5-pass value-merge reduction (see below) | structure fully reversed; pass 1 closed-form 31/32×3 | `enc_oracle/ROUNDS.md` |

**Self-tests** (all pass):
```
python3 -I enc_oracle/enc_input.py    # 3/3
python3 -I enc_oracle/s1_assemble.py  # 1/1
python3 -I enc_oracle/enc_prefix.py   # 12/12
```

---

## Key reversing methods (reusable)

1. **Locate the SHA core**: the SDK is self-obfuscated (2287 runtime-decrypted strings), and the SHA-256
   constant table has no static adrp reference. Use Frida `MemoryAccessMonitor` to **watch the K-table memory
   page** and capture the SHA256 core (`fcn.00165e78`), then group hooks by threadId to reconstruct the
   three-segment cascade.
2. **Chosen-plaintext oracle for enc**: hook `0x15e834` (input filled, before the rounds start) and overwrite
   the buffer with a constructed input, then read the enc output at `0x127d28` → a deterministic oracle for
   round-by-round diffing.
3. **The "4th hash" is not a hash at all**: the producer of enc input A is the OLLVM-flattened byte loop
   `0x1630b8`, decoded as `dst[i]=nz(src0[i]^src2[i&3])` (4-byte key broadcast), where the key = **the last
   4 digits (ASCII) of the c3 millisecond timestamp**.
4. **Isolate the tail's net effect**: a full Stalker write trace (3232 writes) shows that **only ~40 writes
   actually change the 32-byte buffer**, the rest being temp-buffer scratch → the tail's real transform is a
   fixed 5-pass pipeline.

---

## `enc` prefix (10 rounds, fully ported)

After each round there is a **no-zero rule `if b==0: b=1`** (this is exactly why no segment of s1 ever contains
a 0 byte):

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
| 9 | `s[i] = (s[i]+FIB[i])&0xff` (Fibonacci mod256) |

Constants/tables in `enc_oracle/decoded_params.json`.

---

## `enc` tail (structure fully reversed, byte-level port in progress)

The tail is a **monotonic "value merge" reduction** that cuts the number of distinct values in the 32-byte
buffer once per pass: **32 → 22 → 12 → 6 → 4**.

| Pass | PC | Operation | Status |
|---|---|---|---|
| pm_in | — | byte30↔31 swap of D | ✅ |
| **pass 1** | `0x1618f8` | `new[i]=max_signed(x[i],x[i+1])` (signed pairwise-max with forward neighbor) | ✅ **closed-form, 31/32×3 verified** |
| pass 2 | `0x162450` | global sort/gather + coalesce | ⬜ |
| pass 3 | `0x160414` | run-fill run smoothing (`buf[dst]=buf[src]` index propagation) | ⬜ |
| pass 4 | `0x162be0` | reduction relabel → 4 values | ⬜ |
| — | — | literal 0x06 fill + CRC32 | — |

- pass 1 is a clean local closed form (cracked).
- **pass 2-4 are bound to one OLLVM reverse-sort global machine** (`buf[i]⇄buf[N-1-i]` at `0x162cd8` ~185
  times + an 8-way relocation jump table `0x363420`). The scratch buffer is confirmed to be a **fixed mask**
  (`06 18 60 80`, 2-bit window) that does not vary with input.
- A full byte-level port = exactly reproducing this deterministic sorting network's compare-exchange sequence
  → next step is to trace its (i,j) pairs to rebuild the permutation.

**Signing path (closed, device-free)**: `enc` runs under **Unicorn emulation of the shipped `.so`**
(`enc_full.py`, no device, no Frida) + input/seam/assembly/SHA all in pure Python = **an end-to-end `s1`
generator, fully device-free**. For the `home/main` route `SHA256(M)==s1` **16/16**
(`crawler/verify_s1_e2e.py`). The previously stuck `enc(B)` "~21% off by 1 byte" residue turned out to be an
oracle **extraction-point bug** (the Unicorn write hook reads before the store commits, missing the last
write), a one-line fix — **not** an algorithmic gap, **not** device binding. See
`docs/HOME-MAIN-BREAKTHROUGH.en.md §8`. A pure-Python byte-level port of the tail (dropping even the `.so`) is
now an optional optimization, off the critical path.

---

## Points to emphasize in an interview

1. **Overturned a wrong model**: measurements prove s1 has no device key and depends only on public request
   data (path, c3 timestamp, c1..c8 partial).
2. **Broke the obfuscation**: on an OLLVM-flattened + string-encrypted + stripped binary, used dynamic memory
   monitoring to locate a SHA core with no static references, and a chosen-plaintext oracle to diff round by
   round and recover the enc prefix and both input producers.
3. **The "4th hash" misdirection**: what looked like a hash in the enc input is really the last 4 timestamp
   digits broadcast + its own hash's last byte broadcast — no time wasted in the wrong direction.
4. **Structural characterization of the tail**: even without a full port, a 3200+-write obfuscated tail was
   reduced to a 5-pass, nameable value-merge reduction + one sorting machine, with pass 1 given in closed form.

---

*Evidence/traces: `enc_oracle/ROUNDS.md` (full reversing log), `*.json` (live capture traces),
`enc_oracle/*.py` (pure-Python deliverables + self-tests). No raw device identifiers (FCM token, UUID, sid,
raw partial) were written into deliverable files; only derived/hashed data is committed.*
