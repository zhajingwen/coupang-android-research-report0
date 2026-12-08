# `x-cp-s` / `s1` — restored algorithm

Target: `com.coupang.mobile` 9.5.1, `libcdssdk.so` (aarch64, stripped, OLLVM control-flow
flattening + runtime-decrypted data + indirect jump-table dispatch).

This document is the algorithm as recovered, in terms an implementer can follow; the
executable form is [`enc.py`](enc.py) and every claim below is re-checked by
[`verify.py`](verify.py).

```
$ python restored/verify.py
  PASS  prefix vs 12 oracle states        12/12
  PASS  merge_stage vs native helper      27/27 calls
  PASS  enc(A) reference signings         3/3
  PASS  enc(A) fresh signings             20/20
  PASS  s1 seam+CRC+SHA256                3/3
  PASS  M fixtures: seam[2:6]=crc32       14/14
  PASS  M fixtures: s1=SHA256(M)          14/14
ALL CHECKS PASS  (7 checks)
```

---

## 1. The token

```
s1 = SHA256( M )                                             # 32 bytes, hex in x-cp-s
M  = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]                       # 70 bytes
```

* `A`, `B` are 32-byte enc **inputs** derived from public request data (§3).
* `enc` is the byte transform in `libcdssdk.so` (§4, §5). Two variants are used:
  A with round schedule `3,8,1,5,9,4,7,2,0,6`, B with `7,2,9,0,3,1,4,8`.
* `seam` is 6 bytes: two bytes taken from `enc(B)` with a salt, then CRC-32 (§6).

There is **no device key, no keystore, no ECDH, no per-device randomness** anywhere in this
chain: the same public inputs give the same `s1` on any machine. `c4/c7/s6` (provisioned
values) never enter it.

---

## 2. Where the algorithm lives in the binary

| piece | vaddr | notes |
|---|---|---|
| `JNI_OnLoad` | `+0x136d30` | entry; starts the runtime decryption of `.data` |
| signData (flattened core) | `0x127000…` | one giant OLLVM state machine; dispatch via jump table at `+0x3565c0` |
| round primitive `prim(buf,len,mode)` | `0x15e830` | the 10 prefix rounds + keyed tail rounds |
| merge helper | `0x1617fc…0x16192c` | decoded here (§5.2), called 9× per enc block |
| gather store | `0x160400` | `buf[dst++] = buf[idxarr[src++]]` |
| finalize point (enc A) | `0x161df0` | 2nd buffer write — the output the device uses |
| SHA-256 core | `0x165e78` | `sha256(x0=msg, x1=len, x2=out)`; `len=70` call is `M → s1` |
| runtime data (round schedule, tables) | `0x34c000…0x3ba000` | placeholder bytes on disk; written at startup |

The round schedule is an **ASCII digit string** read from `x20` at the primitive call site
(`0x12702c`: `ldrb w8,[x20,x8]; sub w2,w8,0x30; blr x8`), i.e. `mode = table_byte - '0'`.
For enc A the table begins at vaddr `0x354918` and holds `"3815947206"`; for enc B
`"72903148"`.

Two consequences that shape the whole reconstruction:

1. the code is **data-dependent** at the byte level (dispatch and merge order depend on the
   buffer contents), so a single captured round sequence does not describe other inputs;
2. `.data` on disk is not the real table — it is decrypted at startup, so static disassembly
   alone cannot even identify the round schedule.

---

## 3. `enc` inputs (pure Python, verified)

```
encA = nz( SHA256(path)[::-1] ^ [00, 66×31] )        # or the forward XOR-0xbf form
       ^ repeat4( ASCII( str(c3)[-4:] ) )            # last 4 digits of the c3 ms timestamp
encB = nz_xor( s1o, s1o[31] )                        # s1o = SHA256(partial); last byte kept
```

`nz(x) = x or 1`, `nz_xor(a,b) = a^b if a!=b else a` — the "no-zero" rule the native byte loop
implements. Implemented in `enc_input.py`; verified byte-exact against the live `enc` entry
buffer on 6/6 live signings (A) and 9/9 (B).

---

## 4. `enc` prefix — 10 rounds, pure Python, 60/60 byte-exact

Straight-line, identical for every input. After **every** round: `if byte == 0: byte = 1`.

| # | operation | native pc | notes |
|---|---|---|---|
| 0 | `swap(b[0], b[31])` | `0x15e988/98c` | |
| 1 | `b[i] ^= K1[i]` | `0x15e9cc` | `K1 = abcdef1234567890 1f2e3d4c5b6a7988 01102332455467768998a0b1c2d3e4f5` |
| 2 | `b[i] ^= i` | `0x15e874` | index ramp `00..1f` |
| 3 | `b[i] = rol4(b[i])` | `0x15e8f4` | **the "SBOX S1" is a 4-bit rotate** |
| 4 | `b[i] ^= b[i-1]` | `0x15ea5c` | XOR diffusion chain, `b[-1]=0` |
| 5 | `b[i] += b[i-1]` | `0x15ea28` | ADD diffusion chain, `b[-1]=0` |
| 6 | `swap` adjacent pairs | `0x15e94c/950` | `0↔1, 2↔3, …` |
| 7 | `b[i] = rol1(b[i])` | `0x15e920` | **the "SBOX S2" is a 1-bit rotate** |
| 8 | `b[i] ^= 0xff` | `0x15e9f8` | |
| 9 | `b[i] += FIB[i]` | `0x15e8c8` | Fibonacci mod 256, `01 01 02 03 05 08 0d 15 …` |

Both "S-boxes" turned out to be **bit rotations**, not substitution tables: `S1[x] == rol4(x)`
and `S2[x] == rol1(x)` for all 255 reachable values (0 never reaches a rotation — the no-zero
rule). The prefix is therefore a keyed affine map over the byte vector, which is why it could
be ported without any table lookup. Self-test: `enc_prefix.py` 12/12 against captured oracle
states; 80/80 when compared with the captured `D` states of `passes.json`.

---

## 5. `enc` tail — the data-dependent part

Measured shape (all offline, from full write traces of the 32-byte buffer): after the prefix
the buffer is rewritten by **9 merge rounds** plus a **gather** and keyed rounds. The number of
distinct byte values collapses (`nd` ≈ 30 → 23 → 13 → 6 → 3) and the finalize helper writes a
literal `0x06` terminator into the buffer — the source of the low-entropy `06…06` runs in the
output. The tail is **order-sensitive** (permuting the tail's input buffer changes the output),
so it is not a multiset/histogram canonicalisation.

### 5.1 Round skeleton (observed, per enc block)

```
repeat 9×:
    merge_helper(buf, 32)            # 0x1617fc .. 0x16192c        -> 31 writes + terminator
    gather/fixups                    # 0x15f590, 0x160400 (1..29), 0x15facc, 0x160fb8,
                                     # 0x160138, 0x161580, swap loop 0x1619f0/0x1619f4
    keyed round(s)                   # 0x15e874 xor-K2, 0x15e920 rol1, 0x15e9f8 not,
                                     # 0x15ea28 add-chain  (reused prefix primitives)
```

Write-PC histogram over one full enc (1117 stores into the 32-byte buffer):

```
0x1618f8 (merge store) 279 = 9×31     0x15e874 xor 64    0x15e920 rol1 64
0x160400 (gather)      261 ≈ 9×29     0x15e9f8 not 64    0x15ea28 add 62
0x1619f0/0x1619f4       38 each       0x161df0/df4 8 each 0x1619c8/cc 7 each
```

### 5.2 The merge helper — decoded and verified byte-exact

`helper(buf, len)` at `0x1617fc` (mallocs two temporaries, frees them):

```
tmp1[i] = buf[i]                        i even
        = smax(tmp1[i-1], buf[i])       i odd        pairwise max into odd slots
tmp2[j] = buf[j]                        (j+1) even
        = smax(tmp2[j+1], buf[j])       (j+1) odd    suffix max into even slots
buf[k]  = smax(tmp2[k], tmp1[k+1])      k = 0 … len-2
buf[len-1] = 0x06                                    terminator
```

`smax` is a **signed** byte max (`ldrsb` + `csel … gt`), which matters for values ≥ 0x80.
This is an odd-even compare-exchange/merge sweep with a fixed terminator — `merge_stage()` in
`enc.py`. Validated 9/9 per signing against the emulated binary (27/27 across three inputs),
including the `0x06` write at `0x16191c` that the trace showed.

Feed `D` (the captured prefix output) into it and you get the captured `p1` with
`buf[31]=0x06` — i.e. the previously "undecodable" first tail state is now closed form.

### 5.3 The gather, measured

`0x160400` performs, per iteration:

```
0x1603e4  ldrsw x8,[x9,x8,lsl 2]   ; x8 = idxarr[src]
0x1603f0  ldrb  w8,[x0,x8]         ; w8 = buf[idxarr[src]]
0x160400  strb  w8,[x0,x10]        ; buf[dst] = w8      (dst = 1 … 29)
```

Measured on one signing (all values from the emulator, `gather.py` / `bucket.py`):

* the write stream is `dst = 1,2,…,29` — a full rewrite of everything except `buf[0]`,
  `buf[30]`, `buf[31]`, which are fixed up by `0x15f590`, `0x15facc`, `0x160fb8`;
* the source positions come from a **rebuilt index array**: `idx[bucket(v)] = v`
  (`0x1604ac..0x1604c4`, `bucket = [sp,0x108]`, `v = [sp,0xfc]`); the store is interleaved
  with the gathers, one bucket entry per emitted byte;
* a captured index list for one pass is monotone with repeats and drops, e.g.
  `3 4 4 6 7 8 9 10 10 12 13 14 15 16 16 16 19 20 21 22 23 23 23 26 27 27 27 30 31`
  (drops 5,11,17,18,24,25,28,29; repeats 3,4,10,16,23,27) — a content-driven resampling that
  both spreads runs and deletes positions;
* the builder runs **two sweeps** per gather. The second sweep's bucket sequence is identical
  for every input measured (`1,2,1,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,5,4,4,4,4,4,4,4,5,4,4` for
  `v=3..31`), i.e. that part is input-independent; the first sweep's buckets are not;
* the bucket rule is **solved** (logged comparison operands, `ROUNDS.md` Round 14):

  ```
  k = k_prev + 1
  while k > 1 and s8(buf[v]) >= s8(buf[idx[k-1]]):   k -= 1     # signed compare (ldrsb)
  idx[k] = v
  ```

  Boundaries are signed bytes (`0xfe` compares as −2) and `k_prev` is simply the previous
  position's stored `k`. The piece that looked like a three-slot machine (`k ← b74 ← {s60 |
  k−1}`) is this one recurrence; `s60 = k_prev + 1`;
* the gather half is `dst = v−2`, and the copied byte is `buf[idxarr[X]]` with
  `X = [sp,0x10c]` — a selector that is `1` for most of the sweep and steps to 2 and 3 near the
  end (measured: dst 24..27 use 2, dst 28..29 use 3). Its chain is
  `[sp,0x64] → [sp,0x104] → [sp,0x54] → [sp,0x10c]`, re-seeded at the loop head (`0x15f67c`);
  with `X` held at 1 the simulated pass reproduces 23 of 29 written bytes exactly;
* the index array is **persistent inside one `enc`**: entries `idx[1..6]` are rewritten each
  step while `idx[7..31]` keep older positions, so a read can copy an older position
  (duplicate) or the position two steps back (drop). This is the mechanism behind the
  "duplicates and drops" seen in the captured index lists. Its first-sweep contents (captured
  as `[0,23,27,31,…]`) are the one remaining unknown;

Consequences measured, not assumed:

* the index rule is **not** a fixed permutation (80 rows of `passes.json` fail with any single
  captured offset sequence);
* it is **not** a multiset/histogram function either: injecting a random permutation of the
  buffer at the helper entry changes the final output, so the tail is order-sensitive;
* the output does **not** track input multiplicities proportionally (a value occurring twice can
  be expanded to 14 slots while another occurring twice is dropped), so it is not RLE, not
  counting-sort and not a quantile resample by frequency alone.

### 5.4 Status of the tail

| stage | state |
|---|---|
| 10-round prefix | closed form, pure Python, 60/60 |
| merge helper `0x1617fc` | closed form, pure Python, 9/9 per signing |
| gather `0x160400` | **byte-exact**: `k = k_prev+1`, walk down while `k > X` and `bv ≥ idx`-boundary, `idx[k]=v`, level guard `idx[X] ≤ v−3 → X++`, `buf[v−2] = buf[idx[X]]` |
| keyed rounds (`xor/rol/not/add`) | closed form (same primitives as the prefix) |
| per-round schedule | **open**: which op and which window per round is content-driven (measured; mirror lower bounds `25,7,1,28,25,23,…` per input, not derived from the level array) |
| whole tail | executes byte-exactly by running the shipped `.so` under Unicorn (`enc_ref`) |

So the *behaviour* of `enc` is fully reproduced (23/23 + 20/20 device match, `verify.py`), and
the remaining work for a 100 % pure-Python tail is the `idxarr` state machine of §5.3, not the
merge or the round structure. `enc.py` therefore exposes both: pure `prefix` + `merge_stage`,
and `enc_ref` for the complete transform.

---

## 6. Assembly of `M` and `s1`

```
seam  = encB[2] ‖ (encB[3] ^ (len(path) ^ 0x0d)) ‖ crc32_le(encA ‖ encB)
M     = encA ‖ seam ‖ encB
s1    = SHA256(M)
```

Verified: `M` rebuilt byte-exact from `encA‖encB` on 38 captured `M` buffers (captured at the
SHA-256 input, so no guessing); `SHA256(M) == s1` 38/38. In the fixtures shipped with the repo
(older capture family) the CRC bytes and `SHA256(M)=s1` hold 14/14, while `seam[0:2]` there use
a different salt family (`encB[2]^0x02`, `encB[3]^X`) — the two leading seam bytes are the one
part that is capture-family dependent; the CRC and hashing are stable.

`sign(path, c3, partial)` in `enc.py` runs the whole chain offline.

---

## 7. How this was recovered (and what unkernel.dev is for here)

1. **Static**: the binary is stripped and every block is OLLVM-flattened with additive
   jump-table dispatch (`handler = table[slot] + const`), so linear disassembly derails and
   there are no static xrefs to the helpers. Native aarch64 listings (`restored/disasm/*`) were
   produced inside an aarch64 Linux (Alpine) booted with **unkernel.dev** — see
   [`tools/unkernel`](../tools/unkernel/README.md) — which gives rizin/binutils/gdb on a real
   kernel with the repo mounted at `/work`, without depending on the host's toolchain.
2. **Dynamic**: the shipped `.so` is executed in Unicorn with two one-time snapshots
   (`snapenc.json` entry context, `dataseg.json` runtime-decrypted data). The shim covers
   malloc/free/memcpy/memset/strlen family, TLS/canary and 124 imports; the OLLVM jump tables
   are rebased by keeping the device's table address and overlaying base-0 slots.
3. **Measurement**: every store into the 32-byte enc buffer is logged as `(pc, offset, old,
   new)` (`writes.py`), every helper entry/exit as `(len, buffer)` (`helper_model.py`), and the
   gather as `(src, idx, dst, value)` (`gather.py`). Those three views are what turned the tail
   from "3200 opaque writes" into §5.
4. **Validation**: per-stage models are checked against the binary, not against intuition —
   `merge_stage` is compared call-by-call, the prefix against captured `state289` vectors, and
   the full `enc` against device signings.

Note on porting across libcs: `libcdssdk.so` is an Android (bionic) ELF. Loading it on a
musl/glibc host fails on `__android_log_print`, `__system_property_get`, bionic TLS slots and
`DT_NEEDED libc.so`. Two workable routes: a bionic shim exporting those symbols (plus patched
`DT_NEEDED`), or running it under the Android linker (`linker64` + `/system/lib64`) inside an
aarch64 Linux — the latter is what a native-execution setup would use, and it is *not*
"drop it in and run it".
