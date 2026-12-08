# `enc` decoded architecture

Recovered by a chosen-plaintext oracle + a per-write memory-snapshot tracer
(`cptc.js`). The first **290 writes are a straight-line prefix** (identical
instruction sequence for every input); the tail that follows branches on data.

`enc` is an **in-place byte cipher**. A 32-byte input hash is loaded into a stack
buffer and rewritten round by round. **After every round a no-zero rule is applied:
`if byte == 0: byte = 1`** — which is why the two SBOX rounds are never fed a zero
byte (observed: value 0 never appears at an SBOX input across thousands of samples).

## Straight-line prefix — FULLY DECODED, verified 60/60 byte-exact

Pure-Python port: **`enc_prefix.py`** (offline self-test 12/12 vs `prefix_vectors.json`).

| # | native pc | operation (then `nz(x)=x or 1`) |
|---|---|---|
| 0 | `+0x15e988/98c` | swap `bytes[0]` ↔ `bytes[31]` |
| 1 | `+0x15e9cc` | `s[i] ^= K1[i]`  — `K1 = abcdef12345678901f2e3d4c5b6a798801102332455467768998a0b1c2d3e4f5` |
| 2 | `+0x15e874` | `s[i] ^= K2[i]`  — `K2 = 00 01 02 … 1f` (index ramp) |
| 3 | `+0x15e8f4` | `s[i] = S1[s[i]]`  — position-independent SBOX (256/256 extracted) |
| 4 | `+0x15ea5c` | `s[i] = s[i] ^ s[i-1]`  (XOR diffusion chain, `s[-1]=0`) |
| 5 | `+0x15ea28` | `s[i] = (s[i] + s[i-1]) & 0xff`  (ADD diffusion chain, `s[-1]=0`) |
| 6 | `+0x15e94c/950` | permutation: swap adjacent pairs `0↔1,2↔3,…,30↔31` |
| 7 | `+0x15e920` | `s[i] = S2[s[i]]`  — position-independent SBOX |
| 8 | `+0x15e9f8` | `s[i] ^= 0xff`  (bitwise NOT) |
| 9 | `+0x15e8c8` | `s[i] = (s[i] + FIB[i]) & 0xff`  — `FIB` = Fibonacci mod 256 |

The result after round 9 is `state289`. All constants/tables in `decoded_params.json`.

## Tail macro-structure — characterized (writes 289 … ~3200, data-dependent length)

`enc` in full is a **large iterated block cipher**: ~3200 writes total, and the
total count **varies with the input** (observed 2682 vs 3221 for two inputs). The
prefix above is only its first 10 rounds. Measured macro-structure:

- **23 full-buffer rounds** (count ≥31). Most **reuse the prefix primitives**
  (`15e9cc`/`15e874` XOR-keys, `15e8f4`/`15e920` SBOXes, `15ea5c` XOR-chain,
  `15ea28` ADD-chain, `15e8c8` ADD-Fib) in varied orders, plus a few new ones
  (`161874`, `1618b4`, `1618f8`, `162acc`). `161874`/`1618b4` were **identity in
  sampled runs** → applied conditionally (data-dependent whether they mutate).
- **Two ~1500-write data-dependent dispatch loops** between the round-blocks
  (`+0x162450` controller + `+0x161ec8`/`+0x161eb0` with variable per-iteration
  counts, and `+0x1619c8`/`+0x1619f0` branches). These single-byte-write loops are
  the bulk of the tail and the real wall.
- Ends in the **reducing SBOX** → low-entropy output (e.g. `7474740606…`).

So a byte-exact port of the full tail is a substantial, multi-session cryptanalysis
effort (decode each dispatch loop's data-dependent logic + the loop/termination
counts), distinct from the now-complete prefix.

## `enc`'s 32-byte input A — FULLY CRACKED, pure Python (2026-11-30)

The "4th hash" is **not a hash at all**. The producer is the OLLVM control-flow-
flattened byte loop at `+0x1630b8..+0x1630dc`, decoded to:

```
dst[i] = nz( src0[i] ^ src2[ i & ~(x10 ^ i) ] )     ; x10 = 3  ⇒ index = i & 3
```

(the `cmp/csel/bic/bic/orr` block is a disguised XOR with the **no-zero rule**:
when the two bytes are equal it emits the value, not 0.) With `x10 = 3` the src2
index collapses to `i & 3`, i.e. a **4-byte key broadcast** over all 32 bytes. The
inputs, read live from the loop's own registers/memory and verified byte-exact
against the oracle-proven enc input (the `+0x15e834` pre-round buffer, for which
`enc(A) == M[0:32]`):

```
encA = nz( src0 ^ repeat4(k) )
  src0 = SHA256(path[::-1]) XOR [0x00, 0x66×31]      # byte0 unchanged, bytes 1..31 ^ 0x66
  k    = ASCII( str(c3)[-4:] )                        # LAST 4 DIGITS of the c3 ms timestamp
```

`k == str(c3)[-4:]` confirmed on **6/6** signings (e.g. c3=…241985 → "1985",
c3=…337274 → "7274"). Pure-Python port + offline self-test: **`enc_input.py`**
(2/2 byte-exact vs live). `enc` input A now needs **only public request data
(path + c3), no device**.

Capture-time nuance: the path-hash buffer is reversed in place, so some runs read
the equivalent *forward* form `src0 = SHA256(path) XOR [0x00, 0xbf×31]`; both
reproduce that run's live input (`enc_input.py` exposes `variant=`). Which is
canonical server-side is the one remaining detail to pin.

## `enc`'s 32-byte input B — FULLY CRACKED too (2026-11-30)

The second enc input (`M[38:70] = enc(B)`) was isolated by hooking the enc entry
`+0x15e830` and dumping each distinct in-place buffer at first touch (two buffers:
A at the one stored to `[sp+0xf8]`, B to `[sp+0x150]`). B's raw input, verified
byte-exact (9/9), uses the SAME `+0x1630b8` no-zero-XOR producer but a *self-keyed*
mask instead of a timestamp:

```
s1o  = SHA256(partial)            # FORWARD (the 370-byte c1..c8 SHA, confirmed 4/4)
encB[i]  = nzxor( s1o[i], s1o[31] )   # every byte XORs the hash's OWN last byte
encB[31] = s1o[31]                    # last byte unchanged
```

No timestamp is mixed into B. Pure-Python port + self-test: `enc_input.py`
(`enc_input_B`). Also pinned here: the canonical A form is the **forward** one —
the buffer `enc` actually consumes equals `SHA256(path) ^ [0,0xbf*31] ^
repeat4(c3[-4:])` (the reversed/0x66 reads were the in-place-reversal race).

## 6-byte seam `M[32:38]` — FULLY DECODED (2026-11-30, verified 6/6)

Decoded from `+0x127cb0..+0x127d08` and confirmed byte-exact:

```
seam = bytes([ encB[2], encB[2] ^ 0x07 ]) + crc32_le( encA ‖ encB )
```

- `M[32:34]` = `encB[2]` and `encB[2]^0x07`. The native loads a halfword `VV` from
  `[sp+0x36a]` (= `enc(B)[2]` duplicated) and emits `[V, V^7]` after its bit-fiddle.
- `M[34:38]` = little-endian **CRC-32 of `enc(A) ‖ enc(B)`** (the `blr` with
  `w2=0x20` feeding `w24`).

So the seam carries **no extra request data** — it is a pure function of the two
enc outputs. Pure-Python: `s1_assemble.py` (`build_seam`), self-test reconstructs
a live `s1` from the enc outputs (seam + CRC32 + SHA256) 1/1.

## The whole `s1` is now mapped

```
s1   = SHA256(M)
M    = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]
seam = [encB[2], encB[2]^0x07] + crc32_le(encA ‖ encB)
A    = enc_input_A(path, c3)      # pure Python ✅
B    = enc_input_B(partial)       # pure Python ✅
enc  = prefix (10 rounds ✅) + data-dependent tail (⬅ ONLY unported piece)
```

No device key, no device randomness. Deliverables: `enc_input.py` (A+B, 3/3),
`s1_assemble.py` (seam+assembly+SHA, 1/1), `enc_prefix.py` (enc prefix, 12/12).

## The one remaining computational blocker

**Port `enc`'s data-dependent tail** — the ~23-round iterated cipher + 2 dispatch
loops (the ~2400-write bulk), for BOTH native variants (A uses dispatch `w2=3`,
B uses `w2=7`; the device oracle computes only the A-variant). Everything else in
the `s1` chain is pure Python and verified.

## Tail finalizer stage — decoded (2026-11-30)

The tracer PCs `161874`/`1618b4`/`1618f8` are **not separate round functions** — they
are instruction addresses inside ONE finalizer/reducer function (entry ~`0x16182c`,
`ret` at `0x16192c`). Decoded structure:

```
w22 = len (w1)                       ; the reducer's byte count
buf20 = malloc(len); buf21 = malloc(len)
loop i: buf20[i] = (i even) ? src[i]
                            : op(buf20[i-1], src[i])   ; running transform, odd/even split
running-max block  : buf21[i] built with csel ...,gt  (pairwise max) + ldrsb SBOX (x21 table)
pairwise-max loop  : out[i] = max(a[i], b[i])          ; 1618e4..1618fc, csel gt
literal fill       : strb #6 into dst  (0x161820 / 0x16191c)   ← source of the `06`-dominant output
free(buf20); free(buf21)
dispatch           : adrp 0x363000 + 0x420 ; ldr x10,[tbl, w9*8] ; br x11
                     ; 8-entry RELOCATED jump table @ 0x363420 → mode-dependent branches (w1 selector)
```

So the low-entropy enc output (`7474740606…`) comes from this **reducing finalizer**:
running/pairwise **max** operations + signed-byte **SBOX** lookups + **literal 0x06**
fills, behind an **8-way relocated jump-table dispatch** (the per-mode/variant branch
mechanism). A byte-exact port of the full tail must still decode all 8 jump-table
branches + the two ~1500-write dispatch loops — a large OLLVM de-obfuscation effort,
distinct from the now-complete structural map of s1.

## ★ Tail's NET effect on the 32-byte buffer — traced (2026-11-30)

Full Stalker per-write state trace (cptc.js, 3232 writes). Decisive finding:
**of 3232 tail writes, only ~40 actually mutate the 32-byte enc buffer** — the rest
are scratch on malloc'd temp buffers (swaps/sorts at 162cd8-162d14 = `buf[i]⇄buf[N-1-i]`
reversals on a temp, only incidentally snapshotted). The buffer's real tail transform
is a SHORT op-sequence, and it reaches a **fixed point** partway: every full-buffer
"round" after the reduction is identity (chg=0).

Net BUF_LO tail ops, in order (prefix output D = `acaf1ccb…2cbd53`):
1. `162450`/`161df4` — swaps on the last ~3 bytes (finalizer buffer setup).
2. `1618f8` ×15 — the finalizer **pairwise-max** pass (changes 15 positions).
3. `162450` (32-byte rewrite) — full-buffer map → run-structured state.
4. `160414` ×16 — **run-fill**: each write makes a byte equal a neighbour, growing
   equal-value runs.
5. `162be0` (32-byte rewrite) — a **position-independent reducing SBOX**. On the traced
   input it realised `{20→29, 29→43, 43→62, 62→06, 5f→62, 08→06}` (every occurrence of
   a value mapped identically). This is the final low-entropy collapse.
6. singles `15f598/160e2c/16141c` — fix up individual bytes between passes.

Final output `2929294343434343626206…060606`. So the tail = {temp-buffer sort/reverse
machinery} feeding **pairwise-max + run-fill + reducing-SBOX** passes on the 32-byte
state. Remaining to port byte-exact: decode how passes 3–5 derive their fill/substitution
values from D (via the temp-buffer max/sort), and confirm the op-sequence is input-stable
(next: compare tail change-PC sequences across inputs). Trace: scratchpad/fridaproj/wstA.json.

## Tail op-sequence is input-STABLE; passes are content-dependent relabels (2026-11-30)

Compared tail change-PC sequences across 3 inputs: the structure is identical —
`162450/161df4 swaps → 1618f8 pairwise-max → 162450 (32B rewrite) → 160414 run-fill →
162be0 (32B rewrite)`. Only the per-pass change COUNT varies (how many positions happen
to differ), not the op order. So the tail is a fixed 5-pass pipeline.

Crucially, `162be0` is **NOT a static SBOX**: its value map differs per run
(`{20→29,29→43,43→62,62→06,…}` one run, `{…→5f,→61,→6a,→26,06}` another). The output
values are **derived from D's own content**. Combined with the temp-buffer sort/reverse/max
machinery (1473 scratch writes), the tail computes a **content-dependent canonical form of
D** — a sort / rank / run-fill / relabel reduction, not table lookups. That ranking logic
(decoded from the temp-buffer ops) is the remaining byte-exact-port work; the pipeline
shape and the 32-byte-buffer touch-points are now fully mapped.

## Tail relabel = selected-D-bytes + 0x06 fill, via index-array propagation (2026-11-30)

Empirical (D=true diffused prefix output → final), 3 pairs: final[i] is NOT a function
of D[i] (same D-value → different final), so it is position+global dependent, not an SBOX.
But the final's run VALUES are a few bytes **selected from D** (e.g. {29,43,62} ⊂ D) plus
the literal **0x06** the finalizer writes as fill. So the tail = "pick certain D bytes,
propagate them into runs, fill the rest with 0x06, relabel."

Disasm of the run-fill store: the tracer's `160414` snapshot is really the store at
**`0x160400  strb w8,[x0,x10]`** preceded by `0x1603f0 ldrb w8,[x0,x8]` ⇒ **`buf[dst]=buf[src]`**,
a byte **propagation/copy** driven by index variables (x8 src, x10 dst from loop state),
with another computed jump `0x16043c br x9`. So run-fill is index-array byte propagation.

Net: the tail is a data-dependent **canonicalization** (select → propagate into runs →
0x06-fill → relabel) implemented as an OLLVM-flattened function with **multiple jump
tables** (0x363420, br at 16043c/16195c/162d2c…). A byte-exact port needs the index-array
derivation (next attack: capture the propagation src/dst index sequence live and test it
against argsort(D)/rank(D)). Structurally complete; exact port is a deep de-flattening job.

## Copy loop (0x1603f0/160400) = in-place run-compaction on post-pairwise-max intermediate (2026-11-30)

Live capture of (src_idx, value, dst) at the copy loop (`ldrb w8,[x0,x8]` @0x1603f0 →
`strb w8,[x0,x10]` @0x160400, same buffer base = the enc buffer). Finding: it reads
src_idx running 3..31 (non-decreasing, STALLS on repeats → produces runs, SKIPS some
indices) and writes dst = 1..29 sequentially. E.g. run0 src seq
`3,4,5,6,7,8,9,9,9,12,13,14,15,16,17,17,17,20,21,22,23,24,24,26,27,28,28,28,31`.
So it is an **in-place run-compaction / redistribution**. Crucially `value ≠ D[src_idx]`
— the buffer it reads has ALREADY been through the earlier passes (pairwise-max etc.), so
the copy loop operates on an intermediate, not on D.

⇒ The tail is a genuine **multi-pass chain** that must be ported pass-by-pass in order:
`D → (1618f8) pairwise-max → (160400) run-compaction → (162be0) relabel → 0x06-fill`.
Each pass is OLLVM-flattened with its own jump table. Next sub-target: decode the
pairwise-max (1618f8) exact element pairing — it builds the intermediate the copy loop
consumes, so its values are the first unexplained link. Captures: idxstalk.json, idx2.json.

## ★★ COMPLETE per-pass decomposition of the tail (2026-11-30)

Isolated every pass's output state from the full trace. The tail on the 32-byte buffer is
a **monotone value-coalescing reduction** — each pass merges values into fewer/longer runs,
strictly lowering the distinct-value count:

| stage | op | state (run0) | #distinct |
|---|---|---|---|
| D (prefix out) | — | acaf1ccb…2cbd58 | 32 |
| pm_in | last-2-byte swap of D (same multiset) | acaf1ccb…2c58bd | 32 |
| after 1618f8 | **pairwise-max** (15 pos) | af1c1ccb012020ec…5858bd | 22 |
| after 162450(32B) | full rewrite (coalesce) | 1c202001202929…5862621c | 12 |
| after 160414 | **run-fill / smoothing** (~30 single writes) | 2020202929…6262621c→…0808 | 6 |
| after 162be0(32B) | **reducing rewrite** → FINAL | 292929434343…060606 | 4 |

(plus 162450/161df4 swaps and the literal-0x06 finalizer fill.) Distinct values fall
32→22→12→6→4. Each coalescing pass is its own OLLVM-flattened transform; simple
max/neighbour closed forms do NOT reproduce a pass in isolation because the passes
compose (the copy loop reads a 2-passes-later intermediate, not D).

**Verdict on the byte-exact port:** the tail is a hardened, data-dependent canonical-form
reducer. Its STRUCTURE is now fully reversed (5-pass pipeline, per-pass boundaries,
multiset trajectory, index-array run-compaction, 0x06 fill, jump tables). A byte-exact
pure-Python port means decoding each of the 4 coalescing passes' exact flattened rule — a
large, methodical de-obfuscation effort, unlike the closed-form wins on inputs A/B, seam,
and prefix. The practical signer path remains the hybrid: device oracle for `enc`, pure
Python for everything else (enc_input.py, s1_assemble.py, enc_prefix.py). Per-pass states
for continued work: wstA.json; copy-loop indices: idx2.json / idxstalk.json.

## Pass 1 of the tail CRACKED: forward signed pairwise-max (2026-11-30)

With per-pass boundaries isolated, pass 1 (`0x1618f8`) has a clean closed form, verified
byte-exact on run0:

```
after1618f8[i] = smax(pm[i], pm[i+1])   for i in 0..30 ;  [31] = pm[31]
smax(a,b) = a if signed(a) >= signed(b) else b      # bytes compared as int8
pm = D with bytes[30],[31] swapped (the 162450/161df4 setup swaps)
```

i.e. a **forward signed pairwise-max with the right neighbour** (removes local minima;
32→22 distinct). Earlier max hypotheses failed only because they were tested across 3
composed passes; on the isolated pass-1 boundary it matches exactly.

Pass 2 (`0x162450` 32B rewrite, 22→12 distinct) introduces a value (0x08) absent from its
input ⇒ it mixes in the **second scratch buffer at BUF_LO-0x20** (the finalizer mallocs two
buffers; buf21 built via a signed-SBOX `ldrsb [x21,·]`). Capturing the dual-buffer trace
(cptc2.js, 64 bytes from BUF_LO-0x20) to resolve pass 2's other operand.

## Pass 2+ are global sort/gather, not local ops; scratch is a fixed mask (2026-11-30)

Dual-buffer trace (main at BUF_LO, scratch at BUF_LO-0x20). The scratch buffer stays
constant through the tail: `00*6 ff 00  (06 18 60 80)×4  02 00*7` — a fixed **mask pattern**
(`06,18,60,80` = adjacent 2-bit windows), NOT data-dependent on D.

Pass 2 (`0x162450` 32B rewrite) is NOT a local neighbour op: e.g. out[1]=0x7f sources from
input positions 14/15 (far away), and the run structure gathers values from across the
buffer. This matches the temp-buffer **reversal/sort machinery** at `0x162cd8-162d14`
(`buf[i]⇄buf[N-1-i]`, ~185 iters) seen earlier. So:

- **Pass 1 (1618f8)** = clean LOCAL forward signed pairwise-max ✅ (closed form, verified).
- **Passes 2–4 (162450/160414/162be0)** = GLOBAL sort/gather + relabel driven by the
  OLLVM reversal-sort machine; no local closed form. Porting them means reproducing that
  sort/rank exactly (the hard core).

Net progress: 1 of 4 coalescing passes has a verified closed form; the other 3 are pinned
to a global sort/rank mechanism. Dual trace: dual.json.

---

## Round 11 (2026-12-07) — merge helper decoded byte-exact; "SBOXes" are bit rotations

Re-done from a different angle: the native code was listed **on aarch64 Linux** (unkernel.dev
guest, `tools/unkernel`) instead of cross-disassembled, and the write trace was re-cut as
`(pc, offset, old, new)` for every store into the 32-byte buffer (`writes.py`). Two results:

### 1. Helper `0x1617fc` — closed form, pure Python, verified 9/9 per signing

The block at `0x1617fc…0x16192c` is a real function (malloc/free, `ret`), called **9× per enc
block** — it is the `0x1618f8` (31 writes) + `0x16191c` (`0x06` write) pair seen in the trace:

```
tmp1[i] = buf[i]                       i even
        = smax(tmp1[i-1], buf[i])      i odd
tmp2[j] = buf[j]                       (j+1) even
        = smax(tmp2[j+1], buf[j])      (j+1) odd
buf[k]  = smax(tmp2[k], tmp1[k+1])     k = 0..len-2
buf[len-1] = 0x06
```

`smax` = signed byte max (`ldrsb`/`csel gt`). `helper_model.py` compares this model with every
native call: 9/9 on the enc-A buffer per signing (the other 8 calls in each signing target the
enc-B buffer). So the tail's first stage is no longer a black box, and the `0x06` runs in the
output are the helper's terminator, not data.

### 2. The two "SBOXes" are bit rotations

`decoded_params.json`'s `S1`/`S2` satisfy `S1[x] == rol4(x)` and `S2[x] == rol1(x)` for all 255
reachable values (0 never reaches a rotation because of the no-zero rule). The 10-round prefix
is thus a keyed **affine** map over the byte vector — no table needed in a port.

### 3. Gather semantics confirmed, tail is order-sensitive

`0x160400` = `buf[dst++] = buf[idxarr[src++]]` (dst 1..29, src over the index array); a captured
`idxarr` is monotone with repeats/skips (`3 4 4 6 7 8 9 10 10 12 … 30 31`) — a content-driven
resampling. Injecting a random permutation of the buffer at the helper entry changes the final
output, so the tail is **not** a multiset canonicalisation and cannot be reduced to a histogram
function. `idxarr`'s builder (`0x1604ac+`) remains the only non-closed-form block.

Artifacts: `restored/` (`ALGORITHM.md`, `enc.py`, `verify.py`, `disasm/`), `writes.py`,
`gather.py`, `helper_model.py`, `trace_passes.py`.

---

## Round 12 (2026-12-07) — gather/bucket machinery measured; what it is *not*

Continued inside the unkernel aarch64 guest for listings and with two new harnesses:
`bucket.py` (builder store `idx[bucket(v)] = v` at `0x1604c4` + gather reads) and `gather.py`
(`(src, idx, dst, value)` per gather write).

**Builder (0x1604ac..0x1604c4)**

```
w8  = [sp,0x108]        ; bucket k
x9  = [sp,0xa8]         ; index array
w10 = [sp,0xfc]         ; source counter v
str w10,[x9,x8,lsl 2]   ; idx[k] = v        <- 0x1604c4
...
w8 = [sp,0xcc] (constant -21); m = (s+0x4b)&31; p = m(m+1)…(m+5);
w8 = (p*0xcccccccd + 0x19999998) ror 2;  if w8 < 0xcccccccd … else …
```

The `mod-32 → degree-6 product → magic fold` block compares against `0xcccccccd` and only
selects an OLLVM dispatch slot — with `[sp,0xcc]` constant its value is constant, i.e. it is an
**opaque predicate**, not the bucket generator. (Round 4's correction stands.)

**Two sweeps per gather.** For every gather the builder walks `v = 3..31` twice. The second
sweep's bucket sequence is identical across all measured inputs:

```
v : 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31
k : 1 2 1 1 1 1 1  2  2  2  2  3  3  3  3  4  4  4  5  4  4  4  4  4  4  4  5  4  4
```

so that array always ends up as `{1:9, 2:13, 3:17, 4:31, 5:29}` (last `v` per bucket). Only the
first sweep carries input dependence, and only through the multi-slot `k ← [sp,0x74] ← {s60 |
k-1}` machine documented in Round 5.

**Gather stream.** `dst = 1..29` (a full rewrite except `buf[0]`, `buf[30]`, `buf[31]`, which
`0x15f590` / `0x15facc` / `0x160fb8` touch), values read through the rebuilt index array. One
captured index list: `3 4 4 6 7 8 9 10 10 12 13 14 15 16 16 16 19 20 21 22 23 23 23 26 27 27 27
30 31` — monotone, with drops (5,11,17,18,24,25,28,29) and repeats (3,4,10,16,23,27).

**Ruled out with data (not by argument)**

| hypothesis | test | result |
|---|---|---|
| fixed gather permutation | apply one captured offset list to all 80 `passes.json` rows | 80/80 wrong |
| multiset/histogram function of the tail input | inject a random permutation of the buffer at the helper entry | output changes → order-sensitive |
| RLE / counting sort by frequency | compare output multiplicity vs input multiplicity | not proportional (a count-2 value expands to 14 slots, another count-2 value is dropped) |
| quantile resample (sorted positions at fixed fractions) | monotone check against sorted order | output is not sorted (blocks of 54/55/5e/6f then 24 again) |

**Next step (scoped).** Fit the first-sweep bucket recurrence: log, per `v`, the tuple
`(k, s60, s74, buf[v], buf[v-1], v)` at `0x1604c4` (a `bucket.py` variant), then regress `k`
against those six values across a few hundred inputs. The machine has three slots and
byte-comparison branches (Round 5), so this is a small, bounded fit — not the whole tail.

Artifacts this round: `bucket.py`, `gather.py`, `writes.py`, `helper_model.py`, and the
measurements in `restored/ALGORITHM.md` §5.3.

### Round 12 appendix — builder state per position (one signing, first sweep)

Slot values read at the store `0x1604c4` (`s60=[sp,0x60]`, `s68=[sp,0x68]` = 32 = len,
`s74=[sp,0x74]` = k, `scc=[sp,0xcc]` = −21 constant):

```
 v  k s60 s74  buf[v] buf[v-1]      v  k s60 s74  buf[v] buf[v-1]
 3  1  3   1    54     23          18  2  3   2    57     14
 4  1  2   1    54     54          19  1  3   1    6f     57
 5  2  2   2    1b     54          20  1  2   1    6f     6f
 6  1  3   1    54     1b          21  1  2   1    6f     6f
 7  1  2   1    54     54          22  1  2   1    6f     6f
 8  1  2   1    54     54          23  1  2   1    6f     6f
 9  1  2   1    55     54          24  2  2   2    fe     6f
10  1  2   1    55     55          25  2  3   2    24     fe
11  2  2   2    42     55          26  2  3   2    24     24
12  1  3   1    55     42          27  2  3   2    6f     24
13  1  2   1    55     55          28  3  3   3    08     6f
14  1  2   1    5e     55          29  3  4   3    08     08
15  1  2   1    6f     5e          30  3  4   3    58     08
16  1  2   1    6f     6f          31  3  4   3    58     58
17  2  2   2    14     6f
```

Reading: `k = s60 − d`, `d ∈ {0,1,2}`, and `s60 ∈ {2,3,4}` is itself written per position from
the same comparisons (`s60` rises when `buf[v] > buf[v-1]` after a drop, falls back to 2 on an
equal pair). The recurrence is a **three-slot, comparison-driven state machine**, which is why
the index list is not reproducible from the byte values with any of the closed forms tested in
Round 12's table. The next fit only has to reproduce `(s60, d)` from
`(buf[v], buf[v-1], s60, v)` — a 3-input function with a tiny range.

---

## Round 13 (2026-12-07) — the bucket rule, measured to the instruction level

Three new probes (`state.py`, `bucket2.py`, `bucket3.py`, `fit_bucket.py`) read the bucket
machine from registers instead of memory (the earlier `[sp+0x60]` reads were landing in a
different frame):

* reset site `0x15f6a0`: `str w9,[sp,0x74]`, `w9 = [sp,0x60]` — the reset value, call it `s60`;
* decrement site `0x15fe6c`: `w8 = w8 - 1` (obfuscated as `w8 + w10 + ~w10`), then
  `str w8,[sp,0x74]`;
* copy `0x15f78c`: `[sp,0x108] = [sp,0x74]`, which is what the builder stores as `k`.

So **`k = s60 − dec` exactly**, with `dec ∈ {0,1,2}` and `s60 ∈ {1..6}` (not just 2..4 — it is
a running quantity, not a constant). Per position there is exactly **one reset and 0–2
decrements**:

```
 v  k s60 dec   buf[v] buf[v-1]        v  k s60 dec  buf[v] buf[v-1]
 3  1  3   2     54     23            18  2  3   1    57     14
 4  1  2   1     54     54            19  1  3   2    6f     57
 5  2  2   0     1b     54            24  2  2   0    fe     6f
 6  1  3   2     54     1b            25  2  3   1    24     fe
11  2  2   0     42     55            28  3  3   0    08     6f
12  1  3   2     55     42            29  3  4   1    08     08
17  2  2   0     14     6f            31  3  4   1    58     58
```

### Why every simple rule failed: the gather rewrites the buffer *while* the builder runs

The builder and the gather are one interleaved pass: step `v` reads `buf[v]`, stores
`idx[bucket] = v`, then emits `buf[dst] = buf[idx]` with `dst = v − 2`. So when the builder
looks at `buf[v-1]` it is already looking at a **gathered** byte (written two steps earlier),
not at the original neighbour. All "distinct values in the prefix", "run index", "rank of the
value", "counting-sort multiplicity" and "quantile" fits therefore fail by construction — the
buffer the later steps see is not the buffer the earlier statistics describe. Measured
accuracies of those candidate definitions on 348 labelled rows: 0/348 (runs), 24/348 (rank
over the whole buffer), 52/348 (rank over the prefix), 75/348 (distinct-count minus rank).

### What the flattened block does per position

Instruction counts between the reset and the store (`0x15fe28..0x15fe50` + `0x15ffc8`): 649
instructions for `dec=0`, 958 for `dec=1`, 1527–1787 for `dec=2`. The decrement loop's trip
count is the only thing that varies; the comparisons driving it are inside that block.

**Next step, precisely scoped.** Take the block `0x15fe28..0x1604c4`, and single-step it in the
guest (`tools/unkernel`, gdb) for the labelled rows above (`v=5, dec=0`; `v=4, dec=1`;
`v=3, dec=2`), logging `cmp`/`csel` operands. That yields the `dec = f(bv, buf[v-1], s60)` rule
directly; `s60`'s own update is one more slot (`[sp,0x60]`) written in the same block.

Artifacts: `state.py`, `bucket2.py`, `bucket3.py`, `fit_bucket.py`, `bucket_rows.json`
(348 labelled rows, 12 signings).

---

## Round 14 (2026-12-07) — bucket rule decoded from the real comparison operands

Instead of guessing, the comparison itself was logged: hook `0x15fd84` (the `cmp w8,w9` that
feeds `cset ge`) and read `w8`, `w9` plus `k = [sp,0x108]`, per position. The block is:

```
0x15fd5c  x8 = [sp,0xfc]              ; v
0x15fd6c  w8 = (signed) buf[v]        ; bv            (ldrsb!)
0x15fd70  w9 = [sp,0x108]             ; k
0x15fd78  w9 = k - 1
0x15fd7c  x9 = (signed) idxarr[k-1]   ; earlier position in the previous bucket
0x15fd80  w9 = (signed) buf[idxarr[k-1]]
0x15fd84  cmp w8, w9                  ; signed compare
0x15fd88  cset w8, ge                 ; predicate: bv >= boundary
```

and the observed sequences are exactly

```
v= 3  k=3: 84>=35 | k=2: 84>=84 | k=1: 84>=94      -> store k=1
v= 4  k=2: 84>=84                                   -> store k=1
v= 5  k=2: 27>=84                                   -> store k=2 (stop, false)
v= 6  k=3: 84>=27 | k=2: 84>=84                     -> store k=1
v=25  k=3: 36>=−2 | k=2: 36>=111                    -> store k=2
```

so the rule is

```
k = k_prev + 1
while k > 1 and s8(buf[v]) >= s8(buf[idx[k-1]]):  k -= 1
idx[k] = v
```

with `k_prev` simply the previous position's stored `k` (that is what `[sp,0x60]` holds — the
"three-slot machine" of Round 5 collapses to this one recurrence). Boundaries are **signed**
bytes (`ldrsb`, so `0xfe` compares as −2).

The gather half is also pinned by the same trace: `dst = v−2`, source position =
`idxarr[v]` (**not** a separate counter), value = `buf[idxarr[v]]`:

```
dst= 1 val=54 (src_ctr=3,  idxarr[3]=3)      dst= 3 val=54 (src_ctr=5,  idxarr[5]=4)
dst=12 val=5e (src_ctr=14, idxarr[14]=14)    dst=13 val=6f (src_ctr=15, idxarr[15]=15)
```

Which explains the duplication and the "drops": entries `idx[1..6]` are overwritten each step
while entries `idx[7..31]` keep whatever was there before, so `buf[idxarr[v]]` sometimes copies
an older position (duplicate) and sometimes the position two steps back (drop).

`sim_pass.py` implements this pass. With an identity index array it reproduces the *shape* of
the pass (drop by two) but not the duplicates, because the array is **persistent**: at the first
observed store it already held `[0,23,27,31,…]` — leftovers from the preceding sweep inside the
same `enc`. The array's lifetime (allocated once per enc, written only at `k`, never cleared) is
the last unknown; capturing it at the *first* sweep's start (before any store) closes the pass.

Status: bucket recurrence **solved**; gather indexing **solved**; index-array lifetime **open**.
Artifacts: `sim_pass.py`, `readprobe.py` (buffer-read log), plus the comparison log above.

---

## Round 15 (2026-12-07) — gather source selector found; pass matches 23/29 writes with it at 1

The gather does **not** read `idxarr[v]`; it reads `idxarr[X]` with `X = [sp,0x10c]`:

```
0x1603d0  ldrsw x8,[sp,0x10c]        ; X
0x1603d4  x9 = [sp,0xa8]             ; idx array
0x1603e4  x8 = idxarr[X]
0x1603f0  w8 = buf[idxarr[X]]
0x160400  buf[dst] = w8              ; dst = [sp,0x100] = v-2
```

and `X` is a **counter**, not a constant: measured per write it is `1` for dst 1..23, `2` for
dst 24..27, `3` for dst 28..29. Its chain is

```
0x160950  [sp,0x54]  = [sp,0x104]      ; counter
0x160df4  [sp,0x10c] = [sp,0x54]       ; selector used by the gather
```

and `[sp,0x104]` steps `0 -> 1 -> 2 -> 3` at exactly three points of the sweep (v = 4, 27, 31 for
this input). With `X` pinned to `1` the simulation of the pass reproduces the native write
stream for **23 of 29** bytes:

```
native: 54 54 54 54 54 54 55 55 55 55 55 5e 6f 6f 6f 6f 6f 6f 6f 6f 6f 6f 6f 24 6f 6f 6f 58 58
sim   : 54 54 54 54 54 54 55 55 55 55 55 5e 6f 6f 6f 6f 6f 6f 6f 6f 6f 6f 6f 6f 6f 6f 6f 6f 6f
```

i.e. the bucket walk plus "copy `buf[idx[1]]`" is exact, and the divergence is purely the
selector counter flipping to 2 and 3 (`buf[idx[2]]`=0x24, `buf[idx[3]]`=0x58 give the missing
three bytes).

**What is left**: the selector's seeding. The chain is

```
0x15f67c  [sp,0x104] = [sp,0x64]     ; loop head: re-seeds the level counter, together with
0x15f678  [sp,0xfc ] = [sp,0x5c]     ;   v and
0x15f674  [sp,0x100] = [sp,0x58]     ;   dst
0x160950  [sp,0x54 ] = [sp,0x104]
0x160df4  [sp,0x10c] = [sp,0x54]
```

so the gather's selector is the sweep's **starting level** `[sp,0x64]`, and the three increments
inside a sweep come from the level counter being advanced where the sweep closes a level.
Pinning `[sp,0x64]`'s update rule is the last step of the pass.

Status: bucket walk **solved + verified**; gather arithmetic **solved**; selector counter
**measured, update rule open** (3 increments/sweep). `sim_pass.py` documents the partial model.

---

## Round 16 (2026-12-07) — the level guard decoded; sweep reproduces 23/29 bytes exactly

The bump block's guard is readable statically. The flag is written at `0x16059c`:

```
0x16056c  x8 = [sp,0x10c]          ; current level X
0x160570  x9 = [sp,0xa8]           ; index array
0x160580  w8 = idxarr[X]           ; the level's boundary position
0x160584  w9 = [sp,0xfc]           ; v
0x160590  w9 = v - 3               ; the write cursor is v-2, so v-3 is "one past"
0x160594  cmp w8, w9
0x160598  cset w8, le              ; flag = (idxarr[X] <= v-3)
0x16059c  strb w8, [sp,0xdb]
```

and the branch at `0x15f918`:

```
0x15f918  w8 = [sp,0xdb]
0x15f928  cmp w8, 0
0x15f92c  w8 = 0xc68cc927          ; sentinel
0x15f934  csel w8, sentinel, 0xff134990, ne
0x15f940  cmp w8, 0x0df7a21d        ; != -> dispatch to the bump handler
0x15ee28  w8 = [sp,0x10c] ; w8 += 1 ; [sp,0x54] = w8     ; X += 1
```

So the level advances when the level's boundary position would be **overwritten by the copy
cursor**: `if idx[X] <= v-3 then X += 1`. The write trace fixes the order inside a position:
walk → `idx[k] = v` → guard → copy. With that order the guard reproduces all three bumps of a
sweep (v=3, 26, 30) and none of the near-misses (v=19 has `idx[1]` just rewritten to 19, so
19 <= 16 is false).

Full sweep model now:

```
k = k_prev + 1
while k > 1 and s8(buf[v]) >= s8(buf[idx[k-1]]): k -= 1
idx[k] = v
if idx[X] <= v - 3: X += 1
buf[v-2] = buf[idx[X]]
```

Result against the native sweep: **bytes 1..23 exact**, divergence starts at v=27 where the
native walk stops at `k=2` while the model continues to `k=1` (both comparisons are
`111 >= 111`). Everything downstream of that position shifts, giving 23/29 instead of 29/29.

**Residual, precisely**: the walk's termination at equality. At v=25 the second comparison is
`36 >= 111` (false, stops, k=2) and at v=26 it is `36 >= 111` after an equality at k=3; at v=27
the second comparison `111 >= 111` would be true but is **not executed** — the loop exits after
the first decrement. The loop bound therefore depends on something other than `k > 1` alone
(most likely `k > X+1` with the equality case handled in the guard, which the three bumps
support but v=25/v=26's second comparison does not).

Artifacts: `sim_pass.py` (model + this doc), `bucket3.py`, `readprobe.py`, `state.py`.

---

## Round 17 (2026-12-07) — gather sweep is BYTE-EXACT (k > X bound found)

The walk's exit condition was the last unknown. It is not `k > 1` but **`k > X`**, i.e. the walk
stops when it reaches the current level. The flag is computed at `0x15eebc`:

```
0x15eebc  w8 = [sp,0x104]     ; level X
0x15eec0  w9 = [sp,0x108]     ; current k
0x15eed0  cmp w8, w9
0x15eed4  cset w8, lt         ; flag = (X < k)
0x15eed8  [sp,0xc3] = flag
...
0x15f82c  sentinel for the "continue" dispatch, read back at 0x1609fc
```

With `while k > X` the model reproduces **all three comparisons** of every position, including
the two cases that broke the earlier `k > 1` model (v=25 continues past k=2 because X=1 < 2;
v=27 stops at k=2 because the guard had already raised X to 2 at v=26).

Final sweep model (order matters: walk → store → guard → copy):

```
k = k_prev + 1
while k > X and s8(buf[v]) >= s8(buf[idx[k-1]]):  k -= 1
idx[k] = v
if idx[X] <= v - 3:  X += 1
buf[v-2] = buf[idx[X]]
```

Verified: run on the captured sweep (start buffer, index array, k_prev = s60-1, X0 = [sp+0x104])
it reproduces the native 29-byte write stream **byte-for-byte**:

```
sim   : 5e54545454545455555555555e6f6f6f6f6f6f6f6f6f6f6f246f6f6f58585858
native: 5e54545454545455555555555e6f6f6f6f6f6f6f6f6f6f6f246f6f6f58585858
MATCH
```

Round skeleton measured from the write stream (per round, after the merge helper):

```
params (0x161df0/df4/9c8/9cc) → smax-merge + terminator → gather (0x15f590,0x160400,0x15facc,0x160fb8)
  → fixups (0x160138,0x161580) → optional keyed round (xor/rol/not/add/fib) → mirror swap loop
  (0x1619f0/0x1619f4) → repeat …
```

**Status**: prefix, merge helper, gather sweep, keyed primitives and the mirror swaps are all
reproducible in pure Python. Remaining for a full port: the per-round scheduler (which ops, in
which order, with which window sizes — the mirror loop's bounds change every round and are
data-dependent).

Artifacts: `sim_pass.py` (now byte-exact for a sweep), `fit_pass.py`, `bucket3.py`.

### Round 17 addendum — the round schedule is data-dependent (measured)

Comparing the write-group stream of two different inputs (226 vs 218 groups) shows the tail's
operation sequence diverges at the very first tail group: `0x161df0` writes offset 29 for input
A but 27 for input B. So the per-round "which op / which window" schedule is **not** a fixed
program — the mirror loop bounds and the parameter writes are content-driven. A full pure-Python
`enc` therefore needs that scheduler decoded (the same flattening problem, one level up), not
just the primitives.

### Round 18 — mirror windows measured; they do not follow the level array

The reversal after each sweep (`0x1619f0/0x1619f4` pairs) was measured against the index array:

```
mirror lo=25  idx=[0,9,13,17,…]   (idx[1]+2 = 11)
mirror lo= 7  idx=[0,9,13,17,…]
mirror lo= 1  idx=[0,9,13,17,…]
mirror lo=28  idx=[0,9,13,17,…]
```

so the window's lower bound is **not** derived from `idx[1]`; the post-sweep mirror bounds come
from the round's own scheduler state (the same flattened machinery that writes
`0x161df0/df4/0x1619c8/9cc`). Measured sequence of lower bounds over the first rounds:
`25, 7, 1, 28, 25, 23, …` with the upper bound 30.

**Where this leaves the port**: every *mechanism* is decoded (prefix rounds, merge helper, gather
sweep byte-exact, keyed primitives, mirror swap), and the only undecoded part is the scheduler
that decides, per round, which op runs and which window it uses. Cracking it is the same recipe
that closed the pass: find the writers of the window bounds (grep the listings for the store
that sets the loop counters, as was done for `[sp,0x104]`/`[sp,0x54]`/`[sp,0x10c]`), then
single-step one round with those slots labelled.

### Round 19 — new lead: late rounds hold a *permutation*, not data

Round-boundary buffers (helper entries) for one signing:

```
r0 58490b17…246fb71b      (prefix output)
r1 6f5555555555556f…      (collapsed to runs)
r2 6f5555555555556f…
r3 0606060606066f6f…
r4 06060606066f0606…
r5 0606…0606              (all 0x06)
r6 0c0c…0c0c              (all 0x0c)
r7 0606…0606
r8 06070405020301010e0f0c0d0a0b080916171415121310111e1f1c1d1a1b1918
r9 1616…1e1e…1f1f…06…
```

`r8` is a **permutation of 0..31** in bit-reversed-looking groups (`06 07 04 05 02 03 01 01`,
`0e 0f 0c 0d 0a 0b 08 09`, …), i.e. at that point the buffer holds *indices*, not data. That is a
strong lead: the late tail behaves like an index-based network (bitonic/bit-reversal style),
with `0x06` acting as the terminator/filler. If the network is standard, the per-round schedule
falls out of the stage strides instead of needing the flattened scheduler — the next probe is to
compare `r8`-style states against `i ^ j` compare-exchange structures for j = 1,2,4,8,16.

### Round 20 — mirror "windows" are reversals of *runs*, not level-derived

Pair-level logging (each `0x1619f0` write with the buffer at that moment) shows the mirror is a
**single reversal loop** whose pair list is `(lo, hi)` with lo rising and hi falling:

```
(25,30) (26,29) (27,28)      -> reverse [25..30]
(7,30) (8,29) (9,28) …       -> reverse [7..30]
```

and the buffers at those pairs show the reversed span is usually a **run of equal bytes**
(e.g. `06 06 06 06 06 06`), i.e. most of the mirror work is a no-op reversal over a homogeneous
run. That is why the write count varies per input and why the "window" looked data-dependent:
the bounds track the *current run structure of the buffer*, not the level array
(`idx = [0,9,13,17,31,29]` was constant across all mirrors of a round).

So the last unknown is now precisely: how the run bounds are picked per round (which run, and
whether it is the 0x06 filler run or a value run), and which keyed round follows.

### Round 21 — jump table decoded: 591 slots → 378 handler blocks

The orchestrator's table is at runtime `0x362850`; entries are `handler - C` with
`C = 0x38fa6bcc` (32-bit add):

```
slot 0: 0xffffffffc71b7c0c + 0x38fa6bcc = 0x15e7d8   ✔ code
slot 3: …                              = 0x160398
```

Decoding all 600 slots gives **591 live slots → 378 handlers inside the enc window
(0x15e730..0x162xxx), 360 distinct**. That is the machine's node set; the executed subset for
one signing is 3804 instructions.

So the remaining "no-.so" work is now a scoped lifting job:

1. for each of the 360 handler blocks, disassemble to the terminating `br` and classify
   (dispatch-with-condition vs real micro-op);
2. extract the `csel` condition and the two candidate slots → graph edges;
3. implement the ~30-instruction subset in Python and run the graph against the natural data
   segment (already dumped as `dataseg.json`).

Numbers to plan with: 360 nodes, ~3800 executed instructions, 591 table slots, 16 KB code.
