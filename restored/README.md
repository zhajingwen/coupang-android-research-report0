# `restored/` — the recovered `enc` / `s1` algorithm, as code

| file | role |
|---|---|
| [`ALGORITHM.md`](ALGORITHM.md) | the algorithm in full: input derivations, 10-round prefix, decoded tail (merge helper, gather, terminator), seam/M/s1, and how each part was recovered |
| [`enc.py`](enc.py) | `prefix()` (pure Python), `merge_stage()` (pure Python, native helper decoded byte-exact), `enc_ref()` (shipped `.so` under Unicorn for the data-dependent tail), `sign()` (full `s1` from `path, c3, partial`) |
| [`verify.py`](verify.py) | every claim re-checked: prefix vectors, helper-vs-binary, `enc` vs device signings, seam/CRC/SHA |
| `disasm/` | native aarch64 listings of the `enc` regions, produced inside the unkernel guest |

```bash
.venv/bin/python restored/verify.py
```

```
  PASS  prefix vs 12 oracle states        12/12
  PASS  merge_stage vs native helper      27/27 calls
  PASS  enc(A) reference signings         3/3
  PASS  enc(A) fresh signings             20/20
  PASS  s1 seam+CRC+SHA256                3/3
  PASS  M fixtures: seam[2:6]=crc32       14/14
  PASS  M fixtures: s1=SHA256(M)          14/14
ALL CHECKS PASS  (7 checks)
```

Notes

* `enc_ref()` reads `crawler/frida_signer/enc_oracle/{snapenc.json,snapenc_B.json,dataseg.json}`
  (one-time captures: entry context + runtime-decrypted data) and the shipped `.so`. It is
  deterministic and needs no device, no Frida, no network.
* The one piece not in closed form is the tail's `idxarr` builder (`0x1604ac+`), see
  `ALGORITHM.md` §5.3–5.4; the merge stage, the round primitives and the terminator are decoded.
