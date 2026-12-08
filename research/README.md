# research/ — archived reverse-engineering scratch

> **English** | [中文](README.zh-CN.md)

This folder holds **intermediate analysis artifacts** from reversing Coupang's
`x-cp-s` `s1` signer. None of it is part of the runnable deliverable or the
reproduction chain documented in the top-level `README.md` / `docs/` — those all
live under `crawler/` and still run with nothing from here.

It is kept (not deleted) so the *path* from raw capture to the finished
keyless-SHA-256 model stays auditable. The finished model and its narrative are
in `docs/SIGNING.md`, `docs/HOME-MAIN-BREAKTHROUGH.md`, and the retained notes
`crawler/frida_signer/enc_oracle/{ROUNDS.md,TAIL-ANALYSIS.md}`.

```
research/
├── enc-oracle-scratch/   one-shot analysis scripts + capture dumps from the
│                         enc/round reversing effort:
│                         ana_*/trace_*/solve_*/extract_*/validate_* (analysis),
│                         replay_*/run_snap* (emulation drivers),
│                         cp*/cpt*/snap*/stalk2/hook_cnt/hook_prim (Frida probes),
│                         *.json (captured passes/snapshots/vectors)
└── frida-scratch/        cap_shaM.compiled.js — orphaned prebuilt Frida bundle
```

**Status:** archival. These scripts import each other and historical snapshot
JSON within this folder; some also referenced the live `.so` / device captures,
so they are not guaranteed to run standalone. Treat them as evidence, not tools.
The maintained, runnable pieces stayed in `crawler/frida_signer/enc_oracle/`
(`enc_full.py`, `enc_emu.py`, `enc_input.py`, `s1_assemble.py`, `s1_signer.py`
+ `snapenc.json`, `snapenc_B.json`, `dataseg.json`, and the vendored `.so`).
