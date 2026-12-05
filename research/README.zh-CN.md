[English](README.md) | **中文**

# research/ — 归档的逆向工程草稿

本目录存放的是逆向 Coupang `x-cp-s` `s1` 签名器过程中产生的**中间分析产物**。这些
内容既不属于可运行的交付物，也不属于顶层 `README.md` / `docs/` 所记录的复现链——那
些全部位于 `crawler/` 下，运行时不需要本目录中的任何文件。

保留（而非删除）它，是为了让从原始捕获到最终无密钥 SHA-256 模型的*路径*保持可审计。
最终模型及其说明见 `docs/SIGNING.zh-CN.md`、`docs/HOME-MAIN-BREAKTHROUGH.md`，以及留存的
笔记 `crawler/frida_signer/enc_oracle/{ROUNDS.md,TAIL-ANALYSIS.md}`。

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

**状态：** 归档性质。这些脚本相互导入，并引用本目录内的历史快照 JSON；部分脚本还引用
了当时的 `.so` / 设备捕获，因此不保证能独立运行。把它们当作证据，而不是工具。仍在
维护、可运行的部件留在 `crawler/frida_signer/enc_oracle/`（`enc_full.py`、
`enc_emu.py`、`enc_input.py`、`s1_assemble.py`、`s1_signer.py`，外加 `snapenc.json`、
`snapenc_B.json`、`dataseg.json`，以及随仓库附带的 `.so`）。
