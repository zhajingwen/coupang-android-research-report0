# research/ — 归档的逆向草稿

> [English](README.md) | **中文**

本目录存放逆向 Coupang `x-cp-s` `s1` 签名器过程中的**中间分析产物**。其中没有任何东西属于可运行的交付物，
也不在顶层 `README.md` / `docs/` 所记录的复现链里——那些全在 `crawler/` 下，且不依赖这里的任何东西即可运行。

保留（而非删除）它，是为了让从原始抓包到最终无密钥 SHA-256 模型的**路径**保持可审计。成品模型及其叙述在
`docs/SIGNING.zh-CN.md`、`docs/HOME-MAIN-BREAKTHROUGH.zh-CN.md`，以及保留的笔记
`crawler/frida_signer/enc_oracle/{ROUNDS.md,TAIL-ANALYSIS.md}`。

```
research/
├── enc-oracle-scratch/   enc/轮逆向过程的一次性分析脚本 + 抓包 dump：
│                         ana_*/trace_*/solve_*/extract_*/validate_*（分析），
│                         replay_*/run_snap*（仿真驱动），
│                         cp*/cpt*/snap*/stalk2/hook_cnt/hook_prim（Frida 探针），
│                         *.json（捕获的 passes/snapshots/vectors）
└── frida-scratch/        cap_shaM.compiled.js — 孤立的预构建 Frida bundle
```

**状态：** 归档。这些脚本在本目录内互相 import 并引用历史快照 JSON；部分还引用了 live `.so` / 设备抓包，
因此不保证能独立运行。把它们当作**证据**，而非工具。维护中的、可运行的部分留在
`crawler/frida_signer/enc_oracle/`（`enc_full.py`、`enc_emu.py`、`enc_input.py`、`s1_assemble.py`、`s1_signer.py`
+ `snapenc.json`、`snapenc_B.json`、`dataseg.json`，以及随库 vendored 的 `.so`）。
