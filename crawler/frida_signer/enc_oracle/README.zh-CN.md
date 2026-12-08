# `enc` oracle — s1 字节编码器的动态逆向

> [English](README.md) | **中文**

静态反编译器（Ghidra 12.2、rizin）被 `libcdssdk.so` 上硬化的 OLLVM 击败（`fcn @ +0x127d2c`：4772 B，
`realsz 88`，运行时计算的调用目标）。本目录持有**动态**工具，逆向了 `s1` 背后的 `enc` 变换并把它变成可查询 oracle。

## `enc` 是什么（在此确立）

`s1 = SHA256(M)`，`M = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]`，`M[0:32] == enc(A)`（无字节交换）。`enc` 把一个
32 字节输入哈希映射为 32 个低熵字节，经一个**原地、多轮、数据相关的字节变换**：

- 输入哈希于 `+0x1630dc` 写入栈缓冲 `[sp+0xf8]`（该地址**跨 RPC 签名稳定**——hook 依赖这一点）；
- 由 `+0x15e8xx`/`+0x162xxx` 原地重写约 12+ 轮（加固化常量 `abcdef1234567890…` 的轮密钥、SBOX、置换）；
- 末轮 `+0x162be0` 是位置无关的**缩减 SBOX**（塌缩到约 3 个不同值——`M` 低熵的来源）。

无内嵌密钥（由 oracle 证明）。**无代数捷径**：已否证为无状态 SBOX、rank/sort 代码、值平移不变映射、
multiset/置换等变映射。

> **状态更新。** 输入推导链**不再是 open 的——已用纯 Python 完全攻破**（`enc_input.py`）：那个看似"第 4 个
> 哈希"根本不是哈希（输入 A = `nz(SHA256(path)^0xbf ^ repeat4(ASCII(c3 末 4 位)))`；输入 B =
> `nzxor(SHA256(partial)[i], SHA256(partial)[31])`）。而 `enc` 本身现在跑在对 shipped `.so` 的 Unicorn 仿真里
> （`enc_full.py`），所以 `s1` 已无设备端到端复现——`home/main` 16/16。见 `ROUNDS.md`、`../../../FINDINGS.zh-CN.md`
> 与 `../../../docs/HOME-MAIN-BREAKTHROUGH.zh-CN.md` §8。下文描述的是把我们带到那里的最初动态 oracle。

## 文件

| 文件 | 作用 |
|---|---|
| `cp.js` + `cp_lib.py`   | **选择明文 oracle**：在 `+0x15e834` 注入任意 32 字节输入，在 `+0x127d28` 读 `enc(input)`。`Signer().enc(hex)` |
| `cpt.js` + `cpt_lib.py` | oracle **+ 内存快照 tracer**：返回逐轮缓冲状态（`T().trace(hex)`） |
| `stalk2.js`             | 独立 Stalker 内存快照 tracer（ground-truth 缓冲演化） |
| `cpt0.json`             | `enc(0)` 的逐轮状态轨迹（展示轮密钥常量 + 末轮 SBOX） |
| `fseq.json`             | 逐输入函数调用序列（展示控制流数据相关） |

## 构建与运行

```bash
# emulator-5554 + frida-server；app com.coupang.mobile 9.5.1 已装
frida-compile cp.js  -o cp.compiled.js
frida-compile cpt.js -o cpt.compiled.js
python3 -c "import cp_lib; S=cp_lib.Signer(); print(S.enc('00'*32).get('buf_f8'))"
```

编译产物内嵌 `frida-java-bridge`（Frida 17 移除了内置 Java 桥）。抓到的原始请求素材（canonical/partial 串）
含设备标识，**不入库**；这里只保留 `enc(chosen-input)` 数据（哈希/编码字节，无标识）。
