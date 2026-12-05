[English](README.md) | **中文**

# `enc` oracle — s1 字节编码器的动态逆向

静态反编译器（Ghidra 12.2、rizin）被 `libcdssdk.so` 上加固过的 OLLVM 击败
（`fcn @ +0x127d2c`：4772 B，`realsz 88`，调用目标在运行时计算）。本目录存放的是
**动态**工具：它们逆向出了 `s1` 背后的 `enc` 变换，并将其做成可查询的 oracle。

## `enc` 是什么（在此确立）

`s1 = SHA256(M)`，`M = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]`，`M[0:32] == enc(A)`（未做
字节交换）。`enc` 通过**原地、多轮、数据相关的字节变换**把 32 字节输入哈希映射为 32
个低熵字节：

- 输入哈希写入栈缓冲区 `[sp+0xf8]`，位置在 `+0x1630dc`（缓冲区地址**在多次 RPC 签名
  之间保持稳定**——hook 依赖这一点）；
- 由 `+0x15e8xx`/`+0x162xxx` 原地重写约 12+ 轮（用内嵌常量 `abcdef1234567890…` 做轮
  密钥加法、SBOX、置换）；
- 最后一轮 `+0x162be0` 是位置无关的**收缩 SBOX**（塌缩为约 3 个不同取值——这正是 `M`
  低熵的来源）。

无内嵌密钥（已由 oracle 证明）。**没有代数捷径**：已逐一证伪其为无状态 SBOX、rank/
sort 代码、值平移不变映射、以及多重集/置换等变映射。`enc` 的输入是第 4 个内部哈希，
*不是*三个被 hook 的 SHA-256 调用中的任何一个——输入推导链仍是未完成的下一步。

## 文件

| 文件 | 作用 |
|---|---|
| `cp.js` + `cp_lib.py`   | **选择明文 oracle**：在 `+0x15e834` 注入任意 32 字节输入，在 `+0x127d28` 读回 `enc(input)`。`Signer().enc(hex)` |
| `cpt.js` + `cpt_lib.py` | oracle **+ 内存快照追踪器**：返回每一轮的缓冲区状态（`T().trace(hex)`） |
| `stalk2.js`             | 独立的 Stalker 内存快照追踪器（缓冲区演化的基准真值） |
| `cpt0.json`             | `enc(0)` 的逐轮追踪状态（展示轮密钥常量 + 最终 SBOX） |
| `fseq.json`             | 每个输入的函数调用序列（表明控制流是数据相关的） |

## 构建与运行

```bash
# emulator-5554 with frida-server; app com.coupang.mobile 9.5.1 installed
frida-compile cp.js  -o cp.compiled.js
frida-compile cpt.js -o cpt.compiled.js
python3 -c "import cp_lib; S=cp_lib.Signer(); print(S.enc('00'*32).get('buf_f8'))"
```

编译后的 bundle 内嵌了 `frida-java-bridge`（Frida 17 移除了内建 Java 桥）。捕获到的
原始请求材料（canonical/partial 字符串）携带设备标识，**不**提交到仓库；这里只保留
`enc(chosen-input)` 数据（哈希/编码字节，不含标识）。
