# 请求签名 — 逆向与纯 Python 复现

> [English](SIGNING.md) | **中文**

Coupang 给每个 `cmapi` 请求签**两个独立的头**。本文记录每个头能在代码里复现到什么程度，
每条论断都对一枚从 app 自身签名器（插桩模拟器 `sdk_gphone64_arm64`，Android 14，软件 keystore）
抓到的 live token 做过验证。

---

## 1. `X-Signature` — 已完全纯 Python 复现 ✅

```
X-Signature = SHA-256( X-Timestamp + pcid.takeLast( lastDigit(pcid) ) )
```
无密钥。唯一输入是 PCID（设备 install id）。实现于 `crawler/signer.py::sign_x_signature`，
对在线抓包 17/17 命中。跑 `python3 crawler/signer.py` 即可复现。

**PCID 的来源（无需 root）：** 它是 `coupang-app.split('|')[12]` 处那串长**数字**——*不是*
`parts[6]`（UUID-v4）或 `parts[9]`（32 字符 hex uuid），那两个是别的设备 id。喂入的时间戳是请求的
**`x-timestamp`** 头（不是 `c3` / `x-cp-app-req-time`）。由对抓到的 `X-Signature` 逐字节复现确认。
见 [`tools/grab_credential.zh-CN.md`](../tools/grab_credential.zh-CN.md)。

---

## 2. `x-cp-s` — 结构已复现；`s1` 现已**设备无关**端到端闭合

> **更新 (2026-12-03) — `s1` 已完全无设备复现。** 下文各节记录的是发现历程（并刻意保留它们当时
> 关于 `enc`"尚未移植"的时效性注意事项）。这些注意事项对 `home/main` 路由现已**被取代**：`s1` 已
> **端到端无设备、无 Frida、无网络复现——16/16**，每条 fixture 向量 `SHA256(M) == s1`。下文写就之后的变化：
> - **`enc` 的两个输入**（A 和 B）已用**纯 Python** 复现（`enc_oracle/enc_input.py`）。
> - **`enc` 本身**跑在对 shipped `libcdssdk.so` 的**纯 Unicorn 仿真**里（`enc_oracle/enc_full.py`）
>   ——一个设备无关的 oracle。这*不是*从零的 Python 移植（尾部数据相关的控制流仍作为原生代码在仿真器下执行），
>   但它**无需设备、无需 Frida**：只需要那个 `.so`。
> - **seam、组装、最终 SHA-256** 全纯 Python（`enc_oracle/s1_assemble.py`）。
> - 最后一堵墙——`enc(B)` 里约 `~21%` 的"差 1 字节"——查明是 oracle 的*提取* bug（Unicorn 写钩子在
>   store 提交前触发读取），**不是**缺状态/设备绑定的缺口。一行修复；见 [`HOME-MAIN-BREAKTHROUGH.zh-CN.md`](HOME-MAIN-BREAKTHROUGH.zh-CN.md) §8。
>
> 设备无关验证：`python3 crawler/verify_s1_e2e.py` → `SHA256(M)==s1` 16/16。
> （需 shipped `libcdssdk.so`；设 `$CDSSDK_SO`。下面的 Frida RPC 签名器仍是有效替代，但对 `home/main` 已非*必需*。）

`x-cp-s = base64( "c1=..&c2=..&...&s6=.." )`。一枚真实解码后的 token：

```
c1=1                      c2=1.0.1                c3=1795957274648 (epoch ms)
c4=<123B 服务端密文>       c5=com.coupang.mobile   c6=9.5.1
c7=<91B EC P-256 公钥 SPKI>  c8=1k8jmae0o           c9=12 (计数器)
s1=<32B SHA-256 级联>      s2=1.1.0                s3=<8B>   s6=<65B EC point>
```

### 2a. 确定性字段 — 纯 Python 复现，已验证 ✅
`crawler/xcps.py` 重建这些字段，`validate_against()` 对 live token 校验。两个非平凡推导均逐字节验证：

| 字段 | 推导 | 验证 |
|---|---|---|
| `c8` | `Long.toString(c3, 32)`（时间戳整数的 base-32） | `1k8jmae0o == 1k8jmae0o` ✅ |
| `s3[0:4]` | `LE( CRC32(path) )` —— **path 必须含 query** | `531c6227 == 531c6227` ✅ |
| `c1,c2,c5,c6,s2` | 常量 | ✅ |
| `c3` | epoch ms | ✅ |
| `c9` | 单调计数器（每签 +1，反重放） | ✅ |

```
$ python3 crawler/xcps.py
RESULT: PASS — deterministic fields reproduced in pure Python
```

`s3` 的发现还解释了研究利用的一个 app bug：一个重打包的 app 对 path 签名时**不带** query，
生成的 `s3`/`s1` 服务端重算不一致 → 403。对 `path + "?" + query` 签名（算法版本 `1.1.0`）→ 200。

### 2b. `s1` 认证的 canonical 串（14 段，`|` 连接，空 → `-`）
```
method | host | path(+query) | coupang-app | x-coupang-font-scale | x-coupang-app-request
       | x-cp-app-req-time | x-coupang-target-market | x-coupang-app-name | x-cp-app-id
       | x-cmg-dco | x-coupang-origin-region | x-coupang-accept-language | authorization
```

### 2c. `s1` 核心 — 攻破为无密钥 SHA-256 级联 🔓
线上原生插桩**逐一推翻了此前每个假设**：s1 **不是** Java JCA，**不是**基于 keystore 密钥的
`ECDH + AES-GCM`，而且——最终更正——**根本没有密钥**。s1 是对**公开请求数据**的**三段纯 SHA-256 级联**，
无密钥、无设备密钥、无来自硬件的 nonce。

**如何定位。** libcdssdk 静态链接 SHA-256（init 常量 `6a09e667…` 于 `0x108120`，K 表于 `0x10859c`）但自混淆
——磁盘上*或*运行时内存 dump 里都没有 `adrp` 引用那个常量页，所以静态 xref 找不到。用 **Frida
`MemoryAccessMonitor` 监控 K 表内存页**在 SHA-256 核心运行的瞬间抓到它（`pc = base+0x165f70`），
定位变换于 `fcn.00165e78`。hook 它并对每次调用 dump `(input, len, output)`，按 thread id 分组，暴露整条级联。

**该级联（对 14 条 live 签名逐字节验证，`crawler/s1_cascade.py`）：**
```
H0 = SHA256( canonical_headers   逐字节反转 )          # 调用 1 — 对 hashlib 14/14
H1 = SHA256( partial_token c1..c8 逐字节反转 )         # 调用 2 — 对 hashlib 14/14
s1 = SHA256( serialize(H0, H1) )                        # 调用 3 — SHA256 关系 14/14
```
- SHA-256 核心以**逆字节序**消费 canonical/partial（一种混淆）；`SHA256(canonical[::-1])` 在 Python 里精确复现 `H0`。
- 序列化缓冲 `M` 是 **70 字节**，每个样本 `SHA256(M) == s1` 均验证通过。其布局随后动态解出（§2d）：
  `M = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]`，其中 `M[0:32] == enc(A)` **无字节交换**（更正了早先的"字节反转"读法），
  `enc` 是一个混淆的、**无密钥**字节编码器。
- "keyed hash" 的否证：400 个 `SHA-256` 拼接 + 32 个 `HMAC` 候选全失败，因为真实构造是这个*嵌套*级联喂给一个定制 `enc`，而非单个 keyed hash。

**这意味着什么。** s1 **不用 AndroidKeyStore 密钥、不用 ECDH、不用 AES-GCM**——此前"keystore 绑定 token"的模型
被测量证伪，`enc` 变换本身**无内嵌密钥**（由 §2d 的选择明文 oracle 证明）。唯一的逐设备 token 字段是
`c4`/`c7`/`s6`（服务端*发放*、回显，不参与 s1）。**注意（诚实）：** `enc` 的 32 字节输入是一个内部哈希，
它**不是**上面 hook 的三个 SHA-256 调用中的任何一个（它带有那三个没有的逐签名熵），所以从公开请求数据出发的
*完整*输入推导链在机制上已逆清但**尚未端到端复现**——因此"完全设备无关"当时只是对该变换的*断言*，待那最后一步输入链完成。
> **[已取代 2026-12-03]** 那条输入链现已纯 Python 复现（`enc_input.py`，A 和 B 都有）；`enc` 输入除 `path` /
> `c3` / `partial` 外不带任何逐签名熵，`home/main` `s1` 已**端到端设备无关复现，16/16**。"完全设备无关"现已
> 被证明、非仅断言——见 §2 的更新框与 [`HOME-MAIN-BREAKTHROUGH.zh-CN.md`](HOME-MAIN-BREAKTHROUGH.zh-CN.md) §8。

### 2d. `enc` — 动态逆向；一个选择明文 oracle，无捷径
静态反编译器（Ghidra 12.2 + JDK、rizin——都装了）被**硬化的 OLLVM 击败**：`size = 4772 B`，只有约 88 B 线性可恢复，
每次调用都经一个运行时计算的指针（`ldr x8,[x28,#imm]; add x8,x8,x23; blr x8`），所以 rizin 报 `realsz 88, num-bbs 2`
且无可用伪码。于是 `enc` 改为**动态**提取，其机制现已完全刻画：

- **原地多轮字节变换。** 32 字节输入哈希在 `+0x1630dc` 被写入栈缓冲（`[sp+0xf8]`，**跨 RPC 签名固定的地址**），
  然后由 `+0x15e8xx`/`+0x162xxx` 一簇函数**原地重写约 12+ 轮**。早轮加一个固化的**轮密钥常量**
  （`abcdef1234567890 1f2e3d4c5b6a7988 …`，因零输入会把密钥留作状态而可见）；**末轮 `+0x162be0` 是位置无关的
  缩减 SBOX**，把工作字母表塌缩到约 3 个值（如 `7c→06, 68→7c, 24→7c`）——这就是 `M` 字节看起来如此低熵的原因。
- **构建选择明文 oracle。** 一个 Frida agent hook 首次变换触点（`+0x15e834`），把刚填好的输入缓冲覆写为**任意选定的 32 字节**，
  在最终 SHA 调用点（`+0x127d28`）读 `enc(chosen)`。这把一个不透明的混淆例程变成可查询函数。确定性与注入均已验证。
- **无代数捷径——全部测试并否证**：不是无状态 SBOX（同一输入字节按位置给不同输出），不是基于 rank/sort（等 rank 输入不同），
  不是值平移不变，不是 multiset/置换等变（交换两个输入字节只改变一个局部输出簇）。`enc` 是真正的**数据相关**混合器：
  其逐输入控制流会变（不同输入观测到 37–55 次改变状态的写）。

**状态。** `enc` 的逐字节纯 Python 移植因此是一次完整的**数据相关控制流逐轮重建**——用 oracle + 内存快照 tracer 可行，
但是大工程，非一蹴而就。下面的 in-process 原生签名器今天即可供给 s1；`s1_cascade.py` 证明 `SHA256(M)==s1`；
RE 工具（`crawler/frida_signer/enc_oracle/`）使 `enc` 对剩余解码完全可查询。
> **[已取代 2026-12-03]** 要**无设备**签名已不再需要 `enc` 的完整纯 Python 移植：`enc_oracle/enc_full.py` 在
> 对 shipped `.so` 的**纯 Unicorn 仿真**里跑 `enc`——无设备、无 Frida。配合纯 Python 的输入/seam/SHA，
> `home/main` `s1` 已端到端设备无关产出，16/16（`crawler/verify_s1_e2e.py`）。从零移植尾部仍是个*锦上添花*
> （能连 `.so` 依赖也去掉），但已不在设备无关签名的关键路径上。

### 让上述一切可测量的突破
Frida 17 **移除了内置 Java 桥**，所以在普通 agent 里 `Java` 未定义——这击败了最初每一次 hook 尝试、
并伪装成"反 Frida RASP"。修复：用 **`frida-compile` 打包 `frida-java-bridge`** 构建 agent。有了可用的桥，
app 在 Frida 下正常运行，`generateSignature` 干净 hook，`GS`/`libcrypto` 上的原生 `Interceptor` hook 证实上述发现。
（`crawler/frida_signer/agent.js` → 预构建 `agent.compiled.js`。）

### 一个可用的宿主侧签名器 — oracle 的正确做法 ✅
因为真实签名器在 in-process 正确运行，我们通过 **Frida RPC** 暴露它：`crawler/frida_signer/frida_sign.py`
调用 app 自己的 `SignatureGeneratorImpl.signData(path, …)`，对任意 path 返回一枚**有效的 `x-cp-s`（code 0）`**
——以编程方式，**取代脆弱的 `am broadcast` + logcat oracle**。已端到端验证，且每枚产出的 token 都再经纯 Python 层
重校验（`xcps.validate_against` → c8 OK，s3-CRC OK）。

```
$ python3 crawler/frida_signer/frida_sign.py /v3/intro
code   : 0  (0 = success)
x-cp-s : YzE9MSZjMj0xLjAuMSZjMz0...  (len 708)
verify : c8 OK, s3-CRC OK (deterministic fields reproduced in pure Python)
```

### 架构（干净的接缝）
`xcps.py::XcpsBuilder` 用**纯 Python 组装整枚 token**，并把 s1 作为注入的 `s1_signer(canonical) -> bytes`。
`s1_cascade.py` 已实现两个纯 Python 阶段（`H0`、`H1`）；回调只为最终无密钥的 `serialize()` 调用 in-process 原生签名器。
因为 s1 无密钥，移植 `serialize()` 即可让 s1 纯 Python、**完全无设备依赖**——接缝的形状正好合适。
> **[更新 2026-12-03]** 那个接缝现已被第二个 `s1_signer` 后端**无设备**填上：设备无关的 Unicorn `enc` oracle
> （`enc_oracle/enc_full.py`）加纯 Python 的输入/seam/组装（`enc_input.py`、`s1_assemble.py`）。对 `home/main`
> 这给出 `SHA256(M)==s1` 16/16、无设备——上面的 Frida RPC 后端现在是两个选项之一，而非必需。

---

## 诚实的结论
- `X-Signature`：**100% 纯 Python**（无密钥 SHA-256）。
- `x-cp-s`：
  - **结构 + 全部确定性字段**（`c8`、`s3`-CRC、canonical、打包）已纯 Python 复现并**对 live token 验证**；
  - **`s1` 攻破为对公开数据的无密钥三段 SHA-256 级联**（`SHA256(canonical[::-1])`、`SHA256(partial[::-1])`、
    再 `SHA256(serialize(…))`），对 14 条 live 签名逐字节验证（`s1_cascade.py`）。早先的"ECDH + AndroidKeyStore"
    **以及**中途的"原生密钥"读法都被**测量证伪**——s1 **无密钥、无设备绑定**；
  - 一个**可编程的宿主侧签名器**（Frida RPC 进真原生签名器）也能产出有效 token，取代了 oracle hack；
  - **`s1` 现已对 `home/main` 端到端设备无关复现（16/16）**——`enc` 变换跑在对 shipped `.so` 的 Unicorn 仿真里
    （无设备、无 Frida），其余（输入、seam、组装、最终 SHA）全纯 Python。长期的 `enc(B)` 残留是 oracle 的*提取* bug，已修复。
    见 §2 更新框、`crawler/verify_s1_e2e.py` 与 [`HOME-MAIN-BREAKTHROUGH.zh-CN.md`](HOME-MAIN-BREAKTHROUGH.zh-CN.md) §8。
- 要一个**从零**的纯 Python s1（即连 `.so` 也去掉）还剩：移植 `serialize`/`enc` 尾部（OLLVM 平坦化原生代码）。
  这现在是*锦上添花*、非阻塞——经仿真的 `.so` 已能设备无关签名。其余 token 字段仍需设备*发放*的 `c4`/`c7`/`s6`
  ——发放值、非密钥，与 s1 无关。
