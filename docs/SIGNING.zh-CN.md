[English](SIGNING.md) | **中文**

# 请求签名 —— 逆向与纯 Python 复现

Coupang 给每个 `cmapi` 请求打上**两个独立的头部**签名。本文记录两者各自能在代码里复现到什么程度，
每一条结论都对照真实令牌验证过 —— 令牌取自带插桩的模拟器（`sdk_gphone64_arm64`、Android 14、
软件 keystore）上 App 自己的签名器。

---

## 1. `X-Signature` —— 纯 Python 全量复现 ✅

```
X-Signature = SHA-256( X-Timestamp + pcid.takeLast( lastDigit(pcid) ) )
```
无密钥。唯一输入是 PCID（设备安装 id）。实现在
`crawler/signer.py::sign_x_signature`，对线上抓包 17/17 一致。
跑 `python3 crawler/signer.py` 即可复现。

**PCID 怎么取（不需要 root）：** 它是 `coupang-app.split('|')[12]` 里那串长**数字** —— *不是*
`parts[6]`（UUID-v4），也不是 `parts[9]`（32 字符 hex uuid），那两个是别的设备 id。喂进去的时间戳
是请求的 **`x-timestamp`** 头（不是 `c3` / `x-cp-app-req-time`）。这一点由对抓到的 `X-Signature`
做逐字节复现确认。见 `tools/grab_credential.zh-CN.md`。

---

## 2. `x-cp-s` —— 结构已复现；`s1` 现已**脱离设备**端到端闭合

> **更新（2026-12-03）—— `s1` 已在完全不借助设备的情况下复现。** 下面各节记录的是发现过程
> （并有意保留了那个时期关于 `enc` “尚未移植”的注意事项）。对 `home/main` 路由来说，这些注意事项
> 现在**已被取代**：`s1` 已在**无设备、无 Frida、无网络条件下端到端复现 —— 16/16**，每个
> fixture 向量都满足 `SHA256(M) == s1`。相比下文写作时，发生变化的是：
> - **`enc` 的两路输入**（A 和 B）已在**纯 Python** 中复现（`enc_oracle/enc_input.py`）。
> - **`enc` 本身**运行在**对随包 `libcdssdk.so` 的纯 Unicorn 模拟**中
>   （`enc_oracle/enc_full.py`）—— 一个脱离设备的 oracle。这*不是*从零写的 Python 移植
>   （尾部的数据相关控制流仍以原生代码在模拟器下执行），但它**不需要设备、不需要 Frida**：
>   只要有那个 `.so` 就够了。
> - **接缝、拼接、最终 SHA-256** 都是纯 Python（`enc_oracle/s1_assemble.py`）。
> - 最后一道墙 —— `enc(B)` 里那个 `~21%` 的“差一个字节” —— 查下来是 oracle 的*提取* bug
>   （Unicorn 写钩子在 store 提交之前就读了），**不是**缺状态/设备绑定的缺口。改一行即可；
>   见 `docs/HOME-MAIN-BREAKTHROUGH.md §8`。
>
> 无设备验证： `python3 crawler/verify_s1_e2e.py`  → `SHA256(M)==s1` 16/16。
> （需要随包的 `libcdssdk.so`；设置 `$CDSSDK_SO`。下面的 Frida RPC 签名器仍是有效替代，
> 但对 `home/main` 已不再*必需*。）

`x-cp-s = base64( "c1=..&c2=..&...&s6=.." )`。一个真实解码后的令牌：

```
c1=1                      c2=1.0.1                c3=1795957274648 (epoch ms)
c4=<123B server ciphertext>   c5=com.coupang.mobile   c6=9.5.1
c7=<91B EC P-256 pubkey SPKI>  c8=1k8jmae0o           c9=12 (counter)
s1=<32B SHA-256 cascade>  s2=1.1.0                s3=<8B>   s6=<65B EC point>
```

### 2a. 确定性字段 —— 纯 Python 复现，已验证 ✅
`crawler/xcps.py` 重建这些字段，`validate_against()` 拿真实令牌校验。两个非平凡推导都验证为
逐字节一致：

| 字段 | 推导方式 | 验证 |
|---|---|---|
| `c8` | `Long.toString(c3, 32)`（时间戳整数的 base-32） | `1k8jmae0o == 1k8jmae0o` ✅ |
| `s3[0:4]` | `LE( CRC32(path) )` —— **path 必须带 query** | `531c6227 == 531c6227` ✅ |
| `c1,c2,c5,c6,s2` | 常量 | ✅ |
| `c3` | epoch 毫秒 | ✅ |
| `c9` | 单调计数器（每次签名 +1，防重放） | ✅ |

```
$ python3 crawler/xcps.py
RESULT: PASS — deterministic fields reproduced in pure Python
```

`s3` 这个发现还解释了一个被研究利用的 App bug：重打包的 App 给 path 签名时**不带** query，产出的
`s3`/`s1` 在服务端重算结果不同 → 403。签 `path + "?" + query`（算法版本 `1.1.0`）→ 200。

### 2b. 规范字符串 `s1` 认证的东西（14 段，用 `|` 连接，空值→`-`）
```
method | host | path(+query) | coupang-app | x-coupang-font-scale | x-coupang-app-request
       | x-cp-app-req-time | x-coupang-target-market | x-coupang-app-name | x-cp-app-id
       | x-cmg-dco | x-coupang-origin-region | x-coupang-accept-language | authorization
```

### 2c. `s1` 的核心 —— 破到无密钥 SHA-256 级联 🔓
线上原生插桩**把此前每一个假设依次推翻**：s1 **不是** Java JCA，**不是**基于 keystore 密钥的
`ECDH + AES-GCM`，而最终修正表明 —— **根本没用密钥**。s1 是**对公开请求数据做三段普通 SHA-256
的级联**：没有密钥、没有设备密钥、没有来自硬件的 nonce。

**怎么定位到的。** libcdssdk 静态链接了 SHA-256（init 常量 `6a09e667…` 在 `0x108120`，K 表在
`0x10859c`），但它自我混淆 —— 磁盘上*和*运行时内存 dump 里都没有 `adrp` 引用那个常量页，静态
xref 一无所获。改用 **Frida `MemoryAccessMonitor` 盯 K 表所在页**，在 SHA-256 核心跑起来的瞬间
就抓到了（`pc = base+0x165f70`），把变换定位到 `fcn.00165e78`。hook 它、把每次调用的
`(input, len, output)` dump 出来，再按线程 id 以“每次签名”为单位分组，整条级联就暴露了。

**级联结构（对照 14 次真实签名验证为逐字节一致，`crawler/s1_cascade.py`）：**
```
H0 = SHA256( canonical_headers   reversed byte-wise )   # call 1  — matches hashlib 14/14
H1 = SHA256( partial_token c1..c8 reversed byte-wise )  # call 2  — matches hashlib 14/14
s1 = SHA256( serialize(H0, H1) )                         # call 3  — SHA256 relation 14/14
```
- SHA-256 核心**按字节逆序**消费 canonical/partial（一种混淆）；Python 里 `SHA256(canonical[::-1])`
  能精确复现 `H0`。
- 序列化缓冲 `M` 是 **70 字节**，每个样本都验过 `SHA256(M) == s1`。它的布局随后动态解出（§2d）：
  `M = enc(A)[32] ‖
  seam[6] ‖ enc(B)[32]`，其中 `M[0:32] == enc(A)` 且**没有字节交换**（纠正了早前“字节反转”的
  读法），而 `enc` 是一个混淆过的、**无密钥**的字节编码器。
- 对“带密钥哈希”的证伪：400 种 `SHA-256` 拼接 + 32 个 `HMAC` 候选全部失败，因为真实构造是这条
  *嵌套*级联再喂给一个定制的 `enc`，而不是单个带密钥哈希。

**这意味着什么。** s1 **不用 AndroidKeyStore 密钥、不用 ECDH、不用 AES-GCM** —— 先前“令牌绑定
keystore”的模型被实测证伪；`enc` 变换本身也**不携带任何内嵌密钥**（由 §2d 的选择明文 oracle
证明）。唯一按设备变化的令牌字段是 `c4`/`c7`/`s6`（由服务端*下发*、只做回显，不参与 s1）。
**诚实的保留：** `enc` 的 32 字节输入是一个内部哈希，**不是**上面 hook 到的三次 SHA-256 调用中的
任何一个（它带着那三次没有的按次签名熵），所以从公开请求数据到该输入的*完整*推导链，机制上已经
逆清，但**尚未端到端复现** —— “完全脱离设备”这话目前只对变换成立，还差最后那段输入链。
> **[已于 2026-12-03 取代]** 那段输入链现在已在纯 Python 中复现（`enc_input.py`，A 和 B 两路）；
> `enc` 的输入除了 `path` / `c3` / `partial` 之外不带任何按次签名熵，`home/main` 的 `s1` 已
> **脱离设备端到端复现，16/16**。“完全脱离设备”现在是演示出来的，而不只是声称 —— 见 §2 的
> 更新框与 `docs/HOME-MAIN-BREAKTHROUGH.md §8`。

### 2d. `enc` —— 动态逆向出来的；一个选择明文 oracle，没有捷径
静态反编译器（Ghidra 12.2 + JDK、rizin —— 两者都已安装）被**加固版 OLLVM 打败**：
`size = 4772 B`，只有约 88 B 能线性恢复，每次调用都走运行时计算的指针
（`ldr x8,[x28,#imm]; add x8,x8,x23; blr x8`），于是 rizin 只报 `realsz 88, num-bbs 2`，拿不到
可用伪代码。所以 `enc` 改为**动态**抬升，现在它的机制已被完整刻画：

- **原地多轮字节变换。** 32 字节输入哈希在 `+0x1630dc` 被写进一个栈缓冲（`[sp+0xf8]`，**跨 RPC
  签名的固定地址**），随后由 `+0x15e8xx`/`+0x162xxx` 那一族函数**原地重写约 12+ 轮**。前几轮会
  加上一个烘死的**轮密钥常量**（`abcdef1234567890 1f2e3d4c5b6a7988 …`，之所以看得见，是因为
  输入全零时留在状态里的就是密钥本身）；**最后一轮 `+0x162be0` 是一个位置无关、压缩值域的
  SBOX**，把工作字母表压到约 3 个值（例如 `7c→06, 68→7c, 24→7c`）—— 这正是 `M` 的字节看起来
  熵那么低的原因。
- **选择明文 oracle 已搭好。** 一个 Frida agent hook 住变换的第一次触碰（`+0x15e834`），用**任意
  选定的 32 字节**覆盖刚填好的输入缓冲，再在最后一次 SHA 的调用点（`+0x127d28`）读
  `enc(chosen)`。于是一个不透明的混淆例程变成了可查询的函数。确定性和注入都验证过。
- **没有代数捷径 —— 全部用 oracle 试过并证伪**：不是无状态 SBOX（同一个输入字节在不同位置产生
  不同输出），不是基于 rank/排序（rank 相同的输入结果不同），不是值平移不变的，也不是多重集/
  置换等变的（交换两个输入字节只改变一簇局部输出）。`enc` 是一个真正的**数据相关**混合器：它的
  逐输入控制流是变的（不同输入下观测到 37–55 次改动状态的写入）。

**状态。** 因此，想要逐字节一致的纯 Python `enc` 移植，等于完整**逐轮重建数据相关的控制流** ——
用 oracle + 内存快照 tracer 是做得到的，但那是大工程，不是一次就能搞定。眼下 s1 由进程内原生签名
器（见下文）提供；`s1_cascade.py` 证明了 `SHA256(M)==s1`；RE 工具链
（`crawler/frida_signer/enc_oracle/`）让 `enc` 完全可查询，留给剩下的解码工作。
> **[已于 2026-12-03 取代]** 要**脱离设备**签名，已不再需要完整的纯 Python `enc` 移植：
> `enc_oracle/enc_full.py` 在**对随包 `.so` 的纯 Unicorn 模拟**中运行 `enc` —— 无设备、无 Frida。
> 加上纯 Python 的输入/接缝/拼接，`home/main` 的 `s1` 已能脱离设备端到端产出，16/16
> （`crawler/verify_s1_e2e.py`）。从零写一份尾部 Python 移植仍算个*添头*（它还能顺带去掉 `.so`
> 依赖），但已不在脱离设备签名的关键路径上。

### 让上面这些变得可测的那个突破
Frida 17 **移除了内置的 Java bridge**，所以在普通 agent 里 `Java` 是 undefined —— 这一步让最初
所有 hook 尝试都失败，还伪装成“抗 Frida 的 RASP”。修法是：用 **`frida-compile` 打包
`frida-java-bridge`** 来构建 agent。bridge 一通，App 在 Frida 下跑得好好的，`generateSignature`
能干净地 hook 上，对 `GS`/`libcrypto` 的原生 `Interceptor` hook 也印证了上面的结论。
（`crawler/frida_signer/agent.js` → 预编译成 `agent.compiled.js`。）

### 一个可用的宿主侧签名器 —— oracle 的正确做法 ✅
因为真签名器在进程内能正常跑，我们就用 **Frida RPC** 把它暴露出来：
`crawler/frida_signer/frida_sign.py` 调用 App 自己的
`SignatureGeneratorImpl.signData(path, …)`，对任意 path 返回**合法的 `x-cp-s`（code 0）**
—— 可编程调用，**取代了脆弱的 `am broadcast` + logcat oracle**。端到端验证过，且每个产出的令牌
都会再走一遍纯 Python 层复核（`xcps.validate_against` → c8 OK、s3-CRC OK）。

```
$ python3 crawler/frida_signer/frida_sign.py /v3/intro
code   : 0  (0 = success)
x-cp-s : YzE9MSZjMj0xLjAuMSZjMz0...  (len 708)
verify : c8 OK, s3-CRC OK (deterministic fields reproduced in pure Python)
```

### 架构（干净的接缝）
`xcps.py::XcpsBuilder` 在**纯 Python 里拼出整个令牌**，s1 则以注入的
`s1_signer(canonical) -> bytes` 传入。`s1_cascade.py` 已经实现了两个纯 Python 阶段（`H0`、`H1`）；
只有最后那步无密钥的 `serialize()` 需要回调进程内原生签名器。因为 s1 无密钥，把 `serialize()`
移植过来，s1 就是纯 Python、**完全无设备依赖** —— 这条接缝的形状恰好是对的。
> **[更新 2026-12-03]** 这条接缝现在由第二个 `s1_signer` 后端在**无设备**条件下填上了：脱离设备
> 的 Unicorn `enc` oracle（`enc_oracle/enc_full.py`）加上纯 Python 的输入/接缝/拼接
> （`enc_input.py`、`s1_assemble.py`）。对 `home/main`，这在无设备下给出 `SHA256(M)==s1` 16/16
> —— 上面的 Frida RPC 后端如今是两个选项之一，不再是必需。

---

## 诚实的底线
- `X-Signature`：**100% 纯 Python**（无密钥 SHA-256）。
- `x-cp-s`：
  - **结构 + 所有确定性字段**（`c8`、`s3`-CRC、规范字符串、打包）在纯 Python 中复现，并
    **对照真实令牌验证**；
  - **`s1` 被破成对公开数据做无密钥三段 SHA-256 级联**
    （`SHA256(canonical[::-1])`、`SHA256(partial[::-1])`，再 `SHA256(serialize(…))`），
    对照 14 次真实签名验证为逐字节一致（`s1_cascade.py`）。早前“ECDH + AndroidKeyStore”**以及**
    中途“原生密钥”这两种读法都被**实测证伪** —— s1 **既没有密钥，也没有设备绑定**；
  - 一个**可编程的宿主侧签名器**（Frida RPC 打进真原生签名器）同样产出合法令牌，取代了那个
    oracle 土办法；
  - **`s1` 现在已对 `home/main` 脱离设备端到端复现（16/16）** —— `enc` 变换跑在对随包 `.so` 的
    Unicorn 模拟里（无设备、无 Frida），其余部分（输入、接缝、拼接、最终 SHA）都是纯 Python。
    长期存在的 `enc(B)` 残差是 oracle 的*提取* bug，现已修复。见 §2 的更新框、
    `crawler/verify_s1_e2e.py`，以及 `docs/HOME-MAIN-BREAKTHROUGH.md §8`。
- 要得到**从零写**的纯 Python s1（也就是连 `.so` 都不要），剩下的是移植 `serialize`/`enc` 那段
  尾部（被 OLLVM 拍平的原生代码）。这现在只是*添头*，不是拦路石 —— 脱离设备签名已经靠模拟的
  `.so` 跑通了。令牌的其他字段仍需要设备*下发*的 `c4`/`c7`/`s6` —— 那些是签发值、不是密钥，
  与 s1 无关。
