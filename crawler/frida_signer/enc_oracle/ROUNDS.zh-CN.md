# `enc` 解码出的架构

> [English](ROUNDS.md) | **中文**

> **历史逆向日志（2026-11-30）。下文有两处后来被取代——请先读这两条更正：**
> 1. **seam 公式。** 本日志通篇写的 `seam[1] = encB[2] ^ 0x07` 在两点上是错的：字节下标应为 `encB[3]`
>    （不是 `encB[2]`），XOR 密钥是 `len(path) ^ 0x0d`（不是固定的 `0x07`）。`0x07` 是 len-10 的 `/v3/ablist`
>    路径巧合（`10 ^ 0x0d == 0x07`）。代码即事实：`s1_assemble.py:build_seam/_seam_const`。见 `../../../FINDINGS.zh-CN.md`。
> 2. **"尾部仍待移植"的结论。** 本日志以一个*混合*结论收尾（`enc` 用设备 oracle）。`enc` 现已在对 shipped
>    `.so` 的 Unicorn 仿真里**设备无关**运行（`enc_full.py`），对 `home/main` 端到端闭合 `s1`（16/16），无需设备。
>    逐字节纯 Python 尾部移植现为*可选*锦上添花，不在关键路径。见 `TAIL-ANALYSIS.md` 与
>    `../../../docs/HOME-MAIN-BREAKTHROUGH.zh-CN.md` §8。

由选择明文 oracle + 逐写内存快照 tracer（`cptc.js`）恢复。前 **290 个写是直线前缀**（对每个输入指令序列相同）；
其后的尾部随数据分支。

`enc` 是一个**原地字节密码**。一个 32 字节输入哈希被装入栈缓冲，逐轮重写。**每轮之后施加 no-zero 规则：
`if byte == 0: byte = 1`**——这就是两个 SBOX 轮永远不会被喂零字节的原因（观测：数千样本里 SBOX 输入从不出现值 0）。

## 直线前缀 —— 完全解码，逐字节验证 60/60

纯 Python 移植：**`enc_prefix.py`**（离线自测 12/12 vs `prefix_vectors.json`）。

| # | native pc | 操作（之后 `nz(x)=x or 1`） |
|---|---|---|
| 0 | `+0x15e988/98c` | swap `bytes[0]` ↔ `bytes[31]` |
| 1 | `+0x15e9cc` | `s[i] ^= K1[i]`  — `K1 = abcdef12345678901f2e3d4c5b6a798801102332455467768998a0b1c2d3e4f5` |
| 2 | `+0x15e874` | `s[i] ^= K2[i]`  — `K2 = 00 01 02 … 1f`（index ramp） |
| 3 | `+0x15e8f4` | `s[i] = S1[s[i]]`  — 位置无关 SBOX（提取 256/256） |
| 4 | `+0x15ea5c` | `s[i] = s[i] ^ s[i-1]`（XOR 扩散链，`s[-1]=0`） |
| 5 | `+0x15ea28` | `s[i] = (s[i] + s[i-1]) & 0xff`（ADD 扩散链，`s[-1]=0`） |
| 6 | `+0x15e94c/950` | 置换：相邻对交换 `0↔1,2↔3,…,30↔31` |
| 7 | `+0x15e920` | `s[i] = S2[s[i]]`  — 位置无关 SBOX |
| 8 | `+0x15e9f8` | `s[i] ^= 0xff`（按位取反） |
| 9 | `+0x15e8c8` | `s[i] = (s[i] + FIB[i]) & 0xff`  — `FIB` = Fibonacci mod 256 |

第 9 轮之后结果是 `state289`。所有常量/表在 `decoded_params.json`。

## 尾部宏结构 —— 已刻画（写 289 … ~3200，长度数据相关）

`enc` 完整是一个**大型迭代分组密码**：共约 3200 个写，总数**随输入变化**（两个输入观测到 2682 vs 3221）。
上面的前缀只是它的前 10 轮。实测宏结构：

- **23 个全缓冲轮**（count ≥31）。多数**复用前缀原语**（`15e9cc`/`15e874` XOR 密钥、`15e8f4`/`15e920` SBOX、
  `15ea5c` XOR 链、`15ea28` ADD 链、`15e8c8` ADD-Fib），以不同顺序，外加几个新的（`161874`、`1618b4`、
  `1618f8`、`162acc`）。`161874`/`1618b4` 在采样运行中**是恒等**→ 条件施加（是否 mutate 数据相关）。
- **两个 ~1500 写的数据相关分发循环**，夹在轮块之间（`+0x162450` 控制器 + `+0x161ec8`/`+0x161eb0`，每次迭代计数可变，
  以及 `+0x1619c8`/`+0x1619f0` 分支）。这些单字节写循环是尾部的主体，也是真正的墙。
- 以**缩减 SBOX** 收尾 → 低熵输出（如 `7474740606…`）。

所以完整尾部的逐字节移植是一项实质的、多轮的密码分析工作（解码每个分发循环的数据相关逻辑 + 循环/终止计数），
与现已完成的前缀不同。

## `enc` 的 32 字节输入 A —— 完全攻破，纯 Python（2026-11-30）

那个"第 4 个哈希"**根本不是哈希**。生产者是 `+0x1630b8..+0x1630dc` 的 OLLVM 控制流平坦化字节循环，解码为：

```
dst[i] = nz( src0[i] ^ src2[ i & ~(x10 ^ i) ] )     ; x10 = 3  ⇒ index = i & 3
```

（`cmp/csel/bic/bic/orr` 块是一个伪装的 XOR 加 **no-zero 规则**：两字节相等时发出该值，而非 0。）当 `x10 = 3`，
src2 下标塌缩到 `i & 3`，即对全部 32 字节做一个 **4 字节密钥广播**。输入从该循环自身寄存器/内存实时读出，
并对 oracle 证明的 enc 输入（`+0x15e834` 的轮前缓冲，对它 `enc(A) == M[0:32]`）逐字节验证：

```
encA = nz( src0 ^ repeat4(k) )
  src0 = SHA256(path[::-1]) XOR [0x00, 0x66×31]      # byte0 不变，bytes 1..31 ^ 0x66
  k    = ASCII( str(c3)[-4:] )                        # c3 ms 时间戳的末 4 位数字
```

`k == str(c3)[-4:]` 在 **6/6** 签名上确认（如 c3=…241985 → "1985"，c3=…337274 → "7274"）。纯 Python 移植 + 离线自测：
**`enc_input.py`**（2/2 逐字节 vs live）。`enc` 输入 A 现在**只需公开请求数据（path + c3），无设备**。

抓取期的细微处：path-hash 缓冲被原地反转，所以某些运行读到等价的*正向*形式 `src0 = SHA256(path) XOR [0x00, 0xbf×31]`；
两者都复现该运行的 live 输入（`enc_input.py` 暴露 `variant=`）。服务端用的是哪个 canonical 是唯一待钉死的细节。

## `enc` 的 32 字节输入 B —— 同样完全攻破（2026-11-30）

第二个 enc 输入（`M[38:70] = enc(B)`）通过 hook enc 入口 `+0x15e830`、在首次触碰时 dump 每个不同的原地缓冲来隔离
（两个缓冲：A 存到 `[sp+0xf8]`，B 存到 `[sp+0x150]`）。B 的原始输入，逐字节验证（9/9），用**相同**的 `+0x1630b8`
no-zero-XOR 生产者，但用一个*自密钥*掩码而非时间戳：

```
s1o  = SHA256(partial)            # FORWARD（370 字节 c1..c8 SHA，确认 4/4）
encB[i]  = nzxor( s1o[i], s1o[31] )   # 每字节 XOR 哈希自己的最后一字节
encB[31] = s1o[31]                    # 最后一字节不变
```

B 里不混入时间戳。纯 Python 移植 + 自测：`enc_input.py`（`enc_input_B`）。此处也钉死：canonical 的 A 形式是**正向**那个——
`enc` 实际消费的缓冲等于 `SHA256(path) ^ [0,0xbf*31] ^ repeat4(c3[-4:])`（反向/0x66 读是原地反转的竞态）。

## 6 字节 seam `M[32:38]` —— 完全解码（2026-11-30，验证 6/6）

从 `+0x127cb0..+0x127d08` 解码并逐字节确认：

```
seam = bytes([ encB[2], encB[2] ^ 0x07 ]) + crc32_le( encA ‖ encB )
```

（⚠ 见顶部更正 1：`encB[2]^0x07` 实为 `encB[3] ^ (len(path)^0x0d)`，此处是中途理解。）

- `M[32:34]` = `encB[2]` 与 `encB[2]^0x07`。native 从 `[sp+0x36a]`（= `enc(B)[2]` 复制）加载一个半字 `VV`，
  经其 bit-fiddle 后发出 `[V, V^7]`。
- `M[34:38]` = 小端 **CRC-32(`enc(A) ‖ enc(B)`)**（`blr` 带 `w2=0x20` 喂 `w24`）。

所以 seam **不携带额外请求数据**——它是两个 enc 输出的纯函数。纯 Python：`s1_assemble.py`（`build_seam`），
自测从 enc 输出重建一个 live `s1`（seam + CRC32 + SHA256）1/1。

## 整个 `s1` 已被映射

```
s1   = SHA256(M)
M    = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]
seam = [encB[2], encB[2]^0x07] + crc32_le(encA ‖ encB)   # ⚠ 见顶部更正 1
A    = enc_input_A(path, c3)      # 纯 Python ✅
B    = enc_input_B(partial)       # 纯 Python ✅
enc  = 前缀（10 轮 ✅）+ 数据相关尾部（⬅ 唯一未移植的部分）
```

无设备密钥、无设备随机。交付物：`enc_input.py`（A+B，3/3）、`s1_assemble.py`（seam+组装+SHA，1/1）、
`enc_prefix.py`（enc 前缀，12/12）。

## 唯一剩下的计算阻塞点

**移植 `enc` 的数据相关尾部**——那 ~23 轮迭代密码 + 2 个分发循环（~2400 写的主体），对**两个**native 变体
（A 用分发 `w2=3`，B 用 `w2=7`；设备 oracle 只算 A 变体）。`s1` 链里其余一切都是纯 Python 且已验证。

## 尾部 finalizer 阶段 —— 解码（2026-11-30）

tracer PC `161874`/`1618b4`/`1618f8` **不是**独立的轮函数——它们是**一个** finalizer/reducer 函数内部的指令地址
（入口 ~`0x16182c`，`ret` 于 `0x16192c`）。解码结构：

```
w22 = len (w1)                       ; reducer 的字节数
buf20 = malloc(len); buf21 = malloc(len)
loop i: buf20[i] = (i even) ? src[i]
                            : op(buf20[i-1], src[i])   ; 运行时变换，奇/偶分流
running-max block  : buf21[i] built with csel ...,gt  (pairwise max) + ldrsb SBOX (x21 table)
pairwise-max loop  : out[i] = max(a[i], b[i])          ; 1618e4..1618fc, csel gt
literal fill       : strb #6 into dst  (0x161820 / 0x16191c)   ← `06`-主导输出的来源
free(buf20); free(buf21)
dispatch           : adrp 0x363000 + 0x420 ; ldr x10,[tbl, w9*8] ; br x11
                     ; 8 项重定位跳表 @ 0x363420 → mode 相关分支（w1 selector）
```

所以低熵 enc 输出（`7474740606…`）来自这个**缩减 finalizer**：running/pairwise **max** 操作 + 带符号字节 **SBOX**
查表 + **字面 0x06** 填充，背后是一个 **8 路重定位跳表分发**（逐 mode/变体分支机制）。完整尾部的逐字节移植仍须解码
全部 8 个跳表分支 + 两个 ~1500 写分发循环——一项大型 OLLVM 去混淆工作，与现已完成的 s1 结构映射不同。

## ★ 尾部对 32 字节缓冲的净效果 —— 已追踪（2026-11-30）

完整 Stalker 逐写状态轨迹（cptc.js，3232 写）。决定性发现：**3232 个尾部写里只有 ~40 个真正改变 32 字节 enc 缓冲**
——其余是 malloc 临时缓冲上的 scratch（162cd8-162d14 的 swap/sort = 对临时缓冲的 `buf[i]⇄buf[N-1-i]` 反转，只是顺带被快照到）。
缓冲的真实尾部变换是一条 SHORT 操作序列，且在中途就到达**不动点**：归约之后的每个全缓冲"轮"都是恒等（chg=0）。

净 BUF_LO 尾部操作，按序（前缀输出 D = `acaf1ccb…2cbd53`）：
1. `162450`/`161df4` — 对最后 ~3 字节的 swap（finalizer 缓冲 setup）。
2. `1618f8` ×15 — finalizer **pairwise-max** pass（改 15 个位置）。
3. `162450`（32 字节重写）— 全缓冲映射 → run 结构状态。
4. `160414` ×16 — **run-fill**：每个写使一个字节等于邻居，增长等值 run。
5. `162be0`（32 字节重写）— 位置无关**缩减 SBOX**。在被追踪的输入上实现 `{20→29, 29→43, 43→62, 62→06, 5f→62, 08→06}`
   （某值的每次出现映射相同）。这是最终的低熵塌缩。
6. 单字节 `15f598/160e2c/16141c` — 在各 pass 之间修正个别字节。

最终输出 `2929294343434343626206…060606`。所以尾部 = {临时缓冲 sort/reverse 机器} 喂给 **pairwise-max + run-fill +
缩减 SBOX** passes，作用在 32 字节状态上。逐字节移植还剩：解码 pass 3–5 如何从 D（经临时缓冲 max/sort）派生其填充/替换值，
并确认操作序列输入稳定（下一步：跨输入比较尾部 change-PC 序列）。轨迹：scratchpad/fridaproj/wstA.json。

## 尾部操作序列输入稳定；各 pass 是内容相关的 relabel（2026-11-30）

跨 3 个输入比较尾部 change-PC 序列：结构一致——`162450/161df4 swaps → 1618f8 pairwise-max → 162450（32B 重写）→
160414 run-fill → 162be0（32B 重写）`。只有每 pass 的 change COUNT 变（恰好多少位置不同），操作顺序不变。所以尾部是一条固定 5-pass 流水线。

关键地，`162be0` **不是静态 SBOX**：其值映射逐运行不同（一次 `{20→29,29→43,43→62,62→06,…}`，另一次 `{…→5f,→61,→6a,→26,06}`）。
输出值**由 D 自身内容派生**。结合临时缓冲 sort/reverse/max 机器（1473 个 scratch 写），尾部计算 D 的一个**内容相关的 canonical 形式**
——一个 sort / rank / run-fill / relabel 归约，而非表查。那套排序逻辑（从临时缓冲操作解码）是剩余的逐字节移植工作；
流水线形状与 32 字节缓冲触点现已完全映射。

## 尾部 relabel = 选出的 D 字节 + 0x06 填充，经索引数组传播（2026-11-30）

经验（D=真实扩散前缀输出 → final，3 对）：final[i] 不是 D[i] 的函数（同一 D 值 → 不同 final），所以它是位置+全局相关、非 SBOX。
但 final 的 run 值是从 D **选出**的几个字节（如 {29,43,62} ⊂ D）加 finalizer 写作填充的字面 **0x06**。所以尾部 = "挑某些 D 字节、
传播进 run、其余用 0x06 填、relabel"。

run-fill store 的反汇编：tracer 的 `160414` 快照实为 **`0x160400  strb w8,[x0,x10]`** 的 store，前有 `0x1603f0 ldrb w8,[x0,x8]`
⇒ **`buf[dst]=buf[src]`**，一个由索引变量驱动的字节**传播/复制**（x8 src，x10 dst，取自循环状态），另有一个计算跳转 `0x16043c br x9`。
所以 run-fill 是索引数组字节传播。

净：尾部是一个数据相关的 **canonicalization**（选 → 传播进 run → 0x06 填 → relabel），以带**多个跳表**（0x363420，br 在
16043c/16195c/162d2c…）的 OLLVM 平坦化函数实现。逐字节移植需要索引数组派生（下一步攻击：live 捕获传播 src/dst 索引序列，
对 argsort(D)/rank(D) 测试）。结构完整；精确移植是深度去平坦化工作。

## Copy 循环（0x1603f0/160400）= 对 post-pairwise-max 中间态的原地 run-compaction（2026-11-30）

在 copy 循环（`ldrb w8,[x0,x8]` @0x1603f0 → `strb w8,[x0,x10]` @0x160400，缓冲 base 相同 = enc 缓冲）live 捕获
(src_idx, value, dst)。发现：src_idx 跑 3..31（非递减，在重复处 STALL → 产生 run，SKIP 某些下标），dst 顺序写 1..29。
如 run0 src seq `3,4,5,6,7,8,9,9,9,12,13,14,15,16,17,17,17,20,21,22,23,24,24,26,27,28,28,28,31`。
所以它是**原地 run-compaction / 重分布**。关键 `value ≠ D[src_idx]`——它读的缓冲已经过前面的 passes（pairwise-max 等），
所以 copy 循环作用在中间态，而非 D。

⇒ 尾部是一条真正的**多 pass 链**，必须逐 pass 按序移植：`D →（1618f8）pairwise-max →（160400）run-compaction →
（162be0）relabel → 0x06-fill`。每 pass 以其自己的跳表 OLLVM 平坦化。下一子目标：解码 pairwise-max（1618f8）的精确元素配对
——它构建 copy 循环消费的中间态，所以其值是第一个未解环节。捕获：idxstalk.json, idx2.json。

## ★★ 尾部的完整逐 pass 分解（2026-11-30）

从完整轨迹隔离每个 pass 的输出状态。32 字节缓冲上的尾部是一个**单调值合并归约**——每 pass 把值合并成更少/更长的 run，
严格降低不同值个数：

| stage | op | state (run0) | #distinct |
|---|---|---|---|
| D (prefix out) | — | acaf1ccb…2cbd58 | 32 |
| pm_in | D 末 2 字节 swap（同 multiset） | acaf1ccb…2c58bd | 32 |
| after 1618f8 | **pairwise-max**（15 pos） | af1c1ccb012020ec…5858bd | 22 |
| after 162450(32B) | 全重写（coalesce） | 1c202001202929…5862621c | 12 |
| after 160414 | **run-fill / 平滑**（~30 单写） | 2020202929…6262621c→…0808 | 6 |
| after 162be0(32B) | **缩减重写** → FINAL | 292929434343…060606 | 4 |

（外加 162450/161df4 swaps 与字面 0x06 finalizer 填充。）不同值 32→22→12→6→4。每个合并 pass 是其自身的 OLLVM 平坦化变换；
简单 max/邻居闭式无法单独复现某个 pass，因为各 pass 组合（copy 循环读的是 2 pass 之后的中间态，而非 D）。

**逐字节移植的裁决：** 尾部是一个硬化的、数据相关的 canonical-form reducer。其**结构**现已完全逆清（5-pass 流水线、
逐 pass 边界、multiset 轨迹、索引数组 run-compaction、0x06 填充、跳表）。逐字节纯 Python 移植意味着解码 4 个合并 pass 各自的
精确平坦化规则——一项大型、系统的去混淆工作，不同于输入 A/B、seam、前缀上的闭式胜利。实用签名器路径仍是混合：`enc` 用设备 oracle，
其余纯 Python（enc_input.py、s1_assemble.py、enc_prefix.py）。供后续工作的逐 pass 状态：wstA.json；copy 循环下标：idx2.json / idxstalk.json。

## 尾部 pass 1 攻破：前向带符号 pairwise-max（2026-11-30）

有了隔离出的逐 pass 边界，pass 1（`0x1618f8`）有一个干净闭式，在 run0 上逐字节验证：

```
after1618f8[i] = smax(pm[i], pm[i+1])   for i in 0..30 ;  [31] = pm[31]
smax(a,b) = a if signed(a) >= signed(b) else b      # 字节按 int8 比较
pm = D with bytes[30],[31] swapped（162450/161df4 setup swap）
```

即一个**与右邻居的前向带符号 pairwise-max**（去除局部极小；32→22 distinct）。早先的 max 假设失败只因它们是跨 3 个组合 pass 测试的；
在隔离的 pass-1 边界上它精确匹配。

Pass 2（`0x162450` 32B 重写，22→12 distinct）引入一个其输入中不存在的值（0x08）⇒ 它混入 **BUF_LO-0x20 的第二个 scratch 缓冲**
（finalizer malloc 两个缓冲；buf21 经带符号 SBOX `ldrsb [x21,·]` 构建）。正在捕获双缓冲轨迹（cptc2.js，从 BUF_LO-0x20 取 64 字节）
来解出 pass 2 的另一个操作数。

## Pass 2+ 是全局 sort/gather，非局部操作；scratch 是固定掩码（2026-11-30）

双缓冲轨迹（主缓冲在 BUF_LO，scratch 在 BUF_LO-0x20）。scratch 缓冲贯穿尾部保持不变：`00*6 ff 00  (06 18 60 80)×4  02 00*7`
——一个固定**掩码模式**（`06,18,60,80` = 相邻 2-bit 窗口），不随 D 数据变。

Pass 2（`0x162450` 32B 重写）不是局部邻居操作：如 out[1]=0x7f 源自输入位置 14/15（很远），run 结构从缓冲各处 gather 值。
这与早先见到的 `0x162cd8-162d14` 临时缓冲**反转/排序机器**（`buf[i]⇄buf[N-1-i]`，~185 迭代）吻合。所以：

- **Pass 1 (1618f8)** = 干净的 LOCAL 前向带符号 pairwise-max ✅（闭式，已验证）。
- **Passes 2–4 (162450/160414/162be0)** = 由 OLLVM 反转-排序机器驱动的 GLOBAL sort/gather + relabel；无局部闭式。
  移植它们意味着精确复现那套 sort/rank（硬核）。

净进展：4 个合并 pass 里 1 个有已验证闭式；其余 3 个钉死在一个全局 sort/rank 机制上。双轨迹：dual.json。
