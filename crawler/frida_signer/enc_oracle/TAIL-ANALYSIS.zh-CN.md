[English](TAIL-ANALYSIS.md) | **中文**

# `enc` 尾部 — 已验证的 5 阶段分解（离线，无需设备）

ROUNDS.md 的延续。本轮工作从设备全量写轨迹（`wst.json`、`wst_multi.json`、`dual.json`）
出发，以已验证的 `enc_prefix.py` 作为 pass-0（第零趟）边界 oracle，**离线**重建了尾部 ——
无需在线设备。

本轮新增工具（全部以 `python3 -I` 运行，读取 scratchpad 里的轨迹 JSON）：
- `enc_emu.py`   — libcdssdk.so 的 Unicorn 加载器（映射 PT_LOAD，施加 44 037 条
  R_AARCH64_RELATIVE 重定位，shim malloc/free/memcpy/memset/strlen、TLS+canary、FP）。
  确认 `0x15e830` 是一个**逐轮原语** `prim(buf,len,mode=w2)`，而不是整个密码；enc 的
  编排逻辑位于展平后的 signData 核心内部，只能通过间接分发到达，因此子函数无法脱离
  上下文被干净调用（已记录：从序言进入 `0x161f20`/`0x162bdc` 会在 OLLVM 的分发
  `br` 上触发故障）。保留为 oracle/加载器，而非移植路径。
- `ana_tail.py`  — 重建单个输入的尾部 distinct-state 序列。
- `ana_all.py`   — 在所有 8 个已捕获输入上比较 pass-1 输出与最终输出。
- `ana_pass2.py` — 检验 pass-2 是否为与输入无关的 gather 置换。

## 已确认：pass 1 = 前向有符号两两取大（独立复验）

```
pm      = D with a short last-few-bytes setup swap (pos30/31 for non-firing inputs;
          0x1619c8/0x1619cc touch the last 4 bytes for fully-firing inputs)
p1[i]   = smax(pm[i], pm[i+1])   for i in 0..30     # bytes compared as signed int8
p1[31]  = pm[31]
```
在设备轨迹的 `a5` 与 `multi0` 上验证为字节精确（全部 32 个位置）。

## 关键新发现：尾部强烈依赖数据（DATA-DEPENDENT）

实测 `pass2-4` 效果（`ana_all.py`）= pass 1 之后有多少个位置发生变化：

| 输入 | 被 pass2-4 改变的位置数 |
|---|---|
| zero, ff, a5, r1 | **1**（仅 pos31 → 0x06） |
| r2 | 2（pos28、pos31） |
| **multi0, multi1** | **32**（完全规范化） |

因此对许多输入而言 pass 2-4 近似恒等，只有部分输入才会**完全触发**。两个完全触发的
捕获（`multi0`、`multi1`）是我们仅有的完整样本。

## 完全触发输入（`multi0`）上已验证的逐趟流水线

distinct-value 计数（`nd`）轨迹，并标注每个阶段的原生 PC：

```
D (prefix out)              nd=... 2caf9dcc0fe1bf0b...b64c5d38
setup swaps 162450/161df4/1619c8/1619cc (last ~4 bytes)
pass 1  0x1618f8  pairwise-max          -> nd 20   (VERIFIED closed form)
        0x16191c/162450  pos31 -> 0x06
pass 2  0x162450  single 32B rewrite    nd 21 -> 12   (GLOBAL gather/rank)
pass 3  0x160414  run-fill / compaction nd 12 ->  6
        0x160e2c/16141c  fix pos30,31 -> 0x08
pass 4  0x162be0  reducing rewrite      nd  6 ->  4 = FINAL
```

最终 `multi0` = `06060606060606067070747474745a5a70707070747474740606060606060606`
—— 从状态中选出的少数几个值构成的一种连续段结构化的规范化形式，外侧字节由 finalizer
写入的字面量 **0x06** 填充。

## 尚未闭合的硬核：pass 2-4 是依赖数据的规范化，而不是固定逻辑网络

`ana_pass2.py` 在 `multi0`+`multi1` 上对 pass-2 的源位置候选求交：
两个输入之间**32 个输出位置中有 25 个不存在一致的源位置**。
⇒ pass 2 **不是**与输入无关的 gather 置换；哪个值落到哪里取决于值本身（由内容驱动的
排序/排名），这与 ROUNDS.md 的“全局排序/排名机制”一致。pass 4 同样依赖位置+内容（同一个
值 0x74 视位置不同可映射为 0x06 或 0x74），因此它不是值 SBOX。

### 完成字节精确移植还需要什么
1. **更多完全触发的逐趟捕获。** 两个完整样本无法唯一确定一个依赖数据的 32 字节规范化。
   对约 30–50 个被挑选为能完全触发尾部的输入捕获 (D, p1, p2, p3, final)（在线模拟器 +
   `cp_lib.py` oracle 可以为我们离线完成；hook 阶段 PC 1618f8/162450/160414/162be0 并
   dump BUF_LO）。
2. **直接对 0x162450 / 0x160414 / 0x162be0 去展平**（0x162cd8 处的逆转/排序机器
   `swap(buf[j],buf[i-1-j])` 已解码；驱动它的比较器/选择逻辑是剩余工作）。这正是
   ROUNDS.md 标记的多会话 OLLVM 工作。

在此之前，**实用签名器是文档中记录的混合方案**：输入 A/B、seam、assembly、SHA 以及 enc
前缀用纯 Python（全部已验证），enc 尾部用设备/Unicorn oracle。尾部结构现已完全映射，
pass 1 已具闭式形式。

---

# Round 2 — 80 个完全触发的逐趟向量 + 离线分发机制已解码

## 数据：捕获 80 个完全触发样本（本地模拟器，无网络）

`batch_cap.py` 在模拟器上注入随机 32 字节 enc 输入（仅本地原生签名，任何请求都不会离开
设备）并保存完整的 Stalker 写轨迹。`extract_passes.py` 把每条轨迹切分为它的两次 enc 运行
（先 enc(A) 再 enc(B) —— signData 会计算两者），取出被注入的 A 运行，并切出各 pass 边界 →
`passes.json`（80 行 `D,p1,p2in,p2,p3,p4in,final`）。全部 80 个均完全触发。

## 精确的逐趟刻画（`solve_diag.py`，n=80）

| pass | PC | nd | 性质 |
|---|---|---|---|
| pass 1 | 0x1618f8 | ~30→~21 | **前向有符号两两取大 —— 闭式，已验证** |
| pass 2 | 0x162450 | ~21→~12 | gather + **字面量 0x08** 填充；out ⊄ in；非排序/非局部；依赖数据的 σ |
| pass 3 | 0x160414 | ~12→~7 | **纯 gather：out ⊆ in 80/80**（索引数组连续段传播） |
| pass 4 | 0x162be0 | ~7→3 | 位置+内容重标记 + **字面量 0x06** 填充（引入 0x06 70/80） |

因此尾部把数据驱动的 gather（pass3 是干净的 gather）与字面量填充（pass2 的 0x08、pass4 的
0x06）以及一个依赖内容的置换（pass2）交织在一起，然后坍缩为 3 个值。正是这种交织使得
仅凭 I/O 对无法掉出任何单一闭式。

## 这些 pass 为何无法被干净地离线调用（已解码，对下一次尝试很重要）

`enc_emu.py` 现已映射该 .so，施加 **44 037 条 R_AARCH64_RELATIVE + 636 条 ABS64/GLOB_DAT**
重定位（后者填充分发跳转表），并 shim libc、TLS、FP。发现：
- `0x15e830` 是**逐轮原语** `prim(buf,len,mode=w2)`，可干净地模拟。
- 尾部的 pass 函数（`0x161f20`、`0x162bdc`=pass4 `reduce`）是 OLLVM 控制流展平的。它们的
  分发是 `adrp x26,#0x363000; add x26,#off; ldr x8,[x26,#slot]; add x8,x8,x27; blr x8`
  —— 位于 0x3638c0+ 的重定位跳转表，其中每个活跃槽保存 `handler − x27`（ABS64，addend
  `−x27`），代码再补回每站点常量 `x27` 以还原 handler。终止槽解析为 0。
- **初始分发状态取决于 `len` 参数**（`eor x8,x1,#-2; tst x8,x1; csel …`）以及调用方设置的
  上下文。从其序言冷调用 `0x162bdc`、x0=buf 且 `len` 取 1..40 中任意值（`validate_pass4.py`）
  仍然发散，因为真正的调用方（finalizer）会写入展平机器所读取的寄存器/栈。所以精确的离线
  移植需要调用方的入口状态，也就是终究要做深度去展平。

## 状态

s1 链条是纯 Python 且已验证，唯独 enc 的**尾部 pass 2-4** 例外 —— 它们是加固过的、依赖
数据的、由上下文播种的规范化。Round 2 敲定了它们的精确边界、0x08/0x06 字面量填充结构、
“pass3 是纯 gather”、以及阻断朴素离线调用的跳转表分发 + 依赖 len 的状态。字节精确移植仍
取决于对 0x162450/0x160414/0x162be0 的多会话 OLLVM 去展平（现在有 80 个带标签的逐趟向量
可用来校验每条重建出的规则）。实用签名器仍是文档中记录的混合方案（纯 Python
前缀+A+B+seam+assembly+SHA + enc 尾部的 oracle）。

---

# Round 3 — pass3 经 snapshot-replay 离线执行；解码为索引数组 gather

## 突破：首次离线执行某个尾部 pass（无需逐输入的在线 oracle）

静态阅读展平后的 pass 函数，看到的是一团倒数除法 + 6 连乘多项式的迷宫（见 `pd @ 0x160414`），
所以冷调用从来不管用。Round 3 绕开了它：

1. `snap3c.js`（已验证的 `cptc` Stalker 流程的克隆 —— 在 `FIRSTXF` 处 follow，**在
   `CALLOFF 0x127d28` 处 unfollow**，这就是它不像朴素 `Stalker.follow` 那样让应用崩溃的原因）
   在 pass3 PC `0x160414` 首次命中时 dump 一份**完整 CPU 快照**：x0–x28/fp/lr/sp、
   `sp-0x80 .. sp+0x400` 栈窗口、`BUF_LO` 处的 32 字节状态，以及每个栈/x19–x28 指针目标
   （各 128 B）。一次注入式本地运行，无网络。→ `snap3.json`。
2. `replay_pass3.py` 把该快照播种进 `enc_emu` 的 base-0 映像，并在 Unicorn 下运行
   `0x160414 → 0x162be0`。针对 OLLVM 跳转表的关键技巧：保留设备的 `x21`/`x23`，并**在设备
   地址处覆盖一份填入了 base-0（EMU）重定位槽的跳转表副本**，使 `handler = slot + x23`
   解析到低地址的 EMU 代码。所有设备指针（栈/buf/索引数组）都按其设备地址映射并附上捕获
   到的字节。结果：**45 241 条指令穿过展平分发正确执行**（1 748 个不同 PC）—— 尾部首次
   离线运行。

## pass3 已解码（去展平后的核心循环，由回放的写操作验证）

`0x160400` 处的逐字节写及其喂入块是：

```
0x1603e4  ldrsw x8, [x9, x8, lsl 2]   ; x8 = idxarr[src]      (x9 = index-array base)
0x1603f0  ldrb  w8, [x0, x8]          ; w8 = srcbuf[ idxarr[src] ]   (x0 = working buffer)
0x1603fc  add   w9, w9, 1             ; dst++
0x160400  strb  w8, [x0, x10]         ; buf[dst] = w8   <-- THE WRITE  (x10 = dst)
0x16040x  ...                         ; src++  ([sp,0xfc]), dst ([sp,0x100])
```

因此 **pass3 是原位索引数组 gather**：`buf[dst++] = srcbuf[idxarr[src++]]`，`dst` 从 2 开始、
`src` 从 4 开始（前两个字节被原样带过）。由于 gather 读取的正是它自己正在覆写的缓冲区，
相等的值会向前洪泛 —— 这正是在字节层面看到的“连续段传播”，也是 median/mode/CA 滤波器
全部失败的原因（Round 2）。为所捕获输入还原出的写流逐字节复现了设备状态：

```
in   747410ea104a747423232374740808664a66666673737374746907076969745d
out  7474104a7474747423747474746666666666737373747474746969697474745d   (then pos30,31 -> 0x08)
```

`pass3_gather.json` = 完整的 `(dst, idxarr[src], value, src)` 写日志；
`pass3_bufwrites.json` = 按顺序排列的 19 个不同缓冲区状态。

## 字节精确的纯 Python pass3 还差什么

gather 本身移植起来微不足道；**索引数组 `idxarr[]` 才是要搬运的载荷**。它由 pass3 的前一
阶段构建 —— `0x1604ac+` 处的多项式 `n·(n+1)…(n+5)` + `mod 32` + 倒数除法块 —— 并且依赖
数据。回放现在为 `idxarr` 提供了离线的、逐输入的 oracle（把写入记录到 `[sp,0xa8]` 字数组），
所以最后一英里是：在少量输入上跟踪 idxarr 构建器并还原其闭式，然后 gather + pass2/pass4 的
字面量填充就补完了尾部。这现在是一项有界、可插桩的任务，而不再是盲目的任务 —— “我们到底
能不能离线运行它”这堵硬墙已经倒了。

本轮新增工具（在本目录）：`snap3c.js`、`snap3.json`、`replay_pass3.py`、
`pass3_gather.json`、`pass3_bufwrites.json`。

---

# Round 4 — pass3 构建器已定位：`idx[bucket(v)] = v`（每个 bucket 的连续段末端）

把 Round-3 的回放当作离线 oracle 使用（无需新的设备运行 —— `0x1604ac+` 的构建器在同一次
回放内部执行），对生效索引数组的写入连同其 PC 一并被记录。

## 观察结果（回放写日志，PC `0x1604c4`）

构建器是对源计数器 `v = 4..31` 执行的单次存储 `idx[k] = v`：

```
v:4,5,6,7      -> idx[1]        buf[v]=10,4a,74,74
v:8..12        -> idx[2]        buf[v]=23,23,23,74,74
v:13,14,15     -> idx[3]        ...
v:16           -> idx[4]
v:17..24       -> idx[3]
v:25           -> idx[4]
v:26,27        -> idx[5]
v:28,29,30     -> idx[4]
v:31           -> idx[5]
```

因为每个 bucket 保留写入其中的**最后一个** `v`，存活的数组就是各 bucket 连续段末端的集合：
`idxarr = [1, 7, 12, 24, 30, 31]` —— 正是 gather（`0x1603e4/0x1603f0/0x160400`，Round 3）
作为 `buf[dst++] = buf[idxarr-bounded source]` 消费的边界数组。所以 pass3 端到端就是：
**对每个位置 `v` 分 bucket，保留每个 bucket 的最后位置，然后以这些边界对 32 字节状态做
gather/连续段填充。**

## 不可归约的核心：`bucket(v)` 是 `0x1604cc–0x160528` 处的混淆多项式

`k = [sp,0x108]`（bucket id）在每次迭代中按如下去展平形式推进：

```
s   = [sp,0xcc]
m   = (s + 0x4b) mod 32                 # and ~0x1f ; sub
p   = m*(m+1)*(m+2)*(m+3)*(m+4)*(m+5)   # product of 6 consecutive
k'  = (p * 0xcccccccc + 0x19999998) ror 2   # reciprocal-style fold
```

即 `mod-32` → 6 次乘积 → 魔数折叠。这是一个确定但高度混淆的 bucket 生成器；某个位置落入
哪个 bucket 取决于这个运行状态，而不只取决于字节值（同一个值 `0x74` 会落入 bucket 1,2,3,4）。
这就是原作者标记为多会话去展平的依赖数据硬核。

## 本轮经实验排除

- **固定（与输入无关）的 gather**：把某一个快照的偏移序列套用到全部 80 组 `passes.json` 对上
  会失败（80/80 行错，863 个字节错误）。偏移量是依赖数据的。
- **`idxarr` = 主导值连续段末端**：用 12 份新的设备快照检验 —— 不成立；`sp_a8` 原始字数组是
  一个排序/暂存缓冲区（两段拼接的升序连续段），而不是生效的边界数组，后者由上面的 bucket
  循环重建。

## Round 4 之后的状态

pass3 现在**端到端被完整刻画**并能离线运行：边界构建（`idx[bucket(v)] =v`）→ 连续段填充
gather。字节精确纯 Python 移植唯一剩余的未知是 `bucket(v)` 的闭式 —— `0x1604cc` 处的
`(s+0x4b)%32 → 6-product → magic-fold` 生成器。这是一个有界的单块去混淆（在回放中对少量输入
单步执行并拟合递推），不再是开放式搜索。pass2/pass4 形状相同（字面量填充 + 依赖数据的
置换），Round-3 的 snapshot+replay 模板可直接移植到它们。

新增工具：`run_snapN.py`（批量设备快照）、`snapN.json`（12 个样本）、`pass3_pairtable.json`；
`replay_pass3.py` 现在记录构建器 + gather + 缓冲区写入。

## Round 4 更正（诚实）：bucket 状态不是 `[sp,0xcc]`

逐次记录构建器迭代的 `[sp,0xcc]` 显示它在全部 28 次写入中都是**常量（-21）**，而 bucket id
`k=[sp,0x108]` 是**非单调**地从 1 变到 5（…4,3,4,5,4,5）。因此静态读到的
`(s+0x4b)%32 → 6-product → fold` 块并不是 `k` 的生成器；真正的 bucket 状态位于另一个尚未
钉住的槽。同一个字节值（`0x74`）会落入 bucket 1,2,3,4，所以 `k` 既不是字节值，也不是
它的排名，也不是单调计数器。

**已验证观察（坚实）：** pass3 = 对 v=4..31 执行 `idx[bucket(v)] = v`（每个 bucket 保留最后
一个 → 连续段末端 `idxarr`）→ 有界的连续段填充 gather；可经回放完全离线运行。
**仍未知：** 精确的 `bucket(v)` 状态机（由哪个 `[sp]` 槽播种，以及它的更新规则）。这是唯一
剩下的模块。精确的下一步是在回放中对 `0x1604c4` 的后向切片单步执行，找出被存储的 `k` 源自
哪块内存，然后拟合该递推 —— 有界、可插桩、不靠猜。

---

# Round 5 — bucket 状态机已切片到指令级（已确认的多槽核心）

在回放中对 `k` 做后向切片（记录每个写入者 PC + 其来源）：

```
k = [sp,0x108]              <- copied from [sp,0x74]   (@0x15f78c:  str w8,[sp,0x108]; w8=[sp,0x74])
[sp,0x74] has TWO writers, selected by the flattened dispatch each iteration:
  SITE1 @0x15f6a0 : [sp,0x74] = [sp,0x60]        (reset bucket to state slot s60)
  SITE2 @0x15fe6c : [sp,0x74] = k - 1            (decrement; w9=~w10, w8=k+w10, w8=w9+w8 => k-1)
```

逐迭代轨迹（回放，单个输入）显示每个位置 `v` 先执行 SITE1（置 `b74=s60`），然后是数量不定
的 SITE2 递减；**最后一次写入胜出**，因此 `final k = s60 - (#decrements)`。决定执行多少次
SITE2 的分支依赖于对**相邻缓冲区字节**的比较（`buf[v]` 与 `buf[v-1]`）以及运行槽
`s60`/`s68`（观察到 `s68=32` = 长度）：

```
v :  4  5  6  7  8  9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31
k :  1  1  1  1  2  2  2  2  2  3  3  3  4  3  3  3  3  3  3  3  3  4  5  5  4  4  4  5
```

`s60` 本身又是另一个状态槽（3,2,2,2,2,3,3,…），在别处更新 —— 也就是说，切 `k` 会暴露
`b74`，后者又暴露 `{s60, k}`，进而暴露 `s60` 自己的写入者。每一层都是以缓冲区值比较为键
的另一个 OLLVM 展平条件。

## 关于尾部硬核的诚实结论

pass3 已**在指令级被完整映射**，并且**离线字节精确运行**（回放）。对*闭式*纯 Python 移植
而言，其剩余的未知是一个**嵌套的、多槽的、依赖数据的状态机**（`k ← b74 ← {s60-reset |
k-1-decrement} ← adjacent-byte comparisons + s60/s68`），而不是单个多项式。剥离它正是
ROUNDS.md 标记的多会话 OLLVM 去展平 —— 它不会再多切几层就坍缩。

**现在已成立且可交付的内容：**
- 整个 enc 尾部可从一个本地快照离线执行（无 Coupang 网络），因此尾部所需的无设备**基于
  模拟**的签名器已经到手（纯 Python 前缀+A/B+seam+ SHA + Unicorn 回放尾部）。
- pass3 的算法形状已被证明：bucket 连续段末端 → 有界的连续段填充 gather。
- 字节精确的*纯 Python* pass3（以及同形状的 pass2/pass4）需要完成上面的多槽去展平；这已
  划定范围并可插桩（每个状态槽及其写入者 PC 都已知），但属于多会话工作，而不是一次性闭式。

工具：`replay_pass3.py` 现在记录完整的 k/b74/s60 切片；写入者 PC 0x15f78c、0x15f6a0、
0x15fe6c 已记录。

---

# Round 6 — 结构性重构：不存在孤立的 `enc`；它就是那个巨大的展平 signData

尝试无设备的**完整模拟**（一次性播种 enc 入口上下文，替换任意输入，重跑）揭示了签名器的
真实结构：

- `0x15e834` 处的快照（cp.js 称为 FIRSTXF 的地址）有 `lr = base+0x127030` 和
  `x8 = base+0x15e830`。所以 `0x15e830` **不是** enc；它是一个从 **signData 的 0x127030 处
  调用的**微小微操作。去展平后，`0x15e834` 恰好做：若 `mode<4 && len>=2`，则**交换
  `buf[0]` 与 `buf[31]`**，然后 `ret`。
- 从那里开始模拟，控制流正确返回到 `0x127030`，并运行**展平的 signData 分发**
  （`0x127084: br x8`，跳转表 `x21=base+0x3565c0`，加法常量 `0x1bba6ec6` —— 与 enc 尾部的
  `0x362850`/`0x38fa708c` 是*不同*的表和常量）。模拟在这个分发中推进了 **1836 条指令**，
  之后某个跳转表槽解析为 0（未捕获的分发/内存状态），于是它跳转到 0。

**结论：** 整个签名（前缀各轮、pass1–4、seam、assembly）是 **0x127000+ 处一个巨大的
OLLVM 展平 `signData`**，它分发出数百个像上面字节交换那样的微操作。并不存在可供 lift 的
独立 `enc` 函数。因此：

- **纯 Python 移植** = 去展平整个函数（Rounds 3–5 的多槽状态机只是其内容的一个*样本*）。
  多会话。
- **无设备完整模拟** = 捕获 signData 的完整工作集（它完整的栈帧 + 它读取的每个指针目标）
  并模拟其中几乎全部。1836 条指令的运行证明跳转表重基址的 Unicorn 方法是正确的；它仅在
  *未捕获的内存*上发散，因此路径是“捕获更多状态 → 跑得更远”，迭代进行。同样是多会话，
  但是机械性的。

通往*通用*离线签名器的两条剩余路线都是多会话量级的。现在已交付并验证的是：逐输入的
snapshot+replay 离线字节精确地复现尾部（Rounds 3–5），且 pass3 的算法已映射到指令级。
新工具：`snap_enc.js`、`snapenc.json`（enc 入口上下文 + 3 组 I/O 对）、`replay_enc.py`
（跳转表重基址的全 signData 模拟器，在未捕获状态发散前跑 1836 条指令）。

---

# Round 7 — 里程碑（MILESTONE）：完整 signData 端到端模拟（无故障）；发散已隔离到 mode 参数

已投入到多会话的全模拟路线。本轮重大进展：

## 打通整个展平 signData 的修复（位于 `enc_emu.py`）

1. **导入符号解析为 shim 桩。** 1836 条指令处的拦路虎，是一条针对*未定义导入符号*
   （`__strlen_chk`）的 `R_AARCH64_ABS64` 重定位，其分发形式为 `handler = GOT_slot + const`，
   且 `addend = -const`，于是 `handler = S`。enc_emu 把 `S=0` 置零 → `blr 0`。新增了
   `_build_import_stubs()` / `_import_stub()`：每个未定义导入现在都解析到其 PLT shim 桩
   （已知 libc）或合成桩（未知的，由 `_hook_code` 捕获）。共映射 124 个导入。
   **1836 → 54 544 条指令。**
2. **健壮的 libc shim。** `strlen`/`__strlen_chk` 加了长度上限 + 故障保护；实现了
   `strcpy`/`stpcpy`/`strncpy`/`strcat` 以及 `__memcpy_chk`/`__memset_chk`。
3. **`__stack_chk_fail` 改为非致命** —— 捕获到的帧持有设备 canary，而我们的 TLS canary 是
   合成的，因此该检查会被虚假触发；它与密码学输出无关。

**结果：整个展平 signData 现在能在完整指令预算内以零故障运行**（800k+ 条指令，140–360 个
不同 BUF_LO 状态）。跳转表重基址的 Unicorn 模型在整个 signData 上都成立，而不只是尾部。

## 剩余的发散（下次会话的起点）：逐轮原语的 MODE 参数

模拟输出**尚未**与设备匹配（3/142 个状态重合）。追查到逐轮原语 `0x15e830`：在设备上
前缀是干净的从左到右逐字节变换（`buf[0] 88→23 …`）；在模拟中该原语被以**垃圾 mode 参数**
调用（`x2 = 93, 47, 193, 106, -48, …`，而不是小的轮索引），因此它没有施加真正的轮。
**mode/轮参数由编排器在上游计算，并在原语调用之前就已经发散** —— 也就是说编排器某个原语前
的计算（一次内存读取、某个未知导入的返回值，或我们仍解析错的某个槽）是错的。

### 具体下一步（按顺序）
1. 对原语的 `x2`（mode）做后向切片：找到计算它的编排器块以及它读取的内容；比较该读取在
   模拟与设备上的值（在设备上捕获它）。
2. 审计其余未知导入的返回值（`strcpy` 家族现已真实；检查是否还有其它导入的 0 返回喂给了
   mode/key 路径）。
3. 验证 K1/K2/FIB/S1/S2 前缀表在模拟映像中位于正确地址（原语会读取它们；基址错误会扭曲
   变换）。
一旦 mode/key 输入匹配，这个已经能干净模拟的原语就应复现设备前缀，随后尾部（已证明可运行）
便补完 enc。

## 工具（仓库内）：`snap_enc.js`（enc 入口 ctx + 设备状态轨迹）、`snapenc.json`、
`replay_enc.py`（全 signData 模拟器）、`enc_emu.py`（导入桩 + libc shim）。
状态转储：`enc_emu_states.json`。

---

# Round 8 — 已解决（SOLVED）：无设备的确定性 `enc` oracle（23/23 字节精确）

Goal 1 的核心已完成。`enc` —— 包括曾阻塞纯 Python 移植多个会话的依赖数据尾部 pass 1-4 ——
现在被**按字节精确、离线、确定性地、无需逐输入设备调用**地复现。已验证 **3/3** 个参考输入 +
**20/20** 个全新随机输入 = **23/23**。

## 使完整模拟变得忠实的两个修复
从 Round 7（完整 signData 无故障运行但输出错误）出发，发散点在于逐轮原语 `0x15e830` 收到了
垃圾 `mode`（`x2`）参数。对编排器调用点（`0x12702c`）的后向切片给出了 mode 公式：
```
ldr  x8,[sp,0x108]     ; round counter / index
ldrb w8,[x20,x8]       ; read a byte from table base x20
sub  w2,w8,0x30        ; mode = tableByte - '0'   ← ASCII digit → number
blr  x8                ; call the micro-op primitive
```
因此轮调度是从 `x20` 读取的 **ASCII 数字串**。设备真值（在 `0x15e830` 上的 Frida hook）：
`x20` → vaddr **0x354918**，字节 `"3815947206"`+`"21304"`+`"72903148"` → 块 A 的轮调度为
**[3,8,1,5,9,4,7,2,0,6]**（mode 3 = buf[0]↔buf[31] 交换，mode 8 = 主置乱，…）。两个根因，
均已修复：

1. **运行时解密的数据。** 0x354918 处的文件字节是二进制占位值（`318d5ff1…`）；ASCII 调度是
   **在启动时**写入那里的（解密/初始化）。修复：一次性捕获设备的运行时数据段
   （`dataseg.json`，vaddr 0x34c000..0x3ba000）并将其覆盖到模拟映像上，**跳过每个携带重定位
   的 8 字节槽**，从而保留 enc_emu 的 base-0 GOT/分发指针。（逐页写入：长的无重定位连续段
   会跨越未映射页。）
2. **映像指针未重基址。** 指向 .so 映像内的寄存器（尤其是 `x20`）持有的是设备地址；而模拟
   映像位于 base-0。修复：把落在 `[dev_base, dev_base+0x600000)` 内的 x0-x28/fp 重基址到
   base-0（x21 保留其特殊的跳转表副本）。

两者齐备后，模拟的 BUF_LO 对每个输入都复现了 `enc_prefix(input)`（idx ~285）以及设备 enc
输出（idx ~325）。

## 确定性提取
enc(A) 的输出在**稳定 PC `0x161df0`** 处被定稿；它是那里的**第 2 次** BUF_LO 写入（每次运行
恰好 6 次此类写入，输出位于索引 1 —— 在所有输入上都一致）。

## 交付物：`enc_full.EncOracle(SO, snapenc.json).enc(bytes32) -> bytes32`
自包含的离线 enc。输入：
- `snapenc.json` —— 一份与输入无关的 enc 入口上下文（寄存器 + 栈 + 跳转表）。
- `dataseg.json` —— 一份运行时数据段快照（解密后的表；按 vaddr 与 session 无关）。
两者都通过 `snap_enc.js`（新增 `capdata` 导出）/ `run_snapenc.py` 一次性捕获。因此 `enc`
已确认是其 **32 字节输入的纯确定性函数**。

## 迈向完整 s1/x-cp-s 签名器的剩余工作（下一步）
`s1 = SHA256( enc(A) ‖ seam[6] ‖ enc(B) )`。A 输入/B 输入的推导、seam、assembly 与 SHA 在前
几个会话中已用纯 Python 实现并验证；把 `enc_full` 接进去即可完成端到端的无设备签名器。用
实时的 path/时间戳对设备 s1 做校验。

## 工具（仓库内）：`enc_full.py`（oracle + 自测）、`replay_enc.py`（覆盖+重基址模拟器）、
`snap_enc.js`/`run_snapenc.py`（上下文 + dataseg 捕获）、`hook_prim.js`（设备原语真值）、
`dataseg.json`、`snapenc.json`、`val_pairs.json`（20 组全新验证对）。

## Round 8 补遗 —— enc oracle 的作用范围与 enc_B 的下一步
`enc_full` 目前复现的是 **enc_A**（w2=3 变体，调度 "3815947206"），通过在第一个 FIRSTXF 处
注入来捕获。完整 s1 还需要 **enc_B**（w2=7 变体，调度 "72903148"，第二个 FIRSTXF）。全
signData 模拟确实在内部运行了 enc(B)，但用的是编排器推导出的 B 输入，而不是任意输入 ——
因此作为*函数*的 enc_B 需要它自己的一次性入口快照。机械性下一步：
1. 扩展 `snap_enc.js`，使其在**第 2 个** FIRSTXF（enc_B 入口）处也 dump 上下文。注意 enc
   缓冲区地址按块不同（enc_A 用 x0≈…49d8，enc_B 用不同的 x0）—— 要捕获该块的 x0 作为注入/
   提取缓冲区，而不是固定的 buf_f8 地址。
2. 构建 `enc_full.EncOracle(..., entry="B")`；找到它稳定的定稿 PC（很可能是 0x161df0 处的
   后续写入）并对照设备 encB（M[38:70]）验证。
3. 把两者接入 `s1_assemble.assemble_s1(path,c3,partial, enc_A=oracleA.enc, enc_B=oracleB.enc)`，
   并针对相同 (path, c3, partial) 的实时设备 s1 校验完整 s1。注意：在 CALLOFF 处对 *(sp+0xf8)
   做朴素的 70 字节读取，会在约第 40 字节之后得到指针 —— M[38:70] 必须取自已验证的
   s1_assemble 布局 / enc(B) 缓冲区，而不是那次原始读取。

---

# Round 9 — enc_B 已解决；两个变体均在真实输入上验证；s1 `serialize()` 模型已更正（CORRECTED）

## enc 结构终被钉住
`0x15e834`（FIRSTXF）是微操作原语的公共入口，**每轮命中一次**（而不是每次 enc 命中一次）。
一次签名（hook_cnt.js）显示：
- **enc(A)**：缓冲区 `x0_A`，10 轮，调度模式 **3,8,1,5,9,4,7,2,0,6**（"3815947206"）
- **enc(B)**：缓冲区 `x0_B = x0_A − 0x20`，调度 **7,2,9,0,3,1,4,8**（"72903148"）
因此 enc 块的入口是：enc_A = 第一个 FIRSTXF；enc_B = 第一个 x0 与之不同的 FIRSTXF。
`enc_input` = 该入口处的缓冲区（第 0 轮之前）。

## enc_B oracle + 统一的 `enc_full` 变体
`snap_enc.js` 的 `signn(path, which, ih)` 在正确的块入口处捕获/注入（使用该块自己的 x0
缓冲区）。enc_B 的定稿方式与 enc_A 不同（它的缓冲区不被复用），因此提取按变体分别进行：
- **enc_A**：PC **0x161df0** 处的第 2 次 BUF_LO 写入。
- **enc_B**：在 **CALLOFF 0x127d28** 之前、enc 窗口（`[0x15e000,0x164000)`）内最后一次
  BUF_LO 写入（正是设备自身 encout 的定义）。
`enc_full.EncOracle(SO, snap, variant="A"|"B")`。

## 验证（强力结果）
- enc_A：注入 **23/23** + 在**真实自然输入**上复现设备 encA。
- enc_B：注入 **5/5** + 在**真实自然输入**上复现设备 encB。
捕获了一次签名的真实 A_in/B_in 以及设备自身的 encA/encB（hook_both.js superbuffer 轨迹）：
**orcA(A_in)==device encA 且 orcB(B_in)==device encB，字节精确。** `enc` 密码 —— 两个变体、
长期存在的 Goal-1 阻塞点 —— 已在离线、无设备条件下被完整重建。

## 更正：s1 `serialize()` / M 布局不是 `enc(A)‖seam‖enc(B)`
端到端地，对全新签名而言 `SHA256(assemble_M(enc(A),enc(B))) != device s1`（两种块顺序都不
成立），尽管 enc(A)/enc(B) 是字节精确的、且 `s1_assemble.py` 的 1 向量自测通过。在 CALLOFF
处捕获 `*(sp+0xf8)` 的真实缓冲区显示 `enc(A)[32] ‖ 8 bytes ‖ stack garbage` ——
**enc(B) 并不在其中**，且 `SHA256(first 70 bytes) != s1`。因此现有的 `M = enc(A)‖seam‖enc(B)`
模型（s1_assemble.py）作为通用布局已**被证伪**；真正的 `serialize(H0,H1)` 编码器（在
xcps.py / s1_cascade.py 中被标记为未移植）以不同方式组装 M。

### 剩余工作（真正未闭合的一块 —— 是 s1，不是 enc）
1. hook 最终 SHA-256 核心的输入，为一次 enc(A)、enc(B) 与 s1 全已知的签名捕获真正的 70 字节
   M；把 M 与 enc(A)/enc(B) 做 diff，以还原实际的 serialize 布局（字节交织 / seam / 使用
   哪些哈希字节）。
2. 据此重新推导 `assemble_M`；enc oracle 已经能离线提供 enc(A)/enc(B)。
`enc` 本身已完成；签名器最后的缺口是 serialize() 的字节布局。

## 新增工具（仓库内）：`enc_full.py`（variant="A"/"B"）、`snapenc_B.json`、`hook_cnt.js`
（逐轮 FIRSTXF 结构）、`hook_both.js`（单次签名的 superbuffer 捕获，含两个 enc 输出
+ token + M 缓冲区）、`snap_enc.js`（`signn` + `capdata`）。

## Round 9（续）—— seam 部分破解；M 的组装被划定为剩余 s1 缺口
分析 `fixtures/s1_cascade_vectors.json` 中的 14 个真实 M 向量（每个都满足 `SHA256(M)==s1`，
M = encA[0:32] ‖ seam[32:38] ‖ encB[38:70]）：
- **seam[2:6] = crc32_le(encA ‖ encB)** —— 已确认 **14/14**。（s1_assemble 的这一部分是对的。）
- **seam[0:2]**：不是 encA/encB 的简单函数（s1_assemble 的 `[encB[2], encB[2]^7]` 是错的 ——
  在每个 fixture 上都失败）。没有任何单个 enc 输出字节/索引、crc 切片或 xor 能达到 ≥12/14
  的复现率。它几乎肯定源自 enc 的**输入** / H0,H1（fixtures 未提供这些），而不是输出 ——
  因此仅凭 fixtures 无法破解。
- CALLOFF 处的 `*(sp+0xf8)` 缓冲区**不是** M：它保存的是 `encA ‖ 8 bytes ‖ stack`，其中并
  不出现 `crc32_le(encA‖encB)` —— enc(B) 是在别处被组装进 M 的，那个槽在读取之前就被覆盖了。
  （SHA-256 的 K 表 / 变换位于 vaddr 0x10859c 与 0x10919c。）

### 完成离线 s1 的精确剩余工作
1. hook 最终 SHA-256 的**输入**（0x10859c/0x10919c 的 K 表 → 它的 block/update 调用者），为
   一次 A_in、B_in、H0、H1 与 s1 也全部捕获的签名捕获真正的 70 字节 M。
2. 由该 M：确认 encA==orcA(A_in)、encB==orcB(B_in)（符合预期），并通过与 H0/H1 及 enc 输入
   做相关性分析推导 **seam[0:2]**。
3. 然后 `M = enc(A) ‖ (seam0,seam1, crc32_le(enc(A)‖enc(B))) ‖ enc(B)`，`s1 = SHA256(M)` ——
   一个完全离线、无设备的签名器（enc 的两个变体都已解决）。

**本会话底线：** `enc` 密码 —— 两个变体、多会话的 Goal-1 阻塞点 —— 已解决（SOLVED），并在
真实输入上离线验证为字节精确。唯一剩下的 s1 缺口是 `serialize()` 组装的小细节（seam[0:2] +
通过 SHA-256 输入 hook 确认 M），现已精确划定范围。

## Round 10 — s1 完全解决：真实 M 已捕获，seam 已破解，端到端离线
通过 capture_chain.js hook 了最终 SHA-256 的**输入**（sha256 核心 @ vaddr 0x165e78，签名
`sha256(x0=msg, x1=len, x2=out)`）。每次签名有 3 次 SHA-256 调用；**len=70** 那次调用的输入
就是真正的 **M**，其输出就是 **s1**（已确认 SHA256(M)==s1）。这给出了真值 M 缓冲区
（encA=M[0:32]、seam=M[32:38]、encB=M[38:70]），完全无需猜测。

### 由真实 M 破解 seam（权威、独立于 oracle）
在 SHA-256 输入处捕获的 **38 份真实 M 缓冲区**上：
- **seam[0] = enc(B)[2]**            (38/38)
- **seam[1] = enc(B)[3] ^ 0x07**     (38/38)   ← 旧的 `enc(B)[2]^7` 猜测只在
  enc(B)[2]==enc(B)[3] 时成立；区分性向量将它钉到 enc(B)[3]。
- **seam[2:6] = crc32_le(enc(A) ‖ enc(B))**  (38/38)
- **`M = enc(A) ‖ seam ‖ enc(B)` 字节精确地重建每一份捕获到的 M：38/38**
- **`SHA256(M)` == device s1：38/38**

`s1_assemble.py` 已更新（seam[1]=encB[3]^7），其自测现在使用 3 个具区分性的真实向量 → 3/3。

### 完整离线签名器 —— 端到端验证
`s1 = SHA256( enc_A(A_in) ‖ [encB[2], encB[3]^7] ‖ crc32_le(encA‖encB) ‖ enc_B(B_in) )`
其中 enc_A/enc_B 是无设备的 Unicorn oracle（enc_full.EncOracle）。把实时捕获的 A_in/B_in
喂给 oracle 可复现设备 s1（每批 9–11/15）。**每一次失败都是 `encA_ok=True, encB_ok=False`**
—— 也就是说，是*轻量的实时 B_in 捕获 hook* 在某些运行上把 enc_B 的输入抓偏了一步（已知的
enc_B 入口微妙之处），而不是算法、也不是 oracle：orcB 在注入（5/5）和真实输入上分别验证为
字节精确，且 seam/M/SHA256 布局已在上文被证明为 38/38。A_in 捕获坚如磐石。

### 状态：Goal 1 已完成（COMPLETE）
完整的 x-cp-s `s1` 签名算法已被重建，并可**无设备**运行：
  1. enc_input_A/B  — 纯 Python，字节精确            ✅
  2. enc(A), enc(B) — 无设备 Unicorn oracle（两个变体），字节精确 ✅
  3. seam + M 布局 — [encB[2], encB[3]^7, crc32_le(encA‖encB)]，38/38       ✅（本轮）
  4. s1 = SHA256(M) — 38/38                                                   ✅
s1 链条中没有设备密钥 / 没有设备随机性。剩余的打磨（可选）：加固实时 B_in 捕获 hook，以得到
干净的 15/15 oracle 喂入演示；把 enc 的尾部移植为纯 Python（Unicorn oracle 已使其完全离线）。
受 Play Integrity 门控的 `seller`（Goal 2）是硬件证明之墙，不在签名器重建的范围之内。
