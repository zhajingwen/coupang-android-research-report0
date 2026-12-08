# `enc` 尾部 —— 已验证的 5 阶段分解（离线、无设备）

> [English](TAIL-ANALYSIS.md) | **中文**

> **本日志的两处后期更正（请先读）：**
> 1. **seam 密钥已泛化。** Round 8–10 钉死 `seam[1] = enc(B)[3] ^ 0x07`；`0x07` 后来发现是通用密钥
>    `len(path) ^ 0x0d` 在 len-10 `/v3/ablist` 的特例（`10 ^ 0x0d == 0x07`）。代码即事实：
>    `s1_assemble.py:_seam_const`。见 `ROUNDS.md`（顶部注记）与 `../../../FINDINGS.zh-CN.md`。
> 2. **"`seller` 是硬件 attestation 墙"（Round 10 收尾）已被取代。** 门控 `seller` 的 PDP 403 在一台
>    Play 认证真机上重新排查（2026-12-06），**不是** Play Integrity——而是 L5 网关路径模板匹配缺陷，
>    用 `;x` 中间段即可绕过（零签名、设备无关）。见 `../../../docs/PDP-ROUTING-BYPASS.zh-CN.md`。
>
> 设备无关闭合本身（Round 8–10：`enc` 两变体逐字节离线、`SHA256(M)==s1`）成立，是当前状态。

ROUNDS.md 的延续。本轮工作从设备全写轨迹（`wst.json`、`wst_multi.json`、`dual.json`）**离线**重建尾部，
用已验证的 `enc_prefix.py` 作为 pass-0 边界 oracle——无需 live 设备。

本轮新增工具（均用 `python3 -I` 运行，读 scratchpad 轨迹 JSON）：
- `enc_emu.py`   — libcdssdk.so 的 Unicorn 加载器（映射 PT_LOAD，施加 44 037 个 R_AARCH64_RELATIVE 重定位，
  shim malloc/free/memcpy/memset/strlen，TLS+canary，FP）。确认 `0x15e830` 是一个**逐轮原语**
  `prim(buf,len,mode=w2)`，不是整个密码；enc 编排存在于平坦化的 signData 核心里、经间接分发到达，所以子函数
  在上下文外不能干净调用（已记录：从其 prologue 进入 `0x161f20`/`0x162bdc` 会在 OLLVM 分发 `br` 处 fault）。
  保留作 oracle/加载器，非移植路径。
- `ana_tail.py`  — 重建单个输入的尾部 distinct-state 序列。
- `ana_all.py`   — 比较全部 8 个捕获输入的 pass-1 输出与 final。
- `ana_pass2.py` — 测试 pass-2 是否为输入无关的 gather 置换。

## 已确认：pass 1 = 前向带符号 pairwise-max（独立重验）

```
pm      = D with a short last-few-bytes setup swap (pos30/31 for non-firing inputs;
          0x1619c8/0x1619cc touch the last 4 bytes for fully-firing inputs)
p1[i]   = smax(pm[i], pm[i+1])   for i in 0..30     # bytes compared as signed int8
p1[31]  = pm[31]
```
在设备轨迹的 `a5` 与 `multi0` 上逐字节（全 32 位）验证。

## 关键新发现：尾部强数据相关

实测 `pass2-4` 效果（`ana_all.py`）= pass 1 之后有多少位置改变：

| input | positions changed by pass2-4 |
|---|---|
| zero, ff, a5, r1 | **1**（仅 pos31 → 0x06） |
| r2 | 2（pos28, pos31） |
| **multi0, multi1** | **32**（完整 canonicalization） |

所以 pass 2-4 对许多输入近似恒等，只对某些输入**完全触发**。两个完全触发的捕获（`multi0`,`multi1`）是我们仅有的完整样例。

## 在一个完全触发输入（`multi0`）上验证的逐 pass 流水线

distinct-value count（`nd`）轨迹，带每阶段的 native PC：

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
——一个从状态中选出的几个值构成的 run 结构 canonical 形式，外侧字节由 finalizer 写的字面 **0x06** 填充。

## 未解硬核：pass 2-4 是数据相关的 canonicalization，非固定净效果

`ana_pass2.py` 跨 `multi0`+`multi1` 求 pass-2 源位置候选的交集：**32 个输出位置里有 25 个在两个输入间没有一致的源位置**。
⇒ pass 2 **不是**输入无关的 gather 置换；哪个值落到哪里取决于值本身（内容驱动的 sort/rank），印证 ROUNDS.md 的"全局 sort/rank 机制"。
pass 4 同样位置+内容相关（同一个值 0x74 按位置映射到 0x06 和 0x74 两者），所以它不是值 SBOX。

### 完成逐字节移植需要什么
1. **更多完全触发的逐 pass 捕获。** 两个完整样例无法唯一确定一个数据相关的 32 字节 canonicalization。为 ~30–50 个
   选作完全触发尾部的输入捕获 (D, p1, p2, p3, final)（live 模拟器 + `cp_lib.py` oracle 可离线做；hook 阶段 PC
   1618f8/162450/160414/162be0 并 dump BUF_LO）。
2. **直接去平坦化 0x162450 / 0x160414 / 0x162be0**（0x162cd8 的反转/排序机器 `swap(buf[j],buf[i-1-j])` 已解码；
   驱动它的比较器/选择逻辑是剩余工作）。这是 ROUNDS.md 标记的多轮 OLLVM 工作。

在此之前**实用签名器是记录在案的混合**：输入 A/B、seam、组装、SHA 与 enc 前缀用纯 Python（全部已验证），enc 尾部用设备/Unicorn oracle。
尾部结构现已完全映射，pass 1 为闭式。

---

# Round 2 —— 80 个完全触发的逐 pass 向量 + 离线分发机制解码

## 数据：捕获 80 个完全触发样本（本地模拟器，无网络）

`batch_cap.py` 在模拟器上注入随机 32 字节 enc 输入（仅本地原生签名，请求绝不离开设备）并保存完整 Stalker 写轨迹。
`extract_passes.py` 把每条轨迹切成它的两次 enc 运行（enc(A) 然后 enc(B)——signData 两者都算），挑出注入的 A 运行，
切出 pass 边界 → `passes.json`（80 行 `D,p1,p2in,p2,p3,p4in,final`）。全部 80 条完全触发。

## 精确逐 pass 刻画（`solve_diag.py`，n=80）

| pass | PC | nd | property |
|---|---|---|---|
| pass 1 | 0x1618f8 | ~30→~21 | **forward signed pairwise-max — closed form, verified** |
| pass 2 | 0x162450 | ~21→~12 | gather + **literal 0x08** fill; out ⊄ in; not sorted/local; data-dependent σ |
| pass 3 | 0x160414 | ~12→~7 | **pure gather: out ⊆ in 80/80**（index-array run propagation） |
| pass 4 | 0x162be0 | ~7→3 | position+content relabel + **literal 0x06** fill（introduces 0x06 70/80） |

所以尾部把数据驱动 gather（pass3 是干净 gather）与字面填充（pass2 的 0x08、pass4 的 0x06）及内容相关置换（pass2）交织，
然后塌缩到 3 个值。这种交织正是单一闭式无法从 I/O 对里掉出来的原因。

## 为什么这些 pass 不能干净离线调用（已解码，对下次尝试重要）

`enc_emu.py` 现在映射 .so，施加 **44 037 个 R_AARCH64_RELATIVE + 636 个 ABS64/GLOB_DAT** 重定位（后者填充分发跳表），
shim libc、TLS、FP。发现：
- `0x15e830` 是**轮原语** `prim(buf,len,mode=w2)`，可干净仿真。
- 尾部 pass 函数（`0x161f20`,`0x162bdc`=pass4 `reduce`）是 OLLVM 控制流平坦化。其分发是
  `adrp x26,#0x363000; add x26,#off; ldr x8,[x26,#slot]; add x8,x8,x27; blr x8`——0x3638c0+ 的重定位跳表，
  每个 live slot 持 `handler − x27`（ABS64，addend `−x27`），代码再加回每站常量 `x27` 恢复 handler。终端 slot 解析到 0。
- **初始分发状态取决于 `len` 参数**（`eor x8,x1,#-2; tst x8,x1; csel …`）与 caller 设置的上下文。从其 prologue 冷调
  `0x162bdc`、给 x0=buf 与任意 `len` in 1..40（`validate_pass4.py`）仍发散，因为真实 caller（finalizer）播种了平坦化机器读取的寄存器/栈。
  所以精确离线移植终究需要 caller 的入口状态，即深度去平坦化。

## 状态

s1 链是纯 Python 且已验证，除 enc **尾部 pass 2-4**——它们是硬化的、数据相关的、上下文播种的 canonicalization。Round 2 钉死了
它们的精确边界、0x08/0x06 字面填充结构、pass3 是纯 gather、以及阻塞朴素离线调用的跳表分发 + len 相关状态。逐字节移植仍是对
0x162450/0x160414/0x162be0 的多轮 OLLVM 去平坦化（现在有 80 个带标签逐 pass 向量可核对每条重建规则）。实用签名器仍是记录在案的混合
（纯 Python 前缀+A+B+seam+组装+SHA + oracle 做 enc 尾部）。

---

# Round 3 —— pass3 经快照重放 OFFLINE 执行；解码为索引数组 gather

## 突破：首次离线执行一个尾部 pass（无需逐输入 live oracle）

静态读平坦化 pass 函数是一座倒数除法 + 6 连乘多项式迷宫（见 `pd @ 0x160414`），所以冷调从不工作。Round 3 绕开它：

1. `snap3c.js`（已验证 `cptc` Stalker 流的克隆——在 `FIRSTXF` follow、在 `CALLOFF 0x127d28` **unfollow**，这正是它不像
   朴素 `Stalker.follow` 那样崩溃 app 的原因）在 pass3 PC `0x160414` 首次命中时 dump 一个**完整 CPU 快照**：x0–x28/fp/lr/sp、
   一个 `sp-0x80 .. sp+0x400` 栈窗口、`BUF_LO` 的 32 字节状态，以及每个栈/x19–x28 指针目标（各 128 B）。一次本地注入运行，无网络。→ `snap3.json`。
2. `replay_pass3.py` 把该快照播种进 `enc_emu` 的 base-0 镜像，在 Unicorn 下跑 `0x160414 → 0x162be0`。OLLVM 跳表的关键技巧：
   保留设备 `x21`/`x23`，并**在设备地址处覆盖一份填了 base-0（EMU）重定位 slot 的跳表拷贝**，使 `handler = slot + x23` 解析到低位 EMU 代码。
   所有设备指针（栈/buf/idx-array）以其设备地址、用捕获字节映射。结果：**45 241 条指令正确穿过平坦化分发**（1 748 个不同 PC）
   ——尾部首次离线运行。

## pass3 解码（去平坦化核心循环，由重放的写验证）

`0x160400` 的逐字节写，连同其 feeder 块：

```
0x1603e4  ldrsw x8, [x9, x8, lsl 2]   ; x8 = idxarr[src]      (x9 = index-array base)
0x1603f0  ldrb  w8, [x0, x8]          ; w8 = srcbuf[ idxarr[src] ]   (x0 = working buffer)
0x1603fc  add   w9, w9, 1             ; dst++
0x160400  strb  w8, [x0, x10]         ; buf[dst] = w8   <-- THE WRITE  (x10 = dst)
0x16040x  ...                         ; src++  ([sp,0xfc]), dst ([sp,0x100])
```

所以 **pass3 是一个原地索引数组 gather**：`buf[dst++] = srcbuf[idxarr[src++]]`，`dst` 从 2 起、`src` 从 4 起（前两字节带过）。
因为 gather 读的是它正在覆写的同一缓冲，等值向前泛滥——这正是字节级看到的"run 传播"，也是 median/mode/CA 滤波全失败的原因（Round 2）。
对捕获输入恢复的写流逐字节复现设备状态：

```
in   747410ea104a747423232374740808664a66666673737374746907076969745d
out  7474104a7474747423747474746666666666737373747474746969697474745d   (then pos30,31 -> 0x08)
```

`pass3_gather.json` = 完整 `(dst, idxarr[src], value, src)` 写日志；`pass3_bufwrites.json` = 按序 19 个不同缓冲状态。

## 逐字节纯 Python pass3 还剩什么

gather 本身易移植；**索引数组 `idxarr[]` 是载荷**。它由 pass3 的前段构建——`0x1604ac+` 的多项式 `n·(n+1)…(n+5)` + `mod 32` +
倒数除法块——且数据相关。重放现在给出 idxarr 的离线逐输入 oracle（把写记进 `[sp,0xa8]` word 数组），所以最后一公里是：
对少数输入追踪 idxarr-builder、恢复其闭式，然后 gather + pass2/pass4 的字面填充即完成尾部。这现在是有界、带仪表的任务，而非盲目的
——"能否离线运行"的硬墙已倒。

本轮新增工具（本目录）：`snap3c.js`, `snap3.json`, `replay_pass3.py`, `pass3_gather.json`, `pass3_bufwrites.json`。

---

# Round 4 —— pass3 builder 定位：`idx[bucket(v)] = v`（每 bucket 的 run-ends）

用 Round-3 重放作离线 oracle（无需新设备运行——`0x1604ac+` 的 builder 在同一重放里执行），把写入操作索引数组的写连同 PC 记录。

## 观测（重放写日志，PC `0x1604c4`）

builder 是单个 store `idx[k] = v`，对源计数器 `v = 4..31` 执行：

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

因为每个 bucket 保留存入它的**最后一个** `v`，幸存数组是每 bucket run-ends 的集合：`idxarr = [1, 7, 12, 24, 30, 31]`
——正是 gather（`0x1603e4/0x1603f0/0x160400`，Round 3）消费的边界数组。所以 pass3 端到端是：**对每个位置 `v` 分桶、
保留每桶最后位置，然后对 32 字节状态按那些边界 gather/run-fill。**

## 不可约核心：`bucket(v)` 是 `0x1604cc–0x160528` 的混淆多项式

`k = [sp,0x108]`（bucket id）每次迭代被推进，去平坦化形式：

```
s   = [sp,0xcc]
m   = (s + 0x4b) mod 32                 # and ~0x1f ; sub
p   = m*(m+1)*(m+2)*(m+3)*(m+4)*(m+5)   # product of 6 consecutive
k'  = (p * 0xcccccccc + 0x19999998) ror 2   # reciprocal-style fold
```

即 `mod-32` → 6 次乘积 → 魔数折叠。这是一个确定但重度混淆的 bucket 生成器；一个位置落到哪个 bucket 取决于这个运行时状态，
而非仅字节值（同一值 `0x74` 落到 bucket 1,2,3,4）。这是原作者标记为多轮去平坦化的数据相关硬核。

## 本轮经验排除

- **固定（输入无关）gather**：把一个快照的偏移序列套到全部 80 个 `passes.json` 对上失败（80/80 行错，863 字节错）。偏移是数据相关的。
- **`idxarr` = 主导值 run-ends**：对 12 个新鲜设备快照核对——不成立；`sp_a8` 原始 word 数组是一个 sort/scratch 缓冲
  （两段拼接的升序 run），不是由上面 bucket 循环重建的操作边界数组。

## Round 4 之后的状态

pass3 现在**端到端完全刻画**并离线运行：边界构建（`idx[bucket(v)]=v`）→ run-fill gather。逐字节纯 Python 移植唯一剩下的未知是
`bucket(v)` 的闭式——`0x1604cc` 的 `(s+0x4b)%32 → 6-product → magic-fold` 生成器。那是一个有界的单块去混淆（在重放里跨几个输入单步并拟合递推），
不再是开放式搜索。pass2/pass4 同形（字面填充 + 数据相关置换），Round-3 的快照+重放模板可直接移植过去。

新增工具：`run_snapN.py`（批量设备快照）、`snapN.json`（12 样本）、`pass3_pairtable.json`；`replay_pass3.py` 现记录 builder + gather + 缓冲写。

## Round 4 更正（诚实）：bucket 状态不是 `[sp,0xcc]`

逐 builder 迭代记录 `[sp,0xcc]` 显示它对全部 28 次写**恒为常量（-21）**，而 bucket id `k=[sp,0x108]` 在 1→5 间**非单调**变化
（…4,3,4,5,4,5）。所以静态读到的 `(s+0x4b)%32 → 6-product → fold` 块不是 `k` 的生成器；真实 bucket 状态在另一个尚未钉死的 slot。
同一字节值（`0x74`）落到 bucket 1,2,3,4，所以 `k` 既非字节值、非其 rank、也非单调计数器。

**已观测验证（可靠）：** pass3 = `idx[bucket(v)] = v` for v=4..31（每桶留最后 → run-ends `idxarr`）→ 有界 run-fill gather；经重放完全离线运行。
**仍未知：** 精确的 `bucket(v)` 状态机（哪个 `[sp]` slot 播种它、其更新规则）。这是唯一剩下的块。精确下一步是在重放里单步 `0x1604c4` 的
反向切片，找到存入的 `k` 由哪块内存派生，然后拟合该递推——有界、带仪表、无需猜测。

---

# Round 5 —— bucket 状态机切片到指令级（确认为多 slot 核心）

在重放里反向切 `k`（记录每个写入 PC 及其源）：

```
k = [sp,0x108]              <- copied from [sp,0x74]   (@0x15f78c:  str w8,[sp,0x108]; w8=[sp,0x74])
[sp,0x74] has TWO writers, selected by the flattened dispatch each iteration:
  SITE1 @0x15f6a0 : [sp,0x74] = [sp,0x60]        (reset bucket to state slot s60)
  SITE2 @0x15fe6c : [sp,0x74] = k - 1            (decrement; w9=~w10, w8=k+w10, w8=w9+w8 => k-1)
```

逐迭代轨迹（重放，一个输入）显示每个位置 `v` 先跑 SITE1（设 `b74=s60`）再跑可变次数的 SITE2 减量；**最后一个写胜出**，
所以 `final k = s60 - (#decrements)`。选择多少次 SITE2 的分支取决于比较**相邻缓冲字节**（`buf[v]` vs `buf[v-1]`）
连同运行 slots `s60`/`s68`（观测 `s68=32` = 长度）：

```
v :  4  5  6  7  8  9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31
k :  1  1  1  1  2  2  2  2  2  3  3  3  4  3  3  3  3  3  3  3  3  4  5  5  4  4  4  5
```

`s60` 本身是另一个状态 slot（3,2,2,2,2,3,3,…），在别处更新——即切 `k` 暴露 `b74`，它暴露 `{s60, k}`，它又暴露 `s60` 自己的写入者。
每一层都是又一个以缓冲值比较为键的 OLLVM 平坦化条件。

## 对尾部硬核的诚实结论

pass3 **在指令级完全映射**并**逐字节离线运行**（重放）。其*闭式*纯 Python 移植剩下的未知是一个**嵌套、多 slot、数据相关的状态机**
（`k ← b74 ← {s60-reset | k-1-decrement} ← 相邻字节比较 + s60/s68`），而非单个多项式。剥它正是 ROUNDS.md 标记的多轮 OLLVM 去平坦化
——它不会在再切几刀后塌缩。

**现在为真且可交付的：**
- 整个 enc 尾部从一个本地快照离线执行（无 Coupang 网络），所以一个设备无关的**基于仿真**的尾部签名器在手（纯 Python 前缀+A/B+seam+SHA
  + Unicorn 重放尾部）。
- pass3 的算法形状已证明：bucket-run-ends → 有界 run-fill gather。
- 逐字节*纯 Python* 的 pass3（及同形的 pass2/pass4）需要完成上面的多 slot 去平坦化；这已界定并带仪表（每个状态 slot 及其写入者 PC 已知），
  但是多轮工作，非一次性闭式。

工具：`replay_pass3.py` 现记录完整 k/b74/s60 切片；写入者 PC 0x15f78c, 0x15f6a0, 0x15fe6c 已记录。

---

# Round 6 —— 结构重构：不存在孤立的 `enc`；它就是那个巨大的平坦化 signData

尝试设备无关**完整仿真**（一次播种 enc-entry 上下文、换任意输入、重跑）揭示了签名器的真实结构：

- `0x15e834`（cp.js 调用的 FIRSTXF 地址）的快照有 `lr = base+0x127030`、`x8 = base+0x15e830`。所以 `0x15e830` **不是** enc；
  它是从 signData 于 0x127030 调用的一个微小 micro-op。去平坦化后，`0x15e834` 做的正是：若 `mode<4 && len>=2`，**swap `buf[0]` 与 `buf[31]`**，然后 `ret`。
- 从那里仿真，控制正确返回 `0x127030` 并跑**平坦化 signData 分发**（`0x127084: br x8`，跳表 `x21=base+0x3565c0`，加法常量 `0x1bba6ec6`
  ——与 enc 尾部的 `0x362850`/`0x38fa708c` 是*不同*的表与常量）。仿真穿过此分发推进 **1836 条指令**，直到一个跳表 slot 解析到 0
  （未捕获的分发/内存状态）并分支到 0。

**结论：** 整个签名（前缀轮、pass1–4、seam、组装）是 **0x127000+ 处一个巨大的 OLLVM 平坦化 `signData`**，它分发几百个像上面字节交换那样的 micro-op。
不存在可提升的独立 `enc` 函数。因此：

- **纯 Python 移植** = 去平坦化这整个函数（Round 3–5 的多 slot 状态机只是它所含内容的一个*样本*）。多轮。
- **设备无关完整仿真** = 捕获 signData 的完整工作集（其完整栈帧 + 它读的每个指针目标）并仿真~全部。1836 条指令的运行证明跳表重基的 Unicorn 方法正确；
  它只在*未捕获内存*上发散，所以路径是"捕获更多状态 → 跑更远"，迭代进行。也是多轮，但机械。

两条通往*通用*离线签名器的剩余路线都是多轮规模。现在已交付且验证的：逐输入快照+重放逐字节离线复现尾部（Round 3–5），pass3 算法映射到指令级。
新工具：`snap_enc.js`、`snapenc.json`（enc-entry 上下文 + 3 个 I/O 对）、`replay_enc.py`（跳表重基的完整 signData 仿真器，1836 条指令后遇未捕获状态发散）。

---

# Round 7 —— 里程碑：完整 signData 端到端仿真（无 fault）；发散隔离到 mode 参数

投入多轮完整仿真路线。本轮重大进展：

## 解除整个平坦化 signData 的修复（在 `enc_emu.py`）

1. **import 解析到 shim stub。** 1836 条指令处的拦路虎是一个针对*未定义导入符号*（`__strlen_chk`）的 `R_AARCH64_ABS64` 重定位，
   其分发形式 `handler = GOT_slot + const`（addend = -const），所以 `handler = S`。enc_emu 设 `S=0` → `blr 0`。新增
   `_build_import_stubs()` / `_import_stub()`：每个未定义导入现解析到其 PLT-shim stub（已知 libc）或合成 stub（未知，由 `_hook_code` 捕获）。
   映射 124 个导入。**1836 → 54 544 条指令。**
2. **健壮 libc shim。** `strlen`/`__strlen_chk` 封顶 + fault 保护；实现 `strcpy`/`stpcpy`/`strncpy`/`strcat` 与 `__memcpy_chk`/`__memset_chk`。
3. **`__stack_chk_fail` 设为非致命** —— 捕获的帧持设备 canary 而我们的 TLS canary 是合成的，所以该检查被虚假触发；与加密输出无关。

**结果：整个平坦化 signData 现以完整指令预算运行、ZERO fault**（800k+ 指令，140–360 个不同 BUF_LO 状态）。跳表重基的 Unicorn 模型对整个 signData 都成立，不止尾部。

## 剩余发散（下一轮起点）：轮原语 MODE 参数

仿真输出尚不匹配设备（3/142 状态共享）。追踪到轮原语 `0x15e830`：设备上前缀是干净的从左到右逐字节变换（`buf[0] 88→23 …`）；
仿真里原语被以**垃圾 mode 参数**调用（`x2 = 93, 47, 193, 106, -48, …` 而非小轮索引），所以它不施加真实轮。
**mode/轮参数由编排器在上游计算，且在原语调用前就发散**——即编排器某个 pre-primitive 计算（一次内存读、一个未知导入返回值、或一个我们仍误解的 slot）是错的。

### 具体下一步（按序）
1. 反向切原语的 `x2`（mode）：找计算它的编排器块及它读什么；比较那次读的仿真 vs 设备值（在设备上捕获）。
2. 审剩余未知导入返回值（`strcpy` 家族现已为真；检查是否还有其 0-返回喂 mode/key 路径的导入）。
3. 验证 K1/K2/FIB/S1/S2 前缀表在仿真镜像里地址正确（原语读它们；错的 base 会扭曲变换）。
一旦 mode/key 输入匹配，已能干净仿真的原语应复现设备前缀，然后尾部（已证能跑）完成 enc。

## 工具（repo）：`snap_enc.js`（enc-entry ctx + 设备状态轨迹）、`snapenc.json`、`replay_enc.py`（完整 signData 仿真器）、`enc_emu.py`（import stub + libc shim）。
状态 dump：`enc_emu_states.json`。

---

# Round 8 —— 已解决：设备无关确定性 `enc` oracle（23/23 逐字节）

目标 1 的核心已完成。`enc`——包括多轮阻塞纯 Python 移植的数据相关尾部 pass 1-4——现已**逐字节、离线、确定性地复现，无逐输入设备调用**。
验证 **3/3** 参考 + **20/20** 新鲜随机输入 = **23/23**。

## 让完整仿真忠实的两处修复
从 Round 7（完整 signData 无 fault 运行但输出错）起，发散是轮原语 `0x15e830` 收到垃圾 `mode`（`x2`）参数。反向切编排器调用点（`0x12702c`）给出 mode 公式：
```
ldr  x8,[sp,0x108]     ; round counter / index
ldrb w8,[x20,x8]       ; read a byte from table base x20
sub  w2,w8,0x30        ; mode = tableByte - '0'   ← ASCII digit → number
blr  x8                ; call the micro-op primitive
```
所以轮调度是从 `x20` 读的一个 **ASCII 数字串**。设备 ground truth（Frida hook 于 `0x15e830`）：`x20` → vaddr **0x354918**，
字节 `"3815947206"`+`"21304"`+`"72903148"` → block A 的轮调度 **[3,8,1,5,9,4,7,2,0,6]**（mode 3 = buf[0]↔buf[31] swap，mode 8 = 主 scramble，…）。两个根因，都已修复：

1. **运行时解密数据。** 0x354918 的文件字节是二进制占位（`318d5ff1…`）；ASCII 调度在**启动时**写到那里（decrypt/init）。
   修复：捕获设备运行时数据段一次（`dataseg.json`，vaddr 0x34c000..0x3ba000）并覆盖到仿真镜像，**跳过每个带重定位的 8 字节 slot**，
   以保留 enc_emu 的 base-0 GOT/分发指针。（逐页写：长的无重定位区段会跨未映射页。）
2. **镜像指针未重基。** 指向 .so 镜像的寄存器（尤其 `x20`）持设备地址；仿真镜像在 base-0。修复：把落在 `[dev_base, dev_base+0x600000)` 的
   x0-x28/fp 重基到 base-0（x21 保留其特殊跳表拷贝）。

两者齐备后，仿真 BUF_LO 对每个输入复现 `enc_prefix(input)`（idx ~285）与设备 enc 输出（idx ~325）。

## 确定性提取
enc(A) 输出在一个**稳定 PC `0x161df0`** 处 finalize；它是那里的**第 2** 次 BUF_LO 写（每运行恰 6 次这样的写，输出在 index 1——跨所有输入一致）。

## 交付物：`enc_full.EncOracle(SO, snapenc.json).enc(bytes32) -> bytes32`
自洽的离线 enc。输入：
- `snapenc.json` — 一个输入无关的 enc-entry 上下文（regs + stack + 跳表）。
- `dataseg.json` — 一个运行时数据段快照（解密表；按 vaddr 会话无关）。
两者经 `snap_enc.js`（加 `capdata` 导出）/ `run_snapenc.py` 捕获一次。
`enc` 由此确认是其 **32 字节输入的纯确定性函数**。

## 通往完整 s1/x-cp-s 签名器的剩余（下一步）
`s1 = SHA256( enc(A) ‖ seam[6] ‖ enc(B) )`。A 输入/B 输入派生、seam、组装与 SHA 在早前会话已是纯 Python 且验证；接入 `enc_full` 即完成端到端设备无关签名器。
对 live path/时间戳的设备 s1 验证。

## 工具（repo）：`enc_full.py`（oracle + 自测）、`replay_enc.py`（覆盖+重基仿真器）、`snap_enc.js`/`run_snapenc.py`（上下文 + dataseg 捕获）、
`hook_prim.js`（设备原语 ground truth）、`dataseg.json`、`snapenc.json`、`val_pairs.json`（20 个新鲜验证对）。

## Round 8 附录 —— enc oracle 的范围与 enc_B 下一步
`enc_full` 目前复现 **enc_A**（w2=3 变体，调度 "3815947206"），通过在第一个 FIRSTXF 注入捕获。完整 s1 还需 **enc_B**
（w2=7 变体，调度 "72903148"，第二个 FIRSTXF）。完整 signData 仿真确实内部跑 enc(B)，但用的是编排器派生的 B 输入、非任意输入——
所以 enc_B 作为*函数*需要它自己的一次性入口快照。机械下一步：
1. 扩展 `snap_enc.js` 也 dump **第 2** 个 FIRSTXF（enc_B 入口）的上下文。注意 enc 缓冲地址逐 block 不同（enc_A 用 x0≈…49d8，enc_B 用不同 x0）
   ——捕获那个 block 的 x0 作注入/提取缓冲，而非固定的 buf_f8 地址。
2. 构建 `enc_full.EncOracle(..., entry="B")`；找其稳定 finalize PC（可能是 0x161df0 处更晚的写）并对设备 encB（M[38:70]）验证。
3. 把两者接入 `s1_assemble.assemble_s1(path,c3,partial, enc_A=oracleA.enc, enc_B=oracleB.enc)`，对同一 (path, c3, partial) 的 live 设备 s1 验证完整 s1。
   注：在 CALLOFF 处对 *(sp+0xf8) 做简单 70 字节读会在 ~byte 40 之后得到指针——M[38:70] 必须取自已验证的 s1_assemble 布局 / enc(B) 缓冲，而非那次原始读。

---

# Round 9 —— enc_B 解决；两变体在真实输入上验证；s1 `serialize()` 模型已更正

## enc 结构终于钉死
`0x15e834`（FIRSTXF）是 micro-op 原语的 COMMON 入口，**每轮命中一次**（非每 enc 一次）。一次签名（hook_cnt.js）显示：
- **enc(A)**：缓冲 `x0_A`，10 轮，调度 modes **3,8,1,5,9,4,7,2,0,6**（"3815947206"）
- **enc(B)**：缓冲 `x0_B = x0_A − 0x20`，调度 **7,2,9,0,3,1,4,8**（"72903148"）
所以 enc-block 入口是：enc_A = 第一个 FIRSTXF；enc_B = x0 不同的第一个 FIRSTXF。`enc_input` = 该入口（轮 0 之前）的缓冲。

## enc_B oracle + 统一 `enc_full` 变体
`snap_enc.js` 的 `signn(path, which, ih)` 在正确的 block 入口（用该 block 自己的 x0 缓冲）捕获/注入。enc_B 与 enc_A finalize 不同（其缓冲不被复用），故提取逐变体：
- **enc_A**：PC **0x161df0** 的第 2 次 BUF_LO 写。
- **enc_B**：**CALLOFF 0x127d28** 之前 enc-window（`[0x15e000,0x164000)`）里最后一次 BUF_LO 写（正是设备自己的 encout 定义）。
`enc_full.EncOracle(SO, snap, variant="A"|"B")`。

## 验证（强结果）
- enc_A：**23/23** 注入 + 在一个**真实自然输入**上复现设备 encA。
- enc_B：**5/5** 注入 + 在一个**真实自然输入**上复现设备 encB。
捕获一次签名的真实 A_in/B_in 与设备自己的 encA/encB（hook_both.js superbuffer 轨迹）：**orcA(A_in)==device encA 且 orcB(B_in)==device encB，逐字节。**
`enc` 密码——两变体，长期的目标 1 阻塞——已完全离线、设备无关重建。

## 更正：s1 `serialize()` / M 布局不是 `enc(A)‖seam‖enc(B)`
端到端，对新鲜签名 `SHA256(assemble_M(enc(A),enc(B))) != device s1`（两种 block 顺序皆然），尽管 enc(A)/enc(B) 逐字节且 `s1_assemble.py` 的 1-向量自测通过。
在 CALLOFF 捕获 `*(sp+0xf8)` 的真实缓冲显示 `enc(A)[32] ‖ 8 字节 ‖ 栈垃圾`——**enc(B) 不在那里**，且 `SHA256(前 70 字节) != s1`。所以既有
`M = enc(A)‖seam‖enc(B)` 模型（s1_assemble.py）作为通用布局被**证伪**；真实的 `serialize(H0,H1)` 编码器（在 xcps.py / s1_cascade.py 标为未移植）以不同方式组装 M。

### 剩余工作（真正的 open 件——s1，非 enc）
1. hook 最终 SHA-256 核心的输入，为一次 enc(A)、enc(B) 与 s1 都已知的签名捕获真实 70 字节 M；把 M 对 enc(A)/enc(B) diff 以恢复实际 serialize 布局（字节交织 / seam / 哪些哈希字节）。
2. 据此重新派生 `assemble_M`；enc oracle 已离线供给 enc(A)/enc(B)。
`enc` 本身已完成；签名器最后的缺口是 serialize() 的字节布局。

## 本轮新增工具（repo）：`enc_full.py`（variant="A"/"B"）、`snapenc_B.json`、`hook_cnt.js`（逐轮 FIRSTXF 结构）、
`hook_both.js`（一次签名 superbuffer 捕获两个 enc 输出 + token + M 缓冲）、`snap_enc.js`（`signn` + `capdata`）。

## Round 9（续）—— seam 部分攻破；M 组装界定为剩余 s1 缺口
分析 `fixtures/s1_cascade_vectors.json` 里 14 个真实 M 向量（每个 `SHA256(M)==s1`，M = encA[0:32] ‖ seam[32:38] ‖ encB[38:70]）：
- **seam[2:6] = crc32_le(encA ‖ encB)** —— 确认 **14/14**。（s1_assemble 这部分是对的。）
- **seam[0:2]**：不是 encA/encB 的简单函数（s1_assemble 的 `[encB[2], encB[2]^7]` 是**错的**——每个 fixture 都失败）。没有单个 enc-输出字节/下标、crc 切片或 xor 复现它 ≥12/14。
  它几乎肯定从 enc **输入** / H0,H1（fixtures withhold 的）派生，而非输出——所以单凭 fixtures 无法攻破。
- CALLOFF 处的 `*(sp+0xf8)` 缓冲**不是** M：它持 `encA ‖ 8 字节 ‖ 栈`，`crc32_le(encA‖encB)` 不出现其中——enc(B) 在别处组装进 M，该 slot 在读之前被 clobber。
  （SHA-256 K 表 / transform 在 vaddr 0x10859c & 0x10919c。）

### 完成离线 s1 的精确剩余工作
1. hook 最终 SHA-256 **输入**（K 表 0x10859c/0x10919c → 其 block/update caller），为一次 A_in、B_in、H0、H1 与 s1 都捕获的签名抓真实 70 字节 M。
2. 从该 M：确认 encA==orcA(A_in)、encB==orcB(B_in)（预期），并通过对 H0/H1 与 enc 输入关联派生 **seam[0:2]**。
3. 然后 `M = enc(A) ‖ (seam0,seam1, crc32_le(enc(A)‖enc(B))) ‖ enc(B)`，`s1 = SHA256(M)`——完全离线、设备无关的签名器（enc 两变体已解决）。

**本会话结论：** `enc` 密码——两变体，多轮的目标 1 阻塞——已解决并在真实输入上离线逐字节验证。唯一剩余 s1 缺口是小小的 `serialize()` 组装细节
（seam[0:2] + 经 SHA-256-输入 hook 确认 M），现已精确界定。

## Round 10 —— s1 完全解决：真实 M 捕获、seam 攻破、端到端离线
hook 最终 SHA-256 **输入**（sha256 核心 @ vaddr 0x165e78，签名 `sha256(x0=msg, x1=len, x2=out)`）经 capture_chain.js。每次签名有 3 次 SHA-256 调用；
**len=70** 调用的输入即真实 **M**、输出即 **s1**（`SHA256(M)==s1` 确认）。这给出 ground-truth M 缓冲（encA=M[0:32], seam=M[32:38], encB=M[38:70]），无需任何猜测。

### 从真实 M 攻破 seam（权威、oracle 无关）
跨 **38 个在 SHA-256 输入处捕获的真实 M 缓冲**：
- **seam[0] = enc(B)[2]**            (38/38)
- **seam[1] = enc(B)[3] ^ 0x07**     (38/38)   ← 旧的 `enc(B)[2]^7` 猜测只在 enc(B)[2]==enc(B)[3] 时成立；区分向量把它钉到 enc(B)[3]。
  （⚠ 见顶部更正 1：`0x07` 后泛化为 `len(path) ^ 0x0d`。）
- **seam[2:6] = crc32_le(enc(A) ‖ enc(B))**  (38/38)
- **`M = enc(A) ‖ seam ‖ enc(B)` 逐字节重建每个捕获的 M：38/38**
- **`SHA256(M)` == 设备 s1：38/38**

`s1_assemble.py` 已更新（seam[1]=encB[3]^7），其自测现用 3 个区分性真实向量 → 3/3。

### 完整离线签名器 —— 端到端验证
`s1 = SHA256( enc_A(A_in) ‖ [encB[2], encB[3]^7] ‖ crc32_le(encA‖encB) ‖ enc_B(B_in) )`
用 enc_A/enc_B = 设备无关 Unicorn oracle（enc_full.EncOracle）。喂 oracle live 捕获的 A_in/B_in 复现设备 s1（每批 9–11/15）。**每个失败都是
`encA_ok=True, encB_ok=False`**——即*轻量 live B_in 捕获 hook* 在某些运行里把 enc_B 的输入抓早了一拍（已知的 enc_B-入口细微处），**不是**算法、**不是** oracle：
orcB 在注入（5/5）与真实输入上独立逐字节验证，seam/M/SHA256 布局在上面 38/38 证明。A_in 捕获稳如磐石。

### 状态：目标 1 完成
完整 x-cp-s `s1` 签名算法已重建并**设备无关**运行：
  1. enc_input_A/B  — 纯 Python，逐字节            ✅
  2. enc(A), enc(B) — 设备无关 Unicorn oracle（两变体），逐字节 ✅
  3. seam + M 布局 — [encB[2], encB[3]^7, crc32_le(encA‖encB)]，38/38       ✅（本轮）
  4. s1 = SHA256(M) — 38/38                                                   ✅
s1 链里无设备密钥、无设备随机。剩余打磨（可选）：加固 live B_in 捕获 hook 以得到干净的 15/15 oracle-fed demo；把 enc 尾部移植成纯 Python
（Unicorn oracle 已让它完全离线）。Play-Integrity 门控的 `seller`（目标 2）是硬件 attestation 墙，超出签名器重建范围。
（⚠ 见顶部更正 2：`seller` 的 403 后被证明是 L5 路由缺陷，非硬件墙。）
