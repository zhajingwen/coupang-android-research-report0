[English](coupang-enc-b.md) | **中文**

# 实战案例：Coupang `enc_B` 的差一字节残差

这就是 `oracle-divergence-debug` 提炼自的那个案例。它是一个教科书级的例子：一个*测量* bug
披着*计算*空缺的外衣。请对照 SKILL.md 里的阶梯一起读；下面的阶梯编号与之一致。

## 背景设定

- 对象：`com.coupang.mobile` 的原生库 `libcdssdk.so`（arm64，OLLVM 控制流平坦化）。
- 目标：完全离线地复现 `x-cp-s` 的 `s1` token。`s1 = SHA256(M)`，其中 70 字节的
  `M = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]`。
- oracle：一个纯 Unicorn 的 `EncOracle`（`crawler/frida_signer/enc_oracle/enc_full.py`），
  它播种一份抓取到的 enc 入口 snapshot，运行平坦化后的 `enc` dispatcher，并提取 32 字节输出。
  两个变体：A 和 B。
- 症状：端到端 `SHA256(M)==s1` 停在约 79%。`enc_A` 是字节精确的；`enc_B` 在约 15–25% 的签名上
  出现偏差，而且永远只差尾部**恰好一个字节**。此前有一份分析已经把原因「定论」（confirmed）成：
  设备把 `enc_A` 的输出缓冲区放在紧邻 `enc_B` 的位置（`x0_A = x0_B + 0x20`），`enc_B` 的
  finalize 通过一个栈上的指针数组读取这个邻居，而 oracle 是把 A 和 B 当作*分开的* snapshot 来跑
  的，所以这些邻居读取落到了过期内存上。提议的修复：把 A 和 B 合并成一次共享内存的仿真
  （对 `enc_full.py` 数小时的重构）。

## 那个本该拦下重构的矛盾（纪律）

此前的调查已经跑过这个实验：*在整个 enc_B 运行期间，把邻居区域 `buflo[0x20:0x40]` 强制成正确的
`enc_A` 输出* → **0/4 个失败向量被修好。** 而把真实的相邻布局摆出来（也就是提议的那个重构）做的就是
这件事——把真实的 `enc_A` 输出放到 `buflo+0x20`。如果强制这些字节什么都改变不了，那么共享内存布局
同样什么都改变不了。计划中的修复，其机制已经被手上的结果证伪了。那个矛盾是重新打开诊断的信号，
而不是开始重构的信号。

## 阶梯 1 —— 离线隔离失败集合

`cmp_prerev.py` 在不接设备的情况下，把 20 个抓取到的向量回放进 oracle，并自动挑出失败的那些。
结果：`prerev 20/20, final 16/20`。四个失败，每个都是尾部单个字节：

```
c3=…600 idx 27: dev 0x74 / orc 0x70
c3=…675 idx 23: dev 0x79 / orc 0x06
c3=…914 idx 28: dev 0x72 / orc 0x06
c3=…743 idx 27: dev 0x7b / orc 0x06
```

注意这个「约 21%」就是 4/20，而且 oracle 在设备有活字节的地方大多产出 `0x06`（一个填充值）——
这是个提示：漏掉的是某次 *store*，而不是数学算错了。

## 阶梯 2–3 —— 二分，然后是那个关键推断

oracle 在 finalize 入口 PC（`+0x161930`）抓缓冲区，并与设备在同一处抓到的缓冲区比较：
**完全一致，20/20**（`prerev` 对得上）。所以，在最后一次变换的入口，oracle 的输入 == 设备的输入，
逐字节相等。然而最终输出却不同。

输入相同 + 代码相同 + 输出不同 ⇒ 按阶梯 3，原因要么是 (a) finalize 读取了 `buffer[0:32]` 之外
的状态，要么是 (b) 提取环节的假象。此前的工作已经把 (a) 追到穷尽（注入邻居、寄存器、栈——全部
0/4）。而这种穷尽，恰恰本该把 (b) 提升为首要嫌疑人。

## 阶梯 4 —— 审问夹具

一份改为在 `CALLOFF`（`+0x127d28`，设备停止跟踪该缓冲区的点）读已提交缓冲区的 trace——而不是在
write hook 内部读——为那个失败向量产出了**正确**的输出。把两种抓取方式一 diff，bug 就露出来了：

```python
# WRONG — fires before the store commits, drops the final store's byte:
def hw(uc, ac, ad, sz, v, u):
    if buflo <= ad < buflo+32 and ENC_WIN[0] <= uc.reg_read(UC_ARM64_REG_PC) < ENC_WIN[1]:
        last[0] = bytes(uc.mem_read(buflo, 32))   # <-- current write NOT yet applied

# RIGHT — read the committed buffer at a stable later PC:
def hc(uc, a, s, u):
    if a == CALLOFF:
        out[0] = bytes(uc.mem_read(buflo, 32)); uc.emu_stop()
```

Unicorn 的 `UC_HOOK_MEM_WRITE` 是在字节落地*之前*运行的。finalize 是一个由比较驱动的置换
（`ldrsb`+`cmp`+`csel`）；它最后一次 store 有时会重写某个尾部字节，有时则是空操作。在 hook 里
读取，采到的是 store 之前的缓冲区，所以只有当那最后一次 store 真的改动了它的字节时结果才错——
这正好就是「随机的约 21% 差一字节」。

## 阶梯 5 —— 用能自证的 ground truth 校验

把提取改成在 `CALLOFF` 读之后，回放集上 20/20 全过。但 oracle 自带的 `snapenc_B.json` 自检随即
显示 3/5——两个存量的 `encout` 向量现在「失败」了。这些存下来的值当初是用*同一种* store 提交前的
方法采的（`idx30 0x06→0x08`、`idx27 0x06→0x62`）：它们是过期产物，不是真值。权威的锚是 `M` 本身，
因为 `SHA256(M)==s1` 能自证，而 `s1` 是在 SHA 核心处干净采到的。对着 `M` 校验：
`encA 16/16, encB 16/16, M 16/16, SHA256(M)==s1 16/16`。两个过期的夹具字节被改正；端到端收敛到
100%。

## 落地的修复

- `enc_full.py`：变体 B 改为在 `CALLOFF` 读已提交的缓冲区，而不是在 write hook 内部读（一类一行
  的修复）。变体 A 未动，没有回归。
- `snapenc_B.json`：两个过期的 `encout` 字节被改正为已提交的值。
- `verify_s1_e2e.py`：一个提交进仓库的无设备回归——oracle 构造 `enc_A`/`enc_B`、拼出 `M`、做哈希，
  并把四项全部对着夹具校验（16/16）。

## 那条红鲱鱼，点名

那条「相邻缓冲区布局 / 共享内存重构」的根因，笃定、详尽，并且是错的。finalize *确实*是 OLLVM
平坦化的，也*确实*通过栈指针读取——这些都是真的——但这一切都不重要，因为该变换的输入本来就与
设备一致；错的只是提取的时机。花在建模邻居布局上的每一个小时，都是在为问题 (1) 花时间，而 bug
在问题 (2) 里。
