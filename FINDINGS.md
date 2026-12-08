# Coupang `x-cp-s` 令牌逆向 — 成果汇总

**目标**:逆向 Coupang Android app(`com.coupang.mobile` 9.5.1)`x-cp-s` 请求头里的 `s1` 签名,
实现**纯 Python**生成。原生实现位于 `libcdssdk.so`(ARM64,OLLVM 控制流平坦化 + 字符串加密 + stripped)。

**环境**:emulator-5554;Frida 17.27.5(frida-compile 打包 frida-java-bridge);rizin 反汇编。

---

> **范围提醒 (2026-12-06):** 本文档是**协议层签名逆向**成果。**读取商品数据(PDP/推荐流等)并不依赖签名**
> ——这些路由的 403 是 **L5 网关路径模板匹配缺陷**(中间段加 `;matrix` 即 403→200,零签名、设备无关),
> 与此处签名逆向是**正交**的两件事。详见 [`docs/PDP-ROUTING-BYPASS.md`](docs/PDP-ROUTING-BYPASS.md)。
> 两者不可混为一谈:签名链是协议逆向成果;取数能力来自路由缺陷(一次网关归一化修复即关闭)。

## 一句话结论

**`s1` 是无密钥的三段 SHA-256 级联,只依赖公开请求数据——与设备密钥 / keystore / ECDH / AES-GCM 无关。**
这推翻了交付文档此前"s1 是设备绑定"的旧假设。`s1` 的整个算法结构已 100% 逆清,除 `enc` 这一个
字节变换(已有设备 oracle)外,每一环都已复现为纯 Python 并逐字节验证。

**线上有效性(非仅 fixture 匹配)**:离线铸出的 `x-cp-s`+`X-Signature` 被 Coupang 网关接受。
`crawler/live_fetch.py` 从一条抓包提取 5 个一次性凭证(`pcid/c4/c7/s6/coupang-app`)后,对
**任意 path** 现场铸全新 token——原 `home/main`、手改 `&curPage=4`、服务端 `nextUrl` 翻页实测
均 **HTTP 200 RET0000**(2026-12-05,经 KR 代理)。详见 `docs/ENDPOINT-LIVE-TEST.md` 与
`tools/grab_credential.md`。`pcid` 精确位置 = `coupang-app.split('|')[12]`(数字串)。

---

## `s1` 完整结构(全部逆清)

```
s1   = SHA256(M)
M    = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]          # 70 字节
seam = [encB[2], encB[2]^0x07] + CRC32_le(enc(A) ‖ enc(B))
A    = enc_input_A(path, c3)                        # 纯 Python ✅
B    = enc_input_B(partial)                         # 纯 Python ✅
enc  = 设备无关复现 ✅（Unicorn 仿真 shipped .so，见 enc_full.py；前缀 10 轮已纯 Python 移植，
       数据相关尾部仍在仿真内执行——纯 Python 字节级移植为可选优化，非离线签名前提）
```

无设备密钥、无设备随机。`c4/c7/s6` 是设备 provision 值但**不参与** `s1`。

---

## 各组件状态与证据

| 组件 | 规则 | 验证 | 交付物 |
|---|---|---|---|
| **级联结构** | `s1=SHA256(M)`,`M=enc(A)‖seam‖enc(B)` | SHA256(M)==s1 14/14 | `crawler/s1_cascade.py` |
| **enc 输入 A** | `nz((SHA256(path)^0xbf) ^ repeat4(ASCII(c3末4位)))` | 逐字节 2/2 离线 + 6/6 live | `enc_oracle/enc_input.py` |
| **enc 输入 B** | `s1o=SHA256(partial)`;`encB[i]=nzxor(s1o[i],s1o[31])` | 9/9 live + 3/3 自测 | `enc_oracle/enc_input.py` |
| **6 字节 seam** | `[encB[2], encB[2]^0x07] + CRC32_le(encA‖encB)` | 6/6 | `enc_oracle/s1_assemble.py` |
| **组装 + SHA** | M 拼装 → SHA256 重建 s1 | 从真实 enc 输出重建 s1 1/1 | `enc_oracle/s1_assemble.py` |
| **enc 前缀(10 轮)** | 见下 | 60/60 live + 12/12 离线 | `enc_oracle/enc_prefix.py` |
| **enc 尾部** | 5 趟值合并归约(见下) | 结构完全逆清;pass 1 闭式 31/32×3 | `enc_oracle/ROUNDS.md` |

**运行自测**(均通过):
```
python3 -I enc_oracle/enc_input.py    # 3/3
python3 -I enc_oracle/s1_assemble.py  # 1/1
python3 -I enc_oracle/enc_prefix.py   # 12/12
```

---

## 关键逆向方法(可复用)

1. **定位 SHA 核心**:SDK 自混淆(2287 个运行时解密串),SHA-256 常量表无静态 adrp 引用。
   用 Frida `MemoryAccessMonitor` **监控 K 表内存页**捕获 SHA256 核心(`fcn.00165e78`),
   按 threadId 分组 hook 还原三段级联。
2. **enc 的选择明文 oracle**:hook `0x15e834`(输入填完、轮开始前)覆写缓冲为构造输入,
   在 `0x127d28` 读 enc 输出 → 确定性 oracle,用于逐轮对拍。
3. **"第 4 个哈希"其实不是哈希**:enc 输入 A 的生产者是 OLLVM 平坦化字节循环 `0x1630b8`,
   解码为 `dst[i]=nz(src0[i]^src2[i&3])`(4 字节密钥广播),密钥 = **c3 毫秒时间戳的末 4 位数字(ASCII)**。
4. **尾部净效果隔离**:Stalker 全写轨迹(3232 写)发现**只有 ~40 个写真正改变 32 字节缓冲**,
   其余是临时缓冲 scratch → 尾部真实变换是固定 5 趟流水线。

---

## `enc` 前缀(10 轮,已完全移植)

每轮后有 **no-zero 规则 `if b==0: b=1`**(这正是 s1 各段永不含 0 字节的原因):

| # | 操作 |
|---|---|
| 0 | swap bytes[0]↔bytes[31] |
| 1 | `s[i] ^= K1[i]`(固定密钥) |
| 2 | `s[i] ^= K2[i]`(00..1f 斜坡) |
| 3 | `s[i] = S1[s[i]]`(位置无关 SBOX) |
| 4 | `s[i] = s[i] ^ s[i-1]`(XOR 扩散链) |
| 5 | `s[i] = (s[i]+s[i-1])&0xff`(ADD 扩散链) |
| 6 | 相邻对交换 0↔1,2↔3,… |
| 7 | `s[i] = S2[s[i]]`(位置无关 SBOX) |
| 8 | `s[i] ^= 0xff` |
| 9 | `s[i] = (s[i]+FIB[i])&0xff`(斐波那契 mod256) |

常量/表见 `enc_oracle/decoded_params.json`。

---

## `enc` 尾部(结构完全逆清,字节级移植进行中)

尾部是一条**单调的"值合并"归约**,对 32 字节缓冲每趟减少不同值个数:**32 → 22 → 12 → 6 → 4**。

| 趟 | PC | 操作 | 状态 |
|---|---|---|---|
| pm_in | — | D 的 byte30↔31 swap | ✅ |
| **pass 1** | `0x1618f8` | `new[i]=max_signed(x[i],x[i+1])`(前向邻居带符号 pairwise-max) | ✅ **闭式,31/32×3 验证** |
| pass 2 | `0x162450` | 全局 sort/gather + coalesce | ⬜ |
| pass 3 | `0x160414` | run-fill 游程平滑(`buf[dst]=buf[src]` 索引传播) | ⬜ |
| pass 4 | `0x162be0` | 缩减 relabel → 4 值 | ⬜ |
| — | — | 字面量 0x06 填充 + CRC32 | — |

- pass 1 是干净的局部闭式(已攻破)。
- **pass 2-4 绑定在一台 OLLVM 反转-排序全局机器**上(`0x162cd8` 的 `buf[i]⇄buf[N-1-i]` ~185 次 +
  8 路重定位跳表 `0x363420`)。scratch 缓冲被确认是**固定掩码**(`06 18 60 80` 2-bit 窗口),不随输入变。
- 完整字节级移植 = 精确复现这台确定性排序网络的比较-交换序列 → 下一步用 tracer 抓其 (i,j) 对重建置换。

**签名路径(已闭合,设备无关)**:`enc` 跑在 **Unicorn 对 shipped `.so` 的仿真**(`enc_full.py`,
无需设备、无需 Frida)+ 输入/seam/组装/SHA 全纯 Python = **端到端 `s1` 生成器,完全脱离设备**。
对 `home/main` 路由 `SHA256(M)==s1` **16/16**(`crawler/verify_s1_e2e.py`)。此前卡住的 `enc(B)`
"~21% 差 1 字节"残留,查明为 oracle **提取点 bug**(Unicorn 写钩子在 store 提交前读取,漏掉最后一次
写入),一行修复——**非**算法缺口、**非**设备绑定。详见 `docs/HOME-MAIN-BREAKTHROUGH.md §8`。
纯 Python 字节级移植尾部(连 `.so` 也不要)现为可选优化,不在关键路径上。

---

## `enc` 尾部:第一个 helper 已闭式还原(2026-12-07)

用 aarch64 Linux(unkernel.dev) 的原生反汇编 + 全写轨迹交叉验证,尾部不再是"3200 次不透明写":

- **合并 helper `+0x1617fc`(每次 enc 调用 9 次)已逐指令解码并用纯 Python 复现**:
  奇数位成对带符号 max → 偶数位后缀 max → `buf[k]=smax(t2[k],t1[k+1])` → `buf[len-1]=0x06`。
  与仿真二进制 **9/9 每次签名、27/27 跨输入逐字节一致**(`restored/enc.py: merge_stage`)。
  这也解释了输出里成片的 `0x06`:它是 helper 写的终止符,不是数据。
- **前缀的两个 "SBOX" 其实是位旋转**:`S1[x]==rol4(x)`、`S2[x]==rol1(x)`(255/255 可达值),
  因此 10 轮前缀是字节向量上的**带密钥仿射映射**,无需查表即可移植。
- gather(`+0x160400`)= `buf[dst++]=buf[idxarr[src++]]`,一次捕获的 idx 列表是**单调带重复/跳过的
  重采样**(`3 4 4 6 7 … 30 31`),`idxarr` 仍由 `+0x1604ac` 的平坦化 bucket 状态机生成 —— 这是尾部
  唯一还没有闭式的块。
- 尾部**对字节顺序敏感**(把尾部输入做随机置换,输出改变),因此不是"多重集规范化",不能只按直方图实现。

产物:[`restored/`](restored/README.md) — `ALGORITHM.md`(算法全文)、`enc.py`、`verify.py`(7 项全过)、
`disasm/`(unkernel 客机内生成的原生 aarch64 清单);工作台:[`tools/unkernel`](tools/unkernel/README.md)。

---

## 面试可强调的点

1. **推翻错误模型**:实测证明 s1 无设备密钥,只依赖公开请求数据(path、c3 时间戳、c1..c8 partial)。
2. **攻破混淆**:在 OLLVM 平坦化 + 字符串加密 + stripped 的二进制上,用动态内存监控定位无静态引用的
   SHA 核心,用选择明文 oracle 逐轮对拍还原 enc 前缀与两个输入生产者。
3. **"第 4 个哈希"的误导**:看似哈希的 enc 输入实为时间戳末 4 位广播 + 自身哈希末字节广播,
   避免了在错误方向上浪费时间。
4. **尾部的结构性刻画**:即便未完全移植,已把一个 3200+ 写的混淆尾部收敛为 5 趟可命名的值合并归约 +
   一台排序机器,pass 1 给出闭式。

---

*证据/轨迹:`enc_oracle/ROUNDS.md`(完整逆向日志)、`*.json`(live 捕获轨迹)、
`enc_oracle/*.py`(纯 Python 交付 + 自测)。原始设备标识(FCM token、UUID、sid、raw partial)
均未写入交付文件;只提交派生/哈希数据。*
