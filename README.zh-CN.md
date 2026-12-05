[English](README.md) | **中文**

# Coupang 攻击性安全 Take-Home —— 商品与促销数据采集

对 Coupang 商品/促销数据的逆向分析，以及一个可直接运行的概念验证（PoC）采集器，
针对 Android 应用 `com.coupang.mobile` 9.5.1 构建。

> **伦理 / 范围。** 仅分析了 Coupang 自己的公开商品目录面，且为低频访问。无登录/账号攻击、
> 无权限提升、无批量爬取。证据中捕获的所有签名/令牌均已过期，仅用于机制分析。
> PoC 的默认模式不做任何重放 —— 它只解析一份已捕获的响应。

---

## 速览（TL;DR）

- **密码学 + 协议层已完全复现：** Akamai TLS 指纹、无密钥 `X-Signature`（17/17 匹配，可离线复现）、原生 `x-cp-s` 令牌、访客会话 `sid`。
- **`x-cp-s` 的 `s1` 已脱离设备端到端复现**（`home/main` 路由，16/16，`SHA256(M)==s1`）：无密钥；`enc` 核心运行在对随包 `.so` 的 Unicorn 模拟中 —— 无需设备、无需 keystore、无需网络。
- **9 个目标字段中有 7 个可在无登录情况下采集**，走 `brand-shop` 模块化路由。
- **剩余的墙是硬件而非软件：** 高价值路由（PDP / 搜索）需要 **Play Integrity `STRONG` + 硬件级 Key Attestation**。这一点被精确刻画（见文档），而非被绕过。

---

## 文档 —— 中英双语 / English

仓库里的每个文档都是一个双语配对：同一份内容，中文与英文各一份文件（`X.md` + `X.zh-CN.md`；
若原文件本身是中文，则英文版为 `X.en.md`）。两版同步维护 —— 代码、命令、路径、数字与哈希在
两侧完全一致，只译正文（包括代码块里的说明性注释）。

| 文档 | 中文 | English |
|---|---|---|
| 总览 —— README | **你在这里** | [`README.md`](README.md) |
| 一屏结论（复现了什么 / 哪些受门禁限制） | [`FINDINGS.md`](FINDINGS.md) | [`FINDINGS.en.md`](FINDINGS.en.md) |
| 分析与方案设计一页纸 | [`ANALYSIS-AND-DESIGN.zh-CN.md`](docs/ANALYSIS-AND-DESIGN.zh-CN.md) | [`ANALYSIS-AND-DESIGN.md`](docs/ANALYSIS-AND-DESIGN.md) |
| 8 层安全模型 | [`SECURITY-MODEL.zh-CN.md`](docs/SECURITY-MODEL.zh-CN.md) | [`SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) |
| API 与路由准入清单 | [`API-INVENTORY.zh-CN.md`](docs/API-INVENTORY.zh-CN.md) | [`API-INVENTORY.md`](docs/API-INVENTORY.md) |
| 请求签名（X-Signature + x-cp-s + 无密钥 s1） | [`SIGNING.zh-CN.md`](docs/SIGNING.zh-CN.md) | [`SIGNING.md`](docs/SIGNING.md) |
| `home/main` 的脱离设备 `s1` | [`HOME-MAIN-BREAKTHROUGH.md`](docs/HOME-MAIN-BREAKTHROUGH.md) | [`HOME-MAIN-BREAKTHROUGH.en.md`](docs/HOME-MAIN-BREAKTHROUGH.en.md) |
| 33 条接口真机复测 | [`ENDPOINT-LIVE-TEST.md`](docs/ENDPOINT-LIVE-TEST.md) | [`ENDPOINT-LIVE-TEST.en.md`](docs/ENDPOINT-LIVE-TEST.en.md) |
| 操作手册 | [`RUNBOOK.md`](docs/RUNBOOK.md) | [`RUNBOOK.en.md`](docs/RUNBOOK.en.md) |
| `enc` 已解码架构（各轮记录） | [`ROUNDS.zh-CN.md`](crawler/frida_signer/enc_oracle/ROUNDS.zh-CN.md) | [`ROUNDS.md`](crawler/frida_signer/enc_oracle/ROUNDS.md) |
| `enc` 尾部解析（5 轮） | [`TAIL-ANALYSIS.zh-CN.md`](crawler/frida_signer/enc_oracle/TAIL-ANALYSIS.zh-CN.md) | [`TAIL-ANALYSIS.md`](crawler/frida_signer/enc_oracle/TAIL-ANALYSIS.md) |
| `enc` oracle（脱离设备后端） | [`README.zh-CN.md`](crawler/frida_signer/enc_oracle/README.zh-CN.md) | [`README.md`](crawler/frida_signer/enc_oracle/README.md) |
| 主机侧签名器 | [`README.zh-CN.md`](crawler/frida_signer/README.zh-CN.md) | [`README.md`](crawler/frida_signer/README.md) |
| 一次性设备凭证提取教程 | [`grab_credential.zh-CN.md`](tools/grab_credential.zh-CN.md) | [`grab_credential.md`](tools/grab_credential.md) |
| Scrapy 采集器 | [`README.zh-CN.md`](scrapy_coupang/README.zh-CN.md) | [`README.md`](scrapy_coupang/README.md) |
| 归档的逆向草稿 | [`README.zh-CN.md`](research/README.zh-CN.md) | [`README.md`](research/README.md) |
| 技能：oracle-divergence-debug | [`SKILL.zh-CN.md`](.claude/skills/oracle-divergence-debug/SKILL.zh-CN.md) | [`SKILL.md`](.claude/skills/oracle-divergence-debug/SKILL.md) |
| 技能参考：`enc_B` 差一字节实战案例 | [`coupang-enc-b.zh-CN.md`](.claude/skills/oracle-divergence-debug/references/coupang-enc-b.zh-CN.md) | [`coupang-enc-b.md`](.claude/skills/oracle-divergence-debug/references/coupang-enc-b.md) |

---

## 立即运行（30 秒，无网络、无设备）

默认的 **离线** 模式会解析一份真实捕获的 Coupang API 响应，并输出
作业要求的 9 字段 schema。**仅依赖标准库** —— 无需安装任何东西。

```bash
cd crawler
python3 coupang_crawler.py --brand "나이키" --category "운동화/의류"
```

预期输出：20 个商品、一张逐字段覆盖率表（7/9 完整填充）、
数据质量校验（在该 fixture 上 0 条告警），以及一条示例记录。
结果写入 `data/products.jsonl`。

离线复现签名（零依赖），并已对真实 live 数据验证：
```bash
python3 crawler/signer.py     # X-Signature：无密钥 SHA-256，17/17 匹配
python3 crawler/xcps.py       # x-cp-s：确定性字段对真实 live 令牌复现 -> PASS
```
详见 `docs/SIGNING.zh-CN.md`：X-Signature 为 100% 纯 Python；x-cp-s 的确定性字段
在纯 Python 中复现并验证；而 `s1` 已被 **破解为一个无密钥的 3 阶段
SHA-256 级联**，作用于公开请求数据（`SHA256(canonical[::-1])`、
`SHA256(partial[::-1])`，然后 `SHA256(serialize(…))`）—— 已对 14 次
真实 live 签名逐字节验证（`crawler/s1_cascade.py`）。早先那个「keystore/ECDH 绑定」模型
已被 live 插桩 **证伪**：s1 既无密钥也无设备绑定。

**`s1` 现已对 `home/main` 路由脱离设备端到端复现**（16/16，
`SHA256(M)==s1`）：无密钥的 `enc` 变换运行在对随包 `libcdssdk.so` 的
**Unicorn 模拟** 中（无设备、无 Frida、无网络），且输入、拼接缝（seam）、汇编与最终
SHA 均为纯 Python。一个基于 Frida-RPC 的主机侧签名器仍作为可选后端保留。

```bash
python3 crawler/s1_cascade.py    # s1 = SHA256(serialize(H0,H1))，无密钥 -> PASS 14/14
python3 crawler/verify_s1_e2e.py # home/main s1 脱离设备端到端 -> 16/16（需要 .so；$CDSSDK_SO）
```

### Live 模式（可选 —— 需要韩国 IP；签名已不再需要设备）
```bash
pip install -r crawler/requirements.txt           # curl_cffi（edge TLS 指纹）
python3 crawler/proxies.py --check                 # 验证韩国出口代理池（L2）

# 一次性：把设备凭证从一次捕获冻结进 .env（已 gitignore）
python3 crawler/make_env.py
# 然后可爬任意品牌，自动翻页 —— .env 由 wrapper 自动 source：
./crawl.sh --brand "나이키" --pages 5 --out data/nike.jsonl
```
`crawl.sh` 会 source `.env` 并运行 `coupang_crawler.py --live`；所有参数透传。
对于任意 `home/main` 家族路径（不仅是 brand-shop），`crawler/live_fetch.py`
会从同一份 `.env` 为每个请求现铸一个 `x-cp-s` + `X-Signature`。设备端的
Frida 后端（`CP_SERIAL=<device> … --live`）仍作为替代方案支持。
Live 模式需要两样东西：一个 **韩国出口 IP**（L2），以及现铸 `x-cp-s` 的
**设备探针**。
- **L2 已搞定**：`crawler/proxies.txt` 持有一个可用的 KR 代理池（QuantumProxies
  移动代理，覆盖 SKT/KT/LG U+，外加一个 Geonode KR 端点）；`proxies.py` 按页轮换
  一个 sticky IP。`--check` 确认 11/11 返回韩国运营商 IP。
- **签名已不再需要设备。** s1 的 `enc`/`serialize` 步骤是无密钥的原生代码，
  现在它运行在对随包 `libcdssdk.so` 的 **Unicorn 模拟** 中 —— 因此仅凭 `.so`
  （无设备、无 Frida）即可铸出一个有效的 `x-cp-s`。对 `home/main` 这已脱离设备
  端到端验证，16/16（`crawler/verify_s1_e2e.py`；见 `docs/SIGNING.zh-CN.md §2`
  与 `docs/HOME-MAIN-BREAKTHROUGH.md §8`）。设备端的 Frida-RPC 签名器
  （`CP_SERIAL=<device> … --live`）仍作为替代后端支持。无论哪种方式，
  缺少可用签名器时 live 模式会按设计快速失败，因此绝不会发出未签名的请求。

---

## 目录结构

```
coupang-android-research-report/
├── README.md                     ← 英文门面
├── README.zh-CN.md               ← 你在这里
├── FINDINGS.md                   ← 一屏总结：复现了什么 / 哪些被门禁挡住
├── pyproject.toml  uv.lock       ← 环境（可选；离线 PoC 仅用标准库）
├── crawl.sh                      ← live 爬取 wrapper：source .env → coupang_crawler.py --live
├── tools/grab_credential.zh-CN.md      ← 如何捕获 5 个一次性设备凭证
├── docs/
│   ├── ANALYSIS-AND-DESIGN.md    ← ★ 一页纸（目标分析 + 方案设计）
│   ├── SECURITY-MODEL.md         ← 8 层纵深防御模型
│   ├── API-INVENTORY.md          ← 端点 + 路由准入矩阵
│   ├── SIGNING.md                ← ★ X-Signature + x-cp-s + 无密钥 s1 级联，端到端
│   ├── HOME-MAIN-BREAKTHROUGH.md ← ★ home/main 的脱离设备 s1（Stage 0–2 推导）
│   ├── ENDPOINT-LIVE-TEST.md     ← ★ 33 条路由用全新签名重新探测（哪些真正返回数据）
│   └── RUNBOOK.md                ← 分步复现 / live 模式操作手册
├── crawler/
│   ├── coupang_crawler.py        ← ★ 可运行 PoC（默认离线，可选 live）
│   ├── make_env.py               ← 把设备凭证从捕获冻结进 .env（供 --live 用）
│   ├── live_fetch.py             ← ★ 脱离设备取任意 cmapi 路径（每请求现铸 x-cp-s）
│   ├── signer.py                 ← X-Signature（离线）+ x-cp-s oracle
│   ├── xcps.py                   ← x-cp-s 结构 + 纯 Python 构造器 + live 令牌校验器
│   ├── s1_cascade.py             ← s1 = 无密钥 3 阶段 SHA-256 级联（14/14 验证）
│   ├── verify_s1_e2e.py          ← ★ home/main 脱离设备 s1 端到端（16/16；需要 .so）
│   ├── verify_s1_parity.py       ← 离线 s1 vs 设备原生签名器，跨 6 条路径（6/6）
│   ├── verify_s1_homemain.py · verify_s1_shaM.py · verify_s1_v2.py · test_seam_parity.py
│   │                              ← home/main Stage 0–2 验证驱动（见 HOME-MAIN-BREAKTHROUGH.md）
│   ├── probe_endpoints.py        ← ★ live 探测：每条已研究路由，全新签名，KR/直连
│   ├── grab_home_headers.py · replay_home.py · fetch_async_widgets.py · home_normalize.py · live_headers.py
│   │                              ← home/main live 捕获 + 重放 + 商品归一化链路
│   ├── proxies.py                ← 韩国出口代理池加载器 + 轮换（L2）
│   ├── frida_signer/             ← 主机侧 x-cp-s 签名器（两种后端）
│   │   ├── frida_sign.py         ·   Frida-RPC 后端：真实原生签名器；返回 code-0 令牌
│   │   ├── capture_dss.js        ·   分析 harness：捕获原生签名 I/O 边界
│   │   ├── agent.js · cap_*.js（+ 预编译 *.compiled.js；frida-java-bridge，无需 npm）
│   │   └── enc_oracle/           ·   脱离设备后端：Unicorn enc oracle + 纯 Python s1 组装
│   │       ├── enc_full.py · enc_emu.py   · 经 Unicorn 模拟随包 .so 的 enc（无设备）
│   │       ├── enc_input.py · s1_assemble.py · s1_signer.py  · 纯 Python 输入、seam、M、SHA
│   │       ├── snapenc.json · snapenc_B.json · dataseg.json  · 一次性原生快照（输入）
│   │       ├── ROUNDS.md · TAIL-ANALYSIS.md                  · 逆向笔记
│   │       └── libs_all/…/libcdssdk.so                       · 随库附带的原生 lib（新 clone 也能跑）
│   ├── proxies.txt               ← KR 代理凭证（gitignore；仅 live 模式）
│   └── requirements.txt          ← 仅 live 模式
├── fixtures/
│   ├── brandshop_nike_page1.json ← 真实捕获的 API 响应（离线输入）
│   ├── xcps_live_token.txt       ← 真实 x-cp-s 令牌（确定性字段校验）
│   ├── s1_cascade_vectors.json   ← 14 条 live (H0,H1,M,s1) 向量（仅哈希，无设备 ID）
│   ├── home_main_M_vectors.json  ← 16 条 home/main 向量，用于脱离设备 e2e 校验
│   └── seam_len_vectors.json     ← seam/长度 parity 向量
├── data/                         ← 捕获的证据 + docs/ 引用的运行输出
│   ├── products_sample.jsonl     ← 示例输出（20 个 Nike 商品）
│   ├── endpoint_probe_*.json · probe_live/   ← 逐路由 live 探测结果
│   └── home_feed_live_*.json · home_request_capture.json · home_products*.jsonl
└── research/                     ← 归档的逆向草稿（不属于交付物；见 research/README.zh-CN.md）
    ├── enc-oracle-scratch/       ← 一次性分析脚本 + 捕获 dump
    └── frida-scratch/            ← 遗留的预编译 Frida bundle
```

上面每一个 `.md` 文件都是中英双语 —— 中英两版并排放置（`X.md` ↔ `X.zh-CN.md`；
若原文件本身是中文，则英文版为 `X.en.md`）。完整配对索引见本文档开头。

## 交付物 → 作业项映射
| 作业项 | 位置 |
|---|---|
| 分析与方案设计一页纸 | `docs/ANALYSIS-AND-DESIGN.zh-CN.md` |
| 签名逆向（X-Signature + x-cp-s） | `docs/SIGNING.zh-CN.md`、`crawler/xcps.py` |
| 简单爬虫脚本 | `crawler/coupang_crawler.py` |
| 反爬 / 安全措施 | `docs/SECURITY-MODEL.zh-CN.md`、一页纸 §1.4–1.5 |
| API / 数据源发现 | `docs/API-INVENTORY.zh-CN.md`、一页纸 §1.2 |
| 错误 / 重试 / 可扩展性 / 监控 / 数据质量 | 一页纸 §2.3–2.7 |

## 采集了什么、没采集什么
| | 字段 | 来源 |
|---|---|---|
| ✅ 匿名可得 | productId, name, options, brand, category, listPrice, salePrice, discountPct | brand-shop 路由 + 爬取上下文 |
| 🔴 门禁 | seller | PDP（端点 2333）—— 位于 Play Integrity `STRONG` 之后 |

缺失的 `seller` 是一个 **访问控制边界**（设备完整性），而非解析或
管道失败 —— 一页纸解释了用合法硬件可持续触达它的方式。
