# Coupang 攻防 Take-Home — 商品与促销数据采集

> [English](README.md) | **中文**

针对 Coupang Android app `com.coupang.mobile` 9.5.1 的逆向分析 + 一个**可运行**的商品/
促销数据采集 PoC。

> **伦理 / 范围。** 只分析了 Coupang 自己的**公开**商品目录面，低频、以机制分析为目的。
> 无登录/账号攻击、无权限提升、无批量爬取。证据里所有抓到的签名/令牌均已过期，仅用于机制
> 分析。PoC 默认模式**不重放任何请求**——它只解析一条已抓到的响应。

---

## 一句话总览（TL;DR）

- **密码学 + 协议层已完全复现：** Akamai TLS 指纹、无密钥 `X-Signature`（17/17 命中，离线复现）、
  原生 `x-cp-s` 令牌、访客会话 `sid`。
- **`x-cp-s` 的 `s1` 已设备无关端到端复现**（`home/main` 路由，16/16，`SHA256(M)==s1`）：无密钥；
  `enc` 核心跑在对 shipped `.so` 的 Unicorn 仿真里——无需设备、无 keystore、无网络。
- **9 个目标字段中 7 个无需登录即可采集**，走 `brand-shop` 模块化路由；`brand-shop` 仍是最干净的
  **结构化**列表面，是本 PoC 的基础。
- **高价值路由（PDP / 搜索）可达——门禁是 L5 路由缺陷，不是硬件墙。** PDP 的 403 在一台
  Play 认证真机（PKB110，2026-12-06）上重新排查，**不是** Play Integrity `STRONG`：它是
  **L5 网关路径模板匹配缺陷**——在中间段插 `;x` / `;matrix` 即 **403→200**，**零签名、设备无关**。
  绕过后 PDP 可取全部 9 字段（含 `seller`）。读接口**不校验** `x-cp-s` 的密码学值（传损坏的 `s1`
  也返回 200）。实测真实数据覆盖 6 个面；诚实的真实覆盖率约 ~15%（参数 / POST / 登录 / 翻页未动）。
  详见 [`docs/PDP-ROUTING-BYPASS.zh-CN.md`](docs/PDP-ROUTING-BYPASS.zh-CN.md)。

---

## 30 秒跑起来（不联网、不接设备）

默认**离线**模式解析一条真实抓到的 Coupang API 响应，输出作业要求的 9 字段 schema。
**仅用标准库**——无需安装任何东西。

```bash
cd crawler
python3 coupang_crawler.py --brand "나이키" --category "운동화/의류"
```

预期输出：20 个商品、逐字段覆盖率表（7/9 填满）、数据质量校验（fixture 上 0 warning）、
一条样例记录。结果写入 `data/products.jsonl`。

离线复现签名（零依赖，已对线上数据校验）：
```bash
python3 crawler/signer.py     # X-Signature：无密钥 SHA-256，17/17 命中
python3 crawler/xcps.py       # x-cp-s：确定性字段 vs 真实 token 复现 → PASS
```
详见 [`docs/SIGNING.zh-CN.md`](docs/SIGNING.zh-CN.md)：X-Signature 100% 纯 Python；x-cp-s 的确定性
字段已纯 Python 复现并校验；`s1` 已被**攻破为无密钥三段 SHA-256 级联**（基于公开请求数据：
`SHA256(canonical[::-1])`、`SHA256(partial[::-1])`、再 `SHA256(serialize(…))`）——对 14 条线上签名
逐字节验证（`crawler/s1_cascade.py`）。此前"keystore/ECDH 绑定"的旧模型已被**线上动态插桩证伪**：
s1 无密钥、无设备绑定。

**`s1` 现已设备无关端到端复现** `home/main` 路由（16/16，`SHA256(M)==s1`）：无密钥的 `enc` 变换
跑在 **shipped `libcdssdk.so` 的 Unicorn 仿真**里（无设备、无 Frida、无网络），输入、seam、组装、
最终 SHA 全纯 Python。Frida-RPC 的宿主侧签名器保留为备用后端。

```bash
python3 crawler/s1_cascade.py    # s1 = SHA256(serialize(H0,H1))，无密钥 → PASS 14/14
python3 crawler/verify_s1_e2e.py # home/main s1 设备无关端到端 → 16/16（需 .so；$CDSSDK_SO）
```

### Live 模式（可选——需韩国 IP；签名已不再需要设备）
```bash
pip install -r crawler/requirements.txt           # curl_cffi（边缘 TLS 指纹）
python3 crawler/proxies.py --check                 # 校验韩国出口池（L2）

# 一次性：把设备凭证从抓包冻结进 .env（已 gitignore）
python3 crawler/make_env.py
# 然后爬任意品牌、自动翻页——.env 由 wrapper 自动 source：
./crawl.sh --brand "나이키" --pages 5 --out data/nike.jsonl
```
`crawl.sh` 会 source `.env` 并跑 `coupang_crawler.py --live`，所有参数透传。
对任意 `home/main` 家族 path（不止 brand-shop），`crawler/live_fetch.py` 从同一份 `.env` 每请求
现铸 `x-cp-s` + `X-Signature`。设备侧 Frida 后端（`CP_SERIAL=<device> … --live`）保留为备用。
Live 模式需要两样东西：**韩国出口 IP**（L2）和能铸 `x-cp-s` 的签名器。
- **L2 已解决**：`crawler/proxies.txt` 持有可用的 KR 代理池（QuantumProxies 移动端跨 SKT/KT/LG U+
  + 一个 Geonode KR 端点）；`proxies.py` 每页轮换粘性 IP。`--check` 确认 11/11 返回韩国运营商 IP。
- **签名不再需要设备。** s1 的 `enc`/`serialize` 步骤是无密钥原生代码，现跑在 **shipped
  `libcdssdk.so` 的 Unicorn 仿真**里——所以只凭 `.so` 即可铸出有效 `x-cp-s`（无设备、无 Frida）。
  对 `home/main` 已设备无关端到端验证 16/16（`crawler/verify_s1_e2e.py`；见
  [`docs/SIGNING.zh-CN.md`](docs/SIGNING.zh-CN.md) §2 与 [`docs/HOME-MAIN-BREAKTHROUGH.zh-CN.md`](docs/HOME-MAIN-BREAKTHROUGH.zh-CN.md) §8）。
  Frida-RPC 设备侧签名器保留为备用后端。无论哪种，没有可用签名器时 live 模式都会**按设计快速失败**，
  绝不发出未签名请求。

---

## 目录结构

```
coupang-android-research-report/
├── README.md / README.zh-CN.md   ← 你在这里（双语）
├── FINDINGS.md / .zh-CN.md        ← 一屏成果汇总：复现了什么 / 哪些被门控
├── pyproject.toml  uv.lock        ← 环境（可选；离线 PoC 仅用标准库）
├── crawl.sh                       ← live 爬取 wrapper：source .env → coupang_crawler.py --live
├── tools/grab_credential.md       ← 如何抓取 5 个一次性设备凭证
├── docs/
│   ├── ANALYSIS-AND-DESIGN        ← ★ one-pager（目标分析 + 方案设计）
│   ├── SECURITY-MODEL             ← 8 层纵深防御模型（L6 归因已于 2026-12-06 修正）
│   ├── PDP-ROUTING-BYPASS         ← ★ PDP 403 真因：L5 路由模板匹配缺陷（;x 中间段绕过），真机独立复现
│   ├── API-INVENTORY              ← 接口 + 路由准入矩阵
│   ├── SIGNING                    ← ★ X-Signature + x-cp-s + 无密钥 s1 级联，端到端
│   ├── HOME-MAIN-BREAKTHROUGH     ← ★ home/main 的设备无关 s1（Stage 0–2 推导）
│   ├── ENDPOINT-LIVE-TEST         ← ★ 33 条路由用全新签名重测（哪些真返回数据）
│   └── RUNBOOK                    ← 逐步复现 / live 模式运维指南
│   （以上每份均有 EN 基准 .md 与中文 .zh-CN.md）
├── crawler/
│   ├── coupang_crawler.py         ← ★ 可运行 PoC（默认离线，可选 live）
│   ├── make_env.py                ← 把设备凭证从抓包冻结进 .env（供 --live）
│   ├── live_fetch.py              ← ★ 对任意 cmapi path 设备无关取数（每请求现铸 x-cp-s）
│   ├── signer.py                  ← X-Signature（离线）+ x-cp-s oracle
│   ├── xcps.py                    ← x-cp-s 结构 + 纯 Python builder + 线上 token 校验器
│   ├── s1_cascade.py              ← s1 = 无密钥三段 SHA-256 级联（14/14 验证）
│   ├── verify_s1_e2e.py           ← ★ home/main 设备无关 s1 端到端（16/16；需 .so）
│   ├── verify_s1_parity.py        ← 离线 s1 vs 设备原生签名，6 条 path（6/6）
│   ├── probe_endpoints.py         ← ★ live 探测：每条路由现签、KR/直连
│   ├── proxies.py                 ← 韩国出口池加载 + 轮换（L2）
│   └── frida_signer/              ← 宿主侧 x-cp-s 签名器（两种后端）
│       ├── frida_sign.py          ·   Frida-RPC 后端：真原生签名器；返回 code-0 token
│       └── enc_oracle/            ·   设备无关后端：Unicorn enc oracle + 纯 Python s1 组装
├── fixtures/                      ← 回归测试向量（M buffer / s1 级联 / seam / live token）
├── data/                          ← 抓包证据 + 运行产物（被 docs/ 引用）
└── research/                      ← 归档的逆向草稿（非交付物；见 research/README）
```

## 交付物 → 作业映射
| 作业条目 | 位置 |
|---|---|
| 分析与方案设计 one-pager | `docs/ANALYSIS-AND-DESIGN.zh-CN.md` |
| 签名逆向（X-Signature + x-cp-s） | `docs/SIGNING.zh-CN.md`、`crawler/xcps.py` |
| 简易爬虫脚本 | `crawler/coupang_crawler.py` |
| 反爬 / 安全措施 | `docs/SECURITY-MODEL.zh-CN.md`、one-pager §1.4–1.5 |
| PDP 取数 / 路由层绕过（403 真因） | `docs/PDP-ROUTING-BYPASS.zh-CN.md` |
| API / 数据源发现 | `docs/API-INVENTORY.zh-CN.md`、one-pager §1.2 |
| 错误 / 重试 / 可扩展 / 监控 / 数据质量 | one-pager §2.3–2.7 |

## 采集到了什么 / 没采集到什么
| | 字段 | 来源 |
|---|---|---|
| ✅ 匿名（结构化） | productId, name, options, brand, category, listPrice, salePrice, discountPct | brand-shop 路由 + 抓取上下文 |
| ✅ 经路由绕过 | seller（+ 完整 PDP 详情） | PDP（endpoint 2333），经 `;x` 中间段可达——零签名、设备无关 |

`seller` 只存在于 PDP 路由，该路由原本返回 403。那个 403 **不是**设备完整性边界：它是
**L5 网关路径模板匹配缺陷**——在 SDP-platform 路由中间段插 `;x` / `;matrix` 即 403→200，于是 PDP
在无有效签名、设备描述不匹配的情况下也可达，取全部 9 字段。真机（PKB110，2026-12-06）复现、
诚实覆盖口径（真实 ~15%；参数 / POST / 登录 / 翻页未动；部分 `GenericPageResolver` 路由对 `;x`
免疫）与防守方修复建议见 [`docs/PDP-ROUTING-BYPASS.zh-CN.md`](docs/PDP-ROUTING-BYPASS.zh-CN.md)。
