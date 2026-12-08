# Coupang 商品与促销数据采集 — 分析与方案设计

> [English](ANALYSIS-AND-DESIGN.md) | **中文**

**目标：** Coupang Android app `com.coupang.mobile` 9.5.1（base 160 MB + 2 个 split），API host `cmapi.coupang.com`
**范围：** 可公开访问的商品目录 / 促销数据，低频、以分析为目的
**一句话结论：** 密码学 + 协议层已完全复现，**brand-shop 模块化路由无需登录即给出 9 个目标字段中的 7 个**；
高价值路由（PDP / 搜索）上的 403 最初被假设为设备硬件完整性，但真机测试（2026-12-06）已证伪——
真因是 **L5 网关路径模板匹配缺陷**（在中间段插 `;x` / `;matrix` 即 403→200，零签名、设备无关），
因此 PDP 可达并给出全部 9 字段。签名逆向与取数是**正交**两件事：签名工作是协议逆向成果；
取数能力来自路由缺陷（一次网关归一化修复即关闭）。详见 [`PDP-ROUTING-BYPASS.zh-CN.md`](PDP-ROUTING-BYPASS.zh-CN.md)。

---

## 第一部分 — 目标分析

### 1.1 方法论
静态 → 动态 → 原生 → 设备 oracle → 端到端，每一阶段证伪上一阶段的假设：
1. **静态** — 对 base/split 跑 `apktool` + `jadx`；梳理网络栈（`CoupangNetworkImpl`、
   `SignatureHeaderOkHttpInterceptor`）、header 构造器、`networkSecurityConfig`。
2. **动态** — 真机上 mitmproxy 抓在线 header 集合与 server-driven-UI 响应。
3. **原生** — 对 `libcdssdk.so` 用 Unicorn/Frida 还原 `x-cp-s` 令牌内部（14 段 canonical；
   `s1` 后被证明是**无密钥三段 SHA-256 级联**，基于公开请求数据——无设备密钥 / keystore / ECDH / AES-GCM）。
   还原了 2287 个运行时解密常量；`s1` 现对 `home/main` 设备无关端到端复现（16/16），走 shipped `.so` 的 Unicorn 仿真。
4. **设备 oracle** — 一个薄薄的 in-app probe，通过广播调用 app **自己的**签名器，把设备变成研究用的离线签名服务
   （签名已设备无关后，这只是备用后端）。
5. **受控 A/B** — 跨相同 IP / 相同签名 / 不同路径拼写的路由准入矩阵，隔离出每条路由**真正的门禁**——
   这正是发现 `;x` 路径模板缺陷的方式。

### 1.2 API / 数据源发现
Coupang 采用 **server-driven UI（SDP/RDS）** 模型。`cmapi.coupang.com` 上两大接口族：
```
GET /modular/v1/pages/{pageId}/{pageName}        # 页面骨架 + 商品列表
GET /modular/v1/endpoints/{endpointId}/{resource} # ~280 个可枚举接口
```
关键路由（完整表见 [`API-INVENTORY.zh-CN.md`](API-INVENTORY.zh-CN.md)）：

| 路由 | 用途 | 登录 | 设备信任 | 实测 |
|---|---|---|---|---|
| `/modular/v1/pages/11/products/brand-shop?brandName=` | **品牌商品列表（结构化）** | 否 | 低 | **200** ✅ |
| `/v3/intro` | 会话 bootstrap → `sid` | 否 | 低 | 200 ✅ |
| `/modular/v1/pages/32/home/main` | 首页 feed（分页） | 否 | 低 | 200 ✅ |
| `/v3/categories/all` | 分类树（237 节点） | 否 | 低 | 200 ✅ |
| `endpoints/2333/.../sdp/.../products/{id}` | **PDP（seller、options、brand）** | 否 | 低* | **403 → 经 `;x` 200** ✅ |
| `endpoints/12384/.../search` | 搜索 | 否 | 低* | **403**（取决于路由，见下） |

\* 这些路由的 403 **不是**设备信任门（见 §1.4 / §1.5），而是 **L5 路径模板匹配缺陷**：在 SDP-platform 路由
中间段插 `;x` 即 403→200，零签名、设备不匹配。PDP 随后返回全部 9 字段。`GenericPageResolver` 路由
（`search-home`、`link-categories`）对 `;x` 免疫，search 主链路仍返回 `RET9999`，待进一步 smali 逆向。

**发现：** brand-shop 路由返回一个*扁平、完全带类型*的商品列表（`entityList[i].type == PRODUCT_VITAMIN → entity.displayItem`）——
无需遍历 RDS 树，价格/选项/评分已预解析。这是最干净的*结构化*采集面，也是 PoC 的基础；
PDP（经 `;x` 可达）补上剩下的 `seller` 详情。

### 1.3 认证要求
- 目录面（首页 feed、brand-shop、分类）**无需登录**。访客会话（`/v3/intro` 的 `sid`）通过 `cartSessionId`
  绑定请求；过期的 `sid` 会导致 403 / 空壳。
- 登录（OAuth + **DPoP** 持有证明）只解锁用户态路由；它**不是**门控 PDP/搜索的东西（由同账号多设备 A/B 证明）。

### 1.4 观测到的反爬控制（8 层纵深防御）
| 层 | 控制 | 门控 | 软件可破？ |
|---|---|---|---|
| L1 边缘 | **Akamai**（JA3/JA4 TLS 指纹、`_abck`/`bm_sz`） | 裸客户端 / 纯 curl | ✅ 真 app TLS 指纹（curl_cffi `chrome`） |
| L2 地理 | **韩国出口 IP** + `TARGET-MARKET=KR` | 非 KR IP → app 根本不加载 | ✅ KR 代理池（11 IP，SKT/KT/LG U+ 移动 + KT 宽带；已验证） |
| L3 签名 | **`X-Signature`** = `SHA-256(ts + pcid.takeLast(n))`，无密钥 | 篡改 / 重放 | ✅ 离线（17/17 命中） |
| L3 签名 | **`x-cp-s`** = 14 段 canonical + 无密钥三段 SHA-256 级联（`s1`）+ 单调计数器 | 伪造请求 | ✅ 设备无关（Unicorn 仿真 `.so`；`home/main` 16/16） |
| L4 会话 | **`sid`** 访客会话 | 无 / 过期会话 | ✅ 刷新 |
| L5 网关 | **路径模板路由**准入 | 高价值路由（PDP / 搜索） | ⚠️ **有缺陷**——中间段 `;x` / `;matrix` 即绕过（零签名、设备无关） |
| ~~L6 设备~~ | ~~Play Integrity `STRONG` + 硬件 Key Attestation~~（**假设已于 2026-12-06 证伪**） | — | PDP 403 是 L5 路径拼写，**非**设备信任——真机（PKB110）证明。读接口甚至不校验 `x-cp-s` 的密码学值。 |
| L7 反欺诈 | **Incognia** 第三方设备风险；app 自读 `ro.kernel.qemu` 等 | 高风险设备画像 | 🟡 可 hook，非主门禁 |

### 1.5 安全措施 — 已确认的
- **无证书固定**（`networkSecurityConfig` 无 pin-set、无 `CertificatePinner`）——所以一台干净设备 + mitmproxy 可观测 PDP 流量。
- `X-Signature` **无密钥且完全离线**（对抓包验证 17/17）。`signer.sign_x_signature()` 复现之。
- `x-cp-s` 的 `c7` 是一枚裸 91 字节 P-256 公钥，**无证书链 / 无 attestation 扩展**——它*不是*硬件 attestation 载体。
- **根因（2026-12-06 真机测试更正）：** PDP 403 **不是**设备完整性门。在一台工厂锁定、Play 认证的手机（PKB110）上，
  *同一条* PDP 请求仍返回 403——所以设备信任从来不是区分因素。真因是 **L5 网关路径模板匹配缺陷**：
  路由把 PDP 精确路径模板拉黑，但一个 `;x` / `;matrix` 中间段（分发时被忽略、匹配时却没被忽略）能溜过黑名单
  → 403→200，且**零签名、设备描述不匹配**。读接口根本不校验 `x-cp-s` 的密码学值（传损坏的 `s1` 也 200）。
  门禁是*路径拼写*缺陷，不是设备。（这更正了早先的"L6 硬件墙"假设；完整报告与修复见 [`PDP-ROUTING-BYPASS.zh-CN.md`](PDP-ROUTING-BYPASS.zh-CN.md)。）

---

## 第二部分 — 方案设计

### 2.1 安全绕过策略
按层的诚实度拆分问题：
- **L1–L4（算法/协议问题）— 软件解决。** 真 app TLS 指纹（curl_cffi）、离线 `X-Signature`、
  设备无关 `x-cp-s`（无密钥 `s1`，Unicorn 仿真 `.so`——设备侧 Frida oracle 现在只是备用后端）、
  新鲜访客 `sid`，以及**韩国出口池**（`crawler/proxies.py`——QuantumProxies 移动按 SID 粘性跨 SKT/KT/LG U+
  + 一个 Geonode KR 端点，每页轮换；11/11 验证返回 KR 运营商 IP）。这匿名解锁整个**目录面**（首页 feed、brand-shop、分类）。
- **L5 高价值路由（PDP / 搜索）— 经网关路由缺陷到达，非设备绕过。** 403 是 L5 路径模板匹配缺陷，非设备信任（见 §1.5）。
  在 SDP-platform 路由中间段插 `;x` / `;matrix` 即 403→200，**零签名、设备描述不匹配**，PDP 返回全部 9 字段。
  这与签名工作*正交*，一次网关路径归一化修复即可关闭。诚实边界：它取决于路由（`GenericPageResolver` 路由如
  `search-home` / `link-categories` 对 `;x` 免疫；search 主链路仍 `RET9999`），参数 / POST / 登录 / 翻页均未动——真实数据覆盖率 ~15%。
  我们明确**不**推荐 keybox 注入 / TEE 密钥提取；此处用不着（没有设备门要破），且 Google 一撤 keybox 它们就崩。
- **给防守方（有用的 takeaway）：** 在路由准入匹配*之前*先对 path 做归一化（剥掉 matrix 参数），
  并让读接口真正校验 `x-cp-s` 的密码学值，而不只是检查其结构存在。完整修复见 [`PDP-ROUTING-BYPASS.zh-CN.md`](PDP-ROUTING-BYPASS.zh-CN.md)。

### 2.2 数据采集策略
- **主路由：** `GET /modular/v1/pages/11/products/brand-shop?brandName={brand}` → 按 `rData.nextPageKey`
  翻页（如 `"123|20"`）。每张 `PRODUCT_VITAMIN` 卡的 `displayItem` 给出：productId、name、options（`itemName`）、原价/现价、折扣%、评分、缩略图。
- **映射到作业要求的 9 字段：**

  | 字段 | 来源 | 状态 |
  |---|---|---|
  | productId | `displayItem.id` | ✅ |
  | name | `displayItem.title` | ✅ |
  | options | `displayItem.itemName` | ✅（约 55% 的卡带此字段） |
  | brand | 请求参数（`brandName`） | ✅ |
  | category | 抓取上下文（按类目 PLP）+ `categories/all` 树 | ✅（派生） |
  | listPrice | `displayItem.originalPrice` | ✅（有折扣时存在） |
  | salePrice | `displayItem.salesPrice` | ✅ |
  | discountPct | `displayItem.discountRateValue` | ✅ |
  | **seller** | 仅 PDP（endpoint 2333） | ✅ 经 `;x` 路由绕过 |

  **从结构化 brand-shop 面匿名采到 9 字段中的 7 个；** `seller` 只存在于 PDP，经 `;x` 路由缺陷可达（§1.5 / §2.1）——零签名、设备无关。
  `category` 由抓取轴而非卡片正文得知。原来的 PDP 403 是 *L5 路径拼写*边界，不是设备完整性、也不是工程失败。

### 2.3 错误处理
- 按信号分类：`403` + `errors.edgesuite.net`（Akamai/边缘——轮换 IP/指纹）vs 网关返回的 `403` JSON
  （路由准入——在 `;x` 易受影响的路由上用 `;x` path 变体重试）vs `RET####` 业务码 vs 过期 `sid` 空壳。
  每类走不同的补救，绝不盲重试。
- 签名失败（oracle 返回 `code != 0`，或无 x-cp-s）快速失败并给出清晰信息，而不是发出未签名请求、烧掉 IP 信誉。

### 2.4 重试策略
- 对 5xx / 瞬时边缘 403 用带 jitter 的指数退避；对网关路由准入 403，**不要盲重试同一 path**——
  用 `;x` path 变体重试一次（易受影响路由上的确定性修复），否则视为硬路由封堵。
- 遇到空壳响应先刷新 `sid` 再重试内容。
- 尊重 `x-cp-s` 单调计数器：每请求一枚签名，绝不重放。

### 2.5 可扩展性考量
- 采集**按品牌/类目天然可并行**——把品牌列表分片到多 worker，每个带自己的 KR IP + `sid`。
- 扩展瓶颈**不是**解析、带宽或设备供给（PDP 不需要 `STRONG` 设备——见 §2.1）；而是**韩国出口 IP** 的供给
  与 `sid`/`x-cp-s` 的新鲜度。无状态解析 worker 做扇出，各自带 KR IP + `sid`。
- 守住作业的低频要求：设计可扩展，demo 不激进爬取。

### 2.6 监控与可观测性
- 每路由**准入看板**（200 vs 403-边缘 vs 403-网关 vs 空壳）——Coupang 改动路由×信任矩阵或轮换签名算法版本
  （看 `x-cp-s` `s2` = `1.1.0`）时的第一个警报。
- 逐字段**填充率**时序（爬虫已打印此覆盖表）——骤降标志响应 schema 变更。
- 凭证健康：`x-cp-s` 单调计数器漂移、`sid` TTL，以及**一个带/不带 `;x` 的 PDP canary 探针**——
  `;x` 变体停止返回 200 之日，就是 Coupang 上线网关路径归一化修复之日。

### 2.7 数据质量校验
实现于 `coupang_crawler.validate()`：
- 必填字段存在（productId、name、salePrice）；
- 按 productId 去重；
- 价格合理性（`salePrice ≤ listPrice`）、折扣范围 `0–100`；
- **交叉校验：** 上报的 `discountPct` vs 派生的 `(list−sale)/list` 误差在 ±2 点内——捕捉静默的 schema/价格漂移。（Nike fixture：20 卡，**0 warning**。）

---

## 交付物映射
- One-pager → **本文件**
- 可运行爬虫 → `../crawler/coupang_crawler.py`（离线 demo 无需网络/设备）
- 签名复现 → `../crawler/signer.py`
- 分层安全模型 → [`SECURITY-MODEL.zh-CN.md`](SECURITY-MODEL.zh-CN.md)
- 接口与路由准入清单 → [`API-INVENTORY.zh-CN.md`](API-INVENTORY.zh-CN.md)
