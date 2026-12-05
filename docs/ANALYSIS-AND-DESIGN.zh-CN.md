[English](ANALYSIS-AND-DESIGN.md) | **中文**

# Coupang 商品与优惠采集 —— 分析与方案设计

**目标：** Coupang Android App `com.coupang.mobile` 9.5.1（base 160 MB + 2 个 split），API 主机 `cmapi.coupang.com`
**范围：** 公开可访问的商品目录 / 促销数据，低量，以分析为主
**一句话结果：** 加密与协议层已完整复现，**brand-shop 模块化路由在无需登录的情况下交付了 9 个目标字段中的 7 个**；高价值路由（PDP / 搜索）上剩下的门禁是**设备硬件完整性（Play Integrity `STRONG` + 硬件 Key Attestation）** —— 一层纯软件跨不过去的硬件信任，本文对它做精确刻画，而不是声称能绕过。

---

## 第一部分 —— 目标分析

### 1.1 方法论
静态 → 动态 → 原生 → 设备 oracle → 端到端，每一阶段都在证伪上一阶段的假设：
1. **静态** —— 对 base/splits 跑 `apktool` + `jadx`；摸清网络栈（`CoupangNetworkImpl`、`SignatureHeaderOkHttpInterceptor`）、头部构造器和 `networkSecurityConfig`。
2. **动态** —— 真机挂 mitmproxy，抓线上头部集合和服务端驱动 UI 的响应。
3. **原生** —— 用 Unicorn/Frida 打 `libcdssdk.so`，把 `x-cp-s` 令牌内部（ECDH + AES-GCM、14 段规范字符串）挖出来。共恢复 2287 个运行时解密常量。
4. **设备 oracle** —— 一个轻量的 App 内探测器，通过广播调用 App *自己的*签名器，把设备变成供研究用的离线签名服务。
5. **受控 A/B** —— 在 同 IP / 同签名 / 不同设备信任 三个维度上做路由准入矩阵，隔离出每条路由*到底被什么卡住*。

### 1.2 API / 数据源发现
Coupang 用的是**服务端驱动 UI（SDP/RDS）**模型。`cmapi.coupang.com` 上有两类端点族：
```
GET /modular/v1/pages/{pageId}/{pageName}        # page skeleton + product lists
GET /modular/v1/endpoints/{endpointId}/{resource} # ~280 enumerable endpoints
```
关键路由（完整表见 `API-INVENTORY.zh-CN.md`）：

| 路由 | 用途 | 登录 | 设备信任 | 实测 |
|---|---|---|---|---|
| `/modular/v1/pages/11/products/brand-shop?brandName=` | **品牌商品列表（结构化）** | 否 | 低 | **200** ✅ |
| `/v3/intro` | 会话引导 → `sid` | 否 | 低 | 200 ✅ |
| `/modular/v1/pages/32/home/main` | 首页 feed（分页） | 否 | 低 | 200 ✅ |
| `/v3/categories/all` | 类目树（237 个节点） | 否 | 低 | 200 ✅ |
| `endpoints/2333/.../sdp/.../products/{id}` | **PDP（卖家、选项、品牌）** | 否 | **STRONG** | **403** 🔴 |
| `endpoints/12384/.../search` | 搜索 | 否 | **STRONG** | **403** 🔴 |

**发现：** brand-shop 路由返回的是*扁平的、字段全带类型*的商品列表（`entityList[i].type == PRODUCT_VITAMIN → entity.displayItem`）—— 不用爬 RDS 树，价格/选项/评分都是预先解析好的。这是最干净的采集面，也是 PoC 的立足点。

### 1.3 认证要求
- 目录面（首页 feed、brand-shop、类目）**不需要登录**。游客会话（来自 `/v3/intro` 的 `sid`）通过 `cartSessionId` 绑定请求；`sid` 一过期就是 403 / 空壳。
- 登录（OAuth + **DPoP** 持有证明）只解锁用户维度的路由；它**不是** PDP/搜索的门禁（同账号多设备的 A/B 已证明）。

### 1.4 观测到的反爬控制（8 层纵深防御）
| 层 | 控制 | 卡住什么 | 软件层可击穿？ |
|---|---|---|---|
| L1 边缘 | **Akamai**（JA3/JA4 TLS 指纹，`_abck`/`bm_sz`） | 裸客户端 / 裸 curl | ✅ 真实 App TLS 指纹（curl_cffi `chrome`） |
| L2 地理 | **韩国出口 IP** + `TARGET-MARKET=KR` | 非 KR IP → App 连加载都不行 | ✅ KR 代理池（11 个 IP，SKT/KT/LG U+ 移动 + KT 宽带；已验证） |
| L3 签名 | **`X-Signature`** = `SHA-256(ts + pcid.takeLast(n))`，无密钥 | 篡改 / 重放 | ✅ 离线（17/17 一致） |
| L3 签名 | **`x-cp-s`** = ECDH P-256 + AES-GCM + 单调计数器 | 伪造请求 | ✅ 可原生复现（设备 oracle） |
| L4 会话 | **`sid`** 游客会话 | 无会话 / 会话过期 | ✅ 刷新 |
| L5 网关 | **路由 × 设备信任**准入矩阵 | 高价值路由 | ⚠️ 取决于 L6 |
| **L6 设备** | **Play Integrity `STRONG` + 硬件 Key Attestation** | 模拟器 / root / 解 BL | 🔴 **没有稳定的软件绕过** |
| L7 风控 | **Incognia** 第三方设备风险；App 自读 `ro.kernel.qemu` 等 | 高风险设备画像 | 🟡 可 hook，不是主门禁 |

### 1.5 安全措施 —— 已确认的部分
- **没有证书绑定**（`networkSecurityConfig` 里没有 pin-set，也没有 `CertificatePinner`）—— 所以只要满足 L6，干净设备 + mitmproxy 就能观察 PDP 流量。
- `X-Signature` **无密钥且完全离线**（对抓包验证 17/17）。`signer.sign_x_signature()` 即可复现。
- `x-cp-s` 的 `c7` 是裸的 91 字节 P-256 公钥，**没有证书链 / 没有证明扩展** —— 它*不是*硬件证明的载体。硬件证明走带外通道：Play Integrity + RKP + `setAttestationChallenge`。（这一条纠正了早期的一个错误假设。）
- **根因（由决定性 A/B 确认）：** 模拟器只能拿到 `DEVICE` 完整性，改过的 ROM 会被 TEE 真实的 `verifiedBootState`/`deviceLocked` 揭穿；而一台出厂锁定、Play 认证的手机就能过 `STRONG` → 同 IP、不登录，PDP 返回 200。门禁卡的是*设备*，不是请求。

---

## 第二部分 —— 方案设计

### 2.1 安全绕过策略
按每层的性质把问题拆开：
- **L1–L5（算法/协议问题）—— 软件层解决。** 真实 App TLS 指纹（curl_cffi）、离线 `X-Signature`、来自设备 oracle 的原生 `x-cp-s`、新鲜的游客 `sid`，再加一个**韩国出口池**（`crawler/proxies.py` —— QuantumProxies 移动端跨 SKT/KT/LG U+ 的按 SID 粘性 + 一个 Geonode KR 端点，逐页轮换；11/11 验证都回 KR 运营商 IP）。这套组合匿名打通整个**目录面**（首页 feed、brand-shop、类目）。
- **L6（物理问题）—— 满足它，而不是绕过它。** 可持续的研究路径是**凭证与观测分离**：
  - *设备 1* —— 一台干净、锁定、未 root、Play 认证的手机，负责铸造合法的 Play Integrity / `x-cp-s` / `sid`（能过 `STRONG`）。
  - *设备 2* —— 一台 root 的研究机跑 Frida，用来理解客户端逻辑（**不**去尝试过 `STRONG`）。
  - 在短暂的有效窗口内把设备 1 的凭证喂给研究客户端（注意令牌 nonce + `x-cp-s` 单调计数器 → 重放窗口很小）。
  - 由于**没有证书绑定**，干净设备 + 旁路 mitmproxy 就能完整看清 PDP 的请求/响应结构。
  - 用云端真机农场（AWS Device Farm / Genymotion Cloud）规模化铸造凭证。我们明确**不**推荐 keybox 注入 / TEE 密钥提取 —— 那类手段在 Google 吊销 keybox 的那一刻就崩了。

### 2.2 数据获取策略
- **主路由：** `GET /modular/v1/pages/11/products/brand-shop?brandName={brand}` → 用 `rData.nextPageKey` 翻页（例如 `"123|20"`）。每张 `PRODUCT_VITAMIN` 卡片的 `displayItem` 给出：productId、name、options（`itemName`）、原价/售价、折扣%、评分、缩略图。
- **到 9 个目标字段的映射：**

  | 字段 | 来源 | 状态 |
  |---|---|---|
  | productId | `displayItem.id` | ✅ |
  | name | `displayItem.title` | ✅ |
  | options | `displayItem.itemName` | ✅（约 55% 的卡片带这个字段） |
  | brand | 请求参数（`brandName`） | ✅ |
  | category | 爬取上下文（按类目 PLP）+ `categories/all` 树 | ✅（推导所得） |
  | listPrice | `displayItem.originalPrice` | ✅（有折扣时存在） |
  | salePrice | `displayItem.salesPrice` | ✅ |
  | discountPct | `displayItem.discountRateValue` | ✅ |
  | **seller** | 仅 PDP（endpoint 2333） | 🔴 在 L6 之后 |

  **9 个字段里匿名采到 7 个。** 只有 `seller` 需要 PDP；`category` 是从爬取轴知道的，不是来自卡片正文。这条边界是一个*访问控制事实*，不是工程失败。

### 2.3 错误处理
- 按信号分类：`403` + `errors.edgesuite.net`（Akamai/边缘 —— 换 IP/指纹）vs 网关返回的 `403` JSON（路由准入 —— 需要 L6）vs `RET####` 业务码 vs `sid` 过期导致的空壳。每一类都走不同的处置，绝不盲重试。
- 签名失败（oracle 返回 `code != 0`，或拿不到 x-cp-s）快速失败并给出清晰信息，而不是发一个未签名请求去烧掉这个 IP 的信誉。

### 2.4 重试策略
- 5xx / 短暂的边缘 403 用带抖动的指数退避；网关路由准入的 403 **不重试**（这是确定性的 —— 重试只会浪费配额并抬高设备风险分）。
- 遇到空壳响应先刷新 `sid`，再重试内容。
- 尊重 `x-cp-s` 的单调计数器：一请求一签名，绝不重放。

### 2.5 可扩展性
- 采集**按品牌/类目高度可并行** —— 把品牌列表切片分给 worker，每个 worker 自带 KR IP + `sid`。
- 扩展瓶颈**不在**解析或带宽，而在于 PDP 深度字段所需的 `STRONG` 设备供给。一个小规模云端真机池负责铸造凭证，无状态的解析 worker 负责扇出。
- 遵守作业的低量要求：设计能扩，但 demo 不猛爬。

### 2.6 监控与可观测性
- 按路由的**准入看板**（200 / 边缘 403 / 网关 403 / 空壳）—— Coupang 改动 路由×信任 矩阵或轮换签名算法版本时，这是第一个报警（盯 `x-cp-s` 的 `s2` = `1.1.0`）。
- 每个字段的**填充率**时间序列（爬虫本来就会打印这张覆盖率表）—— 突然掉下去就说明响应 schema 变了。
- 凭证健康度：Play Integrity 判定等级、`x-cp-s` 计数漂移、`sid` TTL。

### 2.7 数据质量校验
在 `coupang_crawler.validate()` 里实现：
- 必填字段存在性（productId、name、salePrice）；
- 按 productId 去重；
- 价格合理性（`salePrice ≤ listPrice`），折扣区间 `0–100`；
- **交叉校验：** 上报的 `discountPct` 与推导的 `(list−sale)/list` 相差不超过 ±2 个百分点 —— 用来抓无声的 schema/价格漂移。（Nike fixture：20 张卡，**0 警告**。）

---

## 交付物对照
- 一页纸 → **本文件**
- 可运行的爬虫 → `../crawler/coupang_crawler.py`（离线 demo，不需要网络/设备）
- 签名复现 → `../crawler/signer.py`
- 分层安全模型 → `SECURITY-MODEL.zh-CN.md`
- 端点与路由准入清单 → `API-INVENTORY.zh-CN.md`
