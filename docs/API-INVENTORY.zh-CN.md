# Coupang API 与路由准入清单

> [English](API-INVENTORY.md) | **中文**

> Host：`cmapi.coupang.com` · App：`com.coupang.mobile` 9.5.1
> 模型：**server-driven UI（SDP/RDS）**——页面返回 widget 骨架 + 商品列表；约 280 个编号接口可从 APK 枚举。

## 接口族
```
GET /modular/v1/pages/{pageId}/{pageName}          # 页面骨架 + 商品列表
GET /modular/v1/endpoints/{endpointId}/{resource}  # 约 280 个编号接口
GET /v3/{...}                                       # 会话、分类、评论
```

## 重点接口（静态确认 + 抓包验证）
| endpointId | 路径片段 | 用途 |
|---|---|---|
| 2333 | `sdp/v2/platform/products/{id}` | **PDP**（seller、options、brand） |
| 2356 | `sdp/v2/widget/products/` | 组件级商品 |
| 10086 | `sdp/v1/modules/products/` | 模块级商品 |
| 10102 | `api/v1/home/category` | 首页分类 |
| 12383 | `global/categories/home` | 全局分类树 |
| 12384 | `api/v1/viewer/search` | 搜索 |
| 598 | `discovery-feed/items` | discovery feed |
| 555 / 10099 | `target-promotion-nudging` | 优惠 / 促销 nudge |
| 112234 | `variable-templates` | 模板注册表（~3 MB） |

## 路由准入矩阵（同设备 · 同 IP · 同会话）
用 app 自己的 OkHttp 栈测量，每请求前清空并轮询 logcat。

| HTTP | rCode | Method | 路由 | 登录 | 设备信任 |
|---|---|---|---|---|---|
| **200** | RET0000 | GET | `/v3/intro` → `sid` | 否 | 低 |
| **200** | RET0000 | GET | `/v3/categories/all`（237 节点） | 否 | 低 |
| **200** | RET0000 | GET | `/modular/v1/pages/11/products/brand-shop` | 否 | 低 |
| **200** | RET0000 | GET | `/v3/review/bestReview` | 否 | 低 |
| **200** | RET0000 | GET | `/v3/review/rating-total-summary` | 否 | 低 |
| **403**→**200** | RET9999→RET0000 | GET | `/modular/v1/endpoints/2333/sdp/v2/platform/products/{id}`（**PDP**） | 否 | ~~STRONG~~ **路由拼写**：中间段加 `;x` → 200（112KB） |
| **403**→200 | RET9999→RET0002 | GET | `/modular/v1/pages/47/sdp-atf-ads/{id}/{vi}` | 否 | ~~STRONG~~ `;x` → 到源站（缺参数） |
| **403**→200 | RET9999→RET0002 | GET | `/modular/v1/pages/43/search-home` | 否 | ~~STRONG~~ `;x` → 到源站（缺参数） |
| 404 | RET0400 | GET | `/v3/products/search`（legacy） | — | — |

**解读（旧）：** 在同一 IP/会话/签名下 `200` 与 `403` 并存——准入看似**按路由 × 设备信任**。那些 403 带
`RET9999 시스템 오류` 和边缘回显的 `rand`。

> **修正 (2026-12-06)：** 上述 403 **不是** device-trust / 完整性门禁。真实机制是 **L5 网关路径模板匹配缺陷**：
> 在路径**中间段**插 `;matrix`（后端 `removeSemicolonContent` 先剥除）即旁路前置过滤，403→200。真机实测：
> `.../2333/sdp/v2/platform;x/products/{id}` → **200 RET0000 · 112 KB 真实 PDP**（零签名、locked/green 真机）。
> 完整证据与复现见 [`PDP-ROUTING-BYPASS.zh-CN.md`](PDP-ROUTING-BYPASS.zh-CN.md)。上表"STRONG/no"列按此作废。

## Brand-shop 响应结构（采集面）
```
rData.entityList[] :
  type == "BANNER" | "LINK_GROUP" | "PRODUCT_GROUP" | "DUMMY"
  type == "PRODUCT_VITAMIN" -> entity.displayItem {
      id, itemId, vendorItemId,
      title, itemName(=options),
      originalPrice:["44,000","원"], salesPrice:["18,900","원"],
      discountRate:"57%", discountRateValue:57,
      ratingAverage, ratingCount, soldOut, thumbnailSquare
  }
rData.nextPageKey : "123|20"   # 翻页游标
rData.totalCount  : 17711
```
一张抓到的 Nike 页 = 20 张 `PRODUCT_VITAMIN` 卡，`totalCount` 17,711 → 约 886 页可用。PoC 从内置 fixture
（离线）采集第 1 页，演示精确解析 + 9 字段映射。

---

## Live 复测 (2026-12-03) — 每条路由重新现签，非重放

完整结果**与 Python 启动指南**（哪个脚本打哪条接口、参数与环境变量）：
[`ENDPOINT-LIVE-TEST.zh-CN.md`](ENDPOINT-LIVE-TEST.zh-CN.md) §5 启动说明。33 条路由用现铸的
`x-cp-s`（离线 s1）+ `X-Signature` 探测：

| 结果 | 条数 | 路由 |
|---|---|---|
| 200 + `RET0000` **带真实载荷** | 14 | intro、categories/all、brand-shop（Nike/Adidas + 第 2 页）、home/main（+p1/p2）、全局分类、首页分类、variable-templates（3 MB）、featureFlagList、bestReview、rating-total-summary |
| 200 + `RET0000` 但**空载荷** | 11 | module 10086、overlay 12631、discovery 598、nudging 555/10057/10099、splash 12752、notice 13017、msgbox 5553、lapse 125728、cart itemCount |
| **403** `RET9999` | 5 | PDP 2333、handlebar 12434、search-home 43、sdp-atf-ads 47、推荐流 |
| **404** | 1 | `2356 sdp/v2/widget/products/` — 路径未注册 |
| **业务错误** | 2 | viewer/search 12384（200 里的 `RET9999`）、searchbar 125724（`RET0002`） |

对上表的修正：

- **此读取面不强制地理。** 从英国直连出口得到与 KR 代理池相同的 25/33 `RET0000`。读这些路由*不*要求韩国出口。
- **`10086` 模板比列出的更长**：
  `/modular/v1/endpoints/10086/sdp/v1/modules/products/{productId}/vendor-items/{vendorItemId}/quantity-info-with-item?quantity=`
- **`brand-shop` 不需要 `x-cp-s`**（匿名：仅 `X-Signature` → 200）。**`home/main` 需要**
  （匿名 → 403）；带新鲜自签 token 返回 200 / ~137 KB。
- **访客会话的 `home/main` 是骨架**（4 个实体：U-widget banner、41 链接的 LINK_GROUP、banner、一个懒加载 DUMMY），
  无 `productId`。`data/home_feed_live_1/2.json` 里带商品的变体属于预热过的 app 会话 / A-B 桶，所以首页 feed
  不是稳定采集面——brand-shop 才是。
- `data/probe_live/brandshop.json`（live，2026-12-03）：20 卡，`totalCount=82005`，价格真实
  （如 44,000 → 17,000 KRW，-61%）；9 字段 schema 填满 14/15 个内部字段。`seller` 字段只在 PDP 上，
  现经上面的 `;x` 路由绕过可达。
