[English](API-INVENTORY.md) | **中文**

# Coupang API 与路由准入清单

> Host：`cmapi.coupang.com` · App：`com.coupang.mobile` 9.5.1
> 模型：**服务端驱动 UI（SDP/RDS）** —— 页面返回 widget 骨架 + 商品列表；从 APK 里可枚举出约 280 个带编号的端点。

## 端点族
```
GET /modular/v1/pages/{pageId}/{pageName}          # page skeleton + product lists
GET /modular/v1/endpoints/{endpointId}/{resource}  # ~280 numbered endpoints
GET /v3/{...}                                       # session, categories, reviews
```

## 值得注意的端点（静态确认 + 抓包验证）
| endpointId | 路径片段 | 用途 |
|---|---|---|
| 2333 | `sdp/v2/platform/products/{id}` | **PDP**（卖家、选项、品牌） |
| 2356 | `sdp/v2/widget/products/` | 组件级商品 |
| 10086 | `sdp/v1/modules/products/` | 模块级商品 |
| 10102 | `api/v1/home/category` | 首页类目 |
| 12383 | `global/categories/home` | 全局类目树 |
| 12384 | `api/v1/viewer/search` | 搜索 |
| 598 | `discovery-feed/items` | 发现流 |
| 555 / 10099 | `target-promotion-nudging` | 优惠 / 促销提示 |
| 112234 | `variable-templates` | 模板注册表（约 3 MB） |

## 路由准入矩阵（同设备 · 同 IP · 同会话）
用 App 自己的 OkHttp 栈实测，每次请求前清空 logcat 并轮询。

| HTTP | rCode | Method | 路由 | 登录 | 设备信任 |
|---|---|---|---|---|---|
| **200** | RET0000 | GET | `/v3/intro` → `sid` | 否 | 低 |
| **200** | RET0000 | GET | `/v3/categories/all`（237 个节点） | 否 | 低 |
| **200** | RET0000 | GET | `/modular/v1/pages/11/products/brand-shop` | 否 | 低 |
| **200** | RET0000 | GET | `/v3/review/bestReview` | 否 | 低 |
| **200** | RET0000 | GET | `/v3/review/rating-total-summary` | 否 | 低 |
| **403** | RET9999 | GET | `/modular/v1/endpoints/2333/sdp/v2/platform/products/{id}`（**PDP**） | 否 | **STRONG** |
| **403** | RET9999 | GET | `/modular/v1/pages/47/sdp-atf-ads/{id}/{vi}` | 否 | **STRONG** |
| **403** | RET9999 | GET | `/modular/v1/pages/43/search-home` | 否 | **STRONG** |
| 404 | RET0400 | GET | `/v3/products/search`（旧版） | — | — |

**怎么读：** `200` 与 `403` 在同一个 IP／会话／签名下并存 —— 准入是按**已注册路由（method + path 模板）× 设备信任**判的，既不按 IP，也不按签名。那些 403 带的是 `RET9999 시스템 오류`，外加一个边缘回显的 `rand`（IP + 时间戳），符合网关完整性门禁的特征，而不是业务错误。

## brand-shop 响应结构（采集面）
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
rData.nextPageKey : "123|20"   # pagination cursor
rData.totalCount  : 17711
```
一次抓到的 Nike 页面 = 20 张 `PRODUCT_VITAMIN` 卡片，`totalCount` 17,711 → 约 886 页可采。PoC 从随附 fixture 里取第 1 页（离线），演示精确解析 + 9 字段映射。

---

## live 复测（2026-12-03）—— 每条路由都重新签名，不是重放

完整结果**以及 Python 启动指南**（哪个脚本打哪条接口、参数与环境变量）：
[`ENDPOINT-LIVE-TEST.md`](ENDPOINT-LIVE-TEST.md) §5 启动说明。用刚生成的 `x-cp-s`
（离线 s1）+ `X-Signature` 探测了 33 条路由：

| 结果 | 数量 | 路由 |
|---|---|---|
| 200 + `RET0000`，**带真实 payload** | 14 | intro、categories/all、brand-shop（Nike/Adidas + 第 2 页）、home/main（+p1/p2）、global categories、home category、variable-templates（3 MB）、featureFlagList、bestReview、rating-total-summary |
| 200 + `RET0000`，但 **payload 为空** | 11 | module 10086、overlay 12631、discovery 598、nudging 555/10057/10099、splash 12752、notice 13017、msgbox 5553、lapse 125728、cart itemCount |
| **403** `RET9999` | 5 | PDP 2333、handlebar 12434、search-home 43、sdp-atf-ads 47、recommendation feeds |
| **404** | 1 | `2356 sdp/v2/widget/products/` —— 路径未注册 |
| **业务错误** | 2 | viewer/search 12384（200 里包着 `RET9999`）、searchbar 125724（`RET0002`） |

对上表的修正：

- **这个读面上没有强制地理校验。** 从英国直出，得到的 25/33 `RET0000` 与韩国代理池
  一模一样。读这些路由*不需要*韩国出口。
- **`10086` 的模板比表里列的长**：
  `/modular/v1/endpoints/10086/sdp/v1/modules/products/{productId}/vendor-items/{vendorItemId}/quantity-info-with-item?quantity=`
- **`brand-shop` 不需要 `x-cp-s`**（匿名：只带 `X-Signature` → 200）。**`home/main` 需要**
  （匿名 → 403）；带一个全新的自签令牌就返回 200 / ~137 KB。
- **游客会话下的 `home/main` 只是一个骨架**（4 个 entity：U-widget banner、41 条链接的
  LINK_GROUP、banner、一个 lazy DUMMY），里面没有 `productId`。`data/home_feed_live_1/2.json`
  里那份带商品的版本属于预热过的 App 会话 / A-B 分桶，所以首页 feed 不是一个稳定的采集面
  —— 稳定的还是 brand-shop。
- `data/probe_live/brandshop.json`（live，2026-12-03）：20 张卡，`totalCount=82005`，价格是
  真的（例如 44,000 → 17,000 KRW，-61%）；9 字段 schema 填满了 15 个内部字段中的 14 个，`seller` 仍为 null。
