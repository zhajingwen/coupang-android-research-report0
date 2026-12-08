# 接口真实取数测试 — 2026-12-03
> [English](ENDPOINT-LIVE-TEST.md) | **中文**


**结论先说**：本项目研究的 33 条接口中，**14 条返回实质业务数据**，
11 条可达但当前无内容，5 条返回 403，
1 条路径不存在，2 条业务/参数错误。
商品采集主面（brand-shop）真实可用。

> **重要更正 2026-12-06 — 那 5 条 403 不是"设备完整性门"。** 本文写于 2026-12-03，
> 当时把 PDP / 搜索 / 广告位的 403 归因为 Play Integrity `STRONG` 设备门。**这一归因已被真机
> （PKB110）复现证伪**：真因是 **L5 网关路径模板匹配缺陷**——在 SDP-platform 路由中间段插
> `;x`/`;matrix` 即 **403→200**（零签名、设备无关），PDP 可取全部 9 字段（含 `seller`）。
> 读接口甚至不校验 `x-cp-s` 的密码学值（传损坏 s1 也 200）。下表 403 行与 §3.3 的旧措辞请以此为准，
> 完整复现 / 绕过矩阵 / 诚实覆盖口径见 [`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.zh-CN.md)。

本次测试**不是重放**：每条请求都由本机新签的 `x-cp-s` + `X-Signature` 生成（`c3` 为当前毫秒、
`c9` 自增），签名器与设备原生签名在 6/6 路径逐字节一致。所以下表反映的是"接口此刻是否放行"，
而不是"旧抓包还能不能用"。

> **更新 2026-12-05 — 离线铸 token 对任意 path 复测通过。** 从一条抓包提取 5 个一次性凭证
> （`pcid=coupang-app.split('|')[12]`、`c4/c7/s6` 自 `x-cp-s`、`coupang-app` 自 header）后，
> 用 `crawler/live_fetch.py` 对抓包里**不存在**的新 path 现场铸 token：原 `home/main`、手改
> `&curPage=4`、服务端 `nextUrl` 翻页均 **HTTP 200 RET0000**；同 path 连铸两次 token 的
> `c3/c9/s1` 全新且≠抓包仍 200（不吃 anti-replay）。换 `/pages/16/home/main` 返回 `RET0002`
> （业务层"无此页"，非 401/403）→ 佐证网关在**签名层已对任意 path 放行**。即 `replay_home.py`
> 的三大局限（固定 URL / 不能翻页 / token 新鲜度）全部由离线铸 token 解除。

---

## 1. 怎么做到"真签真发"

| 环节 | 做法 | 证据 |
|---|---|---|
| `X-Signature` | `SHA256(ts + pcid 末位数字长度的后缀)`，纯 Python | 用设备 `wl_pcid` 复算 **27/27** 命中历史抓包 |
| `x-cp-s` 的 `s1` | 离线 Unicorn 仿真 `libcdssdk.so` 的 `enc` + 纯 Python 输入/seam/组装/SHA | 与设备原生签名 **6/6 路径逐字节相同**（`crawler/verify_s1_parity.py`）|
| `c1..c9 / s2 / s3` | 纯 Python（`c3`=now、`c8`=base32(c3)、`s3`=LE(CRC32(path))‖nonce）| `crawler/xcps.py` |
| 设备凭据 `c4/c7/s6` | 来自同一 install 的抓包（一次性 bootstrap，代码无法生成）| `data/home_request_capture.json` |
| 出口 | KR 代理池（10/11 返回韩国 IP）**与直连（英国出口）结果完全一致** | `data/endpoint_probe_kr.json` vs `_direct.json` |

关键点：离线 `s1` 不是只对 `home/main` 成立。对 `brand-shop`、`/v3/categories/all`、`/v3/intro`、
`/v3/review/bestReview`、nudging 端点，离线签名与设备签名**逐字节相同**，因此下表中每一条
`200` 都是"本机自签、服务端认可"，抓包里那套签名早已过期（`c3` 距今 6 小时）。

---

## 2. 明细（33 条，KR 出口）

| # | 端点 | 用途 | HTTP | rCode | 字节 | 实测结果 |
|---|---|---|---|---|---|---|
| 1 | `intro` | guest session bootstrap (sid) | 200 | RET0000 | 6345 | **实质数据** — sid + 8 个 rData 字段 |
| 2 | `categories_all` | 237-node category tree | 200 | RET0000 | 176069 | **实质数据** — 237 节点分类树，176 KB |
| 3 | `brandshop` | brand-shop list (Nike) — the assignment's collection route | 200 | RET0000 | 116831 | **实质数据** — 20 张商品卡（displayItem 30 个嵌套）totalCount=82005 |
| 4 | `home_main` | personalized home feed (offline-signer breakthrough) | 200 | RET0000 | 136993 | **实质数据** — 4 个 widget 实体 137 KB（骨架：banner/link/category/U-widget），本会话无商品 |
| 5 | `home_p1` | home feed page 2 (curPage=1) | 200 | RET0000 | 137266 | **实质数据** — curPage=1 同样返回骨架 |
| 6 | `home_p2` | home feed page 3 (curPage=2) | 200 | RET0000 | 137058 | **实质数据** — curPage=2 同样返回骨架 |
| 7 | `brandshop_p2` | brand-shop page 2 (live pagination cursor) | 200 | RET0000 | 80223 | **实质数据** — 第 2 页，翻页游标生效 nextPageKey=232|40 |
| 8 | `brandshop_adidas` | brand-shop list (Adidas) — route generality | 200 | RET0000 | 103228 | **实质数据** — 换品牌（아디다스）同样 20 卡，totalCount=82263 |
| 9 | `reco_feeds` | infinite recommendation stream (home LINK load-more) | 403 | RET9999 | 111 | **门控 403** — 推荐流，RET9999 |
| 10 | `pdp_2333` | PDP: seller/options (403→200 via `;x`, see 2026-12-06 note) | 403 | RET9999 | 112 | **403（L5 路由模板门，`;x` 可绕）** — PDP（seller/options），RET9999 |
| 11 | `widget_2356` | component-level product (inventory path — 404 in practice) | 404 | RET9999 | 56 | **路由不存在** — 404，文档所列路径未注册 |
| 12 | `module_10086` | module product: quantity/vendor-item (exact APK template) | 200 | RET0000 | 39 | **可达但空** — 正确模板可达，rData 缺省 |
| 13 | `overlay_12631` | PDP option overlay (exact APK template) | 200 | RET0000 | 88 | **可达但空** — rData 仅嵌套 rCode，无选项数据 |
| 14 | `handlebar_12434` | independent handlebar product (expected 403) | 403 | RET9999 | 111 | **门控 403** — independent-handlebar 商品，RET9999 |
| 15 | `search_home_43` | search home (expected 403) | 403 | RET9999 | 112 | **门控 403** — 搜索首页，RET9999 |
| 16 | `atf_ads_47` | above-the-fold ad slot (expected 403) | 403 | RET9999 | 113 | **门控 403** — 首屏广告位，RET9999 |
| 17 | `discovery_598` | discovery feed items | 200 | RET0000 | 134 | **可达但空** — rData 内嵌 RET5000：缺 continuationToken |
| 18 | `viewer_search_12384` | search (viewer) | 200 | RET9999 | 56 | **业务错误** — HTTP 200 但 rCode=RET9999，检索不可用 |
| 19 | `global_cat_12383` | global category tree (home) | 200 | RET0000 | 33529 | **实质数据** — 全局分类树 33 KB |
| 20 | `home_cat_10102` | home category | 200 | RET0000 | 8541 | **实质数据** — 首页分类 8.5 KB |
| 21 | `var_templates_112234` | template registry (~3 MB) | 200 | RET0000 | 3002390 | **实质数据** — 模板注册表 3.0 MB |
| 22 | `nudge_555` | deals / promo nudges | 200 | RET0000 | 136 | **可达但空** — entityList=[]，仅回显 targetNudges 名单 |
| 23 | `promo_header_10099` | promotion header | 200 | RET0000 | 39 | **可达但空** — 39 B 空壳 |
| 24 | `first_review_10057` | first-review nudge | 200 | RET0000 | 39 | **可达但空** — 39 B 空壳 |
| 25 | `splash_12752` | splash screen | 200 | RET0000 | 39 | **可达但空** — 39 B 空壳 |
| 26 | `lapse_125728` | lapse promotion widget (home asyncProductUris) | 200 | RET0000 | 65 | **可达但空** — entityList=[] |
| 27 | `notice_13017` | notice popup | 200 | RET0000 | 39 | **可达但空** — 39 B 空壳 |
| 28 | `msgbox_5553` | bottom message box | 200 | RET0000 | 39 | **可达但空** — 39 B 空壳 |
| 29 | `featureflag_12531` | feature flag list | 200 | RET0000 | 63453 | **实质数据** — feature flag 表 63 KB |
| 30 | `searchbar_125724` | search bar widget | 200 | RET0002 | 58 | **业务错误** — RET0002，请求体参数不符 |
| 31 | `review_best` | best reviews | 200 | RET0000 | 174137 | **实质数据** — 140 KB 评论正文（reviewId/图片/评分） |
| 32 | `review_rating` | rating summary | 200 | RET0000 | 465 | **实质数据** — 评分分布（该商品 69 条、均值 4.5） |
| 33 | `cart_count` | cart item count (guest sid) | 200 | RET0000 | 131 | **可达但空** — sid + cartItemCount=0（访客空车） |

统计：`200 + RET0000` **25/33**；直连对照 **25/33**（一致）。

---

## 3. 分组解读

### 3.1 商品采集面（真正的取数能力）
- `brand-shop` 每页 **20 张商品卡**，`totalCount=82005`（Nike）/`82263`（Adidas），`nextPageKey`
  翻页有效（第 2 页 20 卡），换品牌同样出数 → **这是可持续的真实商品源**。
- 用项目自带归一化器解析线上响应：15 个字段里 **14 个填满**，唯一缺的是 `seller`
  （`brand`/`category` 是抓取上下文注入，不是服务端字段）。样例（实时价）：
  `productId=9724755552 / 나이키 … 양말 / 44,000원 → 17,000원 (-61%)`。

### 3.2 个性化首页
- `home/main` 现在**必须**带 `x-cp-s`：匿名模式（只带 `X-Signature`）返回 **403**；
  带自签 token 返回 200、137 KB。
- 但访客会话拿到的是**骨架**（4 个实体：U-widget banner、LINK_GROUP 41 个入口、BANNER、一个
  DUMMY 懒加载位），`requestUris.asyncProductUris` 只挂了 `lapse-promotion-widget-data`（空）。
  含 15/11 个商品的变体（`data/home_feed_live_1/2.json`）来自预热的、带 A/B 桶的 app 会话。
  → **首页商品流依赖会话/桶，不是稳定取数面**；稳定面仍是 brand-shop。

### 3.3 返回 403 的一面（真因见 2026-12-06 更正）
`PDP 2333`、`handlebar 12434`、`search-home 43`、`sdp-atf-ads 47` 本批全部 **403 + RET9999**，
响应体带边缘回显的 `rand`（含 IP + 时间戳）；`viewer/search 12384` 更隐蔽——HTTP 200 但
`rCode=RET9999`。同一 IP、同一秒、同一套自签头下读接口 200、PDP 403 → **既不是 IP 也不是签名问题**。
本文初稿把它归为"设备信任"门，**已更正**：真因是 **L5 网关路径模板匹配缺陷**，在 SDP-platform
路由（含 `pdp_2333`/`handlebar_12434`/`atf_ads_47`）中间段插 `;x` 即 403→200（零签名、设备无关）；
`search_home_43` 走 `GenericPageResolver`、对 `;x` 免疫，仍需进一步 smali 逆向。详见
[`PDP-ROUTING-BYPASS.md`](PDP-ROUTING-BYPASS.zh-CN.md)。

### 3.4 其它真实数据
- 评论：`rating-total-summary` 给出 69 条评分、均值 4.5（服务端分桶里 5★ 计 52 条、占 78%）；`bestReview` 回 140 KB
  评论正文（reviewId、图片、订单维度字段）。
- 目录/模板：`/v3/categories/all` 237 节点、`global/categories/home` 33 KB、
  `variable-templates` **3.0 MB**、`featureFlagList` 63 KB —— 均为服务端真实配置。
- 会话：`/v3/intro` 每次签发新 `sid`；`cart/itemCount` 用新 sid 返回 `cartItemCount=0`。

### 3.5 可达但空 / 参数不足
- 39 B 空壳（`splash-screen`、`notice-popup-v2`、`message-box-nudging`、`promotion-header-nudging`、
  `first-review-nudging`）：路由放行，当前会话没有内容可下发（多半与登录态/bucket 有关）。
- `10086` 用源码里的完整模板
  `.../products/{productId}/vendor-items/{vendorItemId}/quantity-info-with-item?quantity=1`
  才 200；文档里写的 `/products/?productId=` 是错的形状。
- `598 discovery-feed` 缺 `continuationToken`，rData 内嵌 `RET5000`。
- `searchbar` 返回 `RET0002`（请求体结构不符，未逆清）。

---

## 4. 需要修正文档的地方

| 文档原说法 | 实测 |
|---|---|
| L2：**必须**韩国 IP | 本批读路由**不强制**：直连英国出口同样 25/33 返回 `RET0000`，与被门控/失败的 8 条完全一致。KR 出口不是这批读接口的前提（仍建议保留以贴近真实流量）|
| `2356 sdp/v2/widget/products/` 为组件级商品端点 | **404**，该路径未注册 |
| `10086 sdp/v1/modules/products/` | 真实模板含 `vendor-items/{vid}/quantity-info-with-item`，短路径 404 |
| `home/main` 是打通的主取数路由 | 签名确实打通（200/137 KB），但**访客只得骨架**，商品需会话/桶 |
| brand-shop 需 x-cp-s | 不需要：匿名（仅 X-Signature）即 **200**；`home/main` 才是必须带的那个 |
| `/v3/products/search` 404 | 属实，返回 Spring 白牌错误页 |

---

## 5. 启动说明（Python 请求各接口）

所有命令都从**仓库根目录**执行。先区分两类模式：

| 模式 | 需要什么 | 装什么 |
|---|---|---|
| **离线 / 复现**（默认） | 无网络、无设备 | Python 3.9+ 标准库即可（`verify_s1_e2e.py` 另需 `unicorn` + `.so`）|
| **Live 真发** | 本机新签 + 出口 IP | `pip install -r crawler/requirements.txt`（`curl_cffi`、`unicorn`；设备签名另需 `frida`）|

### 5.1 前置凭据与环境变量
Live 请求要一份**同一 install 的抓包**（`c4/c7/s6`/`coupang-app`，代码无法生成）和该设备的 `pcid`：

| 变量 | 作用 | 默认 / 来源 |
|---|---|---|
| `data/home_request_capture.json` | `c4/c7/s6` + `coupang-app`（一次性 bootstrap） | 已随仓库提供；重抓用 `grab_home_headers.py` |
| `CP_PCID` | install id `wl_pcid`（X-Signature 要用） | 不设则 `probe_endpoints.py` 走 adb `su` 从设备读 |
| `CP_SO` / `CDSSDK_SO` | 离线 s1 要仿真的 `libcdssdk.so` 路径 | 不设用 `OfflineS1` 内置默认 |
| `CP_SERIAL` | adb 序列号 | `emulator-5554` |
| `CP_PRODUCT_ID` | PDP / 评论路由用的真实商品 id | `9165805224` |
| `crawler/proxies.txt` | KR 代理池凭据（仅 Live 非 `--direct`） | gitignored，需自备 |

### 5.2 各脚本启动命令

```bash
# ── 商品采集主面（brand-shop）───────────────────────────────────
# 离线 demo（解析 Nike 抓包，纯标准库，面试直接跑这条）
python3 crawler/coupang_crawler.py --brand "나이키" --category "운동화/의류"
python3 crawler/coupang_crawler.py --src fixtures/brandshop_nike_page1.json
# Live 真取（需 KR IP + 签名器）；纯 Python 签名设 CP_PCID + CP_COUPANG_APP，否则走设备 oracle
CP_PCID=<pcid> CP_COUPANG_APP=<coupang-app> \
    python3 crawler/coupang_crawler.py --brand "나이키" --pages 3 --live
#   产物 → data/products.jsonl

# ── 全部 33 条接口实测（每条本机新签 x-cp-s + X-Signature，非重放）──────
python3 crawler/probe_endpoints.py --out data/endpoint_probe_kr.json          # KR 代理，全量
python3 crawler/probe_endpoints.py --only brandshop,home_main                 # 只打指定 id/组
python3 crawler/probe_endpoints.py --direct --out data/endpoint_probe_direct.json   # 直连（地理门对照）
python3 crawler/probe_endpoints.py --only brandshop,home_main \
        --anon brandshop,home_main --out data/endpoint_probe_anon.json        # 匿名（仅 X-Signature，无 x-cp-s）
#   产物 → 指定 --out 的 json + 原始响应 data/probe_live/*.json

# ── 个性化首页：重放 app 自签请求（home/main s1 离线仅 ~56-75%/次，故重放最忠实）──
python3 crawler/replay_home.py                                                # CP_GRAB 可覆盖抓包路径
# 跟随首页 asyncProductUris + 翻页，归一化出商品
python3 crawler/fetch_async_widgets.py --plan data/home_feed_live_*.json      # 只打印计划，不联网
python3 crawler/fetch_async_widgets.py --out data/home_products_full.jsonl \
        --capture data/home_request_capture.json data/home_feed_live_*.json   # 真发 + 合并归一化

# ── 抓新的自签请求头（需模拟器 + frida-server + app）──────────────────
python3 crawler/grab_home_headers.py                                          # CP_SERIAL/CP_HOOK/CP_GRAB_OUT 可覆盖

# ── 出口校验与纯签名自检（无接口请求）────────────────────────────────
python3 crawler/proxies.py --check     # 校验 KR 代理池（11/11 韩国 IP）
python3 crawler/signer.py              # X-Signature：纯 Python，17/17
python3 crawler/xcps.py                # x-cp-s 结构 + 确定字段 vs 线上 token → PASS
```

### 5.3 哪个脚本打哪些接口

| 想取的接口 | 用脚本 | 备注 |
|---|---|---|
| brand-shop 商品列表（主采集面，1~9 字段） | `coupang_crawler.py` | 匿名即可，`--live` 真发，默认离线解析抓包 |
| 全部 33 条（intro/categories/home/评论/模板/门控面…） | `probe_endpoints.py` | 逐条新签，`--only`/`--anon`/`--direct` 组合 |
| 个性化首页 + 懒加载商品流 | `replay_home.py` → `fetch_async_widgets.py` | 重放 app 自签头（home/main 必须带 x-cp-s）|
| **任意 path 现场铸 token（真采集面）** | `live_fetch.py` | 离线铸 x-cp-s+X-Signature，签任意 URL/翻页，不吃 replay 窗口 |
| **按品牌 + 翻页持续爬 brand-shop** | `./crawl.sh` | wrapper：source `.env` → `coupang_crawler.py --live`，透传参数 |
| 固化凭据为 `.env`（一次性） | `make_env.py` | 从抓包提 5 凭证 + `.so` 路径 → `chmod 600` 的 `.env`（gitignore）|
| 重新 bootstrap 凭据（换设备） | `grab_home_headers.py` | 产出新的 `home_request_capture.json` |

> **`replay_home.py` vs `live_fetch.py`**：前者只能原样重放抓包里**那几条固定 URL**
> （path 绑定 `s1`，改参数即失效，且吃 x-cp-s 新鲜度），适合连通性冒烟；后者从同一份
> 抓包提取 5 个一次性凭证后，对**任意 path** 现场铸全新 token，是实际可规模化的采集路径。

### 5.4 签名器复现（无接口请求，验证"本机新签=设备认可"）

```bash
python3 crawler/verify_s1_e2e.py        # home/main 离线端到端 16/16（需 .so，设 $CDSSDK_SO）
python3 crawler/verify_s1_parity.py     # 离线 vs 设备原生签名 6/6（需模拟器 + frida-server）
python3 crawler/s1_cascade.py           # s1 = 无密钥 3 段 SHA-256 级联，14/14
```

产物：`data/endpoint_probe_kr.json`、`_direct.json`、`_anon.json`、`data/s1_parity_paths.json`，
原始响应落盘在 `data/probe_live/*.json`。

---

## 6. 局限

- `c4/c7/s6` 来自同一 install 的抓包；换设备需重新 bootstrap（`c9` 计数器已自增，未触发防重放）。
- 首页商品流依赖**会话状态/A-B 桶**；PDP / 搜索的 403 则是 **L5 路由模板缺陷**（`;x` 可绕，非设备完整性，见 2026-12-06 更正）。本次只证明"当前访客会话下、未加 `;x` 时"的结果。
- 3 MB 模板与商品页响应体较大，采集端需要限速与缓存；本测试每路由 1 次请求，未做压力验证。
- `searchbar` / `discovery-feed` 的请求体结构未逆清，只能标为参数不足。
