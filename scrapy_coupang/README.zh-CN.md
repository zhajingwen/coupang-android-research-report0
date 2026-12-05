[English](README.md) | **中文**

# scrapy_coupang — 个性化首页信息流采集器（Scrapy + scrapy-impersonate）

一个标准 Scrapy 项目，采集 Coupang 的**个性化首页信息流**
（`/modular/v1/pages/32/home/main`），并把每个归一化后的商品写入
**SQLite**（`data/coupang.db`，单张 `products` 表）。

它**不**重新实现任何逆向工作——而是复用仓库中已存在、已验证的 `crawler/` 下模块
（经由 `scrapy_coupang/_crawlerlib.py`）：

| 关注点 | 复用自 |
|---|---|
| 脱离设备的 `x-cp-s` + `X-Signature` 签名 | `crawler/live_headers.build_offline_headers` |
| 韩国出口代理轮换（L2 地域门禁） | `crawler/proxies.ProxyPool` |
| 商品归一化（合并 3 种 feed 形态） | `crawler/home_normalize.extract_products` |
| 懒加载 widget + 分页目标 | `crawler/fetch_async_widgets.async_targets` / `next_page` |

## 工作原理

- **scrapy-impersonate** 作为下载处理器，因此每个请求都携带真实的 Chrome TLS 指纹
  （可通过 Akamai L1 门禁）——与仓库中一次性脚本使用的是同一个 `curl_cffi` 引擎。
- **`CoupangSignMiddleware`** 在 *`process_request` 中*为每个 cmapi 请求签名，因此
  每次尝试——包括 Scrapy 重试——都会拿到**现场铸造的** `x-cp-s`（新的
  `c3`/`c9`/`s1`），从而绕开令牌的防重放窗口。
- **`KRProxyMiddleware`** 为每个请求轮换一个韩国代理。
- **`home_main` Spider（爬虫）** 会遍历信息流内嵌商品、每个 `asyncProductUris`
  widget 列表以及 `nextUrl` 分页——全部是新签好的。
- **`SqliteProductPipeline`** 按 `productId` 对商品做 UPSERT（仅有价格的记录退化为
  以 name 为键）；非空值永远不会被覆盖，`first_seen` 保留，`last_seen` 每次运行
  更新。

## 安装

```bash
# from the repo root, into the repo's .venv
uv pip install -r requirements-scrapy.txt     # scrapy, scrapy-impersonate
# (curl_cffi + unicorn from crawler/requirements.txt must also be installed —
#  they back the offline s1 signer)
```

## 运行

```bash
# 1) load the one-time device credentials (cannot be generated from code)
set -a; . ./.env; set +a          # from the repo root

cd scrapy_coupang

# 2a) LIVE — collect the personalized home feed (needs a KR proxy in crawler/proxies.txt)
scrapy crawl home_main                       # all home/main paths from the capture
scrapy crawl home_main -a path='/modular/v1/pages/32/home/main?...'
scrapy crawl home_main -a pages=6            # follow up to 6 next-page hops

# 2b) OFFLINE — parse already-saved feed files into SQLite (no network, no signing)
scrapy crawl home_main -a files='../data/home_feed_live_*.json'
```

## 查看结果

```bash
sqlite3 ../data/coupang.db \
  "SELECT productId, name, salePrice, discountPct FROM products LIMIT 10"
sqlite3 ../data/coupang.db "SELECT COUNT(*) FROM products"
```

## Spider 参数

| `-a` 参数 | 默认值 | 含义 |
|---|---|---|
| `path` | （取自 capture，否则 `/modular/v1/pages/32/home/main`） | 起始的单条 home/main 路径 |
| `pages` | `4` | 最多跟随的 `nextUrl` 分页跳数 |
| `files` | — | 离线：用已保存 feed JSON 的 glob 解析，而不是发起抓取 |
| `capture` | `data/home_request_capture.json` | 从哪个捕获中读取 home 路径（实时模式） |

配置位于 `scrapy_coupang/settings.py`（并发 2、AutoThrottle 开启、SQLite 路径用
`COUPANG_DB` 指定——可通过 `COUPANG_DB` 环境变量覆盖）。
