# RUNBOOK — 本机怎么启动、怎么打到每一个能访问的接口
> [English](RUNBOOK.md) | **中文**


> 本项目**不是常驻服务**：没有 web server、没有端口要监听。
> "启动"= 准备 Python 环境 → 跑离线自检 → 按需对 `cmapi.coupang.com` 自签真发。
> 全部命令在本机（macOS）实测通过，结果见文末 §7。

---

## 0. 环境（一次性）

仓库自带 `.venv`（Python 3.11.13），已装 `unicorn`（离线签名必需的仿真器）。
本机新增了 live 所需的 `curl_cffi`：

```bash
cd /Users/test/Downloads/coupang-android-research-report-main
uv pip install --python .venv/bin/python "curl_cffi>=0.7"   # 已安装 0.17.0
```

- `unicorn` → 离线 `s1` 签名（跑 `libcdssdk.so` 的 enc）
- `curl_cffi` → 只给 live（Akamai 能过的 TLS 指纹）
- `frida` → 只有"用真机当签名 oracle"时才需要（本机未装，也不需要）

> 纯离线部分（`signer.py` / `xcps.py` / `s1_cascade.py` / `coupang_crawler.py` 默认模式）
> 用系统 `python3` 也能跑，零依赖。

---

## 1. 离线自检（不联网，30 秒）

```bash
cd /Users/test/Downloads/coupang-android-research-report-main

.venv/bin/python crawler/signer.py        # X-Signature 纯函数：2 组示例
.venv/bin/python crawler/xcps.py          # x-cp-s 确定性字段 vs 真实 token → PASS
.venv/bin/python crawler/s1_cascade.py    # s1 = SHA256(serialize(H0,H1)) → 14/14
.venv/bin/python crawler/test_seam_parity.py
```

设备无关的 `s1` 端到端（走 Unicorn 跑仓库内置的 `.so`，必须指定 so 路径）：

```bash
export SO=$(pwd)/crawler/frida_signer/enc_oracle/libs_all/lib/arm64-v8a/libcdssdk.so
CP_SO=$SO CDSSDK_SO=$SO .venv/bin/python crawler/verify_s1_e2e.py     # → 16/16 PASS
```

> 不设 `CDSSDK_SO` 时 `verify_s1_e2e.py` 里写死的是**外部旧路径**，会打印 `[skip]` 并以 0 退出
> ——看到 `[skip]` 不是通过，是没跑。

---

## 2. 离线采集（读已是响应的 JSON，不联网）

```bash
# 默认：仓库内 Nike 快照 → data/products.jsonl
python3 crawler/coupang_crawler.py --brand "나이키" --category "운동화/의류"

# 解析任意已落盘的响应（例如 probe 存下来的线上响应）
.venv/bin/python crawler/coupang_crawler.py --src data/probe_live/brandshop.json --brand "나이키" --out /tmp/bs.jsonl

# 解析 home/main 那种多形态 feed（DYNAMIC_TEMPLATE / UWIDGET / RDS 三路合并）
.venv/bin/python crawler/home_normalize.py data/home_feed_live_*.json
.venv/bin/python crawler/home_normalize.py --jsonl /tmp/home.jsonl data/home_feed_live_*.json
```

`home_normalize.py` 只认 home feed 的形状；`brand-shop` 的响应喂给它会是 0 条 —— 那是正常现象，
brand-shop 用 `coupang_crawler.py --src`。

---

## 3. 真实访问接口（自签 + 真发）

主入口只有一个：`crawler/probe_endpoints.py`。它对每条路由**现场新签** `X-Signature` + `x-cp-s`
（离线 s1 签名器），把响应里的 `rCode` / 字节数 / 商品卡数打出来，并把原始响应落到
`data/probe_live/<id>.json`。

### 3.1 一次性凭据（不用连手机，从仓库内的抓包里取）

推荐：一条命令把 5 个凭证（`pcid / c4 / c7 / s6 / coupang-app`）+ `.so` 路径固化成
`.env`（`chmod 600`，已 gitignore）。`crawl.sh` / `live_fetch.py` / `probe_endpoints.py`
之后都从它读：

```bash
python3 crawler/make_env.py       # 读 data/home_request_capture.json → 写 ./.env
set -a; . ./.env; set +a          # 需要在当前 shell 用 env 时手动 source（crawl.sh 会自动 source）
```

手动方式（等价）：

```bash
export CP_PCID=17957745415263935439341      # = coupang-app.split('|')[12] 那串数字 install id
export CP_COUPANG_APP=$(python3 -c "import json;c=json.load(open('data/home_request_capture.json'));print([r for r in c['grab'] if 'home/main' in r['url']][0]['headers']['coupang-app'])")
```

- `CP_PCID` 精确位置 = `coupang-app` 描述串 **`split('|')[12]`**（数字串，**不是** `parts[6]`/`parts[9]`
  的 UUID/hex）。用 `x-timestamp` 复算 `X-Signature` 字节精确命中历史请求（详见 `tools/grab_credential.md`）。
  也可以不设，让脚本走 `adb` 从 `wl_pcid` 读（需要真机/模拟器）。
- `c4 / c7 / s6` 脚本自己从 `data/home_request_capture.json` 里解；`make_env.py` 会一并写进 `.env`。

### 3.2 三种打法

```bash
# (a) 全量 33 条，走 KR 代理池（crawler/proxies.txt，默认）
.venv/bin/python crawler/probe_endpoints.py --out data/endpoint_probe_kr.json

# (b) 直连（实测与 KR 出口结果一致；推荐，最省事）
.venv/bin/python crawler/probe_endpoints.py --direct --out data/endpoint_probe_direct.json

# (c) 按组 / 按单条
.venv/bin/python crawler/probe_endpoints.py --direct --only intro
.venv/bin/python crawler/probe_endpoints.py --direct --only brandshop,home_main,brandshop_p2
.venv/bin/python crawler/probe_endpoints.py --direct --only product        # 整组

# (d) 匿名对照（只带 X-Signature，不带 x-cp-s）
.venv/bin/python crawler/probe_endpoints.py --direct --only brandshop,home_main \
        --anon brandshop,home_main --out data/endpoint_probe_anon.json
```

`--only` 接受 **target id** 或 **group 名**：

| group | ids |
|---|---|
| session | intro, categories_all |
| product | brandshop, home_main, home_p1, home_p2, brandshop_p2, brandshop_adidas, reco_feeds |
| pdp | pdp_2333, widget_2356, module_10086, overlay_12631, handlebar_12434, search_home_43, atf_ads_47 |
| discovery | discovery_598, viewer_search_12384, global_cat_12383, home_cat_10102, var_templates_112234 |
| widget | nudge_555, promo_header_10099, first_review_10057, splash_12752, lapse_125728, notice_13017, msgbox_5553, featureflag_12531, searchbar_125724 |
| review | review_best, review_rating |
| cart | cart_count |

### 3.3 持续采集（brand-shop 按品牌 + 翻页）

一键（推荐，`.env` 已生成后）：

```bash
./crawl.sh --brand "나이키" --pages 5 --out data/nike.jsonl
./crawl.sh --brand "Adidas" --pages 10 --category shoes --out data/adidas.jsonl
```

`crawl.sh` 自动 `source .env` 后跑 `coupang_crawler.py --live` 并透传所有参数，按
`nextPageKey` 自动翻页。等价的手动写法：

```bash
set -a; . ./.env; set +a
uv run crawler/coupang_crawler.py --brand "나이키" --pages 1 --live --out /tmp/live.jsonl
```

走 `proxies.txt` 的 KR 池（每页轮换粘性 IP）。`--live` 下若 `CP_PCID`/`CP_COUPANG_APP` 都在，
就用**匿名头**（brand-shop 不需要 `x-cp-s`）；否则退回真机 oracle。

> **注意 `--brand` vs `--category`**：此入口按 **`--brand`（品牌名）** 查 brand-shop 路由；
> `--category` 目前只给输出**打标签**，不切换到品类接口。

### 3.4 任意 path 取数（home/main 家族，现场铸全新 x-cp-s）

```bash
python3 crawler/live_fetch.py '/modular/v1/pages/32/home/main?apiCall=false&...'
python3 crawler/live_fetch.py --from-capture --page 7 --save   # 抓包里的 home path + 追加 &curPage=7
```

与 `replay_home.py`（只能原样重放抓包里那几条固定 URL）不同，`live_fetch.py` 对**任意 path**
用新鲜 `c3/c9/s1` 现场铸 `x-cp-s`+`X-Signature`，不吃 replay 窗口。2026-12-05 实测：原 path、
手改 `&curPage=N`、服务端 `nextUrl` 均 HTTP 200 RET0000。

---

## 4. 33 条接口现在能不能访问

实测（`data/endpoint_probe_kr.json`，2026-12-03，直连与 KR 结果一致）：

| 结果 | 条数 | 怎么打出来 |
|---|---|---|
| **200 + RET0000 + 真实数据** | 14 | `--only intro,categories_all,brandshop,brandshop_p2,brandshop_adidas,home_main,home_p1,home_p2,global_cat_12383,home_cat_10102,var_templates_112234,featureflag_12531,review_best,review_rating` |
| 200 + RET0000 但**空载荷** | 11 | `--only module_10086,overlay_12631,discovery_598,nudge_555,promo_header_10099,first_review_10057,splash_12752,lapse_125728,notice_13017,msgbox_5553,cart_count` |
| **403 RET9999**（L5 路由模板门；`;x` 中间段可绕,见下） | 5 | `--only pdp_2333,reco_feeds,handlebar_12434,search_home_43,atf_ads_47` |
| 404（路径未注册） | 1 | `--only widget_2356` |
| 业务/参数错误 | 2 | `--only viewer_search_12384,searchbar_125724` |

能真正取数的 14 条，各自的量级（线上实测）：

- `intro` 6.3 KB — 每次签发新 guest `sid`
- `categories_all` 176 KB — 237 节点分类树
- `brandshop` / `brandshop_p2` / `brandshop_adidas` 80–117 KB — **每页 20 张商品卡**，`totalCount≈82000`，`nextPageKey` 翻页有效
- `home_main` / `home_p1` / `home_p2` 137 KB — 骨架（banner / LINK_GROUP / U-widget），访客会话**无商品**
- `global_cat_12383` 33 KB、`home_cat_10102` 8.5 KB
- `var_templates_112234` 3.0 MB、`featureflag_12531` 63 KB
- `review_best` 174 KB、`review_rating` 465 B

要点：
- `brand-shop` **不需要** `x-cp-s`（匿名 200）；`home/main` **必须**带（匿名 → 403）。
- `PDP 2333` / 搜索 / 首屏广告位的 403 **不是**设备信任门，而是 **L5 网关路径模板匹配缺陷**：
  在 SDP-platform 路由的中间段插 `;x`/`;matrix` 即 **403→200**（零签名、设备无关；真机 PKB110
  2026-12-06 独立复现）。读接口甚至**不校验 `x-cp-s` 的密码学值**（传损坏 s1 也返回 200）。
  `seller` 字段经 `;x` 即可拿到。完整复现 / 绕过矩阵 / 诚实覆盖口径见 `PDP-ROUTING-BYPASS.md`
  （`GenericPageResolver` 路由如 `search_home_43` 对 `;x` 免疫；search 主链路仍 RET9999）。
- `productId` 默认取 `9165805224`；想换商品：`CP_PRODUCT_ID=... python3 crawler/probe_endpoints.py`。

---

## 5. 看结果

| 产物 | 内容 |
|---|---|
| `data/endpoint_probe_*.json` | 每条的 status / rCode / bytes / cards / products |
| `data/probe_live/<id>.json` | 每条接口的**原始响应**（离线可反复喂给解析器） |
| `data/products.jsonl` | 采集输出（9 字段 schema） |
| `data/home_products_full.jsonl` | home feed 归一化产物 |

`--direct` 之外的三份历史报告可以直接读：`data/endpoint_probe_kr.json`、
`data/endpoint_probe_direct.json`、`data/endpoint_probe_anon.json`。

---

## 6. 需要真机/模拟器的脚本（本机没设备时会失败，属预期）

| 脚本 | 作用 | 前提 |
|---|---|---|
| `crawler/grab_home_headers.py` | 从 app 里抓一次真实请求头 | adb + frida-server + `CP_SERIAL` |
| `crawler/verify_s1_parity.py` | 离线 s1 vs 设备原生签名 6/6 | 同上 |
| `crawler/verify_s1_homemain.py` / `verify_s1_shaM.py` / `verify_s1_v2.py` | 设备侧 M/s1 抓取回归 | 同上 |
| `crawler/frida_signer/frida_sign.py` | 用真机当 `x-cp-s` oracle | 同上（本机未装 frida） |
| `crawler/replay_home.py` | 重放抓包里的 home/main（固定 URL，旧签名） | 仅作连通性对照；要任意 path 用 §3.4 的 `live_fetch.py` |

---

## 7. 本机实测记录（本次）

```
crawler/signer.py            → 2 组示例输出 OK
crawler/xcps.py              → PASS（确定性字段复现）
crawler/s1_cascade.py        → 14/14 PASS
crawler/verify_s1_e2e.py     → enc(A) 16/16, enc(B) 16/16, M 16/16, SHA256(M)==s1 16/16 PASS
coupang_crawler.py 离线      → 20 商品，0 warning
coupang_crawler.py --live    → 1 页 20 商品（KR 代理池）
probe_endpoints.py --direct --only intro,brandshop
                             → intro 200 RET0000 6345B（新 sid）
                             → brandshop 200 RET0000 116831B / 30 cards
                             → 200/RET0000: 2/2
```

本次（2026-12-05，离线铸 token + wrapper）：

```
verify_s1_e2e.py             → 16/16 PASS（$CDSSDK_SO 指向仓库内置 .so）
live_fetch.py --from-capture --page 7 --save
                             → 4/4 HTTP 200 RET0000（含抓包里不存在的 &curPage=7，新鲜 token）
make_env.py                  → 写出 .env（chmod 600，5 凭证 + .so 路径）
./crawl.sh --brand '나이키' --pages 2
                             → ANON 纯 Python 签名；2 页 40 商品；字段 9/9 覆盖良好，0 warning
```
