# PDP 打通 — 403 有两个正交成因,签名与设备可信度都不参与取数
> [English](PDP-ROUTING-BYPASS.md) | **中文**


> **结论(两个正交成因 + 一个全局前置)**:读接口的 403 **不是签名正确性问题、不是 Play Integrity /
> 硬件门禁**。准入由三个互不替代的开关决定:
>
> | 开关 | 触发 403/401 的条件 | 破法 | 代表路由 |
> |---|---|---|---|
> | **A 路由黑名单** | 原样 `method+path` 命中黑名单模板(网关在**规范化之前**做字符串匹配) | 中间段插 `;matrix`(后端 `removeSemicolonContent` 先剥除,网关已失配) | PDP 2333 / search-filter 152 / reco / campaigns / splash / single-ad |
> | **B 缺 token** | 缺 `x-cp-s` 头 | 带**任意结构合法**的 `x-cp-s`——**服务端不验其密码学值**(改烂 s1 仍 200) | home/main |
> | **C 全局前置** | 缺 `coupang-app` | 带合法 `coupang-app` 描述符(+ KR 出口 IP) | 全部 |
>
> **A 与 B 正交、不互相替代**:合法 token 对 PDP 无效(仍 403),`;x` 对 home/main 的 403 也不是靠它破(靠 token)。
> 三者**都与签名正确性、设备可信度无关**。这解释了早先"403 归因"为何混乱:**不同路由的 403 根因根本不同**。
>
> 这条**否证**了既有交付的核心归因(见 `SECURITY-MODEL.zh-CN.md` 旧版 L6 "硬件完整性门禁、软件不可绕")。
> **战略含义**:对**取数据**目标,整套 `s1` 逆向(`FINDINGS.zh-CN.md`)**不是必需的**——它是"app 如何构造签名"的协议
> 逆向成果,但服务器在这些读接口上**基本不验签名值**。两件事必须分开讲。

验证口径:**本次独立复现(2026-12-06)** 的行标 `[repro]`;其余来自原始发现报告的标 `[report]`。

> **⚠️ 运营协议(必读,2026-12-06 修正)**
> 1. **HTTP 200 ≠ 打通。** 判据必须看 body 的 `rCode`:`RET0000` 且 >200 B 才是真数据;`RET0002`=缺业务参数、
>    `RET9999`=业务错、`RET0000`≤200 B(常 39 B)=空壳。只记 HTTP status 会把一半"失败"误计为"通过"。
> 2. **`;x` 不是通用破法,会打坏"本来就通"的路由。** `;` 段被下游 handler 当成路径/参数的一部分,业务参数
>    解析随之作废。实测 `[repro]`:`/v3/intro` 原样 **200 RET0000 6 345 B** → `/v3;x/intro` 退化为 **200 RET0002 465 B**。
> 3. **正确流程:先原样请求;仅当原样 403 才追加中间段 `;x`;两步都按 `rCode` 判。** `;x` 只用于 A 类(原样 403)路由。
> 4. **A 类还要再分 resolver(2026-12-06 两路由确认):** `;x` 只对 **SDP 平台类**路由有效(matrix 参数被剥,如
>    PDP 2333/2334/2335);对 **GenericPageResolver** 路由**永远无效**(要精确模板、不剥 matrix,`;x` 后报
>    `Not matched pageMapping pattern`,如 `link-categories/components`、`pages/43/search-home`)。插 `;x` 前先判归属。

---

## 一、独立复现实测(2026-12-06, PKB110 真机)

设备:OnePlus/OPPO **PKB110** / Android **16** (SDK 36) / arm64-v8a,
`ro.boot.flash.locked=1`、`ro.boot.verifiedbootstate=green`,无 root(shell uid 2000),
出口 IP = **Korea Telecom / Jeonju / KR**(满足 L2)。app `com.coupang.mobile` **9.5.2**。

请求经 `adb shell curl` 在真机上发出(KR 出口)。关键:**完全不带 `x-cp-s`、不带 `X-Signature`,
且故意使用一份不匹配的模拟器 `coupang-app` 描述符**(`sdk_gphone64_arm64` / Android 14)——
只保留 `coupang-app`(硬要求)+ UA + KR 头。同一组 header,**只改路径**:

| 路径(PDP 主文档 2333, `pid=9521960867`) | 结果 | `[repro]` |
|---|---|---|
| `/modular/v1/endpoints/2333/sdp/v2/platform/products/{pid}`(原样) | **403 · RET9999 · 112 B** | ✅ |
| `.../sdp/v2/platform;x/products/{pid}`(中间段 `;x`) | **200 · RET0000 · 112 490 B · 真实 rData** | ✅ |
| `.../sdp/v2/platform/products/{pid};x`(**末段** `;x`) | **403 · RET9999 · 112 B** | ✅ |
| `/v3/intro`(基线对照) | **200 · RET0000 · 6 345 B** | ✅ |
| `/v3/categories/home`(原样) | **403 · 112 B** | ✅ |
| `/v3/categories;x/home`(中间段 `;x`) | **200 · RET0002**(到达源站,缺参数) | ✅ |

200 文档确为真实 PDP(非伪装成 200 的错误页):`originalPrice=356000`、`finalPrice=227000`、
真实 `itemId=28386570866` / `vendorItemId=95338123422`、`soldOut=false`、`stockStatus` 齐全
(Nike Air Force 1 '07 LV8,与原始报告数字一致)。

**读数(本次独立复现强化了原报告最反直觉的两条)**:
零签名 + 不匹配的设备描述符,`platform;x` 仍 200 并拿满 112 KB 真实数据
⇒ **403 与签名无关、与设备可信度/描述符无关,只与路径拼写有关**。因为本次能零签名通过,
可进一步推断:**签名校验与路由黑名单在同一个被 `;x` 旁路的前置过滤层里**——不是"PDP 端点接受
无签名请求",而是"`;x` 整体旁路了那层前置过滤"。

### 复现命令(可直接重跑)

```bash
# 在真机上(KR 出口),APP 为任意一份 coupang-app 描述符
APP=$(cat /data/local/tmp/app.txt)
H=(-H "coupang-app: $APP" -H "User-Agent: okhttp/4.9.3" \
   -H "X-COUPANG-TARGET-MARKET: KR" -H "X-COUPANG-ORIGIN-REGION: KR")
PID=9521960867
curl -s -o /dev/null -w "%{http_code} %{size_download}\n" "${H[@]}" \
  "https://cmapi.coupang.com/modular/v1/endpoints/2333/sdp/v2/platform/products/$PID"        # 403 112
curl -s -o /dev/null -w "%{http_code} %{size_download}\n" "${H[@]}" \
  "https://cmapi.coupang.com/modular/v1/endpoints/2333/sdp/v2/platform;x/products/$PID"       # 200 112490
```

---

## 一bis、两个正交成因的判别实验(2026-12-06, PKB110 真机)`[repro]`

同一台真机、KR 出口。token 取自一份真实抓包的 `x-cp-s`(724 B,`c1..c9,s1,s2,s3,s6` 齐全),但其
`c3` 时间戳 / `c9` 计数器均为数日前旧值;另造一份**把 `s1` 前 8 字节改成 `AAAAAAAA`** 的"值改烂"token。

| 请求(仅改一个变量) | 结果 | 读数 |
|---|---|---|
| **home/main** 只有 `coupang-app`+UA(无 token) | **403 · 109 B** | 缺 token → 封(成因 B) |
| home/main **+ 旧但结构合法 token** | **200 · 136 024 B 真实数据** | token **在场**即解封 |
| home/main **+ `s1` 改烂的 token** | **200 · 136 024 B** | ⇒ **服务端不验 `s1` 的密码学值,只检查头是否结构合法** |
| home/main + token + 中间段 `;x` | 200 · 169 B(stub) | `;x` 不改变 home/main 的解封(靠 token);路由被改故返回 stub |
| **PDP 2333 + 合法 token,不加 `;x`** | **403 · 108 B** | ⇒ **token 对 A 类路由无效** |
| **PDP 2333 + `;x`,不带 token** | **200 · 112 490 B** | ⇒ `;x` 才是 A 类的破法 |

**关键**:第 3 行(改烂 s1 仍 200)比"旧 token 仍 200"强一档——排除了"只是重放窗口"的解释,坐实
**home/main 不校验签名值**。第 5/6 行证明 A(路由)与 B(token)**正交**:各修各的、不互相替代。

> **边界(诚实标注)**:"改烂 s1 仍 200" 目前只在 **home/main** 上验证。是否所有 B 类路由皆如此、
> 是否存在**结构**下限校验(c3 时间窗 / 字段齐全 / base64 合法),尚未穷尽——本次 token 是真实结构、
> 仅改了 `s1` 值。要下"全局不验值"结论,还需再测几条 B 类路由 + 一个结构非法的 token。

---

## 二、原始报告的扩展矩阵 `[report]`

> 以下未在本次 2026-12-06 复现中逐条重跑,按原始发现报告记录;机制与本次实测一致。

- `;` 的**值**无关(`x` / `1` / 空 / `k=v` 都行);**位置**必须是**中间段**(非末段产品 id 段)。
- 对新商品同样成立(`9816951075`,`platform;x` → 200 · 103 247 B)⇒ 非单商品缓存巧合。
- **非 CDN 缓存**:绕过响应头 `server: envoy`、`x-edge-to-origin-time`、`x-cp-envoy-duration`,
  无 `age`/`x-cache`;同路径不同 query 返回不同长度(112 KB 骨架 vs 17 KB 精简)⇒ 源站实时生成。
- 同手法对其余"被封"路由有效:

| 路由 | 原样 | 加 `;x` |
|---|---|---|
| `/modular/v1/endpoints/1/recommendation/feeds`(推荐流) | 403 | **200 · 586 304 B · RET0000** |
| `/modular/v1/pages/43/search-home` | 403 | 200 · RET0002(缺参数) |
| `/modular/v1/pages/47/sdp-atf-ads/{pid}/1` | 403 | 200 · RET0002(缺参数) |
| `/modular/v1/endpoints/12434/sdp/v2/platform/independent-handlebar/...` | 403 | **200** |
| `/v3/products/{pid}` | 非 JSON | 200 · RET0002 |

⇒ 被"封"的不是数据,是**拼写**。真拿到完整 payload 的是 **2333 PDP** 与 **recommendation/feeds**;
v3/categories、search-home、sdp-atf-ads、v3/products 加 `;x` 后到达源站但 RET0002(缺业务参数)。

### PDP 文档结构(SDP / 服务端驱动 UI)`[report]`

```
2333 ;x → rData.pageList[6]: PAGE_ATF(46 widgets) / HANDLEBAR / PRICING_HANDLEBAR /
                             OPTION_PICKER / PAC_HANDLEBAR / UPROTOCOL_BOTTOM_SHEET
          内含 8 个 2334 子文档 URL(每尺码一个)+ 1 个 2335 handlebar URL
2334 ;x → TYPE_BASE_INFO: itemBasicInfo{itemName,itemId,vendorItemId} /
                          priceInfo{finalPrice,originalPrice,discountRate} /
                          stockInfo{soldOut,stockStatus}  ← 含 "Low in stock (1 left)"
2335 ;x → handlebar: 卖家 / 配送 / 优惠块(seller 字段在此,此前唯一缺失字段)
```

字段覆盖 **9/9**:`productId`、`name`、`options`、`brand`、`category`、`seller`、`listPrice`、
`salePrice`、`discountPct`。

---

## 二bis、真实覆盖率与数据面(诚实口径,2026-12-06)`[report]`

> 勘误:早先 72 条普查只记 HTTP status,把 `200+RET0002/RET9999` 误计为"通过"。按 `rCode` 重判 34 条
> status=200 的路由后,**真正返回数据(`RET0000` 且 >200 B)只有 6 条**;10 条空壳(≤200 B)、12 条 `RET0002`
> 缺参数、3 条 `RET9999` 业务错、3 条空/失败。

**已确证拿到数据的 6 个面:**

| 数据面 | 路由 | 取法 | 体积 |
|---|---|---|---|
| PDP 全字段(9/9) | `2333 .../platform;x/products/{pid}` + `2334`/`2335` 变体 | `;x` | 112 / 90 / 103 KB |
| 品牌商品列表 | `pages/11/products/brand-shop` | 原样 | 116 KB |
| 首页瀑布流 | `pages/32/home/main` | 原样 + 任意 `x-cp-s` | 137 KB |
| 类目树 | `v3/categories/all` | 原样 | 176 KB |
| 评论 | `v3/review/bestReview` | 原样 | 174 KB |
| 推荐流(**不稳定**) | `endpoints/1/recommendation/feeds` | `;x` | 一次 581 KB,之后常 0 B |

**未打穿,按原因分四类:**
1. **缺参数(12,最大一块)**:`152 search-filter`、`campaigns/*`、`link-categories/components/*`、
   `option-list`、`products/components` 等——**门已开(200),是参数还原工作量,不是权限问题**。
2. **空壳(10,返回 39 B `RET0000 성공` 无内容)**:nudge/popup 类(`10057/10099/12752/12786/13017/5553`),需 userId/state。
3. **业务错(3,`RET9999`)**:`12602 trafficSplit`、`2338 option-list`、`v3/review/rating`。
4. **完全没碰**:所有 **POST** 接口(搜索主接口/加购/埋点,`abtest/tracking`=405)、**登录态**(cart/wishlist/order/my-page)、
   **需 `sid` 的首页宫格**、**搜索主链路**(`viewer/search` 仍 `RET9999`)、**分页**(`nextPageKey`/`continuationToken` 语义)。

**覆盖率实账(早期)**:语料可提取 **422** 条路径;静态清单 292 个 endpointId。

### 全量扫描(2026-12-06, 281/285 ≈ 98.6% 覆盖)`[report]` + 审计修正 `[repro]`

全量扫 254 个未测端点后统计:`RET0000`>300B **20**(累计 32)、`RET0000`≤300B 空壳 91、`RET9999`(多为 POST/需登录)110、
404 16、**403 仅 7**(其中 3 条 `;x` 可破)。**403 受阻比例 <2%** —— 再次印证"403 是个别现象,非普遍硬件门禁"。

> **⚠️ 审计修正(2026-12-06 真机复验):"RET0000 且 >300 B = 有数据" 判据会把空脚手架误计为数据。**
> 复验报告高亮的两条"弱登录态":
> - `12940 /v3/members/wish-items-v2`(9 476 B)、`1257173 /frequent-bought-item/list`(9 549 B):未登录确 200 RET0000,
>   但 body **零商品实体**(无 productId/itemName/salesPrice/vendorItemId),只有 `revision`/`pageUUID`/`expiresAt`/
>   `nextPageKey:"false"` 等模板+分页元数据 ⇒ **空的个性化容器,不是数据泄露**。报告把它们列为"值得关注的弱登录态数据"**属误报**。
> - 对照 `11068 /api/v2/viewer/live-home`(217 233 B):**129 个 productId + 129 vendorItemId,是真数据**。
>
> ⇒ **判据应改为"含真实商品/内容实体"(数 productId/实体数),而非字节数**。建议据此重审那 20/32 条"有数据"桶。

**已复验为真数据的新面**:`11068 live-home`(217 KB,129 商品)。报告另列(未逐条复验)的真数据候选:直播族
(`11065`/`125717`/`11069`)、评价(`12963 bestReview` 149 KB/`11072` preview)、旅行(`34` layout 74 KB)、模板(`12521` 126 KB)、
搜索(`12994 autocomplete`/`12730 search-home/banner`/`12385 recommended-creators`)——均需按实体判据复核后再计入。

**准确口径(替代此前"PDP 全面打通"的说法)**:已确证 **PDP + brand-shop + home feed + 类目树 + 评论 +
两个推荐流** 6 个面;两条准入机制(`;x` 路由绕过、`x-cp-s` 缺头/不验值)搞清;但**参数类/POST/登录/分页**
均未动,覆盖率约 15%。

**下一步 ROI(按"已开门、只差参数"排序):**
1. **搜索主链路 — ⚠️ 已探明(2026-12-06),低成本语料路见底,需 smali RE 或抓真实请求。**
   - **主搜 `endpoints/12384/api/v1/viewer/search?q=<kw>`**:到达 app 但 **RET9999**(光给 `q` 不够,56 B 通用系统错、
     无 `rand`,`;x` 不改变)。缺的参数/是否需 POST body 无法从错误体推断——需从 smali 挖搜索请求构造,或从真实
     app 搜索流量抓一条完整请求。
   - **`search-home`(pages/43)**:原样 403 → `;x` RET0002 `GenericPageResolver Not matched`——**又一条
     GenericPageResolver 路由,`;x` 破不了**(同 link-categories)。
   - **`seller/collection/search`(pages/29)**:200 RET0000 但 `entityList:[]`,缺 seller/collection 上下文。
   - 语料里唯一现成的搜索实例是 `?q=나이키`(Nike),单独喂即 RET9999 ⇒ 搜索参数不像 PDP 能从上一层响应抄。
2. ~~`pages/1/link-categories/components/{cid}`~~ **✗ 已查明(2026-12-06):`;x` 无解,别再投入。**
   该路由走 **GenericPageResolver**,要求精确模板匹配**且不剥 matrix 参数**;原样命中网关黑名单→403,带
   任意位置 `;x`→网关放行但后端报 `[GenericPageResolver] Not matched pageMapping pattern ... with
   requestUri(...;x...)` → RET0002(4 个 `;x` 位置实测均如此)。`token`/`sid` 头都不改变结果。
   **这修正了报告把它归为"门已开只差参数"**——它是"`;x` 破不了的 A 类"。其 home 响应里给出的替代入口
   `endpoints/588/v2/category/navigator/browsing?componentId={cid}` 原样 200 RET0000,但对宫格组件 id
   (如 114190)返回 `modules:[]` 空壳——588 要的是真实类目 id,非宫格组件 id,语料中无填好实例。
3. ~~`option-list` / `campaigns`~~ **✅ 已验证(2026-12-06)**:**从 PDP 响应里抄参数打子文档**可行。
   PDP(2333)body 内含 8 条 `2334`(每尺码一个,带完整 query)+ 1 条 `2335` handlebar + 1 条 `597` URI。
   按原样优先协议实测:`597` 原样 200;`2334`/`2335` 原样 403 → 中间段 `;x` → **200 RET0000**
   (104 KB / 17 KB)。抄全 8 尺码变体得完整**尺码×价格×库存**矩阵,`2335` 补齐 `seller`(FARFETCH)+ 配送。
   数据落 [`data/pdp_9521960867_variants.jsonl`](../data/pdp_9521960867_variants.jsonl)(Nike AF1,227 000/356 000/-36%,
   US 8–12,多码 `품절`、两码 `품절임박 1개 남음`)。**9/9 字段闭环**。
4. POST 面:先从 smali 挖 `abtest/tracking` 的 body 形态,再批量试。

---

## 三、必须修正的既有结论

| 旧结论(`SECURITY-MODEL.zh-CN.md` 旧版 / 23 阶段交付) | 修订 |
|---|---|
| "高价值路由 403 的根因 = Play Integrity `STRONG` + 硬件 Key Attestation,软件不可绕" | **归因错误**。同一真机(locked/green、无 STRONG 凭据)**零签名** + `;x` 即 200 ⇒ 403 由**路由模板匹配**决定,与设备可信度无关 |
| "L6 是唯一封顶墙 / PDP 不可达" | L6 **不是**取数的墙;PDP **完全可达**,9/9 字段 |
| "模拟器/改机拿不到 STRONG ⇒ 一律 403" | 403 与设备状态无关;真机不带 `;` 同样 403(app 自己亦然) |
| `x-cp-s`/`X-Signature` 是准入前提 | 该前置过滤层可被 `;x` 整体旁路;brand-shop 本就不需要这两个头 |

**仍然成立**:签名链逆向(`s1` 无密钥三段级联、`M=enc(A)‖seam‖enc(B)`、Unicorn 设备无关签名,
见 `FINDINGS.zh-CN.md` / `SIGNING.zh-CN.md`)在**协议层**正确;`coupang-app` 描述符是真实硬要求(缺→401);
KR 出口 IP 是真实硬要求(L2)。

**报告口径**:把"取到数据"归因于**路由层缺陷**(模板匹配 vs 后端规范化不一致),把"签名/完整性"
作为**协议逆向成果**单列。两者不可混为一谈——否则"去掉签名还能不能通"一问即崩(本次证明:能)。

---

## 四、给防御方的修复建议(本研究的正面价值)

1. **路由准入必须在规范化之后做**:`;matrix`、`//`、`/./`、尾斜杠、大小写先归一,再与模板匹配。
   当前实现"先匹配未规范化原始串、后由后端规范化路由",这是缺口。
2. 准入判定基于**解析后的路由 ID**(endpointId + 资源 id),而非原始 path 字符串。
3. 对同一资源的多重拼写做一致性 fuzz(`;` / `%2f` / 大小写 / 重复斜杠),纳入 WAF 回归。
4. 若要按设备可信度分档,判定依据应来自**令牌里的 attestation**,而非路径白名单。

---

## 五、运营脆弱性(进攻侧)

此绕过是**一次网关归一化配置修复之隔的命**:上述修复任意一条上线即关闭。任何依赖 `platform;x`
取数的采集管线**必须显式标注此风险**,并保留"回落到合规签名链"的能力(签名链逆向已闭合,可作为
归一化修复后的后备路径)。

---

## 六、连接方式(探针机 → 远端真机 adb)

```bash
# 远端 localhost:1 即 adbd 入口(该平台把 adb 挂在 1 端口);SSH 仅允许端口转发
ssh -oServerAliveInterval=10 -oServerAliveCountMax=6 -oExitOnForwardFailure=yes \
    -p 1824 s@HOST -Nf -L 57207:localhost:1
adb connect localhost:57207 && adb -s localhost:57207 shell getprop ro.product.model
```

隧道空闲易断,需自愈重连循环(建隧道→`adb connect`,检测 57207 监听缺失即重建)。
```
