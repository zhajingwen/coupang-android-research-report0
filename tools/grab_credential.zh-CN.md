# 抓取 5 个一次性设备凭证

> [English](grab_credential.md) | **中文**

`crawler/live_headers.py` / `crawler/live_fetch.py` **用纯 Python** 铸出一套完整、服务端有效的请求头
（`s1` 核心在 shipped `libcdssdk.so` 上用 Unicorn 设备无关地运行）。签名里的一切都由代码生成，*除了*
五个来自一台真实 provisioned install 的值。这些值你只抓**一次**；此后回路里再无设备。

| 环境变量 | 是什么 | 来源 |
|-------------------|----------------------------------------------|---------------------|
| `CP_PCID`         | 设备 install id（签 `X-Signature`）           | `coupang-app` 字段 |
| `CP_C4`           | provisioned x-cp-s 凭证（base64）             | 抓到的 `x-cp-s`    |
| `CP_C7`           | provisioned EC 公钥（base64，SPKI）           | 抓到的 `x-cp-s`    |
| `CP_S6`           | provisioned x-cp-s 凭证（base64）             | 抓到的 `x-cp-s`    |
| `CP_COUPANG_APP`  | `coupang-app` 描述符行                         | 请求头             |

这五个在请求时都不参与密钥派生——`s1` **不用** `c4/c7/s6`（见 `../FINDINGS.zh-CN.md`）；它们只在 token
信封里搭车。唯一消费凭证的是 `X-Signature`（用 `pcid`），而它是无密钥 SHA-256。

## 1. 抓一条请求（每个 install 一次）

让 app 自己的首页加载走代理，把一条带头的 `home/main` GET dump 到 `data/home_request_capture.json`：

```bash
python3 crawler/grab_home_headers.py      # 产出 data/home_request_capture.json
```

任意一条已认证的 `home/main` GET 都行；只需一条。

## 2. 提取这五个值

五个都在那一条抓包里。提取由 `crawler/live_fetch.py:load_creds_from_capture()` 替你完成，但规则是：

### `coupang-app` → pcid（不显然的那个）

`coupang-app` 头是一个 `|` 连接的描述符，例如：

```
COUPANG|Android|14|9.5.1||<fcm>|<uuid-v4>|Y|<model>|<uuid-hex>|<cart-uuid>|XXHDPI|17957745415263935439341|0||wifi|-1|||Asia/Shanghai|<sha1>||1080|440|-1|1.0|true
            0        1   2    3  4    5       6       7    8        9           10        11          12 (= pcid)      ...
```

**`pcid = coupang-app.split('|')[12]`** —— 那串长**数字**。它*不是* `parts[6]`（UUID-v4），也*不是*
`parts[9]`（32 字符 hex uuid），那两个是别的设备 id。通过复现 `X-Signature` 确认你取对了字段：

```
X-Signature = SHA256( x-timestamp + pcid.takeLast( int(pcid[-1]) ) )     # hex digest
```

用抓到请求的 **`x-timestamp`** 头（不是 `c3`、不是 `x-cp-app-req-time`）。若它与抓到的 `X-Signature`
逐字节相同，则 pcid 正确。（`crawler/signer.py:sign_x_signature` 实现了这个。）

### `x-cp-s` → c4, c7, s6

```python
import base64
plain = base64.b64decode(captured_x_cp_s).decode("latin1")     # c1=..&c2=..&..&s6=..
kv = dict(p.split("=", 1) for p in plain.split("&") if "=" in p)
c4, c7, s6 = kv["c4"], kv["c7"], kv["s6"]
```

## 3. 导出即走

```bash
export CP_PCID=17957745415263935439341
export CP_C4='...'  CP_C7='...'  CP_S6='...'
export CP_COUPANG_APP='COUPANG|Android|14|9.5.1|...'
export CDSSDK_SO="$PWD/crawler/frida_signer/enc_oracle/libs_all/lib/arm64-v8a/libcdssdk.so"

# 对任意 path 现铸新鲜 token，设备无关：
python3 crawler/live_fetch.py '/modular/v1/pages/32/home/main?apiCall=false&...'
```

或者完全跳过 export——`live_fetch.py` 直接从 `data/home_request_capture.json` 读全部五个
（用 `$CP_CAPTURE` 覆盖）。

## 生命周期 / 限制

- `c4/c7/s6/coupang-app` 绑定那一台 install。它们一直有效，直到该 install 被轮换或被服务端风险标记；
  重跑步骤 1 即可刷新。
- `c9`（反重放计数器）由签名器每请求新生成并自增，所以铸出的 token 不是重放、不撞 nonce 窗口。
- 请求本身仍需韩国出口（地理门 L2）——它与凭证无关。见 `crawler/proxies.txt`。
- 2026-12-05 线上验证：这样提取的凭证铸出的 token 被网关接受（HTTP 200 RET0000），对任意未抓过的 path 亦然。
