#!/usr/bin/env python3
"""
probe_endpoints.py — LIVE data-fetch probe for every endpoint this project studied.

For each route in `TARGETS` it mints a FRESH, self-consistent header set —
`X-Signature` (offline, pure Python) + `x-cp-s` (offline s1 signer, c4/c7/s6 from one
provisioned install) — sends it through the Korean egress pool, and records whether
real data came back: HTTP status, `rCode`, payload bytes, entity/product counts.

This is the answer to "did the interfaces actually return data?", as opposed to
"did the signature reproduce offline".

Credential inputs (one-time bootstrap, cannot be derived from code):
    data/home_request_capture.json   c4 / c7 / s6 (install-provisioned) + coupang-app
    device PCID                      SharedPrefs wl_pcid  (adb, or $CP_PCID)

Usage:
    python3 crawler/probe_endpoints.py                   # all targets, KR proxy
    python3 crawler/probe_endpoints.py --only home,intro
    python3 crawler/probe_endpoints.py --direct          # bypass proxy (geo-gate test)
    python3 crawler/probe_endpoints.py --anon brand      # anonymous mode (no x-cp-s)

Output: data/endpoint_probe.json (machine) + a table on stdout.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import time
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "frida_signer", "enc_oracle"))

from signer import sign_x_signature                                    # noqa: E402
from xcps import base32_timestamp, s3_bytes                            # noqa: E402

HOST = "cmapi.coupang.com"
PKG = "com.coupang.mobile"
APP_VERSION = "9.5.1"
CAPTURE = os.path.join(HERE, "..", "data", "home_request_capture.json")
OUTDIR = os.path.join(HERE, "..", "data", "probe_live")
SERIAL = os.environ.get("CP_SERIAL", "emulator-5554")

# a real product id seen in collected data (used for PDP / review routes)
PRODUCT_ID = os.environ.get("CP_PRODUCT_ID", "9165805224")

DROP = {"host", "connection", "accept-encoding", "content-length"}


# --------------------------------------------------------------------------- #
# credential + signer
# --------------------------------------------------------------------------- #
def _device_pcid() -> str:
    """Read the install id (`wl_pcid`) from the app's SharedPrefs on the device."""
    out = subprocess.run(
        ["adb", "-s", SERIAL, "shell",
         "su -c 'grep -ho \"wl_pcid\\\">[^<]*\" "
         "/data/data/com.coupang.mobile/shared_prefs/*.xml'"],
        capture_output=True, text=True).stdout
    for line in out.splitlines():
        if 'wl_pcid">' in line:
            return line.split('wl_pcid">', 1)[1].strip()
    return ""


class Credential:
    """One provisioned install: c4/c7/s6 + coupang-app + pcid."""

    def __init__(self, capture: str = CAPTURE, pcid: str | None = None):
        grab = json.load(open(capture, encoding="utf-8"))["grab"]
        home = next(r for r in grab if "home/main" in r["url"])
        h = home["headers"]
        tok = dict(p.split("=", 1) for p in
                   base64.b64decode(h["x-cp-s"]).decode("latin1").split("&") if "=" in p)
        self.c4, self.c7, self.s6 = tok["c4"], tok["c7"], tok["s6"]
        self.coupang_app = h["coupang-app"]
        self.dco = h.get("X-CMG-DCO") or h.get("x-cmg-dco") or "1795747096000|392|1.0"
        self.ua = h.get("User-Agent", "Dalvik/2.1.0 (Linux; U; Android 14; sdk_gphone64_arm64)")
        self.pcid = pcid or os.environ.get("CP_PCID") or _device_pcid()
        if not self.pcid:
            raise RuntimeError("PCID unavailable: pass $CP_PCID or attach the device")
        self._c9 = int(tok.get("c9", "23"))

    def next_c9(self) -> str:
        self._c9 += 1
        return str(self._c9)


class Signer:
    """Mints per-request headers: X-Signature offline + x-cp-s via the offline s1 signer."""

    def __init__(self, cred: Credential):
        self.cred = cred
        from s1_signer import OfflineS1
        self.s1 = OfflineS1(os.environ.get("CP_SO") or None)

    def _base_headers(self, ts_ms: str) -> dict:
        c = self.cred
        return {
            "coupang-app": c.coupang_app,
            "x-coupang-font-scale": "1.0",
            "x-coupang-app-request": "true",
            "x-cp-app-req-time": ts_ms,
            "x-coupang-target-market": "KR",
            "x-coupang-app-name": "coupang",
            "x-cp-app-id": PKG,
            "x-cmg-dco": c.dco,
            "x-coupang-origin-region": "KR",
            "x-coupang-accept-language": "ko-KR",
        }

    def headers(self, method: str, path_qs: str, anon: bool = False) -> dict:
        c = self.cred
        ts = int(time.time() * 1000)
        ts_s = str(ts)
        base = self._base_headers(ts_s)

        if anon:  # documented anonymous mode: X-Signature only, no x-cp-s
            wire = dict(base)
            wire.update({
                "X-Timestamp": ts_s,
                "X-Signature": sign_x_signature(ts_s, c.pcid),
                "run-mode": "production",
                "X-COUPANG-APP-NAME": "coupang",
                "X-CP-APP-ID": PKG,
                "x-view-name": "/home",
                "User-Agent": c.ua,
            })
            return wire

        fields = {"c1": "1", "c2": "1.0.1", "c3": ts_s, "c4": c.c4,
                  "c5": PKG, "c6": APP_VERSION, "c7": c.c7,
                  "c8": base32_timestamp(ts), "c9": c.next_c9()}
        partial = "&".join(f"c{i}={fields['c%d' % i]}" for i in range(1, 9))
        s1 = self.s1.s1(path_qs, ts, partial)

        fields.update({"s1": base64.b64encode(s1).decode(), "s2": "1.1.0",
                       "s3": base64.b64encode(s3_bytes(path_qs)).decode(), "s6": c.s6})
        order = ["c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8", "c9",
                 "s1", "s2", "s3", "s6"]
        xcps = base64.b64encode(
            "&".join(f"{k}={fields[k]}" for k in order).encode()).decode()

        wire = dict(base)
        wire.update({
            "X-Timestamp": ts_s,
            "X-Signature": sign_x_signature(ts_s, c.pcid),
            "x-cp-s": xcps,
            "run-mode": "production",
            "x-view-name": "/home",
            "User-Agent": c.ua,
        })
        return wire


# --------------------------------------------------------------------------- #
# the studied surface
# --------------------------------------------------------------------------- #
def targets(product_id: str, sid: str | None, item_id: str = "",
            vendor_item_id: str = "", next_key: str = "231%7C20") -> list[dict]:
    T = []
    add = T.append

    # --- session / taxonomy -------------------------------------------------
    add(dict(id="intro", group="session", method="GET", path="/v3/intro",
             what="guest session bootstrap (sid)"))
    add(dict(id="categories_all", group="session", method="GET",
             path="/v3/categories/all", what="237-node category tree"))

    # --- product collection surfaces ---------------------------------------
    add(dict(id="brandshop", group="product", method="GET",
             path="/modular/v1/pages/11/products/brand-shop?brandName=%EB%82%98%EC%9D%B4%ED%82%A4",
             what="brand-shop list (Nike) — the assignment's collection route"))
    HOME_Q = ("apiCall=false&lastViewTypes=U_WIDGET,QUICK_GRID_CATEGORY,LIST_BANNER,"
              "FEED_POSITION,ON_SCREEN_GHOST_LOG,ON_SCREEN_GHOST_LOG,DYNAMIC_TEMPLATE,"
              "ON_SCREEN_GHOST_LOG,ON_SCREEN_GHOST_LOG,ON_SCREEN_GHOST_LOG,"
              "ON_SCREEN_GHOST_LOG,U_WIDGET,ON_SCREEN_GHOST_LOG,ON_SCREEN_GHOST_LOG,"
              "ON_SCREEN_GHOST_LOG,ON_SCREEN_GHOST_LOG")
    add(dict(id="home_main", group="product", method="GET",
             path=f"/modular/v1/pages/32/home/main?{HOME_Q}",
             what="personalized home feed (offline-signer breakthrough)"))
    add(dict(id="home_p1", group="product", method="GET",
             path=(f"/modular/v1/pages/32/home/main?curPage=1&cartSessionId={sid}&{HOME_Q}")
                  if sid else f"/modular/v1/pages/32/home/main?curPage=1&{HOME_Q}",
             what="home feed page 2 (curPage=1)"))
    add(dict(id="home_p2", group="product", method="GET",
             path=(f"/modular/v1/pages/32/home/main?curPage=2&cartSessionId={sid}&{HOME_Q}")
                  if sid else f"/modular/v1/pages/32/home/main?curPage=2&{HOME_Q}",
             what="home feed page 3 (curPage=2)"))
    add(dict(id="brandshop_p2", group="product", method="GET",
             path=("/modular/v1/pages/11/products/brand-shop?brandName=%EB%82%98%EC%9D%B4%ED%82%A4"
                   f"&nextPageKey={next_key}"),
             what="brand-shop page 2 (live pagination cursor)"))
    add(dict(id="brandshop_adidas", group="product", method="GET",
             path="/modular/v1/pages/11/products/brand-shop?brandName=%EC%95%84%EB%94%94%EB%8B%A4%EC%8A%A4",
             what="brand-shop list (Adidas) — route generality"))
    add(dict(id="reco_feeds", group="product", method="GET",
             path="/modular/v1/endpoints/1/recommendation/feeds",
             what="infinite recommendation stream (home LINK load-more)"))

    # --- PDP / widget product (expected gated) ------------------------------
    add(dict(id="pdp_2333", group="pdp", method="GET",
             path=f"/modular/v1/endpoints/2333/sdp/v2/platform/products/{product_id}",
             what="PDP: seller/options (Play Integrity STRONG expected)", expect="403"))
    add(dict(id="widget_2356", group="pdp", method="GET",
             path=f"/modular/v1/endpoints/2356/sdp/v2/widget/products/?productId={product_id}",
             what="component-level product (inventory path — 404 in practice)", expect="404"))
    add(dict(id="module_10086", group="pdp", method="GET",
             path=(f"/modular/v1/endpoints/10086/sdp/v1/modules/products/{product_id}"
                   f"/vendor-items/{vendor_item_id}/quantity-info-with-item?quantity=1")
                  if vendor_item_id else
                  f"/modular/v1/endpoints/10086/sdp/v1/modules/products/{product_id}",
             what="module product: quantity/vendor-item (exact APK template)"))
    add(dict(id="overlay_12631", group="pdp", method="GET",
             path=(f"/modular/v1/endpoints/12631/api/v1/sdp/products/{product_id}"
                   f"/items/{item_id}/vendor-items/{vendor_item_id}/overlay")
                  if item_id and vendor_item_id else
                  f"/modular/v1/endpoints/12631/api/v1/sdp/products/{product_id}/overlay",
             what="PDP option overlay (exact APK template)"))
    add(dict(id="handlebar_12434", group="pdp", method="GET",
             path=f"/modular/v1/endpoints/12434/sdp/v2/platform/independent-handlebar/products/{product_id}",
             what="independent handlebar product (expected 403)", expect="403"))
    add(dict(id="search_home_43", group="pdp", method="GET",
             path="/modular/v1/pages/43/search-home",
             what="search home (expected 403)"))
    add(dict(id="atf_ads_47", group="pdp", method="GET",
             path=f"/modular/v1/pages/47/sdp-atf-ads/{product_id}/1",
             what="above-the-fold ad slot (expected 403)"))

    # --- discovery ----------------------------------------------------------
    add(dict(id="discovery_598", group="discovery", method="GET",
             path="/modular/v1/endpoints/598/discovery-feed/items",
             what="discovery feed items"))
    add(dict(id="viewer_search_12384", group="discovery", method="GET",
             path="/modular/v1/endpoints/12384/api/v1/viewer/search?q=%EB%82%98%EC%9D%B4%ED%82%A4",
             what="search (viewer)"))
    add(dict(id="global_cat_12383", group="discovery", method="GET",
             path="/modular/v1/endpoints/12383/global/categories/home",
             what="global category tree (home)"))
    add(dict(id="home_cat_10102", group="discovery", method="GET",
             path="/modular/v1/endpoints/10102/api/v1/home/category",
             what="home category"))
    add(dict(id="var_templates_112234", group="discovery", method="GET",
             path="/modular/v1/endpoints/112234/variable-templates",
             what="template registry (~3 MB)"))

    # --- home widgets (captured query strings) ------------------------------
    add(dict(id="nudge_555", group="widget", method="GET",
             path="/modular/v1/endpoints/555/target-promotion-nudging?"
                  "displayedNudges=home-login-prompt,CRM-225632_1st,CRM-225632_2nd&pushAllows=true"
                  "&viewCountWithinTimePeriod=2&lingoPopupVariant=A&clientState=&canSaveAccount=true"
                  "&hasSavedAccount=false&dailyAppLaunchCountInLogin=0"
                  "&needShowNudgeInWowFreeSession=false",
             what="deals / promo nudges"))
    add(dict(id="promo_header_10099", group="widget", method="GET",
             path="/modular/v1/endpoints/10099/promotion-header-nudging",
             what="promotion header"))
    add(dict(id="first_review_10057", group="widget", method="GET",
             path="/modular/v1/endpoints/10057/first-review-nudging?firstReviewVisible=false"
                  "&smallReviewVisible=false&incentiveReviewVisible=true&multiReviewVisible=false"
                  "&lotteryReviewVisible=false&visitedFirstReviewProductIds="
                  "&visitedSmallReviewProductIds=&visitedIncentiveReviewProductIds="
                  "&visitedMultiFirstReviewProductIds=&visitedMultiSmallReviewProductIds="
                  "&visitedLotteryReviewProductIds=",
             what="first-review nudge"))
    add(dict(id="splash_12752", group="widget", method="GET",
             path="/modular/v1/endpoints/12752/splash-screen", what="splash screen"))
    add(dict(id="lapse_125728", group="widget", method="GET",
             path="/modular/v1/endpoints/125728/lapse-promotion-widget-data",
             what="lapse promotion widget (home asyncProductUris)"))
    add(dict(id="notice_13017", group="widget", method="GET",
             path="/modular/v1/endpoints/13017/notice-popup-v2", what="notice popup"))
    add(dict(id="msgbox_5553", group="widget", method="GET",
             path="/modular/v1/endpoints/5553/bottom/message-box-nudging?availableList=",
             what="bottom message box"))
    add(dict(id="featureflag_12531", group="widget", method="POST",
             path="/modular/v1/endpoints/12531/ff/v1/featureFlagList",
             body={}, what="feature flag list"))
    add(dict(id="searchbar_125724", group="widget", method="POST",
             path="/modular/v1/endpoints/125724/searchbar",
             body={}, what="search bar widget"))

    # --- reviews ------------------------------------------------------------
    add(dict(id="review_best", group="review", method="GET",
             path=f"/v3/review/bestReview?productId={product_id}", what="best reviews"))
    add(dict(id="review_rating", group="review", method="GET",
             path=f"/v3/review/rating-total-summary?productId={product_id}",
             what="rating summary"))

    # --- cart (uses the guest sid) -----------------------------------------
    add(dict(id="cart_count", group="cart", method="GET",
             path=(f"/v3/cart/itemCount/withSubscribeCart?sid={sid}&sourceType=home"
                   "&fetchAdditionalData=false") if sid else
                  "/v3/cart/itemCount/withSubscribeCart?sourceType=home&fetchAdditionalData=false",
             what="cart item count (guest sid)"))
    return T


# --------------------------------------------------------------------------- #
# transport
# --------------------------------------------------------------------------- #
def _session(proxy: str | None):
    from curl_cffi import requests as creq
    s = creq.Session(impersonate="chrome")
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    return s


def fetch(sess, method: str, path_qs: str, headers: dict, body=None, timeout=40):
    url = f"https://{HOST}{path_qs}"
    h = {k: v for k, v in headers.items() if k.lower() not in DROP}
    if body is not None:
        h["Content-Type"] = "application/json; charset=utf-8"
        return sess.request(method, url, headers=h,
                            data=json.dumps(body, ensure_ascii=False).encode(),
                            timeout=timeout, allow_redirects=False)
    return sess.request(method, url, headers=h, timeout=timeout, allow_redirects=False)


def summarize(payload):
    """Pull the data-bearing shape out of a cmapi response."""
    out = {"rCode": None, "rMessage": None, "rDataKeys": [], "entities": None,
           "products": None, "cards": 0, "totalCount": None,
           "nextPageKey": None, "sample": []}
    if not isinstance(payload, dict):
        return out
    out["rCode"] = payload.get("rCode")
    out["rMessage"] = payload.get("rMessage") or payload.get("rErrorMessage")
    rd = payload.get("rData")
    if isinstance(rd, dict):
        out["rDataKeys"] = list(rd.keys())[:12]
        ents = rd.get("entityList")
        if isinstance(ents, list):
            out["entities"] = len(ents)
            out["sample"] = [e.get("type") for e in ents[:8] if isinstance(e, dict)]
        out["nextPageKey"] = (rd.get("nextPageKey") or None)
        out["totalCount"] = rd.get("totalCount")

        # product cards: brand-shop/list shape (displayItem) + generic id/title pairs
        def walk(o):
            if isinstance(o, dict):
                if isinstance(o.get("displayItem"), dict):
                    out["cards"] += 1
                for v in o.values():
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)
        walk(rd)
    try:
        from home_normalize import extract_products
        out["products"] = len(extract_products(payload))
    except Exception:
        pass
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="comma-separated target ids or groups")
    ap.add_argument("--direct", action="store_true", help="no proxy (geo-gate control)")
    ap.add_argument("--anon", help="run these ids in anonymous mode (X-Signature only)")
    ap.add_argument("--out", default=os.path.join(HERE, "..", "data", "endpoint_probe.json"))
    args = ap.parse_args()

    cred = Credential()
    print(f"pcid={cred.pcid}  c4={len(cred.c4)}B c7={len(cred.c7)}B s6={len(cred.s6)}B")
    t0 = time.time()
    signer = Signer(cred)
    print(f"offline s1 signer ready in {time.time() - t0:.1f}s\n")

    # 1) guest session first: the app gets `sid` from /v3/intro
    sid = None
    try:
        from proxies import ProxyPool, load
        pool = ProxyPool(load()) if not args.direct else None
        probe_pool = pool

        def do(method, path_qs, body=None, anon=False, tries=4):
            hdrs = signer.headers(method, path_qs, anon=anon)
            last = None
            for i in range(tries):
                px = probe_pool.next() if probe_pool else None
                try:
                    return fetch(_session(px), method, path_qs, hdrs, body)
                except Exception as e:
                    last = e
                    continue
            raise last if last else RuntimeError("no attempt")

        r = do("GET", "/v3/intro")
        j = None
        try:
            j = r.json()
        except Exception:
            pass
        if isinstance(j, dict):
            rd = j.get("rData") or {}
            sid = rd.get("sid") if isinstance(rd, dict) else None
        print(f"[intro] HTTP {r.status_code} sid={sid}\n")

        # 1b) one live brand-shop page: real product/vendor ids + pagination cursor
        pid, iid, vid, nkey = PRODUCT_ID, "", "", "231%7C20"
        try:
            r0 = do("GET", "/modular/v1/pages/11/products/brand-shop"
                           "?brandName=%EB%82%98%EC%9D%B4%ED%82%A4")
            j0 = r0.json()

            def find_di(o):
                if isinstance(o, dict):
                    if isinstance(o.get("displayItem"), dict):
                        return o["displayItem"]
                    for v in o.values():
                        d = find_di(v)
                        if d:
                            return d
                elif isinstance(o, list):
                    for v in o:
                        d = find_di(v)
                        if d:
                            return d
                return None

            rd0 = j0.get("rData") or {}
            di = find_di(rd0)
            if di:
                pid = str(di.get("id") or pid)
                iid = str(di.get("itemId") or "")
                vid = str(di.get("vendorItemId") or "")
                print(f"[ids] productId={pid} itemId={iid} vendorItemId={vid}")
            if rd0.get("nextPageKey"):
                nkey = quote(str(rd0["nextPageKey"]), safe="")
        except Exception as e:
            print(f"[ids] brand-shop pre-fetch failed: {e}")

        # 2) probe every target
        only = set(x.strip() for x in args.only.split(",")) if args.only else None
        anon_ids = set(x.strip() for x in args.anon.split(",")) if args.anon else set()
        rows = []
        os.makedirs(OUTDIR, exist_ok=True)
        for t in targets(pid, sid, iid, vid, nkey):
            if only and t["id"] not in only and t["group"] not in only:
                continue
            anon = t["id"] in anon_ids or t["group"] in anon_ids
            try:
                r = do(t["method"], t["path"], t.get("body"), anon=anon)
                status, raw = r.status_code, r.content
            except Exception as e:
                rows.append(dict(id=t["id"], group=t["group"], what=t["what"],
                                 method=t["method"], path=t["path"], anon=anon,
                                 status=None, error=f"{type(e).__name__}: {e}"[:160]))
                print(f"  {t['id']:20s} TRANSPORT-ERROR {type(e).__name__}")
                continue
            payload = None
            if raw and raw[:1] in (b"{", b"["):
                try:
                    payload = json.loads(raw)
                except Exception:
                    payload = None
            s = summarize(payload)
            row = dict(id=t["id"], group=t["group"], what=t["what"], method=t["method"],
                       path=t["path"], anon=anon, status=status, bytes=len(raw), **s)
            rows.append(row)
            if payload is not None and len(raw) < 4_000_000:
                with open(os.path.join(OUTDIR, f"{t['id']}.json"), "w",
                          encoding="utf-8") as f:
                    json.dump(payload, f, ensure_ascii=False)
            flag = "OK " if status == 200 and s["rCode"] == "RET0000" else ".. "
            print(f"  {flag}{t['id']:20s} {status} rCode={s['rCode']} "
                  f"{len(raw):>8}B ent={s['entities']} prod={s['products']} "
                  f"cards={s['cards']} {'anon ' if anon else ''}{t['what'][:34]}")

        report = {"probed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                  "egress": "direct" if args.direct else "kr-proxy",
                  "pcid_len": len(cred.pcid), "sid": sid, "rows": rows}
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        print(f"\nwrote {args.out}")

        ok = sum(1 for r in rows if r.get("status") == 200 and r.get("rCode") == "RET0000")
        gate = sum(1 for r in rows if r.get("status") == 403)
        print(f"\n200/RET0000: {ok}/{len(rows)}   403: {gate}   "
              f"other: {len(rows) - ok - gate}")
        return 0
    finally:
        pass


if __name__ == "__main__":
    sys.exit(main())
