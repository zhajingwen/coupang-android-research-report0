#!/usr/bin/env python3
"""
fetch_async_widgets.py — follow a personalized home feed's `asyncProductUris`
(the lazily-loaded widget product lists behind DUMMY placeholders) and the
`nextUrl`/`nextPageKey` pagination, fetch each over a Korean proxy using the
app's own self-consistent captured request (path-bound x-cp-s + X-Signature +
one-install coupang-app), and normalize every product out with home_normalize.

Why replay captured requests rather than sign fresh: x-cp-s binds to the exact
path and is self-consistent only within one install; the device-free offline
signer reproduces home/main s1 only ~56-75%/attempt today (see
docs/HOME-MAIN-BREAKTHROUGH.md §8), so for a faithful collector we replay the
app's own signed requests, each with its OWN headers, verbatim. `grab_home_headers.py`
captures them; this script consumes data/home_request_capture.json.

Modes:
  --plan   : just list what would be fetched (asyncProductUris + next pages), no network.
  (default): replay matching captured GETs over the KR proxy, normalize, merge, report.

Usage:
    python3 fetch_async_widgets.py --plan data/home_feed_live_*.json
    python3 fetch_async_widgets.py --out data/home_products_full.jsonl \
            --capture data/home_request_capture.json data/home_feed_live_*.json
"""
from __future__ import annotations
import argparse, base64, glob, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from home_normalize import extract_products, TARGET_FIELDS           # noqa: E402

DROP = {"host", "connection", "accept-encoding", "content-length"}


def async_targets(payload: dict) -> list[dict]:
    """Every lazily-loaded product source in the feed:
      - rData.requestUris.asyncProductUris  (DUMMY placeholders, replaceEntity)
      - entityList[].entity.requestUrl       (LINK load-more, e.g. the infinite
        recommendation stream /modular/v1/endpoints/1/recommendation/feeds)
    """
    rd = payload.get("rData", payload)
    uris = (rd.get("requestUris") or {}).get("asyncProductUris") or {}
    dummies = {}
    links = []
    for e in rd.get("entityList", []):
        ent = e.get("entity", {}) if isinstance(e, dict) else {}
        if not isinstance(ent, dict):
            continue
        if ent.get("asyncUrlKey"):
            dummies[ent["asyncUrlKey"]] = ent.get("viewType")
        if ent.get("requestUrl"):
            links.append({"key": e.get("type"), "uri": ent["requestUrl"],
                          "viewType": ent.get("viewType")})
    out = []
    for key, uri in uris.items():
        out.append({"key": key, "uri": uri, "viewType": dummies.get(key)})
    out.extend(links)
    return out


def next_page(payload: dict) -> dict | None:
    rd = payload.get("rData", payload)
    nu = rd.get("nextUrl")
    if nu:
        return {"nextUrl": nu, "nextPageKey": rd.get("nextPageKey")}
    return None


def _c3_of(hdrs: dict):
    x = hdrs.get("x-cp-s") or hdrs.get("X-CP-S")
    if not x:
        return None
    try:
        kv = dict(p.split("=", 1) for p in base64.b64decode(x).decode("latin1").split("&") if "=" in p)
        return kv.get("c3")
    except Exception:
        return None


def load_capture(path: str) -> list[dict]:
    d = json.load(open(path))
    g = d["grab"] if isinstance(d, dict) and "grab" in d else d
    return [r for r in g if r.get("method") == "GET"]


def find_captured(cap_gets: list[dict], uri_path: str) -> dict | None:
    """Match a captured GET whose URL path (before query) ends with uri_path's path."""
    base = uri_path.split("?", 1)[0]
    for r in cap_gets:
        if base in r.get("url", ""):
            return r
    return None


def replay(req: dict, pool) -> tuple[int, bytes]:
    from proxies import ProxyPool
    from curl_cffi import requests as creq
    hdrs = {k: v for k, v in req["headers"].items() if k.lower() not in DROP}
    for _ in range(max(1, len(pool.urls))):
        p = pool.next()
        try:
            r = creq.get(req["url"], headers=hdrs, proxies=ProxyPool.as_dict(p),
                         impersonate="chrome", timeout=40, allow_redirects=False)
        except Exception as e:
            print(f"      proxy err: {str(e)[:70]}", file=sys.stderr); continue
        return r.status_code, r.content
    return 0, b""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--capture", default=os.path.join(HERE, "..", "data", "home_request_capture.json"))
    ap.add_argument("--out", help="write merged normalized products here")
    ap.add_argument("--plan", action="store_true", help="only print the fetch plan")
    args = ap.parse_args()

    files = []
    for f in args.files:
        files.extend(sorted(glob.glob(f)) or [f])

    feeds = []
    for f in files:
        try:
            feeds.append((f, json.load(open(f))))
        except Exception as e:
            print(f"! skip {f}: {e}", file=sys.stderr)

    # 1) products already embedded in the feeds
    merged: dict = {}
    def absorb(rows):
        for r in rows:
            k = str(r.get("productId") or ("n:" + str(r.get("name"))))
            if k in merged:
                for fld, v in r.items():
                    if merged[k].get(fld) in (None, "") and v not in (None, ""):
                        merged[k][fld] = v
            else:
                merged[k] = r

    for f, p in feeds:
        absorb(extract_products(p))
    embedded = len(merged)

    # 2) plan: asyncProductUris + next pages
    plan = []
    for f, p in feeds:
        for t in async_targets(p):
            plan.append({"src": os.path.basename(f), "kind": "async",
                         "key": t["key"], "uri": t["uri"], "viewType": t["viewType"]})
        np = next_page(p)
        if np:
            plan.append({"src": os.path.basename(f), "kind": "next", "uri": np["nextUrl"]})

    print(f"\nembedded products normalized: {embedded}")
    print(f"async/next fetch plan: {len(plan)} target(s)")
    for t in plan:
        print(f"  [{t['kind']:5s}] {t.get('key') or ''} {t['uri'][:95]}")

    if args.plan:
        return 0

    # 3) replay async targets over KR proxy, normalize, merge
    cap_gets = load_capture(args.capture)
    from proxies import ProxyPool
    pool = ProxyPool()
    fetched = added = 0
    for t in plan:
        if t["kind"] != "async":
            continue
        req = find_captured(cap_gets, t["uri"])
        if not req:
            print(f"  - no captured request for {t['uri']} (trigger it via "
                  f"grab_home_headers.py, then retry)", file=sys.stderr)
            continue
        status, body = replay(req, pool)
        fetched += 1
        try:
            j = json.loads(body)
        except Exception:
            print(f"  ! {t['key']}: non-JSON {status} {body[:80]!r}", file=sys.stderr); continue
        n_before = len(merged)
        rows = extract_products(j)
        absorb(rows)
        added += len(merged) - n_before
        ents = len((j.get("rData") or {}).get("entityList", []))
        print(f"  [async] {t['key']}: HTTP {status} {j.get('rCode')} "
              f"c3={_c3_of(req['headers'])} entities={ents} products+={len(rows)}")

    rows = list(merged.values())
    n = len(rows)
    print(f"\nTOTAL unique products: {n}  (embedded {embedded} + async {n - embedded})")
    cov = {fld: sum(1 for r in rows if r.get(fld) not in (None, "")) for fld in TARGET_FIELDS}
    for fld in TARGET_FIELDS:
        print(f"  {fld:12s} {cov[fld]:3d}/{n}")

    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"\nwrote {n} records -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
