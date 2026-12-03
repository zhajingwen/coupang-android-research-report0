#!/usr/bin/env python3
"""
home_normalize.py — extract and normalize EVERY product out of a personalized
home-feed response (`/modular/v1/pages/32/home/main`) into the assignment's
9-field schema, merging the feed's several product representations.

The modular home feed renders products in (at least) three shapes, and no single
one carries all fields, so a faithful collector must harvest and MERGE them:

  (1) DYNAMIC_TEMPLATE carousel `…/variableFacade/carouselItemVariableFacades[]/
      variableMap` — rich IDs: productId, vendorItemId, itemId, productTitle,
      mainImage, starRating, starRatingCount, and the `coupang://product?…` deeplink.
  (2) UWIDGET click events `…/widget/event/onClickProductUnit<vid>/action/data/data`
      — productId, vendorItemId, productName, sourceType, feedId.
  (3) UWIDGET RDS render rows `…/widget/data/**/items[]/content` — the DISPLAY
      values: brandAndProduct text (name), salePrice ("96,070원"), discountRateBadge
      ("46%"), thumbnail url. These carry NO productId, so we join them to (1)/(2)
      by product name within the widget.

Merged on (productId | vendorItemId), then enriched by name for the price-only
rows. `seller` stays empty (PDP-/Play-Integrity-gated, out of this surface).

Usage:
    python3 home_normalize.py data/home_feed_live_*.json         # -> stdout table
    python3 home_normalize.py --jsonl data/home_products.jsonl data/home_feed_live_*.json
"""
from __future__ import annotations
import argparse, glob, json, os, re, sys
from typing import Any, Optional

TARGET_FIELDS = [
    "productId", "name", "options", "brand", "category",
    "seller", "listPrice", "salePrice", "discountPct",
]
EXTRA_FIELDS = ["vendorItemId", "itemId", "rating", "ratingCount", "image",
                "deeplink", "sourceType", "widgetId", "isAd"]


def _money(text: Any) -> Optional[int]:
    """'96,070원' / '96070' / 96070 -> 96070 (int KRW), else None."""
    if text is None:
        return None
    if isinstance(text, (int, float)):
        return int(text)
    digits = re.sub(r"[^\d]", "", str(text))
    return int(digits) if digits else None


def _pct(text: Any) -> Optional[int]:
    if text is None:
        return None
    m = re.search(r"(\d{1,3})\s*%", str(text))
    if m:
        return int(m.group(1))
    if isinstance(text, (int, float)) and 0 <= text <= 100:
        return int(text)
    return None


def _rds_text(node: Any) -> Optional[str]:
    """Pull the concatenated text out of an RDS_TEXT_VIEW/RDS_DISCOUNT_RATE node."""
    if not isinstance(node, dict):
        return None
    data = node.get("data", node)
    exprs = data.get("textExpression") if isinstance(data, dict) else None
    if isinstance(exprs, list):
        parts = []
        for e in exprs:
            d = e.get("data", {}) if isinstance(e, dict) else {}
            t = d.get("text")
            if t:
                parts.append(str(t))
        if parts:
            return "".join(parts)
    return None


def _brand_of(name: Optional[str]) -> Optional[str]:
    """Best-effort: the Korean brand is conventionally the first token of the title."""
    if not name:
        return None
    tok = name.strip().split()
    return tok[0] if tok else None


def _walk(o: Any, path: str, hits: list):
    if isinstance(o, dict):
        hits.append((path, o))
        for k, v in o.items():
            _walk(v, f"{path}/{k}", hits)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            _walk(v, f"{path}[{i}]", hits)


def _widget_id_for(path: str, widget_paths: list) -> Optional[str]:
    """Nearest enclosing widgetId by path prefix."""
    best = None
    for wp, wid in widget_paths:
        if path.startswith(wp) and (best is None or len(wp) > best[0]):
            best = (len(wp), wid)
    return best[1] if best else None


def extract_products(payload: dict) -> list[dict]:
    rdata = payload.get("rData", payload)
    root = {"rData": rdata}
    hits: list = []
    _walk(root, "", hits)

    # map widgetId regions + widget headers (for category)
    widget_paths = []
    headers = []
    for p, node in hits:
        if isinstance(node, dict):
            if "widgetId" in node and isinstance(node.get("widgetId"), str):
                widget_paths.append((p, node["widgetId"]))
            if "widget" in node and isinstance(node.get("widget"), dict) \
                    and isinstance(node["widget"].get("widgetId"), str):
                widget_paths.append((p, node["widget"]["widgetId"]))

    by_key: dict = {}           # productId -> record
    name_index: dict = {}        # name -> record (for price-row join)

    def _blank() -> dict[str, Any]:
        return {f: None for f in TARGET_FIELDS + EXTRA_FIELDS}

    def rec_for(pid, vid, name):
        key = str(pid) if pid else (f"v:{vid}" if vid else None)
        if key is None:
            return None
        r = by_key.get(key)
        if r is None:
            r = _blank()
            by_key[key] = r
        if name and not name_index.get(name):
            name_index[name] = r
        return r

    # --- shape (1): variableMap ---
    for p, node in hits:
        if not (isinstance(node, dict) and "productId" in node
                and ("productTitle" in node or "starRating" in node
                     or "mainImage" in node)):
            continue
        pid = node.get("productId"); vid = node.get("vendorItemId")
        name = node.get("productTitle") or node.get("productName")
        r = rec_for(pid, vid, name)
        if r is None:
            continue
        r["productId"] = r["productId"] or pid
        r["vendorItemId"] = r["vendorItemId"] or vid
        r["itemId"] = r["itemId"] or node.get("itemId")
        r["name"] = r["name"] or name
        r["image"] = r["image"] or node.get("mainImage")
        r["deeplink"] = r["deeplink"] or node.get("actionMoveSdpDetail")
        if node.get("starRating") is not None:
            r["rating"] = node.get("starRating")
        r["ratingCount"] = r["ratingCount"] or node.get("starRatingCount")
        if node.get("actionAdPopup") or node.get("adId"):
            r["isAd"] = True
        r["widgetId"] = r["widgetId"] or _widget_id_for(p, widget_paths)

    # --- shape (2): onClickProductUnit event data ---
    for p, node in hits:
        if not (isinstance(node, dict) and "productId" in node
                and "vendorItemId" in node and "productName" in node
                and "productTitle" not in node):
            continue
        pid = node.get("productId"); vid = node.get("vendorItemId")
        name = node.get("productName")
        r = rec_for(pid, vid, name)
        if r is None:
            continue
        r["productId"] = r["productId"] or pid
        r["vendorItemId"] = r["vendorItemId"] or vid
        r["name"] = r["name"] or name
        r["sourceType"] = r["sourceType"] or node.get("sourceType")
        r["widgetId"] = r["widgetId"] or _widget_id_for(p, widget_paths)

    # --- shape (3): RDS render rows (prices) -> join by name ---
    for p, node in hits:
        if not (isinstance(node, dict) and "salePrice" in node
                and ("brandAndProduct" in node or "productName" in node
                     or "title" in node)):
            continue
        name = (_rds_text(node.get("brandAndProduct"))
                or _rds_text(node.get("productName"))
                or _rds_text(node.get("title")))
        sale = _money(_rds_text(node.get("salePrice")) or node.get("salePrice"))
        disc = _pct(_rds_text(node.get("discountRateBadge"))
                    or node.get("discountRate"))
        orig = _money(_rds_text(node.get("originalPrice"))
                      or _rds_text(node.get("listPrice")))
        thumb = None
        th = node.get("thumbnail")
        if isinstance(th, dict):
            thumb = th.get("data", {}).get("url") if isinstance(th.get("data"), dict) else None
        r = name_index.get(name) if name else None
        if r is None:
            # price row for a product we have no id node for: keep it name-keyed
            r = _blank()
            r["name"] = name
            by_key[f"n:{name}"] = r
            if name:
                name_index[name] = r
        if sale is not None:
            r["salePrice"] = sale
        if disc is not None:
            r["discountPct"] = disc
        if orig is not None:
            r["listPrice"] = orig
        r["image"] = r["image"] or thumb
        r["widgetId"] = r["widgetId"] or _widget_id_for(p, widget_paths)

    # --- finalize: derive listPrice, brand ---
    out = []
    for r in by_key.values():
        if not (r.get("productId") or r.get("name")):
            continue
        if r["listPrice"] is None and r["salePrice"] and r["discountPct"]:
            dp = r["discountPct"]
            if 0 < dp < 100:
                r["listPrice"] = round(r["salePrice"] / (1 - dp / 100))
        if r["discountPct"] is None and r["listPrice"] and r["salePrice"] \
                and r["listPrice"] > 0:
            r["discountPct"] = round((1 - r["salePrice"] / r["listPrice"]) * 100)
        r["brand"] = r["brand"] or _brand_of(r["name"])
        out.append(r)
    # de-dupe records that are the same product reached via id and via name
    out = _dedupe(out)
    return out


def _dedupe(rows: list[dict]) -> list[dict]:
    """Collapse an id-record and a name-only record for the same product."""
    by_pid = {str(r["productId"]): r for r in rows if r.get("productId")}
    merged, drop = [], set()
    for i, r in enumerate(rows):
        if r.get("productId") or not r.get("name"):
            continue
        # name-only row: fold into the id row with same name if any
        for pr in by_pid.values():
            if pr.get("name") == r.get("name"):
                for f in ("salePrice", "discountPct", "listPrice", "image"):
                    if pr.get(f) is None and r.get(f) is not None:
                        pr[f] = r[f]
                drop.add(i)
                break
    for i, r in enumerate(rows):
        if i not in drop:
            merged.append(r)
    return merged


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--jsonl", help="write normalized records here")
    args = ap.parse_args()

    files = []
    for f in args.files:
        files.extend(sorted(glob.glob(f)) or [f])

    all_rows: list[dict] = []
    seen = set()
    for f in files:
        try:
            payload = json.load(open(f))
        except Exception as e:
            print(f"! skip {f}: {e}", file=sys.stderr); continue
        rows = extract_products(payload)
        for r in rows:
            k = str(r.get("productId") or ("n:" + str(r.get("name"))))
            if k in seen:
                # merge price info across pages
                for ex in all_rows:
                    if str(ex.get("productId") or ("n:" + str(ex.get("name")))) == k:
                        for fld in ("salePrice", "discountPct", "listPrice", "rating"):
                            if ex.get(fld) is None and r.get(fld) is not None:
                                ex[fld] = r[fld]
                        break
                continue
            seen.add(k)
            all_rows.append(r)
        print(f"{os.path.basename(f):32s} -> {len(rows):3d} products", file=sys.stderr)

    # coverage
    n = len(all_rows)
    print(f"\n{n} unique products across {len(files)} file(s)\n", file=sys.stderr)
    cov = {fld: sum(1 for r in all_rows if r.get(fld) not in (None, "")) for fld in TARGET_FIELDS}
    for fld in TARGET_FIELDS:
        bar = "#" * int(20 * cov[fld] / n) if n else ""
        print(f"  {fld:12s} {cov[fld]:3d}/{n:3d} {bar}", file=sys.stderr)

    if args.jsonl:
        os.makedirs(os.path.dirname(os.path.abspath(args.jsonl)), exist_ok=True)
        with open(args.jsonl, "w") as fh:
            for r in all_rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"\nwrote {n} records -> {args.jsonl}", file=sys.stderr)
    else:
        for r in all_rows[:12]:
            print(json.dumps({k: r[k] for k in TARGET_FIELDS + ["rating", "widgetId"]},
                             ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
