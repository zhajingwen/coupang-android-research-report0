#!/usr/bin/env python3
"""
Coupang product/deals collector — proof of concept.

Target route (anonymous, no login required):
    GET https://cmapi.coupang.com/modular/v1/pages/11/products/brand-shop?brandName=<name>

This single modular route returns a fully-structured product list (no server-driven
UI tree to walk), delivering 8 of the 9 target fields per card. Pagination is via
`rData.nextPageKey`.

Two modes
---------
offline (default)  Parse a captured API response from ./fixtures and emit the
                   normalized product schema. Pure stdlib — runs anywhere, no
                   network, no device. This is the mode an interviewer runs.

live               Perform the real request. Requires Korea egress IP plus the
                   two request signatures (X-Signature + x-cp-s). X-Signature is
                   reproduced offline (see signer.py); x-cp-s is produced by the
                   on-device signing oracle. Needs `curl_cffi` and an attached
                   device. See docs/ANALYSIS-AND-DESIGN.md §Signing.

Target schema (題面 9 fields)
    productId · name · options · brand · category · seller · listPrice · salePrice · discountPct

Usage
    python3 coupang_crawler.py                                  # offline demo (Nike fixture)
    python3 coupang_crawler.py --src ../fixtures/brandshop_nike_page1.json
    python3 coupang_crawler.py --brand "나이키" --pages 3 --live  # live (needs IP + oracle)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
from typing import Any, Optional

HOST = "https://cmapi.coupang.com"
ROUTE = "/modular/v1/pages/11/products/brand-shop"
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_FIXTURE = os.path.join(HERE, "..", "fixtures", "brandshop_nike_page1.json")

# The 9 fields requested by the assignment, in order.
TARGET_FIELDS = [
    "productId", "name", "options", "brand",
    "category", "seller", "listPrice", "salePrice", "discountPct",
]


# --------------------------------------------------------------------------- #
# Parsing / normalization
# --------------------------------------------------------------------------- #
def _money(pair: Any) -> Optional[int]:
    """Coupang encodes money as ['44,000', '원'] -> 44000 (int)."""
    if isinstance(pair, list) and pair:
        digits = str(pair[0]).replace(",", "").strip()
        return int(digits) if digits.isdigit() else None
    if isinstance(pair, (int, float)):
        return int(pair)
    return None


def _pct(di: dict) -> Optional[float]:
    """Prefer the numeric field; fall back to parsing '57%'."""
    v = di.get("discountRateValue")
    if isinstance(v, (int, float)):
        return float(v)
    raw = di.get("discountRate")
    if isinstance(raw, str) and raw.strip().rstrip("%").isdigit():
        return float(raw.strip().rstrip("%"))
    return None


def normalize_card(display_item: dict, brand: str, category: Optional[str]) -> dict:
    """Map one brand-shop `displayItem` to the assignment's 9-field schema.

    `seller` is PDP-only (endpoint 2333) and left None here — see docs.
    `category` is known from collection context (we crawl per brand/category),
    not from the card body, so it is injected by the caller.
    """
    di = display_item
    return {
        # --- the 9 requested fields ---
        "productId":   di.get("id"),
        "name":        di.get("title"),
        "options":     di.get("itemName"),          # e.g. "화이트, 2개"
        "brand":       brand,
        "category":    category,
        "seller":      None,                         # PDP-only (endpoint 2333)
        "listPrice":   _money(di.get("originalPrice")),
        "salePrice":   _money(di.get("salesPrice")),
        "discountPct": _pct(di),
        # --- useful extras (not required, but freely available) ---
        "itemId":        di.get("itemId"),
        "vendorItemId":  di.get("vendorItemId"),
        "ratingAverage": di.get("ratingAverage"),
        "ratingCount":   di.get("ratingCount"),
        "soldOut":       di.get("soldOut"),
        "thumbnail":     di.get("thumbnailSquare") or di.get("thumbnailPanorama"),
    }


def parse_page(payload: dict, brand: str, category: Optional[str]) -> tuple[list[dict], Optional[str]]:
    """Extract product cards and the next-page key from one API response."""
    rdata = payload.get("rData") or {}
    rows: list[dict] = []
    for entity in rdata.get("entityList", []):
        if entity.get("type") == "PRODUCT_VITAMIN":
            di = (entity.get("entity") or {}).get("displayItem")
            if isinstance(di, dict):
                rows.append(normalize_card(di, brand, category))
    return rows, (rdata.get("nextPageKey") or None)


# --------------------------------------------------------------------------- #
# Data-quality validation
# --------------------------------------------------------------------------- #
def validate(rows: list[dict]) -> list[str]:
    """Row-level sanity checks. Returns a list of human-readable warnings."""
    warnings: list[str] = []
    seen: set = set()
    for i, r in enumerate(rows):
        if not r.get("productId"):
            warnings.append(f"row {i}: missing productId")
            continue
        if r["productId"] in seen:
            warnings.append(f"row {i}: duplicate productId {r['productId']}")
        seen.add(r["productId"])
        lp, sp = r.get("listPrice"), r.get("salePrice")
        if lp is not None and sp is not None and sp > lp:
            warnings.append(f"row {i} ({r['productId']}): salePrice {sp} > listPrice {lp}")
        dp = r.get("discountPct")
        if dp is not None and not (0 <= dp <= 100):
            warnings.append(f"row {i} ({r['productId']}): discountPct out of range: {dp}")
        # cross-check derived discount vs reported discount (±2pt tolerance)
        if lp and sp and dp is not None and lp > 0:
            derived = round((lp - sp) / lp * 100)
            if abs(derived - dp) > 2:
                warnings.append(
                    f"row {i} ({r['productId']}): discount mismatch reported={dp} derived={derived}")
    return warnings


def coverage_table(rows: list[dict]) -> str:
    """Per-field fill-rate across the 9 target fields."""
    lines = ["  field          filled      ", "  " + "-" * 28]
    for f in TARGET_FIELDS:
        c = sum(1 for r in rows if r.get(f) not in (None, "", []))
        mark = "OK " if c == len(rows) else ("-- " if c == 0 else "~~ ")
        lines.append(f"  {f:<13} {c:>3}/{len(rows):<4}  {mark}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Collection drivers
# --------------------------------------------------------------------------- #
def collect_offline(src: str, brand: str, category: Optional[str]) -> list[dict]:
    with open(src, encoding="utf-8") as f:
        payload = json.load(f)
    rows, nxt = parse_page(payload, brand, category)
    print(f"[offline] parsed {src}")
    print(f"[offline] rCode={payload.get('rCode')} cards={len(rows)} nextPageKey={nxt!r}")
    return rows


def collect_live(brand: str, pages: int, category: Optional[str]) -> list[dict]:
    """Real HTTP collection. Requires Korea egress IP + signing (see signer.py)."""
    try:
        from curl_cffi import requests as creq
    except ImportError:
        sys.exit("live mode needs curl_cffi:  pip install -r requirements.txt")
    from proxies import ProxyPool             # Korea egress (L2 gate)

    # Header source. The anonymous modular product routes (brand-shop etc.) need
    # ONLY X-Signature + the device 'coupang-app' descriptor over a KR IP (validated
    # live 2026-12-03: HTTP 200, no x-cp-s). That is the default when the one-time
    # device material is in the env (CP_PCID + CP_COUPANG_APP). Fall back to the
    # on-device x-cp-s oracle only if those are absent.
    if os.environ.get("CP_PCID") and os.environ.get("CP_COUPANG_APP"):
        from live_headers import build_anon_headers as build_signed_headers
        print("[live] signing: ANON (X-Signature + coupang-app; no x-cp-s needed)")
    else:
        from signer import build_signed_headers   # on-device x-cp-s oracle
        print("[live] signing: on-device ORACLE (set CP_PCID + CP_COUPANG_APP for pure-python)")

    pool = ProxyPool()                         # loads crawler/proxies.txt
    if not pool:
        print("[live] WARNING: no Korea proxy in proxies.txt — L2 geo gate will block.")
    else:
        print(f"[live] Korea egress pool: {len(pool)} proxies")

    q = urllib.parse.quote(brand)
    sid = os.environ.get("CP_SID", "")
    rows: list[dict] = []
    next_key = None
    for page in range(1, pages + 1):
        path = f"{ROUTE}?brandName={q}&cartSessionId={sid}"
        if next_key:
            path += f"&nextPageKey={urllib.parse.quote(next_key)}"
        headers = build_signed_headers("GET", path)   # X-Signature + x-cp-s + app headers
        proxy = pool.next()                            # rotate KR IP per page
        r = creq.get(HOST + path, headers=headers, proxies=ProxyPool.as_dict(proxy),
                     impersonate="chrome", timeout=60)
        if r.status_code != 200:
            print(f"[live] page {page}: HTTP {r.status_code} — {r.text[:120]}")
            break
        page_rows, next_key = parse_page(r.json(), brand, category)
        rows.extend(page_rows)
        print(f"[live] page {page}: {len(page_rows)} cards  nextPageKey={next_key!r}")
        if not next_key:
            break
    return rows


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main() -> int:
    ap = argparse.ArgumentParser(description="Coupang brand-shop product collector (PoC)")
    ap.add_argument("--src", help="offline: captured API JSON (default: Nike fixture)")
    ap.add_argument("--brand", default="나이키", help="brand name (live mode / labeling)")
    ap.add_argument("--category", default=None, help="category label from crawl context")
    ap.add_argument("--pages", type=int, default=3, help="live mode: max pages")
    ap.add_argument("--live", action="store_true", help="real HTTP (needs KR IP + oracle)")
    ap.add_argument("--out", default=os.path.join(HERE, "..", "data", "products.jsonl"))
    args = ap.parse_args()

    if args.live:
        rows = collect_live(args.brand, args.pages, args.category)
    else:
        src = args.src or DEFAULT_FIXTURE
        rows = collect_offline(src, args.brand, args.category)

    # write output
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    # report
    print(f"\n=== collected {len(rows)} products -> {os.path.relpath(args.out, HERE)} ===\n")
    print("field coverage (9 target fields):")
    print(coverage_table(rows))
    warnings = validate(rows)
    print(f"\ndata-quality: {len(warnings)} warning(s)")
    for w in warnings[:10]:
        print("  !", w)
    if rows:
        print("\nsample record:")
        sample = {k: rows[0][k] for k in TARGET_FIELDS}
        print(json.dumps(sample, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
