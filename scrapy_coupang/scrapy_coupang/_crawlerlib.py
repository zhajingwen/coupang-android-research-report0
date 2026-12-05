"""_crawlerlib.py — bridge to the repo's existing `crawler/` modules.

The Scrapy project does NOT re-implement signing, proxying, or feed parsing. It
reuses the already-validated building blocks from `crawler/`:

  * build_offline_headers  — device-free x-cp-s + X-Signature (crawler/live_headers.py)
  * ProxyPool              — rotating Korea egress (crawler/proxies.py)
  * extract_products       — normalize products out of a home feed (crawler/home_normalize.py)
  * async_targets/next_page — lazy-widget + pagination targets (crawler/fetch_async_widgets.py)
  * captured_home_paths    — home/main paths found in a capture (crawler/live_fetch.py)

This module makes `crawler/` and the offline-signer package importable, then
re-exports those symbols so spiders/middlewares/pipelines import them from here.
"""
from __future__ import annotations

import os
import sys

# repo root = three levels up from this file:
#   scrapy_coupang/scrapy_coupang/_crawlerlib.py -> repo root
_HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
CRAWLER_DIR = os.path.join(REPO_ROOT, "crawler")
ENC_ORACLE_DIR = os.path.join(CRAWLER_DIR, "frida_signer", "enc_oracle")

for _p in (CRAWLER_DIR, ENC_ORACLE_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Default SQLite destination (overridable via $COUPANG_DB or settings).
DEFAULT_DB = os.path.join(REPO_ROOT, "data", "coupang.db")
DEFAULT_CAPTURE = os.path.join(REPO_ROOT, "data", "home_request_capture.json")

# --- reuse, do not re-implement -------------------------------------------- #
from home_normalize import extract_products, TARGET_FIELDS, EXTRA_FIELDS   # noqa: E402,F401
from fetch_async_widgets import async_targets, next_page                   # noqa: E402,F401
from live_fetch import captured_home_paths                                 # noqa: E402,F401
from proxies import ProxyPool                                              # noqa: E402,F401

# All item fields (the assignment's 9 + freely-available extras).
PRODUCT_FIELDS = list(TARGET_FIELDS) + list(EXTRA_FIELDS)

_REQUIRED_ENV = ("CP_PCID", "CP_C4", "CP_C7", "CP_S6", "CP_COUPANG_APP")


def ensure_credentials() -> None:
    """Fail early with an actionable message if the one-time device material is absent.

    These cannot be generated from code; they come from one provisioned install.
    The repo keeps them in `.env` — source it before launching the crawl:

        set -a; . ./.env; set +a
    """
    missing = [k for k in _REQUIRED_ENV if not os.environ.get(k)]
    if missing:
        raise RuntimeError(
            "missing device credentials in env: " + ", ".join(missing) + "\n"
            "  source the repo .env first:   set -a; . ./.env; set +a\n"
            "  (or regenerate it:            uv run crawler/make_env.py)")


def build_offline_headers(method: str, path_with_query: str) -> dict:
    """Thin wrapper so callers import the signer from here. Imported lazily because
    live_headers constructs the Unicorn-backed s1 signer, which we only want when
    actually signing (not at module import / offline-parse time)."""
    from live_headers import build_offline_headers as _boh  # noqa: E402
    return _boh(method, path_with_query)
