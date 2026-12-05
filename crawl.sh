#!/usr/bin/env bash
# crawl.sh — load the frozen device credentials from .env and run a live crawl.
#
# coupang_crawler.py --live collects the brand-shop route (anonymous: X-Signature
# + coupang-app over a KR proxy, no x-cp-s) for a brand, auto-paging via
# nextPageKey. This wrapper just sources .env first so the credentials are present.
#
#   ./crawl.sh --brand '나이키' --pages 5
#   ./crawl.sh --brand 'Adidas' --pages 10 --category shoes --out data/adidas.jsonl
#
# Any coupang_crawler.py flag passes straight through. Generate .env once with:
#   python3 crawler/make_env.py          (or: uv run crawler/make_env.py)
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -f .env ]; then
  echo "crawl.sh: no .env — generate it first:  uv run crawler/make_env.py" >&2
  exit 1
fi

set -a            # export everything sourced
# shellcheck disable=SC1091
. ./.env
set +a

if [ -z "${CP_PCID:-}" ] || [ -z "${CP_COUPANG_APP:-}" ]; then
  echo "crawl.sh: .env missing CP_PCID / CP_COUPANG_APP — re-run make_env.py" >&2
  exit 1
fi

exec uv run crawler/coupang_crawler.py --live "$@"
