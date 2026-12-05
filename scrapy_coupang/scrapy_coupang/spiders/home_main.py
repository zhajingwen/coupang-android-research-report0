"""home_main spider — collect the personalized Coupang home feed.

Walks:
  * the feed's embedded products (three shapes, merged by home_normalize),
  * every lazily-loaded widget list (rData.requestUris.asyncProductUris + LINK
    load-more requestUrls), and
  * the nextUrl / nextPageKey pagination,

freshly signing each request device-free (the CoupangSignMiddleware does it in
process_request). Products are yielded as items; the pipeline UPSERTs them into
SQLite.

Run (live — source .env first for the device credentials, have a KR proxy):
    set -a; . ./.env; set +a
    cd scrapy_coupang
    scrapy crawl home_main                         # all home/main paths from the capture
    scrapy crawl home_main -a path='/modular/v1/pages/32/home/main?...'
    scrapy crawl home_main -a pages=6              # follow up to 6 next-page hops

Offline parse of already-saved feed files (no network, no signing):
    scrapy crawl home_main -a files='../data/home_feed_live_*.json'
"""
from __future__ import annotations

import glob
import json
import logging

import scrapy

from ..items import CoupangProductItem
from .._crawlerlib import (DEFAULT_CAPTURE, async_targets, captured_home_paths,
                           extract_products, next_page)

logger = logging.getLogger(__name__)

HOST = "https://cmapi.coupang.com"
DEFAULT_PATH = "/modular/v1/pages/32/home/main"


class HomeMainSpider(scrapy.Spider):
    name = "home_main"

    def __init__(self, path: str = "", pages: str = "4", files: str = "",
                 capture: str = "", *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.start_path = path
        self.max_pages = int(pages)
        self.files_glob = files
        self.capture = capture or DEFAULT_CAPTURE

    # ------------------------------------------------------------------ #
    async def start(self):
        # Offline mode: parse local feed files, no network / no signing.
        if self.files_glob:
            matched = []
            for pat in self.files_glob.split(","):
                matched.extend(sorted(glob.glob(pat.strip())))
            if not matched:
                logger.error("no files matched %r", self.files_glob)
            for fp in matched:
                for item in self._emit_offline(fp):
                    yield item
            return

        # Live mode: resolve the home/main path(s) to fetch.
        paths: list[str] = []
        if self.start_path:
            p = self.start_path
            paths.append(p if p.startswith("/") else "/" + p)
        else:
            try:
                paths = captured_home_paths(self.capture)
            except Exception as e:
                logger.warning("could not read capture %s (%s); using default path",
                               self.capture, e)
            if not paths:
                paths = [DEFAULT_PATH]

        for p in paths:
            yield self._cmapi_request(p)

    def _cmapi_request(self, path_with_query: str, **meta) -> scrapy.Request:
        url = HOST + (path_with_query if path_with_query.startswith("/")
                      else "/" + path_with_query)
        m = {"impersonate": "chrome"}
        m.update(meta)
        return scrapy.Request(url, callback=self.parse, meta=m, dont_filter=False)

    # ------------------------------------------------------------------ #
    def _emit_offline(self, filepath: str):
        try:
            payload = json.load(open(filepath, encoding="utf-8"))
        except Exception as e:
            logger.error("skip %s: %s", filepath, e)
            return
        n = 0
        for row in extract_products(payload):
            yield CoupangProductItem(**row)
            n += 1
        logger.info("[offline] %s -> %d products", filepath, n)

    # ------------------------------------------------------------------ #
    def parse(self, response):
        try:
            payload = json.loads(response.text)
        except Exception:
            logger.warning("non-JSON response from %s (%d bytes)",
                           response.url, len(response.body))
            return
        rcode = payload.get("rCode")
        if rcode != "RET0000":
            logger.warning("rCode=%s at %s — skipping", rcode, response.url)
            return

        page = response.meta.get("page", 0)   # which home-feed page this response is

        # 1) products embedded in this feed/widget response
        rows = extract_products(payload)
        for row in rows:
            yield CoupangProductItem(**row)
        logger.info("[page %d] %s -> %d products", page,
                    response.url.split("home/main", 1)[-1][:60] or response.url[-60:],
                    len(rows))

        # 2) lazily-loaded widget lists (async) — each freshly signed by middleware.
        #    They inherit the current page number; they do not consume page budget.
        for t in async_targets(payload):
            uri = t.get("uri")
            if uri:
                yield response.follow(uri, callback=self.parse,
                                      meta={"impersonate": "chrome", "page": page})

        # 3) home-feed pagination — follow rData.nextUrl up to `pages` hops. Depth is
        #    carried per-chain in meta['page'], so async widgets never eat the budget.
        np = next_page(payload)
        if np and np.get("nextUrl") and page < self.max_pages:
            yield response.follow(np["nextUrl"], callback=self.parse,
                                  meta={"impersonate": "chrome", "page": page + 1})
