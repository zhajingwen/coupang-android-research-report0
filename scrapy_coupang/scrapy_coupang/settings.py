"""Scrapy settings for the Coupang home-feed collector.

Uses scrapy-impersonate as the download handler so requests carry a real
Chrome TLS fingerprint (passes the Akamai L1 gate), the same curl_cffi engine
the repo's one-off scripts already rely on.
"""
from ._crawlerlib import DEFAULT_DB

BOT_NAME = "scrapy_coupang"
SPIDER_MODULES = ["scrapy_coupang.spiders"]
NEWSPIDER_MODULE = "scrapy_coupang.spiders"

# --- scrapy-impersonate (TLS fingerprint via curl_cffi) -------------------- #
DOWNLOAD_HANDLERS = {
    "http": "scrapy_impersonate.ImpersonateDownloadHandler",
    "https": "scrapy_impersonate.ImpersonateDownloadHandler",
}
TWISTED_REACTOR = "twisted.internet.asyncioreactor.AsyncioSelectorReactor"

# --- our middlewares: fresh per-request signing + KR proxy rotation -------- #
DOWNLOADER_MIDDLEWARES = {
    "scrapy_coupang.middlewares.CoupangSignMiddleware": 543,
    "scrapy_coupang.middlewares.KRProxyMiddleware": 544,
}

ITEM_PIPELINES = {
    "scrapy_coupang.pipelines.SqliteProductPipeline": 300,
}

# SQLite destination (env COUPANG_DB overrides).
COUPANG_DB = DEFAULT_DB

# --- politeness: this is authorized research collection, keep load low ----- #
ROBOTSTXT_OBEY = False          # cmapi is a JSON API host, no robots policy
CONCURRENT_REQUESTS = 2
CONCURRENT_REQUESTS_PER_DOMAIN = 2
DOWNLOAD_DELAY = 1.5
AUTOTHROTTLE_ENABLED = True
AUTOTHROTTLE_START_DELAY = 1.5
AUTOTHROTTLE_MAX_DELAY = 20
AUTOTHROTTLE_TARGET_CONCURRENCY = 1.5

RETRY_ENABLED = True
RETRY_TIMES = 3
# Only retry transient failures. 401/403 are auth/geo/method rejections — the same
# signed GET re-sent won't pass (matches crawler/live_fetch.py, which gives up on
# 401/403 immediately), so retrying only hammers the gateway.
RETRY_HTTP_CODES = [429, 500, 502, 503, 504]

DOWNLOAD_TIMEOUT = 45
REDIRECT_ENABLED = False        # cmapi should answer 200 directly; a redirect is a block
# Coupang async-widget URIs embed long tokens and routinely exceed Scrapy's
# default 2083 cap, which would silently drop those follow requests. Lift it.
URLLENGTH_LIMIT = 20000
LOG_LEVEL = "INFO"

REQUEST_FINGERPRINTER_IMPLEMENTATION = "2.7"
FEED_EXPORT_ENCODING = "utf-8"
