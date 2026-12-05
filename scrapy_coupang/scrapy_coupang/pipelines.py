"""SqliteProductPipeline — persist normalized products into SQLite (single table).

One table `products`, keyed by productId (name-keyed `n:<name>` fallback for the
price-only rows that carry no id, so nothing is dropped). Re-runs UPSERT: a newer
non-null value overwrites, NULLs never clobber an existing value, first_seen is
preserved and last_seen bumped each time.
"""
from __future__ import annotations

import logging
import os
import sqlite3
from datetime import datetime, timezone

from itemadapter import ItemAdapter

from ._crawlerlib import DEFAULT_DB, PRODUCT_FIELDS

logger = logging.getLogger(__name__)

# column name -> SQLite type. productId is the PK; the rest follow field semantics.
_INT_FIELDS = {"listPrice", "salePrice", "discountPct", "ratingCount", "isAd"}
_REAL_FIELDS = {"rating"}


def _coltype(field: str) -> str:
    if field in _INT_FIELDS:
        return "INTEGER"
    if field in _REAL_FIELDS:
        return "REAL"
    return "TEXT"


class SqliteProductPipeline:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.conn: sqlite3.Connection | None = None
        self.seen = 0

    @classmethod
    def from_crawler(cls, crawler):
        db = (os.environ.get("COUPANG_DB")
              or crawler.settings.get("COUPANG_DB")
              or DEFAULT_DB)
        return cls(db)

    def open_spider(self, spider=None):
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.execute("PRAGMA journal_mode=WAL")
        cols = ["productId TEXT PRIMARY KEY"]
        cols += [f'"{f}" {_coltype(f)}' for f in PRODUCT_FIELDS if f != "productId"]
        cols += ["first_seen TEXT", "last_seen TEXT"]
        self.conn.execute(f"CREATE TABLE IF NOT EXISTS products ({', '.join(cols)})")
        self.conn.commit()
        logger.info("SQLite ready at %s", self.db_path)

    def process_item(self, item, spider=None):
        adapter = ItemAdapter(item)
        row = {f: adapter.get(f) for f in PRODUCT_FIELDS}
        # bool -> int for isAd
        if isinstance(row.get("isAd"), bool):
            row["isAd"] = int(row["isAd"])
        pid = row.get("productId")
        if not pid:
            name = row.get("name")
            if not name:
                return item  # nothing identifiable; skip silently
            pid = f"n:{name}"
        row["productId"] = str(pid)

        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        cols = ["productId"] + [f for f in PRODUCT_FIELDS if f != "productId"] \
            + ["first_seen", "last_seen"]
        values = [row["productId"]] + [row.get(f) for f in PRODUCT_FIELDS if f != "productId"] \
            + [now, now]
        placeholders = ", ".join("?" for _ in cols)
        quoted = ", ".join(f'"{c}"' for c in cols)
        # on conflict: keep existing non-null via COALESCE(new, old); bump last_seen
        updates = ", ".join(
            f'"{c}"=COALESCE(excluded."{c}", products."{c}")'
            for c in cols if c not in ("productId", "first_seen", "last_seen"))
        updates += ', "last_seen"=excluded."last_seen"'
        sql = (f'INSERT INTO products ({quoted}) VALUES ({placeholders}) '
               f'ON CONFLICT(productId) DO UPDATE SET {updates}')
        assert self.conn is not None
        self.conn.execute(sql, values)
        self.conn.commit()
        self.seen += 1
        return item

    def close_spider(self, spider=None):
        if self.conn is not None:
            cur = self.conn.execute("SELECT COUNT(*) FROM products")
            total = cur.fetchone()[0]
            self.conn.commit()
            self.conn.close()
            logger.info("pipeline done: %d items processed, %d rows in products",
                        self.seen, total)
