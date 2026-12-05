"""Scrapy item for a normalized Coupang home-feed product.

Fields = the assignment's 9 target fields + the freely-available extras, exactly
as produced by crawler/home_normalize.extract_products (reused via _crawlerlib).
"""
import scrapy

from ._crawlerlib import PRODUCT_FIELDS


class CoupangProductItem(scrapy.Item):
    # declared dynamically from the single source of truth in home_normalize
    locals().update({name: scrapy.Field() for name in PRODUCT_FIELDS})
