"""NetSpecter Web Attack Surface Crawler Module.

Provides asynchronous web crawling, link extraction, DOM form discovery,
API route discovery, robots.txt auditing, and attack surface mapping.
"""

from netspecter.crawler.api_prober import ApiSurfaceProber
from netspecter.crawler.engine import AsyncCrawlerEngine
from netspecter.crawler.openapi_parser import OpenApiParser
from netspecter.crawler.parser import HTMLAttackSurfaceParser, extract_url_parameters
from netspecter.crawler.robots import RobotsAnalyzer

__all__ = [
    "AsyncCrawlerEngine",
    "HTMLAttackSurfaceParser",
    "OpenApiParser",
    "RobotsAnalyzer",
    "ApiSurfaceProber",
    "extract_url_parameters",
]
