"""
NetSpecter CVE & Threat Intelligence Package.
Provides CPE normalization, semantic version range matching, curated CVE catalog,
and real-time CISA KEV / EPSS feed synchronization.
"""

from __future__ import annotations

from netspecter.cve.cpe_engine import CpeEngine
from netspecter.cve.database import CveDatabase
from netspecter.cve.feed_sync import FeedSyncEngine
from netspecter.cve.models import (
    CpeIdentifier,
    CveCatalogStats,
    CveLookupResult,
    CveRecord,
)
from netspecter.cve.version_matcher import VersionMatcher

__all__ = [
    "CpeEngine",
    "CpeIdentifier",
    "CveCatalogStats",
    "CveDatabase",
    "CveLookupResult",
    "CveRecord",
    "FeedSyncEngine",
    "VersionMatcher",
]
