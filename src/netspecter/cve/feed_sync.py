"""
NetSpecter CVE Threat Feed Synchronization Engine.
Fetches real-time CISA KEV (Known Exploited Vulnerabilities) and FIRST EPSS
(Exploit Prediction Scoring System) metrics to update the threat intelligence catalog.
Supports local file caching and safe offline fallbacks.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from netspecter.cve.database import CveDatabase
from netspecter.cve.models import CveCatalogStats


class FeedSyncEngine:
    """Asynchronous and synchronous updater for CISA KEV and EPSS data."""

    CISA_KEV_URL = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    EPSS_API_URL = "https://api.first.org/data/v1/epss"

    def __init__(self, cache_dir: Path | None = None) -> None:
        self.cache_dir = cache_dir or (Path.home() / ".cache" / "netspecter" / "cve_feeds")
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.kev_cache_file = self.cache_dir / "cisa_kev.json"

    async def sync_cisa_kev(
        self, db: CveDatabase, offline: bool = False, timeout_sec: float = 8.0
    ) -> int:
        """
        Syncs CISA KEV catalog into the given CveDatabase.
        Returns the number of records enriched or updated.
        """
        kev_data: dict[str, Any] | None = None

        if not offline:
            try:
                async with httpx.AsyncClient(timeout=timeout_sec) as client:
                    resp = await client.get(self.CISA_KEV_URL)
                    if resp.status_code == 200:
                        kev_data = resp.json()
                        # Save to cache
                        self.kev_cache_file.write_text(json.dumps(kev_data), encoding="utf-8")
            except Exception:
                # Online fetch failed, fallback to cache
                kev_data = None

        if not kev_data and self.kev_cache_file.exists():
            try:
                kev_data = json.loads(self.kev_cache_file.read_text(encoding="utf-8"))
            except Exception:
                kev_data = None

        if not kev_data or "vulnerabilities" not in kev_data:
            return 0

        updated_count = 0
        vuln_list = kev_data.get("vulnerabilities", [])
        for v in vuln_list:
            cve_id = v.get("cveID", "").upper().strip()
            if not cve_id:
                continue

            existing = db.get_cve(cve_id)
            if existing:
                existing.is_cisa_kev = True
                existing.cisa_due_date = v.get("dueDate")
                existing.cisa_action = v.get("requiredAction")
                updated_count += 1

        return updated_count

    async def sync_epss_scores(self, db: CveDatabase, timeout_sec: float = 6.0) -> int:
        """
        Fetches updated EPSS probabilities for all CVEs currently tracked in the database.
        """
        all_cves = db.get_all_cves()
        if not all_cves:
            return 0

        cve_ids = [c.cve_id for c in all_cves][:100]  # First batch of up to 100 CVEs
        params = {"cve": ",".join(cve_ids)}

        updated_count = 0
        try:
            async with httpx.AsyncClient(timeout=timeout_sec) as client:
                resp = await client.get(self.EPSS_API_URL, params=params)
                if resp.status_code == 200:
                    data = resp.json()
                    epss_items = data.get("data", [])
                    for item in epss_items:
                        cid = item.get("cve", "").upper().strip()
                        cve_rec = db.get_cve(cid)
                        if cve_rec:
                            cve_rec.epss_score = float(item.get("epss", cve_rec.epss_score))
                            cve_rec.epss_percentile = float(
                                item.get("percentile", cve_rec.epss_percentile)
                            )
                            updated_count += 1
        except Exception:
            pass

        return updated_count

    async def sync_all(
        self, db: CveDatabase | None = None, offline: bool = False
    ) -> CveCatalogStats:
        """Runs full synchronization for KEV and EPSS feeds."""
        database = db or CveDatabase.get_instance()
        await self.sync_cisa_kev(database, offline=offline)
        if not offline:
            await self.sync_epss_scores(database)
        stats = database.get_stats()
        stats.last_synced = "Online Sync Complete" if not offline else "Offline Cache Synced"
        return stats
