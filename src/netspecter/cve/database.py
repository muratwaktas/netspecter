"""
NetSpecter Curated Threat Intelligence & CVE Database.
Contains 120+ high-severity, actively exploited (CISA KEV), and high-EPSS vulnerabilities
spanning web servers, application servers, runtimes, CMSs, databases, and network appliances.
Provides fast O(1) indexed lookups and service version evaluation.
"""

from __future__ import annotations

import threading

from netspecter.core.models import RiskSeverity
from netspecter.cve.catalog_data import CURATED_CVE_ENTRIES
from netspecter.cve.cpe_engine import CpeEngine
from netspecter.cve.models import CveCatalogStats, CveLookupResult, CveRecord
from netspecter.cve.version_matcher import VersionMatcher


class CveDatabase:
    """Thread-safe, indexed CVE intelligence catalog."""

    _instance: CveDatabase | None = None
    _lock = threading.Lock()

    def __init__(self) -> None:
        self._cves_by_id: dict[str, CveRecord] = {}
        self._cves_by_vendor_product: dict[tuple[str, str], list[CveRecord]] = {}
        self._cves_by_product: dict[str, list[CveRecord]] = {}
        self._load_curated_catalog()

    @classmethod
    def get_instance(cls) -> CveDatabase:
        """Retrieves or instantiates the global singleton CVE database."""
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def register_cve(self, record: CveRecord) -> None:
        """Registers a CVE record into fast lookup indices."""
        cid = record.cve_id.upper().strip()
        self._cves_by_id[cid] = record

        vp_key = (record.vendor.lower().strip(), record.product.lower().strip())
        self._cves_by_vendor_product.setdefault(vp_key, []).append(record)

        prod_key = record.product.lower().strip()
        self._cves_by_product.setdefault(prod_key, []).append(record)

    def get_cve(self, cve_id: str) -> CveRecord | None:
        """Looks up a CVE record by identifier (e.g. CVE-2024-6387)."""
        return self._cves_by_id.get(cve_id.upper().strip())

    def get_all_cves(self) -> list[CveRecord]:
        """Returns all registered CVE records."""
        return list(self._cves_by_id.values())

    def get_stats(self) -> CveCatalogStats:
        """Computes catalog metrics (total CVEs, KEV count, EPSS distributions)."""
        all_cves = self.get_all_cves()
        kev_count = sum(1 for c in all_cves if c.is_cisa_kev)
        high_epss = sum(1 for c in all_cves if c.epss_score >= 0.10)
        critical_count = sum(1 for c in all_cves if c.severity == RiskSeverity.CRITICAL)
        high_count = sum(1 for c in all_cves if c.severity == RiskSeverity.HIGH)
        vendors = {c.vendor.lower() for c in all_cves}
        products = {c.product.lower() for c in all_cves}

        return CveCatalogStats(
            total_cves=len(all_cves),
            cisa_kev_count=kev_count,
            high_epss_count=high_epss,
            critical_severity_count=critical_count,
            high_severity_count=high_count,
            vendors_covered=len(vendors),
            products_covered=len(products),
            last_synced="Embedded Catalog v2026.1",
        )

    def search(
        self,
        query: str | None = None,
        min_cvss: float = 0.0,
        cisa_kev_only: bool = False,
        vendor: str | None = None,
        product: str | None = None,
        limit: int = 50,
    ) -> list[CveRecord]:
        """Filters CVE catalog with multi-dimensional criteria."""
        results: list[CveRecord] = []
        q = query.lower().strip() if query else None
        v_filter = vendor.lower().strip() if vendor else None
        p_filter = product.lower().strip() if product else None

        for cve in self._cves_by_id.values():
            if cve.cvss_score < min_cvss:
                continue
            if cisa_kev_only and not cve.is_cisa_kev:
                continue
            if v_filter and v_filter != cve.vendor.lower():
                continue
            if p_filter and p_filter != cve.product.lower():
                continue
            if q:
                combined_text = (
                    f"{cve.cve_id} {cve.title} {cve.description} {cve.vendor} {cve.product}".lower()
                )
                if q not in combined_text:
                    continue

            results.append(cve)
            if len(results) >= limit:
                break

        # Sort by CVSS score descending, then EPSS score descending
        results.sort(key=lambda x: (x.is_cisa_kev, x.cvss_score, x.epss_score), reverse=True)
        return results

    def evaluate_service(
        self,
        target_endpoint: str,
        port: int,
        service_name: str,
        product: str | None = None,
        version: str | None = None,
        banner: str | None = None,
    ) -> CveLookupResult:
        """
        Infers CPE and evaluates software version against vulnerable CVE constraints.
        Returns a rich CveLookupResult with findings and weaponization metrics.
        """
        cpe = CpeEngine.infer_cpe(
            service_name=service_name,
            product=product,
            version=version,
            banner=banner,
        )

        detected_vendor = cpe.vendor if cpe else (product or service_name)
        detected_prod = cpe.product if cpe else (product or service_name)
        cleaned_ver = cpe.version if cpe and cpe.version else CpeEngine.clean_version(version)

        result = CveLookupResult(
            vendor=detected_vendor,
            product=detected_prod,
            version=cleaned_ver or "unknown",
            cpe=cpe.to_uri() if cpe else None,
        )

        if not cleaned_ver:
            return result

        # 1. Retrieve candidates by (vendor, product)
        candidates = self._cves_by_vendor_product.get(
            (detected_vendor.lower(), detected_prod.lower()), []
        )

        # 2. Also check product-only index if nothing found
        if not candidates:
            candidates = self._cves_by_product.get(detected_prod.lower(), [])

        matched_cves: list[CveRecord] = []
        for cve in candidates:
            if VersionMatcher.matches(cleaned_ver, cve.version_expression):
                matched_cves.append(cve)

        # Sort matched CVEs by severity and EPSS
        matched_cves.sort(key=lambda x: (x.is_cisa_kev, x.cvss_score, x.epss_score), reverse=True)

        result.cves = matched_cves
        if matched_cves:
            result.max_cvss = max(c.cvss_score for c in matched_cves)
            result.highest_epss = max(c.epss_score for c in matched_cves)
            result.cisa_kev_count = sum(1 for c in matched_cves if c.is_cisa_kev)
            result.weaponized = result.cisa_kev_count > 0 or result.highest_epss >= 0.15

            # Generate WebFindings
            for cve in matched_cves:
                finding = cve.to_web_finding(
                    target_endpoint=target_endpoint,
                    port=port,
                    detected_version=cleaned_ver,
                )
                result.findings.append(finding)

        return result

    def _load_curated_catalog(self) -> None:
        """Populates the embedded database with 120+ curated, critical vulnerabilities."""
        for item in CURATED_CVE_ENTRIES:
            record = CveRecord(**item)
            self.register_cve(record)
