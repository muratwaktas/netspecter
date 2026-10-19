"""Certificate Transparency (CT) Log reconnaissance and passive asset discovery."""

from __future__ import annotations

import inspect
import logging
import re
from typing import Any

import httpx

from netspecter.surface.models import CertificateTransparencyRecord

logger = logging.getLogger(__name__)


class CertificateTransparencyEngine:
    """Discovers subdomains and certificates by querying public Certificate Transparency logs."""

    def __init__(self, timeout: float = 12.0) -> None:
        self.timeout = timeout
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSpecter-EASM/1.0",
            "Accept": "application/json",
        }

    async def query_domain(self, domain: str) -> list[CertificateTransparencyRecord]:
        """Queries crt.sh for historical and active SSL certificates for the target domain."""
        clean_domain = domain.strip().lower()
        if "://" in clean_domain:
            clean_domain = clean_domain.split("://")[1].split("/")[0].split(":")[0]

        url = f"https://crt.sh/?q=%.{clean_domain}&output=json"
        records: list[CertificateTransparencyRecord] = []

        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, headers=self.headers, verify=False
            ) as client:
                resp = await client.get(url)
                if resp.status_code == 200:
                    raw_data = resp.json()
                    data = await raw_data if inspect.isawaitable(raw_data) else raw_data
                    if isinstance(data, list):
                        records = self._parse_crt_response(data, clean_domain)
                else:
                    logger.debug(f"crt.sh returned HTTP {resp.status_code} for {clean_domain}")
        except Exception as e:
            logger.debug(f"Certificate Transparency log query failed for {clean_domain}: {e}")

        return records

    def _parse_crt_response(
        self, raw_entries: list[dict[str, Any]], apex_domain: str
    ) -> list[CertificateTransparencyRecord]:
        """Parses and deduplicates raw crt.sh JSON records."""
        records: list[CertificateTransparencyRecord] = []

        for entry in raw_entries:
            rec_id = entry.get("id")
            common_name = str(entry.get("common_name", "")).strip().lower()
            name_value = str(entry.get("name_value", "")).strip().lower()
            issuer_name = str(entry.get("issuer_name", "")).strip()
            not_before = str(entry.get("not_before", "")) if entry.get("not_before") else None
            not_after = str(entry.get("not_after", "")) if entry.get("not_after") else None
            serial_number = str(entry.get("serial_number", ""))

            all_names: list[str] = []
            for raw_chunk in [common_name, name_value]:
                if raw_chunk:
                    for line in raw_chunk.split("\n"):
                        for item in line.split(","):
                            clean_name = item.strip().lower()
                            if clean_name:
                                all_names.append(clean_name)

            clean_sans: list[str] = []
            for name in all_names:
                normalized = re.sub(r"^\*\.", "", name).strip().lower()
                if normalized and normalized not in clean_sans:
                    clean_sans.append(normalized)

            rec = CertificateTransparencyRecord(
                id=rec_id,
                domain=common_name or (clean_sans[0] if clean_sans else apex_domain),
                common_name=common_name or (clean_sans[0] if clean_sans else apex_domain),
                san_names=clean_sans,
                san_entries=clean_sans,
                issuer_name=issuer_name,
                not_before=not_before,
                not_after=not_after,
                serial_number=serial_number,
            )
            records.append(rec)

        return records

    def extract_subdomains(
        self, records: list[CertificateTransparencyRecord], apex_domain: str
    ) -> list[str]:
        """Extracts and deduplicates subdomains belonging to the target apex domain."""
        subdomains: set[str] = set()
        clean_apex = apex_domain.strip().lower()

        for rec in records:
            names = [rec.common_name, rec.domain] + rec.san_names + rec.san_entries
            for name in names:
                if not name:
                    continue
                clean = re.sub(r"^\*\.", "", name).strip().lower()
                if clean and self._is_subdomain_of(clean, clean_apex):
                    subdomains.add(clean)

        return sorted(subdomains)

    @staticmethod
    def _is_subdomain_of(candidate: str, apex: str) -> bool:
        """Verifies candidate is the apex domain or a direct/nested subdomain."""
        return candidate == apex or candidate.endswith("." + apex)
