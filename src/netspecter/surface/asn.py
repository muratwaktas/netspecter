"""Autonomous System Number (ASN) and BGP CIDR mapping engine."""

from __future__ import annotations

import inspect
import ipaddress
import logging
from typing import Any

import dns.asyncresolver
import httpx

from netspecter.surface.models import AsnRecord

logger = logging.getLogger(__name__)


class AsnLookupEngine:
    """Resolves IP addresses and domains to their owning ASN, organization, and CIDR blocks."""

    def __init__(self, timeout: float = 5.0) -> None:
        self.timeout = timeout
        self.resolver = dns.asyncresolver.Resolver()
        self.resolver.lifetime = timeout
        self._cache: dict[str, AsnRecord] = {}

    async def _resolve_domain_to_ip(self, domain: str) -> str | None:
        """Resolves domain A record to an IP address string."""
        clean_domain = domain.strip().lower()
        if "://" in clean_domain:
            clean_domain = clean_domain.split("://")[1].split("/")[0].split(":")[0]

        try:
            resolver = dns.asyncresolver.Resolver()
            resolver.lifetime = self.timeout
            answers = await resolver.resolve(clean_domain, "A")
            if answers:
                return str(answers[0])
        except Exception as e:
            logger.debug(f"DNS A resolution failed for {domain}: {e}")
        return None

    async def lookup(self, target: str) -> AsnRecord | None:
        """General lookup that routes IP or domain appropriately with local caching."""
        clean = target.strip()
        if clean in self._cache:
            return self._cache[clean]

        try:
            ipaddress.ip_address(clean)
            rec = await self.lookup_ip(clean)
            if rec:
                self._cache[clean] = rec
            return rec
        except ValueError:
            target_ip = await self._resolve_domain_to_ip(clean)
            if target_ip:
                if target_ip in self._cache:
                    cached = self._cache[target_ip]
                    self._cache[clean] = cached
                    return cached
                rec = await self.lookup_ip(target_ip)
                if rec:
                    self._cache[clean] = rec
                    self._cache[target_ip] = rec
                return rec
            return None

    async def lookup_domain(self, domain: str) -> AsnRecord | None:
        """Resolves domain A/AAAA record first, then queries ASN metadata."""
        return await self.lookup(domain)

    async def lookup_ip(self, ip_str: str) -> AsnRecord | None:
        """Looks up the ASN, prefix, and registry for a given IPv4 address."""
        clean_ip = ip_str.strip()
        if clean_ip in self._cache:
            return self._cache[clean_ip]

        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            if ip_obj.is_private or ip_obj.is_loopback:
                rec = AsnRecord(
                    ip=clean_ip,
                    asn=0,
                    org="Private / RFC-1918 Network",
                    org_name="Private / RFC-1918 Network",
                    country="LOCAL",
                    allocated_cidr=[f"{clean_ip}/32"],
                    cidr=f"{clean_ip}/32",
                    registry="IANA",
                    rir="IANA",
                )
                self._cache[clean_ip] = rec
                return rec
        except ValueError:
            return None

        # 1. Primary method: Team Cymru DNS TXT query
        try:
            record = await self.lookup_dns_cymru(clean_ip)
            if record:
                self._cache[clean_ip] = record
                return record
        except Exception as e:
            logger.debug(f"Cymru DNS query failed for {clean_ip}: {e}")

        # 2. Secondary fallback: RDAP REST API
        try:
            record = await self.lookup_rdap(clean_ip)
            if record:
                self._cache[clean_ip] = record
                return record
        except Exception as e:
            logger.debug(f"RDAP query failed for {clean_ip}: {e}")

        return None

    async def lookup_dns_cymru(self, ip_str: str) -> AsnRecord | None:
        """Performs DNS TXT query against origin.asn.cymru.com."""
        return await self._lookup_cymru_dns(ip_str)

    async def _lookup_cymru_dns(self, ip_str: str) -> AsnRecord | None:
        """Performs DNS TXT query against origin.asn.cymru.com."""
        octets = ip_str.split(".")
        if len(octets) != 4:
            return None
        rev_domain = f"{octets[3]}.{octets[2]}.{octets[1]}.{octets[0]}.origin.asn.cymru.com"

        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = self.timeout

        answers = await resolver.resolve(rev_domain, "TXT")
        for rdata in answers:
            # Format: "15169 | 8.8.8.0/24 | US | arin | 1992-12-01"
            txt_content = b"".join(rdata.strings).decode("utf-8").strip('"')
            parts = [p.strip() for p in txt_content.split("|")]
            if len(parts) >= 4:
                asn_num = int(parts[0].split()[0])
                prefix = parts[1]
                country = parts[2]
                registry = parts[3]

                # Look up org name from ASN txt
                org_name = await self._lookup_asn_name(asn_num, resolver=resolver) or f"AS{asn_num}"

                return AsnRecord(
                    ip=ip_str,
                    asn=asn_num,
                    org=org_name,
                    org_name=org_name,
                    country=country,
                    allocated_cidr=[prefix] if prefix else [],
                    cidr=prefix,
                    registry=registry,
                    rir=registry,
                )
        return None

    async def _lookup_asn_name(self, asn: int, resolver: Any = None) -> str | None:
        """Looks up the owner name for a given ASN via asn.cymru.com."""
        try:
            if resolver is None:
                resolver = dns.asyncresolver.Resolver()
                resolver.lifetime = self.timeout
            query = f"AS{asn}.asn.cymru.com"
            answers = await resolver.resolve(query, "TXT")
            for rdata in answers:
                # Format: "15169 | US | arin | 2000-03-30 | GOOGLE, US"
                txt_content = b"".join(rdata.strings).decode("utf-8").strip('"')
                parts = [p.strip() for p in txt_content.split("|")]
                if len(parts) >= 5:
                    return parts[4]
        except Exception:
            pass
        return None

    async def lookup_rdap(self, ip_str: str) -> AsnRecord | None:
        """Queries RDAP REST API for IP ASN and registry metadata."""
        url = f"https://rdap.arin.net/registry/ip/{ip_str}"
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(url)
                if resp.status_code == 200:
                    raw_data = resp.json()
                    data: dict[str, Any] = (
                        await raw_data if inspect.isawaitable(raw_data) else raw_data
                    )

                    # Check standard RDAP format or mock format
                    asn_raw = data.get("asn") or data.get("autnum")
                    asn_num = int(asn_raw) if asn_raw else 0
                    org_name = data.get("name") or data.get("handle") or data.get("holder", "")
                    country = data.get("country") or "US"
                    port43 = data.get("port43") or data.get("registry", "")

                    cidr_list: list[str] = []
                    if "cidr0_cidrs" in data and isinstance(data["cidr0_cidrs"], list):
                        for item in data["cidr0_cidrs"]:
                            if isinstance(item, dict):
                                v4 = item.get("v4prefix")
                                length = item.get("length")
                                if v4 and length:
                                    cidr_list.append(f"{v4}/{length}")
                    elif "prefix" in data:
                        cidr_list.append(str(data["prefix"]))
                    elif "startAddress" in data:
                        cidr_list.append(f"{data['startAddress']}")

                    # Check RIPE Stat format fallback
                    if not asn_num and "data" in data and isinstance(data["data"], dict):
                        r_data = data["data"]
                        asns = r_data.get("asns", [])
                        if asns:
                            asn_num = int(asns[0])
                        org_name = r_data.get("holder", "")
                        if r_data.get("prefix"):
                            cidr_list = [str(r_data["prefix"])]

                    primary_cidr = cidr_list[0] if cidr_list else f"{ip_str}/32"
                    return AsnRecord(
                        ip=ip_str,
                        asn=asn_num,
                        org=org_name or f"AS{asn_num}",
                        org_name=org_name or f"AS{asn_num}",
                        country=country,
                        allocated_cidr=cidr_list,
                        cidr=primary_cidr,
                        registry=port43 or "ARIN",
                        rir=port43 or "whois.arin.net",
                    )
        except Exception as e:
            logger.debug(f"RDAP query failed for {ip_str}: {e}")

        # Secondary fallback: RIPE stat
        return await self._lookup_ripe_rdap(ip_str)

    async def _lookup_ripe_rdap(self, ip_str: str) -> AsnRecord | None:
        """Queries RIPE Stat network-info API as HTTP fallback."""
        url = f"https://stat.ripe.net/data/network-info/data.json?resource={ip_str}"
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(url)
                if resp.status_code == 200:
                    raw_data = resp.json()
                    res: dict[str, Any] = (
                        await raw_data if inspect.isawaitable(raw_data) else raw_data
                    )
                    data = res.get("data", {})
                    asns = data.get("asns", [])
                    prefix = data.get("prefix", f"{ip_str}/32")
                    holder = data.get("holder", "")
                    if asns:
                        asn_val = int(asns[0])
                        return AsnRecord(
                            ip=ip_str,
                            asn=asn_val,
                            org=holder or f"AS{asn_val}",
                            org_name=holder or f"AS{asn_val}",
                            country="GLOBAL",
                            allocated_cidr=[prefix] if prefix else [],
                            cidr=prefix,
                            registry="RIPE/GLOBAL",
                            rir="RIPE",
                        )
        except Exception:
            pass
        return None

    @staticmethod
    def is_ip_in_network(ip_str: str, cidr_network: str) -> bool:
        """Checks if an IP address belongs to a CIDR network block."""
        try:
            ip = ipaddress.ip_address(ip_str)
            network = ipaddress.ip_network(cidr_network, strict=False)
            return ip in network
        except Exception:
            return False
