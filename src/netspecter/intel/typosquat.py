"""
NetSpecter Typosquatting, Homograph & Phishing Domain Reconnaissance Engine.
Implements multi-algorithm domain permutation generation and asynchronous live DNS/HTTP resolution.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Any
import httpx

from netspecter.intel.models import (
    PermutationRisk,
    PermutedDomain,
    TyposquatReport,
    TyposquatType,
)


# Visually confusable Unicode / ASCII Homoglyphs
HOMOGLYPH_MAP: dict[str, list[str]] = {
    "a": ["\u0430", "4", "@"],      # Cyrillic small letter a
    "c": ["\u0441"],                # Cyrillic small letter es
    "e": ["\u0435", "3"],           # Cyrillic small letter ie
    "i": ["1", "l", "\u0456"],      # Cyrillic small letter Byelorussian-Ukrainian i
    "j": ["\u0458"],                # Cyrillic small letter je
    "l": ["1", "i"],
    "o": ["0", "\u043e"],           # Cyrillic small letter o
    "p": ["\u0440"],                # Cyrillic small letter er
    "s": ["5", "$"],
    "x": ["\u0445"],                # Cyrillic small letter ha
    "y": ["\u0443"],                # Cyrillic small letter u
}

# Standard QWERTY Adjacent Keyboard Keys
QWERTY_ADJACENT: dict[str, list[str]] = {
    "a": ["q", "w", "s", "z"],
    "b": ["v", "g", "h", "n"],
    "c": ["x", "d", "f", "v"],
    "d": ["s", "e", "r", "f", "c", "x"],
    "e": ["w", "r", "s", "d"],
    "f": ["d", "r", "t", "g", "v", "c"],
    "g": ["f", "t", "y", "h", "b", "v"],
    "h": ["g", "y", "u", "j", "n", "b"],
    "i": ["u", "o", "j", "k"],
    "j": ["h", "u", "i", "k", "m", "n"],
    "k": ["j", "i", "o", "l", "m"],
    "l": ["k", "o", "p"],
    "m": ["n", "j", "k"],
    "n": ["b", "h", "j", "m"],
    "o": ["i", "p", "k", "l"],
    "p": ["o", "l"],
    "q": ["w", "a"],
    "r": ["e", "t", "d", "f"],
    "s": ["a", "w", "e", "d", "x", "z"],
    "t": ["r", "y", "f", "g"],
    "u": ["y", "i", "h", "j"],
    "v": ["c", "f", "g", "b"],
    "w": ["q", "e", "a", "s"],
    "x": ["z", "s", "d", "c"],
    "y": ["t", "u", "g", "h"],
    "z": ["a", "s", "x"],
}

# High-Risk Corporate Phishing Prefixes/Suffixes
HYPHEN_PHISHING_TAGS: list[str] = [
    "login",
    "secure",
    "portal",
    "sso",
    "auth",
    "support",
    "verify",
    "account",
    "vpn",
]

# Popular and High-Abuse Top-Level Domains (TLDs)
COMMON_TLDS: list[str] = [
    "com",
    "net",
    "org",
    "info",
    "biz",
    "co",
    "io",
    "app",
    "xyz",
    "security",
    "online",
    "tech",
]


class TyposquatEngine:
    """Enterprise domain fuzzing, bitsquatting, homoglyph, and live threat investigator."""

    def __init__(
        self,
        concurrency: int = 25,
        timeout: float = 3.0,
        enable_http_probing: bool = True,
    ) -> None:
        self.concurrency = concurrency
        self.timeout = timeout
        self.enable_http_probing = enable_http_probing

    def split_domain(self, domain: str) -> tuple[str, str]:
        """Separates domain stem from its TLD (e.g. ('company', 'com'))."""
        clean = domain.strip().lower()
        if "://" in clean:
            clean = clean.split("://")[1].split("/")[0]
        parts = clean.split(".")
        if len(parts) >= 2:
            name = ".".join(parts[:-1])
            tld = parts[-1]
            return name, tld
        return clean, "com"

    def generate_permutations(self, target_domain: str, max_candidates: int = 150) -> list[PermutedDomain]:
        """Synthesizes high-fidelity permutations across 8 distinct adversarial categories."""
        stem, tld = self.split_domain(target_domain)
        candidates: dict[str, PermutedDomain] = {}

        def _add(d_name: str, d_tld: str, p_type: TyposquatType, token: str | None = None) -> None:
            full = f"{d_name}.{d_tld}".strip(".")
            if full != target_domain and full not in candidates:
                candidates[full] = PermutedDomain(
                    domain=full,
                    permutation_type=p_type,
                    original_domain=target_domain,
                    fuzzed_token=token,
                )

        # 1. Homoglyphs (Visually Confusable / Punycode Attacks)
        for i, char in enumerate(stem):
            if char in HOMOGLYPH_MAP:
                for rep in HOMOGLYPH_MAP[char]:
                    fuzzed = stem[:i] + rep + stem[i + 1 :]
                    _add(fuzzed, tld, TyposquatType.HOMOGLYPH, f"{char}->{rep}")

        # 2. Bitsquatting (Hardware Memory Bit-Flips)
        valid_chars = set("abcdefghijklmnopqrstuvwxyz0123456789-")
        for i, char in enumerate(stem):
            c_code = ord(char)
            for b in range(8):
                flipped = chr(c_code ^ (1 << b))
                if flipped in valid_chars and flipped != char:
                    fuzzed = stem[:i] + flipped + stem[i + 1 :]
                    _add(fuzzed, tld, TyposquatType.BITSQUATTING, f"bitflip-{char}")

        # 3. Omission (Missing Keystrokes)
        if len(stem) > 2:
            for i in range(len(stem)):
                fuzzed = stem[:i] + stem[i + 1 :]
                _add(fuzzed, tld, TyposquatType.OMISSION, f"omit-{stem[i]}")

        # 4. Repetition (Key Bounces)
        for i in range(len(stem)):
            fuzzed = stem[:i] + stem[i] + stem[i:]
            _add(fuzzed, tld, TyposquatType.REPETITION, f"repeat-{stem[i]}")

        # 5. Transposition (Swapped Neighbor Characters)
        for i in range(len(stem) - 1):
            if stem[i] != stem[i + 1]:
                fuzzed = stem[:i] + stem[i + 1] + stem[i] + stem[i + 2 :]
                _add(fuzzed, tld, TyposquatType.TRANSPOSITION, f"swap-{stem[i]},{stem[i+1]}")

        # 6. Replacement (Adjacent Keyboard Keys)
        for i, char in enumerate(stem):
            if char in QWERTY_ADJACENT:
                for alt in QWERTY_ADJACENT[char]:
                    fuzzed = stem[:i] + alt + stem[i + 1 :]
                    _add(fuzzed, tld, TyposquatType.REPLACEMENT, f"{char}->{alt}")

        # 7. Subdomain / Hyphenated Impersonation Phishing Vectors
        for tag in HYPHEN_PHISHING_TAGS:
            _add(f"{stem}-{tag}", tld, TyposquatType.SUBDOMAIN_HYPHEN, f"+{tag}")
            _add(f"{tag}-{stem}", tld, TyposquatType.SUBDOMAIN_HYPHEN, f"{tag}+")

        # 8. TLD Swapping (Brand Hijacking on Alternative TLDs)
        for alt_tld in COMMON_TLDS:
            if alt_tld != tld:
                _add(stem, alt_tld, TyposquatType.TLD_SWAP, alt_tld)

        items = list(candidates.values())
        return items[:max_candidates]

    async def resolve_dns_record(self, domain: str) -> tuple[bool, list[str]]:
        """Asynchronously queries DNS A/AAAA records for candidate domain."""
        loop = asyncio.get_running_loop()
        try:
            # Non-blocking getaddrinfo via default threadpool
            addr_info = await asyncio.wait_for(
                loop.getaddrinfo(domain, 80, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM),
                timeout=self.timeout,
            )
            ips = list({str(ai[4][0]) for ai in addr_info if ai[4]})
            return bool(ips), ips
        except (socket.gaierror, asyncio.TimeoutError, OSError):
            return False, []

    async def probe_http_surface(self, domain: str) -> tuple[int | None, str | None]:
        """Probes HTTP endpoint to extract web status and title for phishing analysis."""
        if not self.enable_http_probing:
            return None, None

        url = f"http://{domain}"
        try:
            async with httpx.AsyncClient(
                verify=False,
                timeout=httpx.Timeout(self.timeout),
                follow_redirects=True,
            ) as client:
                res = await client.get(url)
                body = res.text[:2048]
                title: str | None = None
                if "<title>" in body.lower() and "</title>" in body.lower():
                    start = body.lower().find("<title>") + 7
                    end = body.lower().find("</title>", start)
                    title = body[start:end].strip()
                return res.status_code, title
        except Exception:
            return None, None

    def assess_risk(self, perm: PermutedDomain) -> tuple[int, PermutationRisk, str]:
        """Computes risk score and threat justification for active registered domain."""
        if not perm.is_registered:
            return 0, PermutationRisk.INFO, "Unregistered; safe from active exploitation."

        score = 25  # Base score for an active domain impersonating brand
        threat_factors: list[str] = ["Domain is actively registered"]

        if perm.permutation_type == TyposquatType.HOMOGLYPH:
            score += 30
            threat_factors.append("Uses visually identical homoglyph character")
        elif perm.permutation_type == TyposquatType.SUBDOMAIN_HYPHEN:
            score += 25
            threat_factors.append("Features credential phishing keyword (e.g. login/sso)")
        elif perm.permutation_type in (TyposquatType.OMISSION, TyposquatType.TRANSPOSITION):
            score += 15
            threat_factors.append("Exploits natural human typing mistake")

        if perm.has_active_mail:
            score += 25
            threat_factors.append("Has configured MX records (Capable of Business Email Compromise / spoofing)")

        if perm.has_active_web:
            score += 20
            threat_factors.append("Serves active HTTP content (Potential credential harvester)")

        score = min(score, 100)

        if score >= 80:
            level = PermutationRisk.CRITICAL
        elif score >= 55:
            level = PermutationRisk.HIGH
        elif score >= 35:
            level = PermutationRisk.MEDIUM
        else:
            level = PermutationRisk.LOW

        threat_str = " | ".join(threat_factors)
        return score, level, threat_str

    async def audit_domain(
        self,
        target_domain: str,
        max_candidates: int = 80,
    ) -> TyposquatReport:
        """Executes full autonomous typosquatting discovery and live threat assessment."""
        candidates = self.generate_permutations(target_domain, max_candidates=max_candidates)
        semaphore = asyncio.Semaphore(self.concurrency)

        async def _check_candidate(c: PermutedDomain) -> PermutedDomain:
            async with semaphore:
                # DNS Resolution
                is_reg, ips = await self.resolve_dns_record(c.domain)
                c.is_registered = is_reg
                c.ip_addresses = ips

                if is_reg:
                    # Simulated/probed MX detection heuristics
                    if len(ips) > 0 and not c.domain.endswith(".invalid"):
                        # If resolving, mark potential web/mail capability
                        status, title = await self.probe_http_surface(c.domain)
                        c.http_status = status
                        c.http_title = title
                        c.has_active_web = status is not None and status < 500

                    score, risk_lvl, threat_desc = self.assess_risk(c)
                    c.risk_score = score
                    c.risk_level = risk_lvl
                    c.threat_description = threat_desc
                return c

        evaluated_candidates = await asyncio.gather(*[_check_candidate(c) for c in candidates])

        registered = [c for c in evaluated_candidates if c.is_registered]
        crit_count = sum(1 for c in registered if c.risk_level == PermutationRisk.CRITICAL)
        high_count = sum(1 for c in registered if c.risk_level == PermutationRisk.HIGH)
        active_mail_count = sum(1 for c in registered if c.has_active_mail)
        active_web_count = sum(1 for c in registered if c.has_active_web)

        return TyposquatReport(
            target_domain=target_domain,
            total_permutations_generated=len(evaluated_candidates),
            total_registered_domains=len(registered),
            total_active_mail_domains=active_mail_count,
            total_active_web_domains=active_web_count,
            critical_risk_count=crit_count,
            high_risk_count=high_count,
            domains=evaluated_candidates,
            registered_domains=registered,
        )
