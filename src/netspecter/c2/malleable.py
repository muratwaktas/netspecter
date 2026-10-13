"""
NetSpecter Malleable C2 Profile Engine.
Simulates adversary egress profiles, sleep/jitter calculations, and protocol framing
modeled after APT29 (Cozy Bear), APT28 (Fancy Bear), Cobalt Strike, and modern ransomware.
"""

from __future__ import annotations

import random
from typing import Any

from netspecter.c2.models import BeaconInstance, BeaconProtocol, MalleableProfile

# Curated red-team malleable C2 profiles
BUILTIN_MALLEABLE_PROFILES: dict[str, MalleableProfile] = {
    "apt29_cozy_bear": MalleableProfile(
        name="apt29_cozy_bear",
        adversary_group="APT29 (Cozy Bear / Midnight Blizzard)",
        protocol=BeaconProtocol.HTTPS,
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        sleep_interval_sec=10.0,
        jitter_percent=30.0,
        uri_paths=[
            "/v1.0/me/drive/root/children",
            "/v1.0/users/telemetry/events",
            "/api/v2/graph/sync",
        ],
        http_headers={
            "Authorization": "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.e30.fake_token",
            "Accept": "application/json;odata.metadata=minimal",
            "X-Client-Telemetry": "active-sync",
        },
    ),
    "apt28_fancy_bear": MalleableProfile(
        name="apt28_fancy_bear",
        adversary_group="APT28 (Fancy Bear / Sofacy)",
        protocol=BeaconProtocol.DNS,
        user_agent="Outlook/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.14326; Pro)",
        sleep_interval_sec=20.0,
        jitter_percent=40.0,
        uri_paths=["/owa/auth/logon.aspx", "/autodiscover/autodiscover.xml"],
        dns_subdomain="corp-telemetry.azure-ns.net",
        dns_record_type="TXT",
    ),
    "cobalt_strike_jquery": MalleableProfile(
        name="cobalt_strike_jquery",
        adversary_group="Cobalt Strike (Malleable C2 jQuery 3.3.1)",
        protocol=BeaconProtocol.HTTPS,
        user_agent="Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",
        sleep_interval_sec=5.0,
        jitter_percent=15.0,
        uri_paths=[
            "/jquery-3.3.1.min.js",
            "/plugins/slider/owl.carousel.min.js",
            "/static/css/theme.min.css",
        ],
        http_headers={
            "Accept": "application/javascript, */*;q=0.8",
            "Cookie": "__cfduid=d7e2a9b4f6c8d0e1; session_token=MzQ5ODIx",
        },
    ),
    "ransomware_fast_named_pipe": MalleableProfile(
        name="ransomware_fast_named_pipe",
        adversary_group="BlackCat / LockBit Lateral Pipeline",
        protocol=BeaconProtocol.SMB_NAMED_PIPE,
        user_agent="Windows-SMB-Client/10.0",
        sleep_interval_sec=1.5,
        jitter_percent=5.0,
        uri_paths=["\\\\.\\pipe\\ms-netlogon", "\\\\.\\pipe\\srvsvc"],
    ),
}


class MalleableEngine:
    """Calculates C2 timing intervals and synthesizes adversary check-in payloads."""

    @classmethod
    def get_profile(cls, profile_name: str) -> MalleableProfile:
        """Retrieves profile by name or defaults to APT29 Cozy Bear."""
        return BUILTIN_MALLEABLE_PROFILES.get(
            profile_name.lower(),
            BUILTIN_MALLEABLE_PROFILES["apt29_cozy_bear"],
        )

    @classmethod
    def calculate_sleep_jitter(cls, base_sleep_sec: float, jitter_percent: float) -> float:
        """
        Calculates randomized sleep duration incorporating jitter percentage.
        Formula: sleep ± (sleep * (jitter_percent / 100) * random(-1, 1))
        """
        if jitter_percent <= 0.0:
            return max(0.1, base_sleep_sec)

        jitter_range = base_sleep_sec * (jitter_percent / 100.0)
        delta = random.uniform(-jitter_range, jitter_range)
        return max(0.1, round(base_sleep_sec + delta, 2))

    @classmethod
    def synthesize_beacon_checkin(
        cls,
        beacon: BeaconInstance,
        profile: MalleableProfile,
    ) -> dict[str, Any]:
        """
        Generates simulated telemetry for a beacon heart-beat check-in.
        """
        uri = random.choice(profile.uri_paths) if profile.uri_paths else "/telemetry"
        sleep_used = cls.calculate_sleep_jitter(profile.sleep_interval_sec, profile.jitter_percent)

        telemetry: dict[str, Any] = {
            "beacon_id": beacon.beacon_id,
            "host": f"{beacon.hostname} ({beacon.host_ip})",
            "zone": beacon.zone.value,
            "user": beacon.username,
            "privileges": "HIGH (Root/SYSTEM)" if beacon.is_elevated else "LOW (Unprivileged)",
            "protocol": profile.protocol.value,
            "uri_endpoint": uri,
            "sleep_interval_seconds": sleep_used,
            "headers": profile.http_headers,
            "user_agent": profile.user_agent,
        }

        if profile.protocol == BeaconProtocol.DNS:
            telemetry["dns_query"] = f"{beacon.beacon_id[:6]}.{profile.dns_subdomain}"
            telemetry["dns_type"] = profile.dns_record_type

        return telemetry
