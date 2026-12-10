"""
NetSpecter Threat Intelligence, Brand Protection & Breach Exposure Models.
Defines schemas for domain typosquatting, credential leaks, and ransomware cartel correlation.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class TyposquatType(StrEnum):
    """Categorization of domain permutation techniques."""

    HOMOGLYPH = "homoglyph"
    BITSQUATTING = "bitsquatting"
    OMISSION = "omission"
    REPETITION = "repetition"
    TRANSPOSITION = "transposition"
    REPLACEMENT = "replacement"
    SUBDOMAIN_HYPHEN = "subdomain_hyphen"
    HYPHENATION = "hyphenation"
    TLD_SWAP = "tld_swap"


class PermutationRisk(StrEnum):
    """Risk severity classification for a permuted domain."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class PermutedDomain(BaseModel):
    """Represents a generated permuted domain and its live network status."""

    model_config = ConfigDict(extra="allow")

    domain: str
    permutation_type: TyposquatType
    original_domain: str
    fuzzed_token: str | None = None

    # Live Reconnaissance State
    is_registered: bool = False
    ip_addresses: list[str] = Field(default_factory=list)
    mx_records: list[str] = Field(default_factory=list)
    name_servers: list[str] = Field(default_factory=list)
    http_status: int | None = None
    http_title: str | None = None
    has_active_mail: bool = False
    has_active_web: bool = False

    # Risk Assessment
    risk_score: int = 0  # 0 to 100
    risk_level: PermutationRisk = PermutationRisk.INFO
    threat_description: str | None = None


class TyposquatReport(BaseModel):
    """Aggregated typosquatting and brand impersonation audit report."""

    model_config = ConfigDict(extra="allow")

    target_domain: str
    total_permutations_generated: int = 0
    total_registered_domains: int = 0
    total_active_mail_domains: int = 0
    total_active_web_domains: int = 0
    critical_risk_count: int = 0
    high_risk_count: int = 0
    domains: list[PermutedDomain] = Field(default_factory=list)
    registered_domains: list[PermutedDomain] = Field(default_factory=list)


class BreachRecord(BaseModel):
    """Information regarding a known historical security breach exposure."""

    model_config = ConfigDict(extra="allow")

    source_name: str
    title: str
    domain: str
    breach_date: str
    pwn_count: int = 0
    description: str
    data_classes: list[str] = Field(default_factory=list)  # e.g. Passwords, Emails, Phone Numbers
    is_verified: bool = True
    is_fabricated: bool = False
    is_sensitive: bool = False


class EmailBreachResult(BaseModel):
    """Breach intelligence result for a single corporate email or domain."""

    model_config = ConfigDict(extra="allow")

    query: str
    is_domain_query: bool = False
    is_pwned: bool = False
    breach_count: int = 0
    breaches: list[BreachRecord] = Field(default_factory=list)
    exposed_data_classes: list[str] = Field(default_factory=list)
    remediation_advice: str = (
        "Enforce multi-factor authentication (MFA) and initiate immediate credential rotation."
    )


class KAnonymityPasswordResult(BaseModel):
    """Zero-knowledge k-anonymity password exposure verification."""

    model_config = ConfigDict(extra="allow")

    sha1_prefix: str  # First 5 characters of SHA-1 hash
    is_pwned: bool = False
    leak_count: int = 0
    risk_severity: str = "SAFE"


class RansomwareCampaign(BaseModel):
    """Profile of an active ransomware cartel or advanced threat actor."""

    model_config = ConfigDict(extra="allow")

    actor_id: str
    actor_name: str
    aliases: list[str] = Field(default_factory=list)
    origin_region: str | None = None
    target_sectors: list[str] = Field(default_factory=list)
    primary_ttps: list[str] = Field(default_factory=list)  # MITRE ATT&CK techniques
    weaponized_cves: list[str] = Field(default_factory=list)  # CVE IDs known to be exploited
    ransom_notes_indicators: list[str] = Field(default_factory=list)
    extortion_tactics: list[str] = Field(
        default_factory=list
    )  # Double extortion, DDoS, data leak site
    summary: str


class ThreatIntelCorrelation(BaseModel):
    """Correlation between target findings and active threat actors/ransomware cartels."""

    model_config = ConfigDict(extra="allow")

    target: str
    total_associated_threat_actors: int = 0
    matched_ransomware_groups: list[RansomwareCampaign] = Field(default_factory=list)
    actively_targeted_cves: list[str] = Field(default_factory=list)
    cisa_kev_active_cves: list[str] = Field(default_factory=list)
    ransomware_exposure_score: float = 0.0  # 0.0 to 10.0 scale
    urgency_recommendation: str
