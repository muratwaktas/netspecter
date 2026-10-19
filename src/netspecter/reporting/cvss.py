"""
NetSpecter CVSS v3.1 Calculation & Visual Analytics Engine.
Implements FIRST.org CVSS v3.1 specification math, vector parsing,
heuristic vector derivation from findings, and pure-SVG security radar generation.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class AttackVector(StrEnum):
    """CVSS v3.1 Attack Vector (AV)."""

    NETWORK = "N"
    ADJACENT = "A"
    LOCAL = "L"
    PHYSICAL = "P"

    @property
    def weight(self) -> float:
        weights = {
            AttackVector.NETWORK: 0.85,
            AttackVector.ADJACENT: 0.62,
            AttackVector.LOCAL: 0.55,
            AttackVector.PHYSICAL: 0.20,
        }
        return weights[self]

    @property
    def label(self) -> str:
        labels = {
            AttackVector.NETWORK: "Network",
            AttackVector.ADJACENT: "Adjacent",
            AttackVector.LOCAL: "Local",
            AttackVector.PHYSICAL: "Physical",
        }
        return labels[self]


class AttackComplexity(StrEnum):
    """CVSS v3.1 Attack Complexity (AC)."""

    LOW = "L"
    HIGH = "H"

    @property
    def weight(self) -> float:
        weights = {
            AttackComplexity.LOW: 0.77,
            AttackComplexity.HIGH: 0.44,
        }
        return weights[self]

    @property
    def label(self) -> str:
        return "Low" if self == AttackComplexity.LOW else "High"


class PrivilegesRequired(StrEnum):
    """CVSS v3.1 Privileges Required (PR)."""

    NONE = "N"
    LOW = "L"
    HIGH = "H"

    def weight(self, scope_changed: bool = False) -> float:
        if not scope_changed:
            weights = {
                PrivilegesRequired.NONE: 0.85,
                PrivilegesRequired.LOW: 0.62,
                PrivilegesRequired.HIGH: 0.27,
            }
        else:
            weights = {
                PrivilegesRequired.NONE: 0.85,
                PrivilegesRequired.LOW: 0.68,
                PrivilegesRequired.HIGH: 0.50,
            }
        return weights[self]

    @property
    def label(self) -> str:
        labels = {
            PrivilegesRequired.NONE: "None",
            PrivilegesRequired.LOW: "Low",
            PrivilegesRequired.HIGH: "High",
        }
        return labels[self]


class UserInteraction(StrEnum):
    """CVSS v3.1 User Interaction (UI)."""

    NONE = "N"
    REQUIRED = "R"

    @property
    def weight(self) -> float:
        return 0.85 if self == UserInteraction.NONE else 0.62

    @property
    def label(self) -> str:
        return "None" if self == UserInteraction.NONE else "Required"


class Scope(StrEnum):
    """CVSS v3.1 Scope (S)."""

    UNCHANGED = "U"
    CHANGED = "C"

    @property
    def label(self) -> str:
        return "Unchanged" if self == Scope.UNCHANGED else "Changed"


class CiaImpact(StrEnum):
    """CVSS v3.1 Confidentiality, Integrity, and Availability Impact (C, I, A)."""

    NONE = "N"
    LOW = "L"
    HIGH = "H"

    @property
    def weight(self) -> float:
        weights = {
            CiaImpact.NONE: 0.0,
            CiaImpact.LOW: 0.22,
            CiaImpact.HIGH: 0.56,
        }
        return weights[self]

    @property
    def label(self) -> str:
        labels = {
            CiaImpact.NONE: "None",
            CiaImpact.LOW: "Low",
            CiaImpact.HIGH: "High",
        }
        return labels[self]


class CvssSeverity(StrEnum):
    """CVSS v3.1 Qualitative Severity Rating."""

    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @classmethod
    def from_score(cls, score: float) -> CvssSeverity:
        if score == 0.0:
            return cls.NONE
        if 0.1 <= score <= 3.9:
            return cls.LOW
        if 4.0 <= score <= 6.9:
            return cls.MEDIUM
        if 7.0 <= score <= 8.9:
            return cls.HIGH
        return cls.CRITICAL

    @property
    def color(self) -> str:
        colors = {
            CvssSeverity.NONE: "#94a3b8",
            CvssSeverity.LOW: "#10b981",
            CvssSeverity.MEDIUM: "#f59e0b",
            CvssSeverity.HIGH: "#f97316",
            CvssSeverity.CRITICAL: "#ef4444",
        }
        return colors.get(self, "#94a3b8")


def round_up_cvss(val: float) -> float:
    """FIRST CVSS v3.1 Rounding function: round to next higher 0.1."""
    # Round to 5 decimal places to avoid floating point precision quirks
    val_rounded = round(val, 5)
    return math.ceil(val_rounded * 10.0) / 10.0


@dataclass
class CvssMetrics:
    """Full CVSS v3.1 Base Metrics breakdown and scores."""

    av: AttackVector = AttackVector.NETWORK
    ac: AttackComplexity = AttackComplexity.LOW
    pr: PrivilegesRequired = PrivilegesRequired.NONE
    ui: UserInteraction = UserInteraction.NONE
    scope: Scope = Scope.UNCHANGED
    conf: CiaImpact = CiaImpact.NONE
    integ: CiaImpact = CiaImpact.NONE
    avail: CiaImpact = CiaImpact.NONE

    base_score: float = 0.0
    exploitability_score: float = 0.0
    impact_score: float = 0.0
    iss: float = 0.0
    severity: CvssSeverity = CvssSeverity.NONE
    vector_string: str = ""

    def __post_init__(self) -> None:
        if not self.vector_string or self.base_score == 0.0:
            self.calculate()

    def calculate(self) -> None:
        """Computes Base Score, Exploitability, and Impact adhering to FIRST CVSS v3.1."""
        # 1. Impact Sub-Score (ISS)
        # ISS = 1 - [ (1 - ImpactConf) * (1 - ImpactInteg) * (1 - ImpactAvail) ]
        self.iss = 1.0 - (
            (1.0 - self.conf.weight) * (1.0 - self.integ.weight) * (1.0 - self.avail.weight)
        )

        scope_changed = self.scope == Scope.CHANGED

        # 2. Impact Score
        if not scope_changed:
            raw_impact = 6.42 * self.iss
        else:
            raw_impact = 7.52 * (self.iss - 0.029) - 3.25 * ((self.iss - 0.02) ** 15)

        self.impact_score = round(raw_impact, 1)

        # 3. Exploitability Score
        # Exploitability = 8.22 * AV * AC * PR * UI
        raw_exploitability = (
            8.22 * self.av.weight * self.ac.weight * self.pr.weight(scope_changed) * self.ui.weight
        )
        self.exploitability_score = round(raw_exploitability, 1)

        # 4. Base Score
        if self.impact_score <= 0.0:
            self.base_score = 0.0
        else:
            if not scope_changed:
                calc_score = min(raw_impact + raw_exploitability, 10.0)
            else:
                calc_score = min(1.08 * (raw_impact + raw_exploitability), 10.0)
            self.base_score = round_up_cvss(calc_score)

        self.severity = CvssSeverity.from_score(self.base_score)
        self.vector_string = (
            f"CVSS:3.1/AV:{self.av.value}/AC:{self.ac.value}/PR:{self.pr.value}/"
            f"UI:{self.ui.value}/S:{self.scope.value}/C:{self.conf.value}/"
            f"I:{self.integ.value}/A:{self.avail.value}"
        )


class CvssEngine:
    """CVSS v3.1 Parser, Calculator, and Automated Vector Derivation Engine."""

    VECTOR_PATTERN = re.compile(
        r"CVSS:3\.[01]/AV:([NALP])/AC:([LH])/PR:([NLH])/UI:([NR])/S:([UC])/C:([NLH])/I:([NLH])/A:([NLH])",
        re.IGNORECASE,
    )

    @classmethod
    def parse_vector(cls, vector_str: str) -> CvssMetrics:
        """Parses a standard CVSS v3.1 vector string into computed CvssMetrics."""
        clean_str = vector_str.strip().upper()
        match = cls.VECTOR_PATTERN.search(clean_str)
        if not match:
            # Fallback to high severity default if unparseable
            return cls.derive_from_severity("HIGH")

        av_val, ac_val, pr_val, ui_val, s_val, c_val, i_val, a_val = match.groups()
        metrics = CvssMetrics(
            av=AttackVector(av_val),
            ac=AttackComplexity(ac_val),
            pr=PrivilegesRequired(pr_val),
            ui=UserInteraction(ui_val),
            scope=Scope(s_val),
            conf=CiaImpact(c_val),
            integ=CiaImpact(i_val),
            avail=CiaImpact(a_val),
        )
        metrics.calculate()
        return metrics

    @classmethod
    def derive_from_severity(cls, severity: str) -> CvssMetrics:
        """Provides an authoritative baseline CVSS vector for a given severity string."""
        sev = severity.strip().upper()
        if sev == "CRITICAL":
            # 9.8 Critical (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        if sev == "HIGH":
            # 7.5 High (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
        if sev == "MEDIUM":
            # 5.3 Medium (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
        if sev == "LOW":
            # 3.1 Low (AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N)
            return cls.parse_vector("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N")
        # Info / None
        return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")

    @classmethod
    def derive_from_finding(cls, finding: Any) -> CvssMetrics:
        """
        Derives an accurate CVSS v3.1 vector from finding attributes:
        1. Checks for explicit cvss_metrics or cvss_score in metadata or attributes.
        2. Inspects CWE ID, OWASP category, or vulnerability title keywords.
        3. Falls back to severity mapping.
        """
        # 1. Check for explicit vector in finding
        metadata: dict[str, Any] = {}
        if hasattr(finding, "metadata") and isinstance(finding.metadata, dict):
            metadata = finding.metadata
        elif isinstance(finding, dict):
            metadata = finding.get("metadata", {})

        explicit_vec = (
            getattr(finding, "cvss_metrics", None)
            or getattr(finding, "cvss_vector", None)
            or metadata.get("cvss_metrics")
            or metadata.get("cvss_vector")
        )
        if isinstance(explicit_vec, str) and "CVSS:3" in explicit_vec:
            try:
                return cls.parse_vector(explicit_vec)
            except Exception:
                pass

        # 2. Extract key finding identifiers
        title = str(
            getattr(finding, "title", "")
            or (finding.get("title") if isinstance(finding, dict) else "")
        ).lower()
        cwe = str(
            getattr(finding, "cwe_id", "")
            or (finding.get("cwe_id") if isinstance(finding, dict) else "")
        ).upper()
        severity_val = str(
            getattr(finding, "severity", "")
            or (finding.get("severity") if isinstance(finding, dict) else "MEDIUM")
        )

        # 3. Intelligent heuristic mapping based on vulnerability classes
        # Remote Code Execution / Command Injection (CWE-78, CWE-94) -> 9.8 / 10.0
        if any(
            k in title
            for k in ["remote code execution", "rce", "command injection", "log4j", "spring4shell"]
        ) or cwe in ["CWE-78", "CWE-94"]:
            if "unauthenticated" in title or "zero-day" in title:
                return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")  # 10.0
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")  # 9.8

        # SQL Injection (CWE-89) -> 9.8 Critical (or 8.6 if read-only)
        if "sql injection" in title or "sqli" in title or cwe == "CWE-89":
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L")  # 9.8

        # Server-Side Request Forgery (SSRF) (CWE-918) -> 8.6 High (Scope Changed)
        if "ssrf" in title or "server-side request forgery" in title or cwe == "CWE-918":
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N")  # 8.6

        # Server-Side Template Injection (SSTI) (CWE-1336) -> 9.8 Critical
        if "ssti" in title or "template injection" in title or cwe == "CWE-1336":
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")  # 9.8

        # Authentication Bypass / Broken Access Control (CWE-287, CWE-306) -> 9.1 Critical
        if any(
            k in title for k in ["auth bypass", "authentication bypass", "unauthorized access"]
        ) or cwe in ["CWE-287", "CWE-306"]:
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")  # 9.1

        # Local File Inclusion (LFI) / Path Traversal (CWE-22) -> 7.5 High
        if (
            any(
                k in title
                for k in ["path traversal", "directory traversal", "lfi", "file inclusion"]
            )
            or cwe == "CWE-22"
        ):
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")  # 7.5

        # Subdomain Takeover -> 8.6 High
        if "takeover" in title or "dangling cname" in title:
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N")  # 8.6

        # Cross-Site Scripting (XSS) (CWE-79)
        if "xss" in title or "cross-site scripting" in title or cwe == "CWE-79":
            if "stored" in title:
                return cls.parse_vector(
                    "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"
                )  # 5.4 Medium
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")  # 6.1 Medium

        # Open Redirect (CWE-601) -> 6.1 Medium
        if "open redirect" in title or cwe == "CWE-601":
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")  # 6.1

        # Exposed Secret / Key -> 7.5 High
        if any(k in title for k in ["secret", "api key", "private key", "token", "credential"]):
            return cls.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")  # 7.5

        # Weak Cipher / SSL / TLS -> 3.7 Low
        if any(k in title for k in ["tls", "ssl", "cipher", "certificate", "sweet32"]):
            return cls.parse_vector("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N")  # 3.7

        # Missing Security Headers -> 3.1 Low
        if any(k in title for k in ["header", "cookie", "csp", "hsts", "x-frame"]):
            return cls.parse_vector("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N")  # 3.1

        # 4. Fallback to severity
        return cls.derive_from_severity(severity_val)


def generate_radar_chart_svg(
    radar_data: dict[str, float],
    width: int = 560,
    height: int = 420,
    center_score: float | None = None,
) -> str:
    """
    Renders a self-contained, responsive cyber-styled SVG Radar (Spider) chart.
    Zero external dependencies (works 100% offline and in air-gapped PDF printouts).

    radar_data maps dimension names to 0-100 scores:
      e.g. {
        "Perimeter & Network": 85.0,
        "Web App Security": 42.0,
        "Identity & Auth": 90.0,
        "Cryptography / PKI": 78.0,
        "Cloud & Inf": 65.0,
        "Patch & CVEs": 35.0,
      }
    """
    labels = list(radar_data.keys())
    scores = [max(0.0, min(100.0, float(v))) for v in radar_data.values()]
    n = len(labels)
    if n < 3:
        return "<!-- Insufficient dimensions for radar chart -->"

    center_x = width / 2.0
    center_y = height / 2.0
    radius = min(width, height) * 0.36

    # SVG string builder
    svg_parts: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" class="radar-svg" '
        f'style="max-width:100%;height:auto;filter:drop-shadow(0 6px 16px rgba(0,240,255,0.15));">'
    ]

    # Defs for gradients & glowing filters
    svg_parts.append("""
      <defs>
        <radialGradient id="radarRadialGlow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="#00f0ff" stop-opacity="0.35"/>
          <stop offset="60%" stop-color="#7000ff" stop-opacity="0.15"/>
          <stop offset="100%" stop-color="#0a0d14" stop-opacity="0.0"/>
        </radialGradient>
        <linearGradient id="polyFillGrad" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#00f0ff" stop-opacity="0.5"/>
          <stop offset="100%" stop-color="#7000ff" stop-opacity="0.25"/>
        </linearGradient>
      </defs>
    """)

    # Background ambient circle
    svg_parts.append(
        f'<circle cx="{center_x}" cy="{center_y}" r="{radius}" fill="url(#radarRadialGlow)" />'
    )

    # Concentric grid polygons (20%, 40%, 60%, 80%, 100%)
    levels = [0.2, 0.4, 0.6, 0.8, 1.0]
    for lvl in levels:
        lvl_r = radius * lvl
        pts: list[str] = []
        for i in range(n):
            angle = (2.0 * math.pi / n) * i - (math.pi / 2.0)
            px = center_x + lvl_r * math.cos(angle)
            py = center_y + lvl_r * math.sin(angle)
            pts.append(f"{px:.1f},{py:.1f}")
        pts_str = " ".join(pts)
        stroke_color = "rgba(0, 240, 255, 0.25)" if lvl == 1.0 else "rgba(255, 255, 255, 0.08)"
        stroke_width = "1.5" if lvl == 1.0 else "1"
        svg_parts.append(
            f'<polygon points="{pts_str}" fill="none" stroke="{stroke_color}" stroke-width="{stroke_width}" />'
        )

    # Spokes and labels
    label_elements: list[str] = []
    for i, label in enumerate(labels):
        angle = (2.0 * math.pi / n) * i - (math.pi / 2.0)
        end_x = center_x + radius * math.cos(angle)
        end_y = center_y + radius * math.sin(angle)

        # Spoke line
        svg_parts.append(
            f'<line x1="{center_x:.1f}" y1="{center_y:.1f}" x2="{end_x:.1f}" y2="{end_y:.1f}" '
            f'stroke="rgba(255, 255, 255, 0.12)" stroke-width="1" stroke-dasharray="3,3" />'
        )

        # Label positioning with offset
        label_r = radius + 28
        lx = center_x + label_r * math.cos(angle)
        ly = center_y + label_r * math.sin(angle)

        anchor = "middle"
        if math.cos(angle) > 0.3:
            anchor = "start"
        elif math.cos(angle) < -0.3:
            anchor = "end"

        val_score = scores[i]
        score_color = (
            "#10b981" if val_score >= 80 else ("#f59e0b" if val_score >= 50 else "#ef4444")
        )

        label_elements.append(
            f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="{anchor}" '
            f'fill="#94a3b8" font-family="Inter, -apple-system, sans-serif" font-size="11" font-weight="600">'
            f'{label} <tspan fill="{score_color}" font-weight="700">({val_score:.0f}%)</tspan>'
            f"</text>"
        )

    # Data polygon
    data_pts: list[str] = []
    points_coords: list[tuple[float, float, float]] = []
    for i in range(n):
        angle = (2.0 * math.pi / n) * i - (math.pi / 2.0)
        norm_val = scores[i] / 100.0
        pt_r = radius * norm_val
        px = center_x + pt_r * math.cos(angle)
        py = center_y + pt_r * math.sin(angle)
        data_pts.append(f"{px:.1f},{py:.1f}")
        points_coords.append((px, py, scores[i]))

    data_pts_str = " ".join(data_pts)
    svg_parts.append(
        f'<polygon points="{data_pts_str}" fill="url(#polyFillGrad)" stroke="#00f0ff" stroke-width="2.5" />'
    )

    # Point markers
    for px, py, sc in points_coords:
        p_color = "#10b981" if sc >= 80 else ("#f59e0b" if sc >= 50 else "#ef4444")
        svg_parts.append(
            f'<circle cx="{px:.1f}" cy="{py:.1f}" r="4.5" fill="{p_color}" stroke="#0a0d14" stroke-width="1.5" />'
        )

    # Add labels on top
    svg_parts.extend(label_elements)

    # Optional center badge if overall score provided
    if center_score is not None:
        c_badge_color = (
            "#10b981" if center_score >= 80 else ("#f59e0b" if center_score >= 50 else "#ef4444")
        )
        svg_parts.append(
            f'<circle cx="{center_x:.1f}" cy="{center_y:.1f}" r="22" fill="#121824" stroke="{c_badge_color}" stroke-width="2" />'
            f'<text x="{center_x:.1f}" y="{center_y + 5:.1f}" text-anchor="middle" fill="#ffffff" '
            f'font-family="JetBrains Mono, monospace" font-size="13" font-weight="800">{center_score:.0f}</text>'
        )

    svg_parts.append("</svg>")
    return "\n".join(svg_parts)
