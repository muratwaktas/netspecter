"""Attack surface drift and change detection analyzer."""

from __future__ import annotations

from netspecter.core.models import NetSpecterReport, RiskSeverity
from netspecter.surface.models import SurfaceDriftReport


class SurfaceDriftAnalyzer:
    """Analyzes environmental drift between two security audits of the same target."""

    @classmethod
    def compare_reports(
        cls, baseline: NetSpecterReport, current: NetSpecterReport
    ) -> SurfaceDriftReport:
        """Computes structural and vulnerability differences between baseline and current scans."""
        target = current.target

        # 1. Subdomain Drift
        def _extract_subs(report: NetSpecterReport) -> set[str]:
            result: set[str] = set()
            for s in getattr(report, "subdomains", []):
                result.add(str(s).strip().lower())
            recon = getattr(report, "dns_recon", None)
            if recon and getattr(recon, "subdomains", None):
                for s in recon.subdomains:
                    if isinstance(s, str):
                        result.add(s.strip().lower())
                    elif hasattr(s, "subdomain"):
                        result.add(str(s.subdomain).strip().lower())
            audit = getattr(report, "dns_audit", None)
            if audit and getattr(audit, "discovered_subdomains", None):
                for s in audit.discovered_subdomains:
                    result.add(str(s).strip().lower())
            return result

        base_subs = _extract_subs(baseline)
        curr_subs = _extract_subs(current)

        added_subs = sorted(curr_subs - base_subs)
        removed_subs = sorted(base_subs - curr_subs)

        # 2. Port Drift
        def _extract_ports(report: NetSpecterReport) -> set[str]:
            ports: set[str] = set()
            if report.hosts:
                for h in report.hosts:
                    ip = h.ip or report.target
                    for p in h.open_ports:
                        ports.add(f"{ip}:{p.port}")
            if report.port_scan and report.port_scan.open_ports:
                target_ip = getattr(report.port_scan, "target_ip", report.target)
                for port_num in report.port_scan.open_ports:
                    ports.add(f"{target_ip}:{port_num}")
            return ports

        base_ports = _extract_ports(baseline)
        curr_ports = _extract_ports(current)

        added_ports = sorted(curr_ports - base_ports)
        closed_ports = sorted(base_ports - curr_ports)

        # 3. Vulnerability Drift
        base_vulns = {f.title: f.severity for f in baseline.all_findings}
        curr_vulns = {f.title: f.severity for f in current.all_findings}

        new_vulns = [t for t in curr_vulns if t not in base_vulns]
        resolved_vulns = [t for t in base_vulns if t not in curr_vulns]

        # Calculate risk direction
        high_or_crit_new = sum(
            1 for t in new_vulns if curr_vulns[t] in [RiskSeverity.HIGH, RiskSeverity.CRITICAL]
        )
        high_or_crit_resolved = sum(
            1 for t in resolved_vulns if base_vulns[t] in [RiskSeverity.HIGH, RiskSeverity.CRITICAL]
        )

        if high_or_crit_new > high_or_crit_resolved:
            net_change = f"Risk Increased (+{high_or_crit_new} High/Critical)"
        elif high_or_crit_resolved > high_or_crit_new:
            net_change = f"Risk Decreased (-{high_or_crit_resolved} High/Critical)"
        else:
            net_change = "Neutral"

        return SurfaceDriftReport(
            target=target,
            baseline_time=baseline.created_at,
            current_time=current.created_at,
            added_subdomains=added_subs,
            removed_subdomains=removed_subs,
            added_ports=added_ports,
            closed_ports=closed_ports,
            new_vulnerabilities=new_vulns,
            resolved_vulnerabilities=resolved_vulns,
            net_risk_summary=net_change,
        )

    @classmethod
    def format_markdown(cls, drift: SurfaceDriftReport) -> str:
        """Formats the drift analysis into a concise markdown change summary."""
        lines = [
            f"# 📊 Attack Surface Drift Report: {drift.target}",
            "",
            f"**Baseline Date**: {drift.baseline_time.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"**Current Date**: {drift.current_time.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"**Net Risk Direction**: `{drift.net_risk_summary}`",
            "",
            "---",
            "",
            "### 🌐 Subdomain Changes",
            f"- **New Subdomains Added (+{len(drift.added_subdomains)})**:",
        ]
        if drift.added_subdomains:
            for s in drift.added_subdomains:
                lines.append(f"  - `+ {s}`")
        else:
            lines.append("  - _None_")

        lines.append(f"- **Decommissioned Subdomains (-{len(drift.removed_subdomains)})**:")
        if drift.removed_subdomains:
            for s in drift.removed_subdomains:
                lines.append(f"  - `- {s}`")
        else:
            lines.append("  - _None_")

        lines.extend(
            [
                "",
                "### 🔌 Exposed Ports & Services",
                f"- **Newly Exposed Ports (+{len(drift.added_ports)})**:",
            ]
        )
        if drift.added_ports:
            for p in drift.added_ports:
                lines.append(f"  - `+ {p}`")
        else:
            lines.append("  - _None_")

        lines.append(f"- **Closed Ports (-{len(drift.closed_ports)})**:")
        if drift.closed_ports:
            for p in drift.closed_ports:
                lines.append(f"  - `- {p}`")
        else:
            lines.append("  - _None_")

        lines.extend(
            [
                "",
                "### 🚨 Vulnerability Trends",
                f"- **New Vulnerabilities Found (+{len(drift.new_vulnerabilities)})**:",
            ]
        )
        if drift.new_vulnerabilities:
            for v in drift.new_vulnerabilities:
                lines.append(f"  - `+ {v}`")
        else:
            lines.append("  - _None_")

        lines.append(f"- **Resolved Vulnerabilities (-{len(drift.resolved_vulnerabilities)})**:")
        if drift.resolved_vulnerabilities:
            for v in drift.resolved_vulnerabilities:
                lines.append(f"  - `- {v}`")
        else:
            lines.append("  - _None_")

        return "\n".join(lines)
