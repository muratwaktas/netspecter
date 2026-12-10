"""Cyber Attack Graph builder, Critical Path analysis, and interactive HTML visualizer."""

from __future__ import annotations

import json
from collections import deque
from typing import Any

from netspecter.core.models import NetSpecterReport, RiskSeverity
from netspecter.surface.models import (
    AssetType,
    AttackSurfaceGraph,
    GraphEdge,
    GraphNode,
    TakeoverFinding,
)


class AttackGraphBuilder:
    """Builds a directed asset relationship and attack-path graph from NetSpecter reports."""

    def __init__(self, target: str) -> None:
        self.target = target
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []

    @classmethod
    def from_report(
        cls,
        report: NetSpecterReport,
        takeover_findings: list[TakeoverFinding] | None = None,
    ) -> AttackSurfaceGraph:
        """Convenience factory to construct and build an attack graph directly from a report."""
        builder = cls(target=report.target)
        return builder.build_from_report(report, takeover_findings)

    @classmethod
    def build_graph(
        cls,
        report: NetSpecterReport,
        takeover_findings: list[TakeoverFinding] | None = None,
    ) -> AttackSurfaceGraph:
        """Convenience factory alias to build an attack graph directly from a report."""
        return cls.from_report(report, takeover_findings)

    def add_node(
        self,
        node_id: str,
        label: str,
        node_type: AssetType,
        risk_level: RiskSeverity = RiskSeverity.INFO,
        properties: dict[str, Any] | None = None,
    ) -> GraphNode:
        """Adds or updates a node in the graph."""
        clean_id = node_id.strip().lower()
        if clean_id not in self.nodes:
            self.nodes[clean_id] = GraphNode(
                id=clean_id,
                label=label,
                type=node_type,
                risk_level=risk_level,
                properties=properties or {},
            )
        else:
            # Escalate risk level if higher
            curr_risk = self.nodes[clean_id].risk_level
            severity_order = [
                RiskSeverity.INFO,
                RiskSeverity.LOW,
                RiskSeverity.MEDIUM,
                RiskSeverity.HIGH,
                RiskSeverity.CRITICAL,
            ]
            if severity_order.index(risk_level) > severity_order.index(curr_risk):
                self.nodes[clean_id].risk_level = risk_level
            if properties:
                self.nodes[clean_id].properties.update(properties)
        return self.nodes[clean_id]

    def add_edge(self, source_id: str, target_id: str, relation: str, weight: float = 1.0) -> None:
        """Adds a directed edge between two assets."""
        s = source_id.strip().lower()
        t = target_id.strip().lower()
        # Avoid duplicate edges
        for edge in self.edges:
            if edge.source_id == s and edge.target_id == t and edge.relation == relation:
                return
        self.edges.append(GraphEdge(source_id=s, target_id=t, relation=relation, weight=weight))

    def build_from_report(
        self,
        report: NetSpecterReport,
        takeover_findings: list[TakeoverFinding] | None = None,
    ) -> AttackSurfaceGraph:
        """Parses a comprehensive NetSpecterReport into an attack topology graph."""
        apex = report.target.strip().lower()
        root_node = self.add_node(
            node_id=apex,
            label=apex,
            node_type=AssetType.DOMAIN,
            risk_level=RiskSeverity.INFO,
            properties={"target": True},
        )

        # 1. DNS Subdomains
        if report.dns_recon and report.dns_recon.subdomains:
            for sub in report.dns_recon.subdomains:
                sub_str = sub.subdomain if hasattr(sub, "subdomain") else str(sub)
                sub_clean = sub_str.strip().lower()
                self.add_node(
                    node_id=sub_clean,
                    label=sub_clean,
                    node_type=AssetType.SUBDOMAIN,
                    risk_level=RiskSeverity.INFO,
                )
                self.add_edge(root_node.id, sub_clean, "SUBDOMAIN_OF")

        # 2. Port and Host Discovery
        if report.port_scan and report.port_scan.open_ports:
            ip_addr = report.port_scan.target_ip or apex
            ip_node = self.add_node(
                node_id=ip_addr,
                label=f"IP: {ip_addr}",
                node_type=AssetType.IP_ADDRESS,
                risk_level=RiskSeverity.INFO,
            )
            self.add_edge(root_node.id, ip_node.id, "RESOLVES_TO")

            for port in report.port_scan.open_ports:
                port_id = f"{ip_addr}:{port}"
                self.add_node(
                    node_id=port_id,
                    label=f"Port {port}",
                    node_type=AssetType.PORT,
                    risk_level=RiskSeverity.INFO,
                    properties={"port": port},
                )
                self.add_edge(ip_node.id, port_id, "EXPOSES")

        # 3. Web & Technology findings
        crawl_techs = (
            getattr(report.crawl_audit, "technologies", None) if report.crawl_audit else None
        )
        if crawl_techs:
            for tech in crawl_techs:
                t_name = getattr(tech, "name", str(tech))
                t_ver = getattr(tech, "version", "") or ""
                t_cat = getattr(tech, "category", "general")
                tech_id = f"tech:{t_name.lower()}"
                self.add_node(
                    node_id=tech_id,
                    label=f"{t_name} {t_ver}".strip(),
                    node_type=AssetType.WEB_APPLICATION,
                    risk_level=RiskSeverity.INFO,
                    properties={"category": t_cat},
                )
                self.add_edge(root_node.id, tech_id, "RUNS_TECH")
        elif report.web_audits:
            for web in report.web_audits:
                tech_stack = getattr(web, "tech_stack", []) or []
                for tech_item in tech_stack:
                    tech_id = f"tech:{str(tech_item).lower()}"
                    self.add_node(
                        node_id=tech_id,
                        label=str(tech_item),
                        node_type=AssetType.WEB_APPLICATION,
                        risk_level=RiskSeverity.INFO,
                        properties={"category": "web"},
                    )
                    self.add_edge(root_node.id, tech_id, "RUNS_TECH")

        # 4. Cloud Storage Findings
        if report.cloud_audit and report.cloud_audit.bucket_findings:
            for b in report.cloud_audit.bucket_findings:
                bucket_id = f"cloud:{b.bucket_name}"
                b_risk = RiskSeverity.HIGH if b.is_public else RiskSeverity.LOW
                self.add_node(
                    node_id=bucket_id,
                    label=f"Bucket: {b.bucket_name}",
                    node_type=AssetType.CLOUD_BUCKET,
                    risk_level=b_risk,
                    properties={"provider": b.provider, "public": b.is_public},
                )
                self.add_edge(root_node.id, bucket_id, "USES_STORAGE")

        # 5. Subdomain Takeover Findings
        if takeover_findings:
            for tf in takeover_findings:
                takeover_id = f"takeover:{tf.subdomain}"
                self.add_node(
                    node_id=takeover_id,
                    label=f"Takeover: {tf.service_name}",
                    node_type=AssetType.VULNERABILITY,
                    risk_level=tf.severity,
                    properties={"service": tf.service_name, "cname": tf.cname_target},
                )
                # Link to subdomain
                sub_clean = tf.subdomain.strip().lower()
                self.add_node(sub_clean, sub_clean, AssetType.SUBDOMAIN, risk_level=tf.severity)
                self.add_edge(sub_clean, takeover_id, "DANGLING_TO")

        # 6. General Vulnerabilities and Findings
        for idx, finding in enumerate(report.all_findings):
            vuln_id = f"vuln:{idx}"
            self.add_node(
                node_id=vuln_id,
                label=finding.title,
                node_type=AssetType.VULNERABILITY,
                risk_level=finding.severity,
                properties={
                    "category": finding.category,
                    "cwe": finding.cwe_id,
                    "description": finding.description,
                    "parameter": getattr(finding, "parameter", None),
                    "endpoint": finding.endpoint,
                    "evidence": getattr(finding, "evidence", None),
                    "owasp_tag": getattr(finding, "owasp_tag", None),
                },
            )
            # Edge from root or finding url/port
            parent_id = root_node.id
            if finding.endpoint:
                endpoint_lower = finding.endpoint.lower()
                matching_nodes = sorted(
                    [nid for nid in self.nodes if nid != vuln_id and nid in endpoint_lower],
                    key=len,
                    reverse=True,
                )
                if matching_nodes:
                    parent_id = matching_nodes[0]
                else:
                    try:
                        from urllib.parse import urlparse

                        parsed_ep = urlparse(finding.endpoint)
                        if parsed_ep.netloc:
                            ep_host = parsed_ep.netloc.split(":")[0].lower()
                            if ep_host not in self.nodes:
                                self.add_node(
                                    node_id=ep_host,
                                    label=ep_host,
                                    node_type=AssetType.SUBDOMAIN
                                    if ep_host != apex
                                    else AssetType.DOMAIN,
                                    risk_level=finding.severity,
                                )
                                self.add_edge(root_node.id, ep_host, "HOSTS_ENDPOINT")
                            parent_id = ep_host
                    except Exception:
                        pass
            self.add_edge(parent_id, vuln_id, "HAS_VULNERABILITY")

        # 7. OT / SCADA & Industrial Control Assets
        if report.iot_report:
            iot_rep = report.iot_report
            dev_type = getattr(iot_rep, "device_type", "scada_system")
            dev_val = str(getattr(dev_type, "value", dev_type))
            protocols = getattr(iot_rep, "detected_protocols", []) or []
            proto_list = [str(getattr(p, "value", p)) for p in protocols]

            ot_node_id = f"ot:{getattr(iot_rep, 'target', '') or apex}"
            ot_risk = RiskSeverity.HIGH if getattr(iot_rep, "findings", []) else RiskSeverity.INFO
            if getattr(iot_rep, "critical_count", 0) > 0:
                ot_risk = RiskSeverity.CRITICAL

            self.add_node(
                node_id=ot_node_id,
                label=f"OT/SCADA ({dev_val}): {', '.join(proto_list) if proto_list else 'Industrial'}",
                node_type=AssetType.OT_SCADA,
                risk_level=ot_risk,
                properties={
                    "device_type": dev_val,
                    "protocols": proto_list,
                    "risk_score": getattr(iot_rep, "risk_score", 0.0),
                    "total_findings": getattr(
                        iot_rep, "total_findings", len(getattr(iot_rep, "findings", []))
                    ),
                },
            )
            self.add_edge(root_node.id, ot_node_id, "OPERATES_OT")

            for idx, iot_f in enumerate(getattr(iot_rep, "findings", []) or []):
                iot_vuln_id = f"ot_vuln:{idx}"
                f_sev = getattr(iot_f, "severity", RiskSeverity.HIGH)
                f_title = getattr(iot_f, "title", "Industrial Protocol Exposure")
                self.add_node(
                    node_id=iot_vuln_id,
                    label=f_title,
                    node_type=AssetType.VULNERABILITY,
                    risk_level=f_sev,
                    properties={
                        "category": "OT/SCADA Security",
                        "protocol": str(getattr(iot_f, "protocol", "")),
                        "description": getattr(iot_f, "description", ""),
                        "cwe": getattr(iot_f, "cwe_id", "CWE-284"),
                    },
                )
                self.add_edge(ot_node_id, iot_vuln_id, "EXPOSES_ICS_VULN")

        # 8. AI / LLM Infrastructure & Supply Chain
        if report.ai_report:
            ai_rep = report.ai_report
            model_name = getattr(ai_rep, "model_name", "AI Agent") or "AI Agent"
            ep_type = getattr(ai_rep, "endpoint_type", "llm")
            ep_val = str(getattr(ep_type, "value", ep_type))
            ai_risk = RiskSeverity.HIGH if getattr(ai_rep, "findings", []) else RiskSeverity.INFO
            if getattr(ai_rep, "critical_count", 0) > 0:
                ai_risk = RiskSeverity.CRITICAL

            ai_node_id = f"ai:{model_name.lower().replace(' ', '_')}"
            self.add_node(
                node_id=ai_node_id,
                label=f"AI/LLM: {model_name}",
                node_type=AssetType.AI_MODEL,
                risk_level=ai_risk,
                properties={
                    "model_name": model_name,
                    "endpoint_type": ep_val,
                    "target_url": getattr(ai_rep, "target_url", ""),
                    "risk_score": getattr(ai_rep, "risk_score", 0.0),
                    "system_prompt_extracted": bool(
                        getattr(ai_rep, "system_prompt_extracted", False)
                    ),
                },
            )
            self.add_edge(root_node.id, ai_node_id, "HOSTS_AI_MODEL")

            for idx, pkg in enumerate(getattr(ai_rep, "hallucinated_packages", []) or []):
                pkg_name = getattr(pkg, "package_name", f"slop_pkg_{idx}")
                pkg_eco = getattr(pkg, "ecosystem", "pypi")
                pkg_node_id = f"slop:{pkg_name.lower()}"
                self.add_node(
                    node_id=pkg_node_id,
                    label=f"Package Hallucination: {pkg_name} ({pkg_eco})",
                    node_type=AssetType.VULNERABILITY,
                    risk_level=RiskSeverity.HIGH,
                    properties={
                        "category": "Supply Chain / Slopsquatting",
                        "package_name": pkg_name,
                        "ecosystem": pkg_eco,
                        "context_snippet": getattr(pkg, "context_snippet", ""),
                    },
                )
                self.add_edge(ai_node_id, pkg_node_id, "SLOPSQUAT_DEPENDENCY")

            for idx, ai_f in enumerate(getattr(ai_rep, "findings", []) or []):
                ai_vuln_id = f"ai_vuln:{idx}"
                f_sev = getattr(ai_f, "severity", RiskSeverity.HIGH)
                f_title = getattr(ai_f, "title", "LLM Vulnerability")
                self.add_node(
                    node_id=ai_vuln_id,
                    label=f_title,
                    node_type=AssetType.VULNERABILITY,
                    risk_level=f_sev,
                    properties={
                        "category": "AI/LLM Security",
                        "vuln_type": str(getattr(ai_f, "vuln_type", "prompt_injection")),
                        "description": getattr(ai_f, "description", ""),
                    },
                )
                self.add_edge(ai_node_id, ai_vuln_id, "HAS_AI_VULNERABILITY")

        # 9. Threat Intelligence Correlation & Ransomware Syndicates
        if report.threat_intel_correlation:
            tic = report.threat_intel_correlation
            matched_groups = getattr(tic, "matched_ransomware_groups", []) or []
            for g in matched_groups:
                g_name = (
                    getattr(g, "actor_name", "") or getattr(g, "name", "") or "Ransomware Syndicate"
                )
                g_id = getattr(g, "actor_id", "") or g_name.lower().replace(" ", "_")
                actor_node_id = f"threat_actor:{g_id}"
                self.add_node(
                    node_id=actor_node_id,
                    label=f"Threat Actor: {g_name}",
                    node_type=AssetType.THREAT_ACTOR,
                    risk_level=RiskSeverity.CRITICAL,
                    properties={
                        "actor_name": g_name,
                        "target_sectors": getattr(g, "target_sectors", []),
                        "weaponized_cves": getattr(g, "weaponized_cves", []),
                        "primary_ttps": getattr(g, "primary_ttps", []),
                        "extortion_tactics": getattr(g, "extortion_tactics", []),
                    },
                )
                self.add_edge(root_node.id, actor_node_id, "TARGETED_BY_CARTEL")

        # 10. Brand Defense & Lookalike Domains
        if report.typosquat_report:
            typo_rep = report.typosquat_report
            registered_doms = getattr(typo_rep, "registered_domains", []) or []
            for d in registered_doms:
                dom_name = getattr(d, "domain", "") or str(d)
                dom_clean = dom_name.strip().lower()
                dom_node_id = f"lookalike:{dom_clean}"
                d_risk = getattr(d, "risk_level", RiskSeverity.HIGH)
                if isinstance(d_risk, str):
                    try:
                        d_risk_sev = RiskSeverity(d_risk.upper())
                    except ValueError:
                        d_risk_sev = RiskSeverity.HIGH
                elif isinstance(d_risk, RiskSeverity):
                    d_risk_sev = d_risk
                else:
                    d_risk_sev = RiskSeverity.HIGH

                self.add_node(
                    node_id=dom_node_id,
                    label=f"Lookalike: {dom_clean}",
                    node_type=AssetType.LOOKALIKE_DOMAIN,
                    risk_level=d_risk_sev,
                    properties={
                        "domain": dom_clean,
                        "has_active_mail": getattr(d, "has_active_mail", False),
                        "has_active_web": getattr(d, "has_active_web", False),
                        "permutation_type": str(getattr(d, "permutation_type", "")),
                        "ip_addresses": getattr(d, "ip_addresses", []),
                    },
                )
                self.add_edge(root_node.id, dom_node_id, "THREATENED_BY_LOOKALIKE")

        # Analyze critical attack paths
        paths = self.find_critical_attack_paths()

        # Breakdown calculation
        breakdown: dict[str, int] = {}
        for n in self.nodes.values():
            breakdown[n.type.value] = breakdown.get(n.type.value, 0) + 1

        return AttackSurfaceGraph(
            target=self.target,
            nodes=list(self.nodes.values()),
            edges=self.edges,
            critical_attack_paths=paths,
            total_assets=len(self.nodes),
            asset_breakdown=breakdown,
        )

    def find_critical_attack_paths(self) -> list[list[str]]:
        """Traverses the directed graph using BFS to find paths terminating at HIGH or CRITICAL assets."""
        high_risk_targets = [
            n.id
            for n in self.nodes.values()
            if n.risk_level in [RiskSeverity.HIGH, RiskSeverity.CRITICAL]
        ]
        if not high_risk_targets:
            return []

        # Build adjacency list
        adj: dict[str, list[str]] = {nid: [] for nid in self.nodes}
        for edge in self.edges:
            if edge.source_id in adj:
                adj[edge.source_id].append(edge.target_id)

        start_node = self.target.strip().lower()
        if start_node not in adj:
            return []

        critical_paths: list[list[str]] = []
        queue = deque([[start_node]])

        while queue and len(critical_paths) < 10:
            current_path = queue.popleft()
            curr = current_path[-1]

            if curr in high_risk_targets and len(current_path) > 1:
                critical_paths.append(current_path)

            for neighbor in adj.get(curr, []):
                if neighbor not in current_path:  # Prevent cycles
                    queue.append(current_path + [neighbor])

        return critical_paths

    @staticmethod
    def render_html(graph: AttackSurfaceGraph) -> str:
        """Renders an interactive, dark-themed Cytoscape.js HTML visualization of the Attack Graph."""
        elements: list[dict[str, Any]] = []

        # Color mapping for node categories & risk
        type_colors = {
            AssetType.DOMAIN: "#38bdf8",  # Sky blue
            AssetType.SUBDOMAIN: "#818cf8",  # Indigo
            AssetType.IP_ADDRESS: "#a78bfa",  # Purple
            AssetType.PORT: "#fbbf24",  # Amber
            AssetType.SERVICE: "#f59e0b",  # Orange
            AssetType.WEB_APPLICATION: "#34d399",  # Emerald
            AssetType.CLOUD_BUCKET: "#06b6d4",  # Cyan
            AssetType.VULNERABILITY: "#f87171",  # Red
            AssetType.ASN: "#94a3b8",  # Slate
            AssetType.ORGANIZATION: "#64748b",
            AssetType.OT_SCADA: "#f97316",  # Industrial Orange
            AssetType.AI_MODEL: "#ec4899",  # Magenta / Fuchsia
            AssetType.THREAT_ACTOR: "#dc2626",  # Crimson / Dark Red
            AssetType.LOOKALIKE_DOMAIN: "#eab308",  # Warning Yellow
        }

        risk_border = {
            RiskSeverity.CRITICAL: "#dc2626",
            RiskSeverity.HIGH: "#ea580c",
            RiskSeverity.MEDIUM: "#ca8a04",
            RiskSeverity.LOW: "#2563eb",
            RiskSeverity.INFO: "#475569",
        }

        for n in graph.nodes:
            bg_color = type_colors.get(n.type, "#94a3b8")
            border = risk_border.get(n.risk_level, "#475569")
            border_width = 4 if n.risk_level in [RiskSeverity.CRITICAL, RiskSeverity.HIGH] else 1
            elements.append(
                {
                    "data": {
                        "id": n.id,
                        "label": n.label,
                        "type": n.type.value,
                        "risk": n.risk_level.value.upper(),
                        "bg": bg_color,
                        "border": border,
                        "borderWidth": border_width,
                        "props": json.dumps(n.properties, indent=2),
                    }
                }
            )

        for e in graph.edges:
            elements.append(
                {
                    "data": {
                        "source": e.source_id,
                        "target": e.target_id,
                        "label": e.relation,
                    }
                }
            )

        elements_json = json.dumps(elements)
        stats_json = json.dumps(graph.asset_breakdown, indent=2)

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetSpecter Attack Surface Topology Graph - {graph.target}</title>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/cytoscape/3.28.1/cytoscape.min.js"></script>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            background-color: #0b0f19;
            color: #f1f5f9;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            overflow: hidden;
            display: flex;
            height: 100vh;
        }}
        #sidebar {{
            width: 340px;
            background: #111827;
            border-right: 1px solid #1f2937;
            display: flex;
            flex-direction: column;
            z-index: 10;
            padding: 1.25rem;
            box-shadow: 4px 0 24px rgba(0,0,0,0.5);
        }}
        #sidebar h1 {{
            font-size: 1.25rem;
            font-weight: 700;
            color: #38bdf8;
            margin-bottom: 0.25rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }}
        .badge {{
            display: inline-block;
            padding: 0.2rem 0.5rem;
            font-size: 0.75rem;
            border-radius: 9999px;
            font-weight: 600;
            background: #1e293b;
            color: #94a3b8;
            margin-bottom: 1rem;
        }}
        .stat-card {{
            background: #1f2937;
            padding: 0.75rem 1rem;
            border-radius: 8px;
            margin-bottom: 0.5rem;
            font-size: 0.85rem;
            border-left: 3px solid #38bdf8;
        }}
        #node-details {{
            margin-top: 1rem;
            background: #0f172a;
            border-radius: 8px;
            padding: 1rem;
            flex: 1;
            overflow-y: auto;
            border: 1px solid #1e293b;
            display: none;
        }}
        #node-details h3 {{
            color: #f43f5e;
            font-size: 0.95rem;
            margin-bottom: 0.5rem;
            word-break: break-all;
        }}
        pre {{
            font-size: 0.75rem;
            color: #cbd5e1;
            white-space: pre-wrap;
            word-break: break-all;
            background: #020617;
            padding: 0.5rem;
            border-radius: 4px;
        }}
        #cy {{
            flex: 1;
            height: 100vh;
            background: radial-gradient(circle at center, #111827 0%, #0b0f19 100%);
        }}
        #controls {{
            position: absolute;
            bottom: 20px;
            right: 20px;
            display: flex;
            gap: 8px;
            z-index: 20;
        }}
        .btn {{
            background: #1e293b;
            color: #e2e8f0;
            border: 1px solid #334155;
            padding: 8px 14px;
            border-radius: 6px;
            cursor: pointer;
            font-size: 0.8rem;
            font-weight: 600;
            transition: all 0.2s;
        }}
        .btn:hover {{
            background: #38bdf8;
            color: #0f172a;
        }}
    </style>
</head>
<body>
    <div id="sidebar">
        <h1>🌐 NetSpecter Attack Graph</h1>
        <div class="badge">Target: {graph.target}</div>
        <div class="stat-card">Total Discovered Assets: <b>{graph.total_assets}</b></div>
        <div class="stat-card">Critical Attack Paths: <b>{len(graph.critical_attack_paths)}</b></div>

        <div style="margin-top: 0.5rem; font-size: 0.8rem; color: #94a3b8;">Asset Distribution:</div>
        <pre style="margin-top: 0.25rem;">{stats_json}</pre>

        <div id="node-details">
            <h3 id="det-label">Asset Details</h3>
            <div style="font-size: 0.75rem; margin-bottom: 4px;">Type: <b id="det-type" style="color:#38bdf8;"></b></div>
            <div style="font-size: 0.75rem; margin-bottom: 8px;">Risk: <b id="det-risk"></b></div>
            <pre id="det-props"></pre>
        </div>
    </div>

    <div id="cy"></div>

    <div id="controls">
        <button class="btn" onclick="cy.fit(null, 50)">Reset View</button>
        <button class="btn" onclick="cy.layout({{ name: 'cose', animate: true }}).run()">Re-layout</button>
    </div>

    <script>
        const elements = {elements_json};

        const cy = cytoscape({{
            container: document.getElementById('cy'),
            elements: elements,
            style: [
                {{
                    selector: 'node',
                    style: {{
                        'label': 'data(label)',
                        'background-color': 'data(bg)',
                        'border-color': 'data(border)',
                        'border-width': 'data(borderWidth)',
                        'color': '#f8fafc',
                        'font-size': '10px',
                        'text-valign': 'bottom',
                        'text-margin-y': '4px',
                        'width': '28px',
                        'height': '28px'
                    }}
                }},
                {{
                    selector: 'edge',
                    style: {{
                        'width': 1.5,
                        'line-color': '#334155',
                        'target-arrow-color': '#475569',
                        'target-arrow-shape': 'triangle',
                        'curve-style': 'bezier',
                        'label': 'data(label)',
                        'font-size': '8px',
                        'color': '#64748b'
                    }}
                }},
                {{
                    selector: ':selected',
                    style: {{
                        'border-color': '#f43f5e',
                        'border-width': 4,
                        'line-color': '#f43f5e',
                        'target-arrow-color': '#f43f5e'
                    }}
                }}
            ],
            layout: {{
                name: 'cose',
                animate: false,
                nodeRepulsion: 6000,
                idealEdgeLength: 80
            }}
        }});

        cy.on('tap', 'node', function(evt){{
            const node = evt.target;
            document.getElementById('node-details').style.display = 'block';
            document.getElementById('det-label').innerText = node.data('label');
            document.getElementById('det-type').innerText = node.data('type').toUpperCase();
            document.getElementById('det-risk').innerText = node.data('risk');
            document.getElementById('det-risk').style.color = node.data('border');
            document.getElementById('det-props').innerText = node.data('props');
        }});
    </script>
</body>
</html>
"""
        return html
