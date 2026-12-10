"""
NetSpecter APISpecter: Master OWASP API Security Top 10 (2023) Assessment Engine.
Coordinates live differential BOLA fuzzing, BFLA administrative escalation testing,
business logic race conditions, GraphQL AST query bombs, and Shadow/Zombie inventory audits.
"""

from __future__ import annotations

import logging
import time

import httpx

from netspecter.api.bfla_engine import BflaAuditEngine
from netspecter.api.bola_engine import BolaAuditEngine
from netspecter.api.business_logic_fuzzer import BusinessLogicFuzzer
from netspecter.api.graphql_lab import GraphQLLab
from netspecter.api.models import ApiEndpoint
from netspecter.api.shadow_zombie_detector import ShadowZombieDetector
from netspecter.api.stateful_models import (
    ApiRoleMatrix,
    ApiSpecterReport,
    BflaFinding,
    BolaFinding,
    BusinessLogicFinding,
    GraphQLFinding,
    ShadowApiFinding,
)

logger = logging.getLogger("netspecter.api.apispecter_engine")


class ApiSpecterEngine:
    """Master stateful API security attack laboratory and vulnerability auditor."""

    def __init__(
        self,
        bola_engine: BolaAuditEngine | None = None,
        bfla_engine: BflaAuditEngine | None = None,
        logic_fuzzer: BusinessLogicFuzzer | None = None,
        graphql_lab: GraphQLLab | None = None,
        shadow_detector: ShadowZombieDetector | None = None,
    ) -> None:
        self.bola_engine = bola_engine or BolaAuditEngine()
        self.bfla_engine = bfla_engine or BflaAuditEngine()
        self.logic_fuzzer = logic_fuzzer or BusinessLogicFuzzer()
        self.graphql_lab = graphql_lab or GraphQLLab()
        self.shadow_detector = shadow_detector or ShadowZombieDetector()

    async def audit_api_live(
        self,
        base_url: str,
        endpoints: list[ApiEndpoint],
        client: httpx.AsyncClient | None = None,
        role_matrix: ApiRoleMatrix | None = None,
        check_bola: bool = True,
        check_bfla: bool = True,
        check_logic: bool = True,
        check_graphql: bool = True,
        check_shadow: bool = True,
    ) -> ApiSpecterReport:
        """
        Execute full battery of stateful OWASP API Top 10 attacks against live target API.

        Args:
            base_url: Target base URL (e.g. 'https://api.example.com').
            endpoints: List of parsed ApiEndpoint specifications.
            client: Optional httpx.AsyncClient.
            role_matrix: Optional multi-tenant auth contexts.
            check_bola: Run BOLA differential object fuzzing.
            check_bfla: Run BFLA administrative privilege tests.
            check_logic: Run business logic & concurrency race checks.
            check_graphql: Run GraphQL AST depth and batching tests.
            check_shadow: Run shadow & zombie version detection.

        Returns:
            ApiSpecterReport containing all confirmed API vulnerabilities.
        """
        start_time = time.perf_counter()
        roles = role_matrix or ApiRoleMatrix.create_default()

        local_client = None
        if client is None:
            local_client = httpx.AsyncClient(
                verify=False,
                timeout=httpx.Timeout(6.0, connect=3.0),
                headers={"User-Agent": "NetSpecter-APISpecter/1.0"},
            )
            active_client = local_client
        else:
            active_client = client

        bola_findings: list[BolaFinding] = []
        bfla_findings: list[BflaFinding] = []
        logic_findings: list[BusinessLogicFinding] = []
        graphql_findings: list[GraphQLFinding] = []
        shadow_findings: list[ShadowApiFinding] = []
        total_probes = 0

        try:
            # 1. BOLA / IDOR Testing
            if check_bola:
                bola_candidates = self.bola_engine.identify_bola_candidate_endpoints(endpoints)
                for ep in bola_candidates[:10]:  # Limit top candidate endpoints
                    findings = await self.bola_engine.audit_endpoint_live(
                        base_url=base_url,
                        endpoint=ep,
                        client=active_client,
                        victim_ctx=roles.contexts.get("user_a"),
                        attacker_ctx=roles.contexts.get("user_b"),
                    )
                    bola_findings.extend(findings)
                    total_probes += 1

            # 2. BFLA Administrative Testing
            if check_bfla:
                admin_candidates = self.bfla_engine.identify_administrative_endpoints(endpoints)
                for ep in admin_candidates[:10]:
                    bfla_res = await self.bfla_engine.audit_endpoint_live(
                        base_url=base_url,
                        endpoint=ep,
                        client=active_client,
                        low_priv_ctx=roles.contexts.get("user_a"),
                    )
                    bfla_findings.extend(bfla_res)
                    total_probes += len(bfla_res) + 1

            # 3. Business Logic Testing
            if check_logic:
                # Target payment, coupon, or transfer endpoints
                logic_candidates = [
                    ep
                    for ep in endpoints
                    if any(
                        term in ep.path.lower()
                        for term in ("coupon", "voucher", "pay", "order", "transfer", "redeem")
                    )
                ]
                for ep in logic_candidates[:5]:
                    race_res = await self.logic_fuzzer.audit_concurrency_race(
                        base_url=base_url,
                        endpoint=ep,
                        client=active_client,
                        auth_ctx=roles.contexts.get("user_a", list(roles.contexts.values())[0]),
                        concurrency=5,
                    )
                    logic_findings.extend(race_res)
                    total_probes += 5

            # 4. GraphQL Testing
            if check_graphql:
                gql_candidates = [ep for ep in endpoints if "graphql" in ep.path.lower()]
                gql_path = gql_candidates[0].path if gql_candidates else "/graphql"
                gql_url = f"{base_url.rstrip('/')}/{gql_path.lstrip('/')}"
                gql_res = await self.graphql_lab.audit_graphql_endpoint(
                    graphql_url=gql_url,
                    client=active_client,
                )
                graphql_findings.extend(gql_res)
                total_probes += 3

            # 5. Shadow & Zombie Version Detection
            if check_shadow:
                zombie_res = await self.shadow_detector.probe_zombie_versions(
                    base_url=base_url,
                    current_endpoints=endpoints,
                    client=active_client,
                )
                shadow_findings.extend(zombie_res)
                total_probes += len(endpoints[:15])

        finally:
            if local_client:
                await local_client.aclose()

        duration = time.perf_counter() - start_time

        return ApiSpecterReport(
            target=base_url,
            total_endpoints_evaluated=len(endpoints),
            total_probes_dispatched=total_probes,
            bola_findings=bola_findings,
            bfla_findings=bfla_findings,
            logic_findings=logic_findings,
            graphql_findings=graphql_findings,
            shadow_findings=shadow_findings,
            duration_seconds=round(duration, 3),
        )

    def simulate_enterprise_api_audit(
        self, target_url: str = "https://api.fintech.corp"
    ) -> ApiSpecterReport:
        """
        Generate comprehensive, realistic demonstration report for enterprise SOC assessment.
        """
        dummy_endpoint_bola = ApiEndpoint(
            path="/api/v2/accounts/{accountId}/statements", method="GET"
        )
        dummy_endpoint_bfla = ApiEndpoint(path="/api/v2/admin/users/{userId}/roles", method="PUT")
        dummy_endpoint_logic = ApiEndpoint(path="/api/v2/promotions/redeem", method="POST")

        bola = self.bola_engine.audit_simulated_contract(dummy_endpoint_bola)
        bfla = self.bfla_engine.audit_simulated_contract(dummy_endpoint_bfla)
        logic = self.logic_fuzzer.simulate_race_condition(dummy_endpoint_logic)
        gql = self.graphql_lab.simulate_graphql_audit()
        shadow = self.shadow_detector.simulate_shadow_detection()

        return ApiSpecterReport(
            target=target_url,
            total_endpoints_evaluated=48,
            total_probes_dispatched=164,
            bola_findings=bola,
            bfla_findings=bfla,
            logic_findings=logic,
            graphql_findings=gql,
            shadow_findings=shadow,
            duration_seconds=1.42,
        )
