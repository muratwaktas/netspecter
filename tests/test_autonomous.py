"""
Minimal unit tests for the Autonomous Security Reasoning Engine.
Focuses on decision tree evaluation and target context serialization.
"""

from netspecter.autonomous.decision_engine import DecisionEngine
from netspecter.autonomous.models import TargetContext
from netspecter.core.models import PortFinding, PortStatus, ServiceInfo


def test_decision_engine_evaluates_spring_boot_and_web():
    engine = DecisionEngine()
    ctx = TargetContext(raw_target="192.168.1.100", is_ip_input=True)

    # Simulate discovering port 8080 running Spring Boot
    srv = ServiceInfo(port=8080, name="http", product="Spring Boot Framework", version="2.6.0")
    pf = PortFinding(port=8080, status=PortStatus.OPEN, service=srv)
    ctx.open_ports.append(pf)

    # 1. Evaluate open services
    service_decisions = engine.evaluate_open_services(ctx)
    assert any("Spring Boot" in d.action or "8080" in d.trigger for d in service_decisions)
    assert "http://192.168.1.100:8080" in ctx.web_candidates

    # 2. Select targeted templates
    tags = engine.select_vulnerability_templates(ctx)
    assert "spring" in tags or "springboot" in tags or "cve" in tags
