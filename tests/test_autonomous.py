"""
Minimal unit tests for the Autonomous Security Reasoning Engine,
WAF Evasion Mutator, and Attack Path Chaining.
"""

from netspecter.autonomous.decision_engine import DecisionEngine
from netspecter.autonomous.models import TargetContext
from netspecter.core.models import PortFinding, PortStatus, RiskSeverity, ServiceInfo, WebFinding
from netspecter.exploit.chaining import VulnerabilityChainingEngine
from netspecter.waf.mutator import WafPayloadMutator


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


def test_waf_payload_mutator_generates_evasions():
    sqli_mutations = WafPayloadMutator.mutate_sqli("UNION SELECT 1,2", profile="cloudflare")
    assert any("/**/" in m for m in sqli_mutations)

    headers = WafPayloadMutator.generate_bypass_headers(profile="cloudflare")
    assert "X-Forwarded-For" in headers
    assert "CF-Connecting-IP" in headers


def test_vulnerability_chaining_correlates_env_and_secrets():
    findings = [
        WebFinding(
            id="f1",
            category="Information Disclosure",
            title="Exposed Environment File (.env)",
            severity=RiskSeverity.CRITICAL,
            endpoint="https://example.com/.env",
        ),
        WebFinding(
            id="f2",
            category="Secret Leak",
            title="[VERIFIED LIVE] Exposed AWS Access Key",
            severity=RiskSeverity.CRITICAL,
            endpoint="https://example.com/app.js",
        ),
    ]

    chains = VulnerabilityChainingEngine.correlate_findings(findings)
    assert len(chains) >= 1
    assert any("Infrastructure Takeover" in c.title or "Secrets" in c.title for c in chains)


def test_poc_generator_and_verifier_dispatch():
    from netspecter.exploit.poc_generator import PocGenerator

    dummy_finding = {
        "title": "Remote Code Execution (Command Injection)",
        "endpoint": "https://target.corp/api/exec",
        "parameter": "cmd",
        "category": "rce",
    }
    poc = PocGenerator.generate_from_finding(dummy_finding, proxy="http://127.0.0.1:8080")

    assert "curl" in poc.curl_command
    assert "-x http://127.0.0.1:8080" in poc.curl_command
    assert "httpx" in poc.python_code
    assert "echo" in poc.payload_used or "NETSPECTER" in poc.payload_used
    assert poc.bash_script != ""
    assert "id: netspecter-" in poc.nuclei_template
    assert "### Vulnerability Reproduction Guide" in poc.markdown_reproduction


def test_metasploit_matcher_and_script_generator():
    from netspecter.exploit.metasploit import MsfMatcher, MsfResourceScriptGenerator

    # 1. Match by CVE
    eb_matches = MsfMatcher.find_by_cve("CVE-2017-0144")
    assert len(eb_matches) >= 1
    assert any("eternalblue" in m.fullname for m in eb_matches)

    # 2. Match by keyword
    log4j_matches = MsfMatcher.search("log4j")
    assert len(log4j_matches) >= 1
    assert any("log4j_header_injection" in m.fullname for m in log4j_matches)

    # 3. Generate resource script
    script = MsfResourceScriptGenerator.generate_script(
        module=eb_matches[0],
        target_host="192.168.1.50",
        target_port=445,
        lhost="10.10.14.5",
        lport=4444,
    )
    assert "use exploit/windows/smb/ms17_010_eternalblue" in script
    assert "set RHOSTS 192.168.1.50" in script
    assert "set LHOST 10.10.14.5" in script
    assert "exploit -j -z" in script


