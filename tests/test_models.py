"""
Tests for NetSpecter Core Pydantic Models and Risk Calculations.
"""

from netspecter.core.models import (
    HostFinding,
    NetSpecterReport,
    PortFinding,
    PortStatus,
    RiskSeverity,
    ServiceInfo,
    WebFinding,
)


def test_risk_severity_weights_and_colors():
    assert RiskSeverity.CRITICAL.numeric_weight == 4
    assert RiskSeverity.HIGH.numeric_weight == 3
    assert RiskSeverity.MEDIUM.numeric_weight == 2
    assert RiskSeverity.LOW.numeric_weight == 1
    assert RiskSeverity.INFO.numeric_weight == 0
    assert "red" in RiskSeverity.CRITICAL.color.lower()


def test_host_finding_open_ports():
    p1 = PortFinding(port=80, status=PortStatus.OPEN, service=ServiceInfo(name="HTTP"))
    p2 = PortFinding(port=443, status=PortStatus.CLOSED)
    p3 = PortFinding(port=22, status=PortStatus.OPEN, service=ServiceInfo(name="SSH"))

    host = HostFinding(ip="192.168.1.100", ports=[p1, p2, p3])
    assert len(host.ports) == 3
    assert len(host.open_ports) == 2
    assert [p.port for p in host.open_ports] == [80, 22]


def test_report_summary_calculation():
    report = NetSpecterReport(target="192.168.1.0/24")

    h1 = HostFinding(ip="192.168.1.1", is_up=True)
    h1.ports.append(PortFinding(port=80, status=PortStatus.OPEN))
    h2 = HostFinding(ip="192.168.1.2", is_up=False)

    report.hosts = [h1, h2]

    f_crit = WebFinding(
        category="Test",
        title="Critical Flaw",
        severity=RiskSeverity.CRITICAL,
        endpoint="https://target/api",
        description="desc",
        remediation="fix",
    )
    f_high = WebFinding(
        category="Test",
        title="High Flaw",
        severity=RiskSeverity.HIGH,
        endpoint="https://target/api",
        description="desc",
        remediation="fix",
    )

    report.all_findings = [f_crit, f_high]
    report.calculate_summary()

    assert report.summary.total_hosts_probed == 2
    assert report.summary.hosts_up == 1
    assert report.summary.open_ports_count == 1
    assert report.summary.critical_findings == 1
    assert report.summary.high_findings == 1
    assert report.summary.medium_findings == 0
