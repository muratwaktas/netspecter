"""
Comprehensive Unit Tests for Extended CVE & Service Vulnerability Correlator.
Verifies accurate mapping for Nginx, Tomcat, PHP, OpenSSL, IIS, Jenkins, WebLogic,
F5 BIG-IP, MongoDB, Docker, and legacy protocol exposures.
"""

from __future__ import annotations

from netspecter.scanner.probes.vuln_correlator import correlate_service_cves


def test_correlate_cves_apache_rapid_reset() -> None:
    cves, findings = correlate_service_cves("http", "Apache", "2.4.57", "10.0.0.1", 80)
    assert "CVE-2023-44487" in cves
    assert any("Rapid Reset" in f.title for f in findings)


def test_correlate_cves_nginx_rapid_reset() -> None:
    cves, findings = correlate_service_cves("http", "nginx", "1.25.1", "10.0.0.1", 80)
    assert "CVE-2023-44487" in cves
    assert any("Rapid Reset" in f.title for f in findings)


def test_correlate_cves_nginx_range_overflow() -> None:
    cves, findings = correlate_service_cves("http", "nginx", "1.12.0", "10.0.0.1", 80)
    assert "CVE-2017-7529" in cves
    assert any("Range Filter Integer Overflow" in f.title for f in findings)


def test_correlate_cves_tomcat_ghostcat() -> None:
    cves, findings = correlate_service_cves("http", "Apache Tomcat", "8.5.40", "10.0.0.1", 8080)
    assert "CVE-2020-1938" in cves
    assert any("Ghostcat" in f.title for f in findings)


def test_correlate_cves_tomcat_put_rce() -> None:
    cves, findings = correlate_service_cves("http", "Apache Tomcat", "7.0.70", "10.0.0.1", 8080)
    assert "CVE-2017-12615" in cves
    assert any("PUT Method JSP" in f.title for f in findings)


def test_correlate_cves_php_cgi_arg_injection() -> None:
    cves, findings = correlate_service_cves("http", "PHP", "8.2.14", "10.0.0.1", 80)
    assert "CVE-2024-4577" in cves
    assert any("CGI Argument Injection" in f.title for f in findings)


def test_correlate_cves_php_zerodium_backdoor() -> None:
    cves, findings = correlate_service_cves("http", "PHP", "8.1.0-dev", "10.0.0.1", 80)
    assert "CVE-2021-3129" in cves
    assert any("Zerodium Backdoor" in f.title for f in findings)


def test_correlate_cves_openssl_heartbleed() -> None:
    cves, findings = correlate_service_cves("ssl", "OpenSSL", "1.0.1f", "10.0.0.1", 443)
    assert "CVE-2014-0160" in cves
    assert any("Heartbleed" in f.title for f in findings)


def test_correlate_cves_iis_http_sys_rce() -> None:
    cves, findings = correlate_service_cves("http", "Microsoft-IIS", "8.5", "10.0.0.1", 80)
    assert "CVE-2015-1635" in cves
    assert any("HTTP.sys" in f.title for f in findings)


def test_correlate_cves_jenkins_cli_read() -> None:
    cves, findings = correlate_service_cves("jenkins", "Jenkins", "2.440", "10.0.0.1", 8080)
    assert "CVE-2024-23897" in cves
    assert any("Jenkins CLI" in f.title for f in findings)


def test_correlate_cves_weblogic_auth_bypass() -> None:
    cves, findings = correlate_service_cves(
        "weblogic", "Oracle WebLogic", "12.2.1.4.0", "10.0.0.1", 7001
    )
    assert "CVE-2020-14882" in cves
    assert any("WebLogic" in f.title for f in findings)


def test_correlate_cves_f5_bigip_rce() -> None:
    cves, findings = correlate_service_cves("http", "F5 BIG-IP", None, "10.0.0.1", 443)
    assert "CVE-2022-1388" in cves
    assert any("iControl REST" in f.title for f in findings)


def test_correlate_cves_unauthenticated_mongodb() -> None:
    cves, findings = correlate_service_cves(
        "mongodb", "MongoDB", "6.0.0", "10.0.0.1", 27017, metadata={"unauthenticated_access": True}
    )
    assert "CWE-306" in cves
    assert any("MongoDB Instance" in f.title for f in findings)


def test_correlate_cves_docker_socket_exposed() -> None:
    cves, findings = correlate_service_cves("docker", "Docker", None, "10.0.0.1", 2375)
    assert "CWE-306" in cves
    assert any("Docker Engine TCP Socket" in f.title for f in findings)


def test_correlate_cves_proftpd_mod_copy() -> None:
    cves, findings = correlate_service_cves("ftp", "ProFTPD", "1.3.5", "10.0.0.1", 21)
    assert "CVE-2015-3306" in cves
    assert any("mod_copy" in f.title for f in findings)
