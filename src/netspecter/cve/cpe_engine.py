"""
NetSpecter Common Platform Enumeration (CPE 2.3) Inference Engine.
Translates raw service banners, HTTP headers, and protocol responses into
standardized NIST CPE identifiers and normalized vendor/product keys.
"""

from __future__ import annotations

import re

from netspecter.cve.models import CpeIdentifier


class CpeEngine:
    """Intelligent banner-to-CPE normalization and inference engine."""

    # Normalization dictionary for common vendors and products
    # Map raw product tokens to (vendor, product, default_part)
    KNOWN_PRODUCT_MAP: dict[str, tuple[str, str, str]] = {
        # Web Servers
        "apache": ("apache", "http_server", "a"),
        "http_server": ("apache", "http_server", "a"),
        "httpd": ("apache", "http_server", "a"),
        "nginx": ("nginx", "nginx", "a"),
        "microsoft-iis": ("microsoft", "iis", "a"),
        "iis": ("microsoft", "iis", "a"),
        "lighttpd": ("lighttpd", "lighttpd", "a"),
        "caddy": ("caddyserver", "caddy", "a"),
        "litespeed": ("litespeedtech", "litespeed_web_server", "a"),
        "openresty": ("openresty", "openresty", "a"),
        "gunicorn": ("gunicorn", "gunicorn", "a"),
        "werkzeug": ("palletsprojects", "werkzeug", "a"),
        "envoy": ("envoyproxy", "envoy", "a"),
        "traefik": ("traefik", "traefik", "a"),
        "haproxy": ("haproxy", "haproxy", "a"),
        # App Servers & Frameworks
        "tomcat": ("apache", "tomcat", "a"),
        "apache tomcat": ("apache", "tomcat", "a"),
        "weblogic": ("oracle", "weblogic_server", "a"),
        "weblogic_server": ("oracle", "weblogic_server", "a"),
        "websphere": ("ibm", "websphere_application_server", "a"),
        "spring": ("vmware", "spring_framework", "a"),
        "spring_boot": ("vmware", "spring_boot", "a"),
        "struts": ("apache", "struts", "a"),
        "struts2": ("apache", "struts", "a"),
        # Languages & Runtimes
        "php": ("php", "php", "a"),
        "node.js": ("nodejs", "node.js", "a"),
        "nodejs": ("nodejs", "node.js", "a"),
        "python": ("python", "python", "a"),
        "openssl": ("openssl", "openssl", "a"),
        # Applications & CMS
        "wordpress": ("wordpress", "wordpress", "a"),
        "drupal": ("drupal", "drupal", "a"),
        "joomla": ("joomla", "joomla", "a"),
        "confluence": ("atlassian", "confluence", "a"),
        "jira": ("atlassian", "jira", "a"),
        "gitlab": ("gitlab", "gitlab", "a"),
        "jenkins": ("jenkins", "jenkins", "a"),
        "grafana": ("grafana", "grafana", "a"),
        "kibana": ("elastic", "kibana", "a"),
        # Databases
        "redis": ("redis", "redis", "a"),
        "mysql": ("oracle", "mysql", "a"),
        "mariadb": ("mariadb", "mariadb", "a"),
        "postgresql": ("postgresql", "postgresql", "a"),
        "postgres": ("postgresql", "postgresql", "a"),
        "mongodb": ("mongodb", "mongodb", "a"),
        "elasticsearch": ("elastic", "elasticsearch", "a"),
        "memcached": ("memcached", "memcached", "a"),
        # Network Services & Daemons
        "openssh": ("openbsd", "openssh", "a"),
        "ssh": ("openbsd", "openssh", "a"),
        "vsftpd": ("vsftpd_project", "vsftpd", "a"),
        "proftpd": ("proftpd", "proftpd", "a"),
        "pure-ftpd": ("pureftpd", "pure-ftpd", "a"),
        "samba": ("samba", "samba", "a"),
        "smb": ("samba", "samba", "a"),
        "exim": ("exim", "exim", "a"),
        "postfix": ("postfix", "postfix", "a"),
        "rdp": ("microsoft", "remote_desktop_protocol", "a"),
        "docker": ("docker", "docker", "a"),
        "f5": ("f5", "big-ip_access_policy_manager", "a"),
        "big-ip": ("f5", "big-ip_access_policy_manager", "a"),
    }

    @classmethod
    def clean_version(cls, raw_version: str | None) -> str | None:
        """Strips Linux distribution suffixes like -ubuntu0.1, -1~deb10u1 from version strings."""
        if not raw_version:
            return None
        v = raw_version.strip()
        # Remove leading product token e.g. nginx/1.18.0 -> 1.18.0
        v = re.sub(r"^[a-zA-Z0-9_\-]+/", "", v)
        # Remove Debian package revision with tilde: e.g. 1.18.0-1~deb10u1 -> 1.18.0
        v = re.split(r"-\d*~", v)[0]
        # Remove Debian/Ubuntu/CentOS/Alpine distro additions: e.g. 2.4.41 (Ubuntu), 8.9p1-3ubuntu0.10 -> 8.9p1
        v = re.split(
            r"[\s\(\+\-~]\d*(?:ubuntu|deb|centos|el\d|amzn|alpine|rhel)", v, flags=re.IGNORECASE
        )[0]
        # Clean trailing punctuation and whitespace
        v = v.strip().rstrip("-._").strip()
        # Ensure it has at least digits
        if not re.search(r"\d", v):
            return None
        return v

    @classmethod
    def infer_cpe(
        cls,
        service_name: str,
        product: str | None = None,
        version: str | None = None,
        banner: str | None = None,
    ) -> CpeIdentifier | None:
        """
        Infers a canonical CPE 2.3 identifier from available network telemetry.
        """
        norm_product = (product or "").lower().strip()
        norm_srv = (service_name or "").lower().strip()
        cleaned_ver = cls.clean_version(version)

        # 1. Direct match in dictionary
        match_tuple = cls.KNOWN_PRODUCT_MAP.get(norm_product) or cls.KNOWN_PRODUCT_MAP.get(norm_srv)

        # 2. If not found, try partial match in product string
        if not match_tuple and norm_product:
            for key, val in cls.KNOWN_PRODUCT_MAP.items():
                if key in norm_product:
                    match_tuple = val
                    break

        # 3. If still not found, inspect banner string
        if not match_tuple and banner:
            banner_lower = banner.lower()
            for key, val in cls.KNOWN_PRODUCT_MAP.items():
                if key in banner_lower:
                    match_tuple = val
                    if not cleaned_ver:
                        # Attempt to extract version following key
                        pattern = rf"{re.escape(key)}[/\s_-]*v?(\d+\.[\w\.\-]+)"
                        m = re.search(pattern, banner_lower)
                        if m:
                            cleaned_ver = cls.clean_version(m.group(1))
                    break

        if match_tuple:
            vendor, prod_name, part = match_tuple
            return CpeIdentifier(
                part=part,
                vendor=vendor,
                product=prod_name,
                version=cleaned_ver,
            )

        # Fallback generic CPE if product string exists
        if norm_product:
            safe_vendor = re.sub(r"[^\w\-]", "_", norm_product)
            return CpeIdentifier(
                part="a",
                vendor=safe_vendor,
                product=safe_vendor,
                version=cleaned_ver,
            )

        return None
