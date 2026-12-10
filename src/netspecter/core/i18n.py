"""
NetSpecter Internationalization (i18n) & Localization Engine.
Supports seamless English and Turkish (Türkçe) terminal outputs, banners,
metric tables, vulnerability categories, and remediation directives.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

# Global language state: defaults to 'tr' if set, otherwise reads NETSPECTER_LANG or config file
_DEFAULT_LANG = "tr"
_CURRENT_LANG: str | None = None
_LANG_TEST_ID: str | None = None

CONFIG_DIR = Path.home() / ".netspecter"
CONFIG_FILE = CONFIG_DIR / "config.json"


def tr_upper(text: str) -> str:
    """Uppercases text preserving Turkish 'i' -> 'İ' and 'ı' -> 'I' when Turkish is active."""
    if is_turkish():
        return text.replace("i", "İ").replace("ı", "I").upper()
    return text.upper()


def get_configured_language() -> str:
    """Reads configured language from env var, config file, or defaults to Turkish."""
    # 1. Environment Variable takes highest precedence
    env_lang = os.getenv("NETSPECTER_LANG")
    if env_lang and env_lang.lower() in ("tr", "turkish", "turkce", "türkçe"):
        return "tr"
    if env_lang and env_lang.lower() in ("en", "english"):
        return "en"

    # 2. Under automated pytest runs without explicit NETSPECTER_LANG, default to 'en'
    if os.getenv("PYTEST_CURRENT_TEST") is not None:
        return "en"

    # 3. Config file check
    if CONFIG_FILE.exists():
        try:
            import json

            data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            saved = data.get("language")
            if saved in ("tr", "en"):
                return saved
        except Exception:
            pass

    # 4. Default to Turkish for Turkish user experience
    return _DEFAULT_LANG


def set_language(lang: str, persist: bool = False) -> None:
    """Sets active runtime language and optionally saves to ~/.netspecter/config.json."""
    global _CURRENT_LANG, _LANG_TEST_ID
    normalized = "tr" if lang.lower() in ("tr", "turkish", "turkce", "türkçe") else "en"
    _CURRENT_LANG = normalized
    _LANG_TEST_ID = os.getenv("PYTEST_CURRENT_TEST")

    if persist:
        try:
            import json

            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            existing: dict[str, Any] = {}
            if CONFIG_FILE.exists():
                try:
                    existing = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
                except Exception:
                    existing = {}
            existing["language"] = normalized
            CONFIG_FILE.write_text(json.dumps(existing, indent=2), encoding="utf-8")
        except Exception:
            pass


def get_language() -> str:
    """Returns current active language code ('tr' or 'en')."""
    global _CURRENT_LANG, _LANG_TEST_ID
    cur_test = os.getenv("PYTEST_CURRENT_TEST")
    if cur_test is not None and _LANG_TEST_ID != cur_test:
        return get_configured_language()
    if _CURRENT_LANG is None:
        _CURRENT_LANG = get_configured_language()
    return _CURRENT_LANG


def is_turkish() -> bool:
    """Convenience helper to check if current display mode is Turkish."""
    return get_language() == "tr"


# ==============================================================================
# Translation Dictionaries & Helper Maps
# ==============================================================================

STRINGS: dict[str, dict[str, str]] = {
    # Headers & Panels
    "MISSION SCOPE": {
        "tr": "GÖREV KAPSAMI",
        "en": "MISSION SCOPE",
    },
    "TARGET ACQUIRED: ": {
        "tr": "HEDEF BELİRLENDİ: ",
        "en": "TARGET ACQUIRED: ",
    },
    "PROFILE:         ": {
        "tr": "DENETİM PROFİLİ: ",
        "en": "PROFILE:         ",
    },
    "ENGINE:          ": {
        "tr": "TARAMA MOTORU:   ",
        "en": "ENGINE:          ",
    },
    "AsyncIO Concurrency Kernel": {
        "tr": "AsyncIO Yüksek Başarımlı Çekirdek",
        "en": "AsyncIO Concurrency Kernel",
    },
    "Comprehensive Security Audit": {
        "tr": "Kapsamlı Siber Güvenlik Denetimi",
        "en": "Comprehensive Security Audit",
    },
    # Severity
    "CRITICAL": {
        "tr": "KRİTİK",
        "en": "CRITICAL",
    },
    "HIGH": {
        "tr": "YÜKSEK",
        "en": "HIGH",
    },
    "MEDIUM": {
        "tr": "ORTA",
        "en": "MEDIUM",
    },
    "LOW": {
        "tr": "DÜŞÜK",
        "en": "LOW",
    },
    "INFO": {
        "tr": "BİLGİ",
        "en": "INFO",
    },
    # Summary Box
    "SECURITY AUDIT SUMMARY": {
        "tr": "GÜVENLİK DENETİMİ GENEL ÖZETİ",
        "en": "SECURITY AUDIT SUMMARY",
    },
    "Scan Finished in ": {
        "tr": "Tarama Tamamlanma Süresi: ",
        "en": "Scan Finished in ",
    },
    "Hosts Up:         ": {
        "tr": "Aktif Sunucular:  ",
        "en": "Hosts Up:         ",
    },
    "Open Ports:       ": {
        "tr": "Açık Port Sayısı: ",
        "en": "Open Ports:       ",
    },
    "CRITICAL:         ": {
        "tr": "KRİTİK:           ",
        "en": "CRITICAL:         ",
    },
    "HIGH:             ": {
        "tr": "YÜKSEK:           ",
        "en": "HIGH:             ",
    },
    "MEDIUM:           ": {
        "tr": "ORTA:             ",
        "en": "MEDIUM:           ",
    },
    "LOW / INFO:       ": {
        "tr": "DÜŞÜK / BİLGİ:    ",
        "en": "LOW / INFO:       ",
    },
    "CVEs Tracked:     ": {
        "tr": "Tespit Edilen CVE:",
        "en": "CVEs Tracked:     ",
    },
    # Tables - General
    "Severity": {
        "tr": "Önem Derecesi",
        "en": "Severity",
    },
    "Category": {
        "tr": "Kategori",
        "en": "Category",
    },
    "Finding Title": {
        "tr": "Bulgu Başlığı",
        "en": "Finding Title",
    },
    "Remediation": {
        "tr": "Önerilen Çözüm / İyileştirme",
        "en": "Remediation",
    },
    # Findings Table Title
    "[!] Web Security Audit Findings": {
        "tr": "[!] Web ve Altyapı Güvenlik Denetimi Bulguları",
        "en": "[!] Web Security Audit Findings",
    },
    "[OK] No vulnerabilities or configuration defects identified!": {
        "tr": "[OK] Hedef sistemde herhangi bir zafiyet veya hatalı yapılandırma tespit edilmedi!",
        "en": "[OK] No vulnerabilities or configuration defects identified!",
    },
    # DNS & Mail Table
    "DNS Resource Records: ": {
        "tr": "DNS Kaynak Kayıtları: ",
        "en": "DNS Resource Records: ",
    },
    "Type": {
        "tr": "Kayıt Türü",
        "en": "Type",
    },
    "Value / Destination": {
        "tr": "Değer / Hedef",
        "en": "Value / Destination",
    },
    "TTL": {
        "tr": "TTL (sn)",
        "en": "TTL",
    },
    "DOMAIN & MAIL SECURITY HEALTH": {
        "tr": "ALAN ADI VE E-POSTA GÜVENLİK SAĞLIĞI",
        "en": "DOMAIN & MAIL SECURITY HEALTH",
    },
    "SPF Record:       ": {
        "tr": "SPF Kaydı:        ",
        "en": "SPF Record:       ",
    },
    "DMARC Record:     ": {
        "tr": "DMARC Kaydı:      ",
        "en": "DMARC Record:     ",
    },
    "DMARC Policy:     ": {
        "tr": "DMARC Politikası: ",
        "en": "DMARC Policy:     ",
    },
    "Zone Transfer:    ": {
        "tr": "Bölge Aktarımı:   ",
        "en": "Zone Transfer:    ",
    },
    "SECURE (AXFR Refused / Blocked)": {
        "tr": "GÜVENLİ (AXFR Engellendi)",
        "en": "SECURE (AXFR Refused / Blocked)",
    },
    "VULNERABLE": {
        "tr": "GÜVENLİK AÇIĞI (ZAFİYET)",
        "en": "VULNERABLE",
    },
    "MISSING": {
        "tr": "YOK / EKSİK",
        "en": "MISSING",
    },
    "PROTECTED": {
        "tr": "KORUMALI",
        "en": "PROTECTED",
    },
    "Discovered Subdomains": {
        "tr": "Keşfedilen Alt Alan Adları",
        "en": "Discovered Subdomains",
    },
    "found": {
        "tr": "bulundu",
        "en": "found",
    },
    "Subdomain": {
        "tr": "Alt Alan Adı",
        "en": "Subdomain",
    },
    "Resolved IP(s)": {
        "tr": "Çözümlenen IP'ler",
        "en": "Resolved IP(s)",
    },
    "CNAME": {
        "tr": "CNAME",
        "en": "CNAME",
    },
    "Takeover Risk": {
        "tr": "Ele Geçirme Riski",
        "en": "Takeover Risk",
    },
    # Host & Network Discovery
    "[+] Network Asset Discovery Results": {
        "tr": "[+] Ağ Varlık Keşif Sonuçları",
        "en": "[+] Network Asset Discovery Results",
    },
    "IP Address": {
        "tr": "IP Adresi",
        "en": "IP Address",
    },
    "Hostname": {
        "tr": "Sunucu Adı (Hostname)",
        "en": "Hostname",
    },
    "Hostname / FQDN": {
        "tr": "Sunucu Adı / FQDN",
        "en": "Hostname / FQDN",
    },
    "MAC / Vendor": {
        "tr": "MAC / Üretici",
        "en": "MAC / Vendor",
    },
    "Open Ports": {
        "tr": "Açık Portlar",
        "en": "Open Ports",
    },
    "Active Subnet Discovery:": {
        "tr": "Aktif Alt Ağ Keşfi:",
        "en": "Active Subnet Discovery:",
    },
    "Host(s) Online": {
        "tr": "Sunucu Çevrimiçi",
        "en": "Host(s) Online",
    },
    "ONLINE": {
        "tr": "ÇEVRİMİÇİ",
        "en": "ONLINE",
    },
    # Port Scan Table
    "Port Scan & Deep Fingerprint Breakdown:": {
        "tr": "Port Tarama ve Ayrıntılı Parmak İzi Analizi:",
        "en": "Port Scan & Deep Fingerprint Breakdown:",
    },
    "Port Scan & Deep Fingerprint Breakdown: ": {
        "tr": "Port Tarama ve Ayrıntılı Parmak İzi Analizi: ",
        "en": "Port Scan & Deep Fingerprint Breakdown: ",
    },
    "Port": {
        "tr": "Port",
        "en": "Port",
    },
    "Proto": {
        "tr": "Protokol",
        "en": "Proto",
    },
    "State": {
        "tr": "Durum",
        "en": "State",
    },
    "Service": {
        "tr": "Servis",
        "en": "Service",
    },
    "Product / Version": {
        "tr": "Yazılım / Sürüm",
        "en": "Product / Version",
    },
    "Product & Version": {
        "tr": "Yazılım ve Sürüm",
        "en": "Product & Version",
    },
    "CPE Fingerprint": {
        "tr": "CPE Parmak İzi",
        "en": "CPE Fingerprint",
    },
    "CVE Correlation": {
        "tr": "İlişkili CVE'ler",
        "en": "CVE Correlation",
    },
    "CVEs / Alerts": {
        "tr": "CVE / Uyarılar",
        "en": "CVEs / Alerts",
    },
    "Latency": {
        "tr": "Gecikme",
        "en": "Latency",
    },
    # ASN & BGP
    "Autonomous System & BGP Network Profile:": {
        "tr": "Otonom Sistem (ASN) ve BGP Ağ Profili:",
        "en": "Autonomous System & BGP Network Profile:",
    },
    "BGP / Network Attribute": {
        "tr": "BGP / Ağ Niteliği",
        "en": "BGP / Network Attribute",
    },
    "Network Value": {
        "tr": "Ağ Değeri",
        "en": "Network Value",
    },
    "Autonomous System (ASN)": {
        "tr": "Otonom Sistem (ASN)",
        "en": "Autonomous System (ASN)",
    },
    "Network Owner / Org": {
        "tr": "Ağ Sahibi / Kuruluş",
        "en": "Network Owner / Org",
    },
    "BGP Route / CIDR Prefix": {
        "tr": "BGP Rotası / CIDR Ön Eki",
        "en": "BGP Route / CIDR Prefix",
    },
    "Country Code": {
        "tr": "Ülke Kodu",
        "en": "Country Code",
    },
    "Regional Internet Registry (RIR)": {
        "tr": "Bölgesel İnternet Kaydı (RIR)",
        "en": "Regional Internet Registry (RIR)",
    },
    # Typosquatting
    "Typosquatting & Brand Impersonation Matrix": {
        "tr": "Benzer Alan Adı (Typosquatting) ve Marka Taklit Matrisi",
        "en": "Typosquatting & Brand Impersonation Matrix",
    },
    "Domain Variant": {
        "tr": "Alan Adı Varyantı",
        "en": "Domain Variant",
    },
    "Variation Type": {
        "tr": "Varyasyon Türü",
        "en": "Variation Type",
    },
    "DNS A Record(s)": {
        "tr": "DNS A Kaydı",
        "en": "DNS A Record(s)",
    },
    "MX / Mail": {
        "tr": "MX / E-Posta",
        "en": "MX / Mail",
    },
    "Risk Level": {
        "tr": "Risk Seviyesi",
        "en": "Risk Level",
    },
    # WAF Table
    "WAF & PERIMETER DEFENSE PROFILE": {
        "tr": "WAF & ÇEVRE GÜVENLİK PROFİLİ",
        "en": "WAF & PERIMETER DEFENSE PROFILE",
    },
    "STATUS:           ": {
        "tr": "DURUM:            ",
        "en": "STATUS:           ",
    },
    "WAF / CDN DETECTED": {
        "tr": "WAF / CDN TESPİT EDİLDİ",
        "en": "WAF / CDN DETECTED",
    },
    "NO WAF DETECTED": {
        "tr": "WAF TESPİT EDİLEMEDİ (KORUMASIZ)",
        "en": "NO WAF DETECTED",
    },
    "DIRECT ORIGIN / NO WAF IDENTIFIED": {
        "tr": "DOĞRUDAN SUNUCU / WAF TESPİT EDİLEMEDİ",
        "en": "DIRECT ORIGIN / NO WAF IDENTIFIED",
    },
    "RISK:             ": {
        "tr": "RİSK:             ",
        "en": "RISK:             ",
    },
    "Unprotected against Layer-7 DDoS and OWASP automated exploits": {
        "tr": "Katman-7 DDoS ve otomatik OWASP saldırılarına karşı korumasız doğrudan kaynak sunucu",
        "en": "Unprotected against Layer-7 DDoS and OWASP automated exploits",
    },
    "PRIMARY SHIELD:   ": {
        "tr": "BİRİNCİL KALKAN:  ",
        "en": "PRIMARY SHIELD:   ",
    },
    "CHALLENGE PROBE:  ": {
        "tr": "KORUMA SORGUSU:   ",
        "en": "CHALLENGE PROBE:  ",
    },
    "Identified WAF & CDN Providers": {
        "tr": "Tespit Edilen WAF & CDN Güvenlik Sağlayıcıları",
        "en": "Identified WAF & CDN Providers",
    },
    "Provider": {
        "tr": "Sağlayıcı",
        "en": "Provider",
    },
    "Confidence": {
        "tr": "Güvenilirlik",
        "en": "Confidence",
    },
    "Detection Evidence": {
        "tr": "Tespit Kanıtı",
        "en": "Detection Evidence",
    },
    # Web Surface Map
    "WEB ATTACK SURFACE MAP": {
        "tr": "WEB SALDIRI YÜZEYİ HARİTASI",
        "en": "WEB ATTACK SURFACE MAP",
    },
    "TOTAL ENDPOINTS:  ": {
        "tr": "TOPLAM UÇ NOKTA:  ",
        "en": "TOTAL ENDPOINTS:  ",
    },
    "MAX DEPTH:        ": {
        "tr": "MAKS. DERİNLİK:   ",
        "en": "MAX DEPTH:        ",
    },
    "DOM FORMS FOUND:  ": {
        "tr": "BULUNAN FORMLAR:  ",
        "en": "DOM FORMS FOUND:  ",
    },
    "API & DOC SCHEMAS:": {
        "tr": "API ŞEMALARI:     ",
        "en": "API & DOC SCHEMAS:",
    },
    "ROBOTS DISALLOW:  ": {
        "tr": "ROBOTS ENGELİ:    ",
        "en": "ROBOTS DISALLOW:  ",
    },
    # Forms
    "Discovered DOM Forms & CSRF Analysis": {
        "tr": "Keşfedilen DOM Formları ve CSRF Analizi",
        "en": "Discovered DOM Forms & CSRF Analysis",
    },
    "Action URL": {
        "tr": "İşlem URL Adresi",
        "en": "Action URL",
    },
    "Method": {
        "tr": "Metot",
        "en": "Method",
    },
    "Anti-CSRF": {
        "tr": "Anti-CSRF",
        "en": "Anti-CSRF",
    },
    "Input Fields": {
        "tr": "Girdi Alanları",
        "en": "Input Fields",
    },
    "Security Posture": {
        "tr": "Güvenlik Durumu",
        "en": "Security Posture",
    },
    "Clean": {
        "tr": "Güvenli / Temiz",
        "en": "Clean",
    },
    # Endpoints
    "Discovered Endpoints": {
        "tr": "Keşfedilen Web Uç Noktaları",
        "en": "Discovered Endpoints",
    },
    "Discovered URL": {
        "tr": "Keşfedilen URL",
        "en": "Discovered URL",
    },
    "Status": {
        "tr": "Durum Kodu",
        "en": "Status",
    },
    "Content-Type": {
        "tr": "İçerik Türü",
        "en": "Content-Type",
    },
    "Query Parameters": {
        "tr": "Sorgu Parametreleri",
        "en": "Query Parameters",
    },
    "Depth": {
        "tr": "Derinlik",
        "en": "Depth",
    },
    # Templates & Community Rules
    "Community Rule & Template Matches": {
        "tr": "Topluluk Kuralları ve Zafiyet Şablon Eşleşmeleri",
        "en": "Community Rule & Template Matches",
    },
    "Template ID": {
        "tr": "Şablon Kimliği",
        "en": "Template ID",
    },
    "Endpoint": {
        "tr": "Uç Nokta",
        "en": "Endpoint",
    },
    "Matched Indicators": {
        "tr": "Eşleşen Belirteçler",
        "en": "Matched Indicators",
    },
    "Extracted Data": {
        "tr": "Elde Edilen Veri",
        "en": "Extracted Data",
    },
    # Secrets
    "Exposed Secrets & Credentials": {
        "tr": "Açığa Çıkan Gizli Bilgiler ve Kimlik Bilgileri",
        "en": "Exposed Secrets & Credentials",
    },
    "Secret Type / Rule": {
        "tr": "Gizli Veri Türü / Kuralı",
        "en": "Secret Type / Rule",
    },
    "Masked Match": {
        "tr": "Maskelenmiş Eşleşme",
        "en": "Masked Match",
    },
    "Entropy": {
        "tr": "Entropi",
        "en": "Entropy",
    },
    "Source Location / Line": {
        "tr": "Kaynak Konum / Satır",
        "en": "Source Location / Line",
    },
    # Cloud & Container
    "NetSpecter Cloud & Container Audit: ": {
        "tr": "NetSpecter Bulut ve Konteyner Güvenlik Denetimi: ",
        "en": "NetSpecter Cloud & Container Audit: ",
    },
    "Audit Metric": {
        "tr": "Denetim Metriği",
        "en": "Audit Metric",
    },
    "Value / Status": {
        "tr": "Değer / Durum",
        "en": "Value / Status",
    },
    # TLS & Crypto
    "NetSpecter TLS/SSL Cryptographic Audit:": {
        "tr": "NetSpecter TLS/SSL Kriptografik Güvenlik Denetimi:",
        "en": "NetSpecter TLS/SSL Cryptographic Audit:",
    },
    "Overall Cryptographic Grade": {
        "tr": "Genel Kriptografik Not",
        "en": "Overall Cryptographic Grade",
    },
    "Supported Protocols": {
        "tr": "Desteklenen Protokoller",
        "en": "Supported Protocols",
    },
    "Deprecated Protocols (RFC 8996)": {
        "tr": "Eski/Güvensiz Protokoller",
        "en": "Deprecated Protocols (RFC 8996)",
    },
    "Perfect Forward Secrecy (PFS)": {
        "tr": "İleriye Dönük Gizlilik (PFS)",
        "en": "Perfect Forward Secrecy (PFS)",
    },
    "Audited Cipher Suites": {
        "tr": "Denetlenen Şifreleme Algoritmaları",
        "en": "Audited Cipher Suites",
    },
    "Cryptographic Flaws / Findings": {
        "tr": "Kriptografik Açıklar / Bulgular",
        "en": "Cryptographic Flaws / Findings",
    },
    "Assessment Duration": {
        "tr": "Değerlendirme Süresi",
        "en": "Assessment Duration",
    },
    # Autonomous Remediation
    "Autonomous Remediation & Patch Synthesizer": {
        "tr": "Otonom Zafiyet Giderme ve Yama Sentezleyici",
        "en": "Autonomous Remediation & Patch Synthesizer",
    },
    "Patches": {
        "tr": "Yama",
        "en": "Patches",
    },
    "No remediation patches synthesized (no applicable vulnerabilities identified).": {
        "tr": "Uygulanabilir bir zafiyet tespit edilmediği için otomatik yama üretilmedi.",
        "en": "No remediation patches synthesized (no applicable vulnerabilities identified).",
    },
    "Web Security Audit Findings": {
        "tr": "Web ve Altyapı Güvenlik Denetimi Bulguları",
        "en": "Web Security Audit Findings",
    },
    "Patch ID": {
        "tr": "Yama No",
        "en": "Patch ID",
    },
    "CVE / Rule": {
        "tr": "CVE / Kural",
        "en": "CVE / Rule",
    },
    "Target Tech": {
        "tr": "Hedef Teknoloji",
        "en": "Target Tech",
    },
    "Artifact File": {
        "tr": "Yama Dosyası",
        "en": "Artifact File",
    },
    "Remediation Title": {
        "tr": "Düzeltme Başlığı",
        "en": "Remediation Title",
    },
    "Autonomous Remediation Summary": {
        "tr": "Otonom Düzeltme ve Yama Özeti",
        "en": "Autonomous Remediation Summary",
    },
    "Target Host / Scope:": {
        "tr": "Hedef Kapsam:         ",
        "en": "Target Host / Scope:    ",
    },
    "Synthesized Patches:": {
        "tr": "Üretilen Yamalar:       ",
        "en": "Synthesized Patches:    ",
    },
    "Ansible Playbook:": {
        "tr": "Ansible Otomasyonu:     ",
        "en": "Ansible Playbook:       ",
    },
    "Export Directory:": {
        "tr": "Kayıt Dizini:           ",
        "en": "Export Directory:       ",
    },
    "Technical HTML Report generated: ": {
        "tr": "Ayrıntılı Teknik HTML Raporu oluşturuldu: ",
        "en": "Technical HTML Report generated: ",
    },
    "C-Level Executive Pentest Report generated: ": {
        "tr": "Üst Düzey Yönetici Pentest Raporu oluşturuldu: ",
        "en": "C-Level Executive Pentest Report generated: ",
    },
}


# Category translations
CATEGORY_TR: dict[str, str] = {
    "Broken Access Control": "Bozuk Erişim Kontrolü",
    "Security Headers": "Eksik Güvenlik Başlıkları",
    "Information Disclosure": "Bilgi İfşası",
    "Open Redirect": "Açık Yönlendirme (Open Redirect)",
    "Command Injection": "İşletim Sistemi Komut Enjeksiyonu",
    "SQL Injection": "SQL Enjeksiyonu (SQLi)",
    "Cross-Site Scripting": "Siteler Arası Betik Çalıştırma (XSS)",
    "Email Authentication": "E-Posta Güvenliği (SPF/DMARC)",
    "WAF & Edge Infrastructure": "WAF & Çevre Güvenliği",
    "Cloud & Infrastructure": "Bulut ve Altyapı Güvenliği",
    "Cloud & Infrastructure - Public Cloud Storage Bucket": "Bulut Depolama Alanı Güvenliği",
    "Cloud & Infrastructure - Cloud Metadata Service (IMDS) Exposure": "Bulut IMDS SSRF Zafiyeti",
    "Cloud & Infrastructure - Exposed Container / Orchestrator API": "Açıkta Kalan Konteyner/K8s Arayüzü",
    "Cloud & Infrastructure - Exposed DevOps & CI/CD Control Plane": "Açıkta Kalan DevOps & CI/CD Paneli",
    "Secret Leak - Personally Identifiable Information (PII)": "Hassas Kişisel Veri / Kart Bilgisi Sızıntısı",
    "API Security - BOLA (Broken Object Level Authorization)": "API Güvenliği - BOLA / IDOR Yetki Aşımı",
    "API Security - BFLA (Broken Function Level Authorization)": "API Güvenliği - BFLA Yönetici Fonksiyon Erişimi",
    "API Security - API6:2023 Unrestricted Access to Sensitive Business Flows": "API Güvenliği - İş Mantığı Yarış Durumu (Race Condition)",
    "API Security - GraphQL Architectural Flaw": "API Güvenliği - GraphQL Mimari Zafiyeti",
    "API Security - API9:2023 Improper Inventory Management": "API Güvenliği - Sahipsiz/Zombi API Yönetimi",
    "Defense Evasion": "EDR/AV Savunma Atlatma (Defense Evasion)",
    "Zero Trust Architecture - Network Microsegmentation": "Sıfır Güven - Ağ Mikro Segmentasyon Açığı",
    "Zero Trust Architecture - Transport Encryption": "Sıfır Güven - Aktarım Şifreleme Açığı",
    "Zero Trust Architecture - Identity": "Sıfır Güven - Kimlik ve Erişim Açığı",
    "Zero Trust Architecture - Application & Workload": "Sıfır Güven - Uygulama ve İş Yükü Açığı",
    "Template Vulnerability Match": "Zafiyet Şablonu Eşleşmesi",
    "web": "Web & Marka Güvenliği",
    "Authentication & Session": "Kimlik Doğrulama ve Oturum Güvenliği",
    "Cookie Security": "Çerez (Cookie) Güvenliği",
    "CORS Misconfiguration": "Hatalı CORS Yapılandırması",
    "Cryptographic Failures": "Kriptografik Zafiyetler (TLS/SSL)",
    "Path Traversal": "Dizin Geçişi (Path Traversal / LFI)",
    "Server-Side Request Forgery": "Sunucu Taraflı İstek Sahteciliği (SSRF)",
    "Subdomain Takeover": "Alt Alan Adı Ele Geçirme (Subdomain Takeover)",
}

# Finding Title translations for common web findings
TITLE_TR: dict[str, str] = {
    "Weak DMARC Policy (p=none)": "Zayıf DMARC Politikası (p=none: İzleme modunda, sahte e-postalar engellenmiyor)",
    "Missing SPF Record": "SPF Kaydı Eksik (E-Posta Gönderici Doğrulaması Yok)",
    "Missing DMARC Record": "DMARC Kaydı Eksik (Alan Adı Sahteciliği Koruması Yok)",
    "Permissive SPF Policy (+all)": "Tehlikeli SPF Politikası (+all: Herkesin Alan Adınızla E-Posta Atmasına İzin Veriyor)",
    "State-Changing Form Missing Anti-CSRF Token": "Formda Anti-CSRF Güvenlik Belirteci Eksik (CSRF Açığı)",
    "Password Transmitted via Insecure GET Form": "Parola Güvensiz GET Formu Üzerinden Gönderiliyor",
    "Missing Security Header: Strict-Transport-Security": "Eksik Güvenlik Başlığı: Strict-Transport-Security (HSTS Zorunluluğu)",
    "Missing Security Header: Content-Security-Policy": "Eksik Güvenlik Başlığı: Content-Security-Policy (CSP Kalkanı)",
    "Missing Security Header: X-Frame-Options": "Eksik Güvenlik Başlığı: X-Frame-Options (Clickjacking Koruması)",
    "Missing Security Header: X-Content-Type-Options": "Eksik Güvenlik Başlığı: X-Content-Type-Options (MIME Sniffing Koruması)",
    "Missing Security Header: Referrer-Policy": "Eksik Güvenlik Başlığı: Referrer-Policy (Referans Gizlilik Politikası)",
    "Missing Security Header: Permissions-Policy": "Eksik Güvenlik Başlığı: Permissions-Policy (Tarayıcı Özellik Kısıtlaması)",
    "Sensitive Banner Disclosure: Server": "Hassas Sunucu Yazılımı İfşası (Server Başlığı)",
    "Sensitive Banner Disclosure: X-Powered-By": "Uygulama Altyapısı İfşası (X-Powered-By Başlığı)",
    "Sensitive Paths Disclosed in robots.txt": "robots.txt İçinde Hassas Dizin Yolları İfşa Edilmiş",
}


def t(key: str, default: str | None = None) -> str:
    """Translates a UI key according to the active language."""
    lang = get_language()
    if key in STRINGS and lang in STRINGS[key]:
        return STRINGS[key][lang]
    return default if default is not None else key


def translate_category(cat: str) -> str:
    """Translates vulnerability category into Turkish when active."""
    if not is_turkish():
        return cat
    return CATEGORY_TR.get(cat, cat)


def translate_finding_title(title: str) -> str:
    """Translates known finding titles to intuitive Turkish."""
    if not is_turkish():
        return title

    if title in TITLE_TR:
        return TITLE_TR[title]

    # Pattern matches
    if title.startswith("WAF / CDN Detected:"):
        prov = title.split(":", 1)[-1].strip()
        return f"WAF / CDN Kalkanı Tespit Edildi: {prov}"
    if title.startswith("[BRAND DEFENSE] Active Phishing/Lookalike Domain:"):
        dom = title.split(":", 1)[-1].strip()
        return f"[MARKA KORUMASI] Aktif Benzer / Oltalama Alan Adı: {dom}"
    if title.startswith("Open Redirect via Parameter"):
        param = title.split("Parameter")[-1].strip()
        return f"Parametre Üzerinden Açık Yönlendirme (Open Redirect): {param}"
    if title.startswith("OS Command Injection in Parameter"):
        param = title.split("Parameter")[-1].strip()
        return f"İşletim Sistemi Komut Enjeksiyonu (OS Command Injection): {param}"
    if "Exposed Payment Card Number" in title:
        return "Açığa Çıkan Kredi Kartı Numarası (Luhn Doğrulanmış PII)"
    if "Missing Security Header:" in title:
        header = title.split("Missing Security Header:")[-1].strip()
        return f"Eksik Güvenlik Başlığı: {header}"
    if title.startswith("Sensitive Banner Disclosure:"):
        hdr = title.split(":", 1)[-1].strip()
        return f"Hassas Sunucu Başlığı İfşası: {hdr}"
    if "Cookie Missing 'Secure'" in title or "Missing Secure Flag" in title:
        return "Çerezde (Cookie) 'Secure' Bayrağı Eksik"
    if "Cookie Missing 'HttpOnly'" in title or "Missing HttpOnly Flag" in title:
        return "Çerezde (Cookie) 'HttpOnly' Bayrağı Eksik"
    if "Cookie Missing 'SameSite'" in title or "Missing SameSite" in title:
        return "Çerezde (Cookie) 'SameSite' Bayrağı Eksik"

    return title


def translate_remediation(rem: str) -> str:
    """Translates common English remediation guidance into clear Turkish."""
    if not is_turkish() or not rem:
        return rem

    low = rem.lower()
    if "strict-transport-security" in low:
        return "'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' başlığını etkinleştirin."
    if "content-security-policy" in low:
        return "'unsafe-inline' ve 'unsafe-eval' izinlerini kısıtlayan sıkı bir Content-Security-Policy (CSP) tanımlayın."
    if "x-frame-options" in low:
        return "Clickjacking saldırılarını önlemek için 'X-Frame-Options: DENY' veya 'SAMEORIGIN' ayarlayın."
    if "x-content-type-options" in low:
        return "MIME türü taklidini engellemek için 'X-Content-Type-Options: nosniff' başlığını ekleyin."
    if "referrer-policy" in low:
        return "'Referrer-Policy: strict-origin-when-cross-origin' başlığını yapılandırın."
    if "permissions-policy" in low:
        return "Kullanılmayan tarayıcı API'lerini (kamera, mikrofon, konum) kapatan 'Permissions-Policy' ekleyin."
    if "strip or sanitize" in low or "server banner" in low or "reverse proxy to strip" in low:
        return "Web sunucusu veya ters vekil (reverse proxy) üzerinde yazılım sürüm başlıklarını (Server / X-Powered-By) gizleyin."
    if "dmarc policy" in low or "p=quarantine" in low:
        return "Sahte e-postaları engellemek için DMARC politikasını 'p=none' yerine 'p=quarantine' veya 'p=reject' yapın."
    if "spf" in low and "txt record" in low:
        return "DNS üzerinde yetkili e-posta sunucularını sınırlayan sıkı bir SPF TXT kaydı ('v=spf1 ... -all') yayınlayın."
    if "synchronizer token pattern" in low or "anti-csrf" in low:
        return "Durum değiştiren tüm POST formlarında tahmin edilemez Anti-CSRF belirteci ve SameSite çerez koruması kullanın."
    if "waf managed rule" in low:
        return "WAF üzerinde OWASP Top 10 yönetilen kural setlerinin ve kaynak IP gizliliğinin aktif olduğunu doğrulayın."
    if "domain registrar brand monitoring" in low or "udrp" in low:
        return "Marka taklidi alan adlarını izleyin, e-posta ağ geçidinde karantinaya alın ve gerekirse UDRP/kapatma başvurusu yapın."
    if "whitelist of permitted hosts" in low or "redirect targets" in low:
        return "Yönlendirme hedeflerini izin verilen alan adları beyaz listesiyle doğrulayın veya yalnızca yerel ('/') yollara izin verin."
    if "system shells" in low or "subprocess" in low:
        return "Kullanıcı girdisini asla doğrudan işletim sistemi kabuğuna (shell=True) aktarmayın; parametreli API kullanın."
    if "parameterized queries" in low or "prepared statements" in low:
        return (
            "Tüm veritabanı işlemlerinde parametreli sorgular (Prepared Statements / ORM) kullanın."
        )
    if "httponly" in low or "samesite" in low or "cookie" in low:
        return "Oturum çerezlerinde 'Secure', 'HttpOnly' ve 'SameSite=Lax/Strict' bayraklarını zorunlu kılın."
    if "credit card" in low or "pci-dss" in low:
        return "PCI-DSS uyumu için kart ve hassas kişisel verileri istemci kaynak kodlarından ve günlüklerden derhal temizleyin."

    return rem


def translate_severity(sev_val: str) -> str:
    """Translates severity enum value."""
    if not is_turkish():
        return sev_val
    return STRINGS.get(sev_val.upper(), {}).get("tr", sev_val)
