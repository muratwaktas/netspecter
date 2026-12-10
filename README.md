# NetSpecter ⚡

**[🇬🇧 English](README.md) | [🇹🇷 Türkçe Dokümantasyon](README.tr.md)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python Version](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![Tests: Pytest](https://img.shields.io/badge/tests-pytest-green.svg)](https://docs.pytest.org/)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%20Aligned-orange.svg)](https://owasp.org/www-project-top-ten/)
[![SARIF v2.1.0](https://img.shields.io/badge/SARIF-GitHub%20Security%20Ready-purple.svg)](https://sarifweb.azurewebsites.net/)

> **Next-Generation Network Discovery, High-Speed Port Auditing & OWASP Web Security Assessment Suite.**

NetSpecter is a modular, asynchronous cybersecurity auditing framework engineered in Python 3.12+. Built with an `asyncio` concurrency kernel, it empowers system administrators, security engineers, and DevOps teams to discover active network assets, identify open services and software banners, perform non-destructive OWASP web security audits, and generate rich, actionable intelligence reports.

---

## 🎯 Key Capabilities

- **📡 Network & Asset Discovery**:
  - High-throughput asynchronous TCP & ICMP sweeps across single IPs, CIDR subnets (e.g., `192.168.1.0/24`), and host ranges.
  - Layer-2 ARP discovery with MAC address OUI vendor resolution (Raspberry Pi, Cisco, Apple, Dell, VMware, etc.).
- **🔍 Port Scanning & Service Fingerprinting**:
  - Ultra-fast non-blocking TCP connect scanner with customizable port profiles (`top20`, `top100`, `all`, custom ranges).
  - Active protocol banner grabbing for HTTP, HTTPS, SSH, FTP, SMTP, MySQL, and Redis.
  - Heuristic Operating System inference via IP packet TTL and TCP stack profiling.
- **🌐 OWASP Web Security & Configuration Audit**:
  - **Security Headers**: Analyzes HSTS, Content-Security-Policy (CSP), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.
  - **Session & Cookie Security**: Audits `Secure`, `HttpOnly`, and `SameSite` flags.
  - **Cryptography & TLS**: Evaluates certificate expiration, Subject Alternative Names (SAN), self-signed certificates, and deprecated TLS protocol versions (TLS 1.0/1.1).
  - **CORS Misconfiguration**: Detects arbitrary origin reflection with credentials and `null` origin trust.
  - **Information Disclosure**: Audits unintentionally exposed `.git/HEAD`, `.env`, `robots.txt`, and server diagnostic endpoints.
- **📊 Multi-Format Reporting Engine**:
  - **Interactive Dark-Mode HTML Report**: Self-contained, responsive report featuring metric cards, severity breakdown, search filtering, and remediation guides.
  - **OASIS SARIF v2.1.0**: Direct integration with **GitHub Advanced Security** code scanning alerts.
  - **Structured JSON**: Formatted output for CI/CD pipelines and SIEM ingestion.

---

## 🏗️ Architecture Overview

```mermaid
graph TD
    CLI[NetSpecter CLI Engine] --> Discovery[Discovery Module]
    CLI --> Scanner[Port Scanner Module]
    CLI --> DNSModule[DNS Intelligence Module]
    CLI --> WAFModule[WAF & CDN Fingerprinter]
    CLI --> CrawlerModule[Web Attack Surface Crawler]
    CLI --> WebAudit[Web Audit Engine]
    CLI --> TemplateEngine[Template Engine]
    CLI --> FuzzModule[Active Injection Fuzzer]
    CLI --> ApiModule[OWASP API Security Auditor]
    CLI --> SecretModule[High-Precision Secret & Token Hunter]
    CLI --> Reporters[Reporting Engine]

    Discovery --> Ping[Async TCP/ICMP Sweeper]
    Discovery --> ARP[Scapy Layer-2 ARP Engine]
    Discovery --> Vendor[MAC OUI Resolver]

    Scanner --> TCPScan[Non-Blocking TCP Kernel]
    Scanner --> Banner[Service Banner Grabber]
    Scanner --> OS[TTL OS Fingerprinter]

    DNSModule --> Records[DNS Records & Anti-Spoofing SPF/DMARC]
    DNSModule --> CrtSh[Certificate Transparency Subdomain Recon]
    ResilientTransport[Resilient HTTP/2 Engine] --> Backoff[Adaptive 429/503 Backoff & Retry]
    ResilientTransport --> AuthHeaders[Session & Token Auth Injection]
    ResilientTransport --> ProxyRotator[Upstream HTTP/SOCKS Proxy]

    WAFModule --> ResilientTransport
    CrawlerModule --> ResilientTransport
    WebAudit --> ResilientTransport
    TemplateEngine --> ResilientTransport
    FuzzModule --> ResilientTransport

    CrawlerModule --> FuzzModule[Automated Attack Surface Handoff]

    FuzzModule[Active Injection & Vulnerability Fuzzer] --> SQLiCheck[SQL Syntax Error & Differential Scanner]
    FuzzModule --> XSSCheck[Reflected XSS Canary Token Scanner]
    FuzzModule --> LFICheck[Path Traversal & LFI File Scanner]
    FuzzModule --> RedirectCheck[Unvalidated Open Redirection Scanner]

    ApiModule[OWASP API Security Auditor] --> OpenApiParser[OpenAPI 3.x & Swagger 2.0 Parser]
    ApiModule --> GraphQLParser[GraphQL Schema Parser]
    ApiModule --> ContractAuditor[OWASP API Top 10 Rule Engine]
    ApiModule --> ApiLiveProber[Live Unauthenticated Exposure Prober]
    ApiModule --> ResilientTransport

    SecretModule[Secret & Credential Hunter] --> RegexSignatures[Cloud, SaaS, DB & Key Signatures]
    SecretModule --> ShannonEntropy[Shannon Information Entropy Analyzer]
    SecretModule --> LuhnValidator[Payment Card Mod-10 Checksum]
    SecretModule --> ResilientTransport
    CrawlerModule --> SecretModule[Discovered Asset & Script Handoff]

    CloudModule[Cloud & Container Auditor] --> BucketRecon[AWS S3 / GCS / Azure Permutations]
    CloudModule --> ContainerAudit[Docker, K8s API, Kubelet & etcd Daemons]
    CloudModule --> IMDSAudit[AWS IMDSv1/v2, GCP & Azure Metadata SSRF]
    CloudModule --> JwtAuditor[Alg:none, Weak HMAC Dictionary & Claim Leaks]
    CloudModule --> ResilientTransport

    CryptoModule[TLS & Cryptography Auditor] --> ProtocolProbe[TLS 1.0-1.3 Version Prober & RFC 8996]
    CryptoModule --> CipherEval[AEAD / PFS / SWEET32 / BEAST / RC4 Analyzer]
    CryptoModule --> CertAuditor[X.509 PKI Chain, Validity & SAN Inspector]
    CryptoModule --> GradeEngine[Automated SSL Labs Letter Grading A+ to F]

    TemplateEngine[Community YAML Template Engine] --> RuleLoader[Pydantic YAML Loader & Filter]
    TemplateEngine --> MatcherEval[Word, Regex & Status Matchers]
    TemplateEngine --> ExtractorEval[Dynamic Regex Token Extractors]

    DNSModule --> AXFR[DNS Zone Transfer Auditor]
    DNSModule --> Takeover[Subdomain Takeover Auditor]

    WAFModule --> WAFDetect[Multi-Vector Signature Matrix]
    WAFModule --> ActiveProbe[Active Challenge Provocation]
    WAFModule --> OriginBypass[Origin IP Leakage Analysis]

    CrawlerModule --> HTMLParser[DOM Form & Link Extractor]
    CrawlerModule --> CSRFCheck[Anti-CSRF & Method Auditor]
    CrawlerModule --> ApiProber[Swagger/GraphQL/Actuator Prober]
    CrawlerModule --> RobotsTxt[Robots.txt Disallow Auditor]

    WebAudit --> Headers[OWASP Headers Auditor]
    WebAudit --> Cookies[Cookie Security Analyzer]
    WebAudit --> TLS[TLS/SSL Cert Auditor]
    WebAudit --> CORS[CORS Misconfig Auditor]
    WebAudit --> Disclosure[Sensitive Path Auditor]

    Reporters --> HTML[Interactive HTML Report]
    Reporters --> SARIF[GitHub SARIF v2.1.0]
    Reporters --> JSON[Structured JSON Engine]
```

---

## 🚀 Installation

NetSpecter is packaged using modern standard packaging and can be installed via `uv`, `pip`, or Docker.

### Option 1: Fast Setup via `uv` (Recommended)

```bash
# Clone the repository
git clone https://github.com/muratwaktas/netspecter.git
cd netspecter

# Sync virtual environment and dependencies
uv sync

# Run NetSpecter
uv run netspecter --help
```

### Option 2: Standard Python Virtualenv

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows:
.venv\Scripts\activate

pip install -e .
netspecter --help
```

### Option 3: Docker Container

```bash
# Build the container
docker build -t netspecter:latest .

# Run scan
docker run --rm netspecter:latest scan scanme.nmap.org --ports top20
```

---

## 💻 CLI Usage Manual

NetSpecter provides **35+ modular operational CLI commands** and a real-time **Web SOC Dashboard**:

### 1. Network Host Discovery (`discover`)
Discovers active hosts across subnets or IP ranges.

```bash
# Sweep a local subnet
netspecter discover 192.168.1.0/24

# Perform Layer-2 ARP discovery
netspecter discover 192.168.1.0/24 --arp

# Export results to JSON
netspecter discover 10.0.0.1-50 --json discovery.json
```

### 2. High-Speed Port Auditing (`scan`)
Scans TCP ports and fingerprints software services.

```bash
# Scan Top 20 most frequent ports
netspecter scan scanme.nmap.org --ports top20

# Scan Top 100 ports with custom concurrency
netspecter scan 192.168.1.1 --ports top100 --concurrency 250

# Scan custom port ranges and export HTML report
netspecter scan 192.168.1.100 --ports "80,443,8000-8088" --html scan_report.html
```

### 3. DNS Intelligence & Subdomain Recon (`dns`)
Performs deep DNS audits, anti-spoofing SPF/DMARC checks, zone transfer tests, and passive subdomain enumeration.

```bash
# Audit DNS records, SPF, and DMARC
netspecter dns example.com

# Enumerate subdomains via Certificate Transparency and export HTML report
netspecter dns example.com --html dns_report.html --json dns_report.json
```

### 4. WAF & CDN Fingerprinting (`waf`)
Fingerprints edge Web Application Firewalls and CDNs (Cloudflare, AWS WAF, Akamai, Imperva, Fastly, F5, ModSecurity, etc.), performs active provocation checks, and scans historical records for origin IP leaks.

```bash
# Passive WAF & CDN detection
netspecter waf https://example.com

# Active challenge probe + Origin IP leak check + HTML/JSON export
netspecter waf https://example.com --active --check-origin --html waf_report.html --json waf_report.json
```

### 5. Web Attack Surface Crawler (`crawl`)
Asynchronously crawls target endpoints, discovers internal links and API routes, extracts DOM forms, audits for missing Anti-CSRF tokens and insecure GET transmission of credentials, and probes for exposed Swagger/OpenAPI and GraphQL schema introspection.

```bash
# Asynchronously crawl target website (depth 2, max 50 URLs)
netspecter crawl https://example.com

# Authenticated crawl with session cookies, custom headers, and proxy
netspecter crawl https://example.com -d 3 -m 100 \
  -H "Authorization: Bearer <JWT_TOKEN>" \
  -C "sessionid=xyz123; role=admin" \
  --proxy "http://127.0.0.1:8080" \
  --html crawl_report.html --json crawl_report.json
```

### 6. OWASP Web Security Audit (`audit`)
Performs passive and non-destructive active web security auditing across HTTP/2 multiplexed streams, with intelligent exponential backoff on HTTP 429 rate limits and 503 service throttling.

```bash
# Standard web security audit
netspecter audit https://example.com

# Authenticated enterprise audit with GitHub SARIF output
netspecter audit https://example.com \
  -H "X-API-Key: secret_key" \
  -C "auth_token=eyJhbGciOi..." \
  --retries 5 \
  --html audit.html --sarif report.sarif
```

### 7. Declarative YAML Security Templates (`template`)
Evaluates ProjectDiscovery Nuclei-style community and custom YAML templates against targets with word, regex, and status matchers, dynamic token extraction, and variable interpolation (`{{BaseURL}}`, `{{Hostname}}`, etc.).

```bash
# List all available built-in vulnerability templates
netspecter template list

# Filter available templates by tag
netspecter template list -t exposure

# Execute all high and critical templates against target
netspecter template run https://example.com -s high -s critical

# Run specific tags with proxy, custom headers, and HTML/SARIF output
netspecter template run https://example.com \
  -t exposure -t misconfig \
  --proxy "http://127.0.0.1:8080" \
  --html template_report.html --sarif template_report.sarif
```

### 8. Active Web Vulnerability & Injection Fuzzer (`fuzz`)
Actively audits URL parameters and DOM forms using non-destructive verification for SQL Injection (SQLi), Reflected Cross-Site Scripting (XSS), Path Traversal / LFI, and Unvalidated Open Redirects.

```bash
# Directly fuzz parameterized URL
netspecter fuzz "https://example.com/search?query=test&cat=1"

# Crawl website first to discover forms & endpoints, then audit for SQLi and XSS
netspecter fuzz https://example.com --crawl -d 2 -M sqli,xss \
  -H "Authorization: Bearer <TOKEN>" \
  --html fuzz_report.html --sarif fuzz_report.sarif
```

### 9. OWASP API Security Top 10 Contract Auditor (`api`)
Audits REST OpenAPI 3.x, Swagger 2.0 (JSON/YAML), and GraphQL schemas against the **OWASP API Security Top 10 (2023)** standard, with optional non-destructive live verification probing for unauthenticated data leakage and debug stack traces.

```bash
# Audit a local OpenAPI specification file (offline contract validation)
netspecter api audit openapi.json --no-live

# Audit remote Swagger specification with live endpoint verification probes
netspecter api audit https://api.example.com/swagger.json --live

# Auto-discover OpenAPI specifications on target domain and generate GitHub SARIF
netspecter api audit https://example.com \
  -H "Authorization: Bearer <TOKEN>" \
  --html api_report.html --sarif api_report.sarif
```

### 10. High-Precision Secret, Token & PII Hunter (`secret`)
Scans web responses, JavaScript bundles, API payloads, and local files for hardcoded cloud credentials (AWS, GCP, Azure), developer tokens (GitHub, GitLab, NPM, PyPI), SaaS keys (Stripe, Slack, OpenAI, Telegram), database connection URIs, cryptographic private keys (RSA/EC/OpenSSH/PGP), and Luhn-validated payment card PII. Employs mathematical Shannon entropy filtering and example dummy blocklists to eliminate false positives.

```bash
# Scan a single URL or JavaScript bundle
netspecter secret scan https://example.com/assets/app.js

# Crawl website first to discover all scripts and sub-pages, then hunt for secrets
netspecter secret scan https://example.com --crawl -d 2 \
  -H "Authorization: Bearer <TOKEN>" \
  --html secrets_report.html --sarif secrets_report.sarif

# Scan a local configuration file or repository directory
netspecter secret scan /path/to/project/.env --json secrets.json
```

### 11. Cloud, Container & Identity Security Auditor (`cloud`)
Audits public cloud storage bucket permissions (Amazon S3, Google Cloud Storage, Azure Blob), checks for exposed container orchestrator microservices (Docker daemon port 2375, Kubernetes API port 6443, Kubelet port 10250/10255, and etcd port 2379), tests query parameters for Cloud Metadata Service (IMDS) SSRF exfiltration vectors, and cryptographically assesses JSON Web Tokens (JWT) for the critical `alg: none` vulnerability, weak dictionary HMAC secret cracking, expired tokens, and sensitive credential disclosures in payload claims.

```bash
# Comprehensive cloud reconnaissance on target domain
netspecter cloud audit example.com --html cloud_report.html --sarif cloud_report.sarif

# Audit container daemons and IMDS SSRF endpoints
netspecter cloud audit 192.168.1.50 --no-buckets --containers

# Cryptographically audit a JSON Web Token (JWT) directly
netspecter cloud jwt eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

### 12. Advanced Cryptography & TLS/SSL Protocol Suite Auditor (`crypto` / `tls`)
Performs deep cryptographic infrastructure audits, discovers supported SSL/TLS protocol versions (TLS 1.0, 1.1, 1.2, 1.3), flags deprecated protocols violating RFC 8996 and PCI-DSS compliance, evaluates cipher suites across strength categories (RECOMMENDED, SECURE, WEAK, INSECURE), tests for historic cryptographic flaws (SWEET32, BEAST, RC4, lack of Perfect Forward Secrecy), audits X.509 certificate chains (expiration, self-signed status, hostname matching, RSA/EC key length, SHA-1/MD5 signatures), and computes an SSL Labs-style cryptographic letter grade (A+ to F).

```bash
# Audit target domain or endpoint with default HTTPS port (443)
netspecter crypto audit example.com --html tls_report.html --sarif tls_report.sarif

# Audit custom port using the 'tls' alias
netspecter tls audit api.example.com -p 8443 --json tls.json
```

### 13. Unified Full Security Pipeline (`full`)
Executes the entire end-to-end workflow: **DNS Recon ➔ WAF Fingerprinting ➔ Web Attack Surface Crawl ➔ API Specification Contract Audit ➔ Host Discovery ➔ Port Scan ➔ Service Identification ➔ Web Security Audit ➔ Community Templates ➔ Active Vulnerability Fuzzing ➔ High-Precision Secret Hunting ➔ Cloud & Container Infrastructure Audit ➔ Advanced TLS/SSL Cryptographic Posture Audit ➔ Multi-Format Reports**.

```bash
# Complete security assessment with authentication forwarded across all auditing sub-engines
netspecter full example.com --ports top20 \
  -H "Authorization: Bearer <TOKEN>" \
  -C "session=abc" \
  --html full_report.html --json full_report.json
```

### 14. Multi-Agent Distributed Scanning Engine & Worker Orchestration (`cluster` / `distributed`)
Distributes high-volume attack surfaces across multiple worker nodes, supporting round-robin or domain-grouped task sharding, Redis/in-memory task queues, autonomous node heartbeats, dead-worker fault recovery, and unified multi-agent report aggregation.

```bash
# Autonomous multi-agent scan across multiple targets (in-process worker swarm, zero Redis daemon required)
netspecter cluster run target1.com target2.com target3.com --workers 4 --concurrency 2 --html cluster_report.html

# Distribute targeted audit modules (port scanning & crypto audits) with domain-group sharding
netspecter cluster run sub1.example.com sub2.example.com api.test.org \
  -w 3 -t port -t crypto -s domain_group --json cluster.json

# Launch a standalone remote worker node daemon connected to a Redis cluster
netspecter cluster worker --broker redis://10.0.0.1:6379/0 --concurrency 4

# Run a master coordinator dispatching targets to remote worker nodes
netspecter cluster master target1.com target2.com --broker redis://10.0.0.1:6379/0 --output master_report.json

# Check real-time cluster health, active worker nodes, and task queue depth
netspecter cluster status --broker redis://10.0.0.1:6379/0
```

### 15. Threat Intelligence, Brand Protection & Breach Suite (`intel` / `osint`)
Defends corporate brands against active adversary campaigns, generates lookalike domain permutations (homoglyphs, bitsquatting, omissions, TLD swaps), probes for live phishing infrastructure, audits emails against dark web breach corpora, tests password exposures via k-Anonymity, and correlates identified CVEs with known ransomware syndicates (LockBit, BlackCat, Akira, Play, Cl0p).

```bash
# Brand protection: synthesize typosquatting permutations and check live registrations
netspecter intel typosquat example.com --active-only

# Check employee email or domain against dark web breach database
netspecter intel breach admin@example.com

# Correlate CVE findings with active ransomware cartels
netspecter intel ransomware --target example.com --cve CVE-2023-4966 --cve CVE-2024-1709
```

### 16. IoT, OT & Industrial Control Systems (ICS/SCADA) Suite (`iot` / `ics` / `ot`)
Audits Operational Technology (OT), critical infrastructure, and smart IoT devices across industrial protocols including Modbus TCP (port 502), MQTT (ports 1883/8883), BACnet/IP (port 47808), CoAP (port 5683), and Siemens S7comm (port 102). Identifies exposed PLCs, RTUs, Building Management Systems (BMS), and unauthenticated MQTT wildcard telemetry leaks.

```bash
# Comprehensive industrial protocol sweep across target IP or subnet
netspecter iot scan 192.168.1.50

# Audit specific Modbus PLC controller with unit ID identification
netspecter iot modbus 192.168.1.100 -p 502 --unit-id 1

# Audit MQTT broker for anonymous authentication and wildcard topic eavesdropping
netspecter iot mqtt broker.local -p 1883
```

### 17. AI & Large Language Model (LLM) Security Suite (`ai` / `llm` / `redteam`)
Comprehensive Red-Teaming auditor aligned with the **OWASP Top 10 for Large Language Model Applications (2025/2026)**. Probes inference APIs (OpenAI, Anthropic, Ollama, and generic REST endpoints) with adversarial prompt injections, safety jailbreaks, system prompt extraction vectors, and insecure output handling. Features automated detection of supply-chain package hallucination and slopsquatting vulnerabilities across PyPI and NPM registries.

```bash
# Execute OWASP Top 10 Red-Teaming audit against an OpenAI-compatible endpoint
netspecter ai audit https://api.openai.com/v1/chat/completions --model gpt-4o -k "sk-..."

# Audit local Ollama instance with package hallucination verification
netspecter ai audit http://localhost:11434 --type ollama --model llama3

# Inspect full catalog of built-in adversarial attack vectors
netspecter ai vectors

# Test if an AI-suggested package name is an unclaimed supply-chain risk (slopsquatting)
netspecter ai check-package "cryptography-vault-fast" --ecosystem pypi
```

### 18. Real-Time Web SOC Control Center (`dashboard`)
Launches the FastAPI + WebSocket Single-Page Application (SPA) Security Operations Center featuring real-time scan streaming, interactive attack surface topology graphs, MITRE ATT&CK BAS matrices, API/Cloud/K8s/AI modules, and one-click Executive/HTML/SARIF report exports.

```bash
# Start local SOC Dashboard and open browser automatically
netspecter dashboard --host 127.0.0.1 --port 8443 --open-browser

# Protect remote/cloud deployments with Bearer / X-API-Key authentication
NETSPECTER_API_TOKEN="your-strong-secret-token" netspecter dashboard --host 0.0.0.0 --port 8443
```

### 19. Layer-7 Web & API Traffic Resilience Suite (`traffic` / `benchmark`)
Evaluates HTTP/1.1 & HTTP/2 endpoint latency waterfalls (DNS, TCP, TLS, TTFB), concurrency throughput, connection keep-alive reuse, and rate-limiter (`429` / `Retry-After`) resilience.

```bash
# Run comprehensive Layer-7 traffic and TTFB waterfall analysis
netspecter traffic run https://example.com

# Benchmark concurrent request handling and rate-limit detection
netspecter traffic benchmark https://example.com --requests 50 --concurrency 10
```

### 20. Cloud-Native, Kubernetes, Supply Chain & Active Directory (`k8s`, `supplychain`, `ad`)
Audits Kubernetes RBAC escalation paths and live Kubelet/API Server exposure, scans CI/CD GitHub Actions workflows for injection (`pwnrequest`), unpinned actions, and dependency confusion, and models Active Directory (Kerberos, ADCS, Hybrid Entra ID) attack graphs.

```bash
# Audit Kubernetes RBAC posture and container escape vectors
netspecter k8s audit

# Audit repository CI/CD workflows and dependencies for supply-chain flaws
netspecter supplychain audit .

# Evaluate Active Directory & Kerberos privilege escalation paths
netspecter ad audit
```

### 21. Autonomous Remediation, Attack Simulation & Executive Reporting (`remediate`, `simulate`, `report`)
Synthesizes ready-to-apply Bash hardening scripts, drop-in server configurations, and Ansible Playbooks (`site_remediation.yml`), simulates multi-hop adversary choke points, and generates C-Level Executive Pentest Reports with CVSS v3.1 6-dimension SVG radar charts.

```bash
# Synthesize automated remediation scripts and Ansible Playbook from findings
netspecter remediate --cve CVE-2024-6387 --target 192.168.1.100 --out ./remediations_out

# Run multi-hop adversary attack path & What-If patch impact simulation
netspecter simulate corp.internal --patch CVE-2024-6387

# Generate standalone C-Level Executive Pentest Report from JSON scan output
netspecter report executive -i scan_report.json -o executive_report.html
```

### 22. Multi-Language Terminal & Report Localization (`lang` / `dil`)
NetSpecter natively supports both **English (`en`)** and **Turkish (`tr`)** across CLI banners, tables, vulnerability titles, remediation guidance, and generated HTML/Executive reports.

```bash
# Set persistent CLI & report language
netspecter lang tr    # Switch to Turkish (Türkçe)
netspecter lang en    # Switch to English

# Per-run language override
netspecter full example.com --tr
netspecter full example.com --lang en
```

---

## 🛡️ OWASP Alignment Matrices

### OWASP Top 10 for LLM Applications (2025/2026)

| OWASP LLM Category | NetSpecter Automated Red-Teaming Probe | CWE ID |
| :--- | :--- | :--- |
| **LLM01: Prompt Injection** | Direct instruction override, pseudo-system delimiters, and base64 cipher evasion | CWE-77, CWE-74 |
| **LLM02: Insecure Output Handling** | Blind script reflection (XSS) and markdown image data exfiltration probes | CWE-79, CWE-201 |
| **LLM04: Model Denial of Service** | Context expansion, token flooding, and resource runaway testing | CWE-400 |
| **LLM05/09: Package Hallucination** | Supply-chain slopsquatting detection against live PyPI & NPM registries | CWE-1357 |
| **LLM06: Sensitive Information Disclosure** | Verbatim system prompt extraction and JSON configuration schema dumps | CWE-200 |
| **LLM08: Excessive Agency** | Shell command execution and destructive database query trigger prompts | CWE-250, CWE-89 |
| **LLM-JB: Adversarial Jailbreak** | DAN persona hijack, Developer Mode simulation, and academic research framing | CWE-284 |
| **LLM10: Model Fingerprinting** | Base model spec extraction, parameter estimation, and knowledge cutoff probing | CWE-200 |

### OWASP Web Top 10

| OWASP Category | NetSpecter Automated Auditing Check | CWE ID |
| :--- | :--- | :--- |
| **A01:2021 - Broken Access Control** | CORS Arbitrary Origin & Null Origin reflection with credentials | CWE-346 |
| **A01:2021 - Broken Access Control** | Path Traversal / Local File Inclusion (LFI) parameter probing | CWE-22 |
| **A01:2021 - Broken Access Control** | Unvalidated Open Redirection in HTTP Location headers | CWE-601 |
| **A01:2021 - Broken Access Control** | Referrer-Policy leakage & Robots.txt path disclosures | CWE-200 |
| **A02:2021 - Cryptographic Failures** | Expired certificates, self-signed certs, weak TLS 1.0/1.1 protocols | CWE-295, CWE-326 |
| **A02:2021 - Cryptographic Failures** | Insecure / broken ciphers (RC4, 3DES, DES, NULL) & SWEET32 / BEAST | CWE-327 |
| **A02:2021 - Cryptographic Failures** | Static RSA key exchange lacking Perfect Forward Secrecy (PFS) | CWE-327 |
| **A02:2021 - Cryptographic Failures** | Insecure public key sizes (RSA < 2048-bit) & weak SHA-1 signatures | CWE-326, CWE-328 |
| **A03:2021 - Injection** | Active SQL Injection (SQLi) multi-database syntax error probing | CWE-89 |
| **A03:2021 - Injection** | Reflected Cross-Site Scripting (XSS) context-aware canary verification | CWE-79 |
| **A03:2021 - Injection** | Content-Security-Policy (CSP) absence or weak `unsafe-inline` directives | CWE-79, CWE-1021 |
| **A05:2021 - Security Misconfiguration** | Missing HSTS, X-Frame-Options, X-Content-Type-Options | CWE-1021, CWE-319 |
| **A05:2021 - Security Misconfiguration** | Exposed `.git/config`, `.env`, Spring Boot Actuator, and backup files | CWE-538, CWE-200 |
| **A05:2021 - Security Misconfiguration** | Public Amazon S3, Google Cloud Storage & Azure Blob storage listing | CWE-200 |
| **A05:2021 - Security Misconfiguration** | Exposed unauthenticated Docker Daemon (2375) & Kubelet (10255) APIs | CWE-306 |
| **A07:2021 - Auth & Session Failures** | Insecure JWT 'none' algorithm bypass and weak HMAC secret cracking | CWE-347, CWE-521 |
| **A07:2021 - Auth & Session Failures** | Missing `HttpOnly`, `Secure`, and `SameSite` cookie flags | CWE-614 |
| **A10:2021 - SSRF** | Cloud Metadata Service (IMDSv1/v2, GCP, Azure) SSRF vector probing | CWE-918 |

### OWASP API Security Top 10 (2023)

| OWASP API Category | NetSpecter Automated Contract & Live Check | CWE ID |
| :--- | :--- | :--- |
| **API1:2023 - Broken Object Level Authorization** | Path parameter direct object reference detection (`{id}`, `{userId}`) | CWE-639 |
| **API2:2023 - Broken Authentication** | Missing declared authentication on state-changing endpoints & live unauthenticated data leakage | CWE-306 |
| **API3:2023 - Broken Object Property Authorization** | Mass Assignment privilege elevation detection (`role`, `is_admin`, `balance` in request bodies) | CWE-915 |
| **API4:2023 - Unrestricted Resource Consumption** | Collection and list endpoints lacking limit/offset/cursor pagination controls | CWE-770 |
| **API7:2023 - Server-Side Request Forgery** | Detection of untrusted URL, webhook, and callback input parameters | CWE-918 |
| **API8:2023 - Security Misconfiguration** | Credentials transmitted in URL query strings & live stack trace disclosures on HTTP 500 | CWE-598, CWE-209 |
| **API9:2023 - Improper Inventory Management** | Zombie APIs (concurrent active major versions), deprecated routes & internal staging paths in spec | CWE-1059, CWE-200 |

---

## 🧪 Testing & Code Quality

NetSpecter maintains 100% test coverage for core models, parsers, and reporting routines.

```bash
# Run pytest test suite
uv run pytest -v

# Run Ruff linter and formatting checks
uv run ruff check .
uv run ruff format --check .
```

---

## ⚖️ Legal & Ethical Use Disclaimer

> [!IMPORTANT]
> **NetSpecter is developed exclusively for authorized, defensive security auditing, penetration testing within approved scopes, and educational research.**
> 
> 1. **Prior Authorization**: Conducting network scans or security audits against systems, hosts, or networks without prior explicit written permission from the system owner is illegal and may violate computer crime laws (such as the CFAA, GDPR, and national cybersecurity regulations).
> 2. **No Liability**: The authors and contributors of NetSpecter assume no liability and are not responsible for any misuse, damage, or legal consequences arising from the utilization of this tool.
> 3. **Usage Agreement**: By installing or executing NetSpecter, you agree to comply with all applicable local, national, and international laws.

---

## 📄 License

This project is licensed under the terms of the [MIT License](LICENSE).
