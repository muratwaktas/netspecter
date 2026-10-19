"""
NetSpecter MITRE ATT&CK Enterprise Technique Catalog.
Contains realistic, actionable techniques across all 14 tactics with:
- Safe Atomic Emulation commands (cross-platform, bash, powershell)
- Production-grade Sigma Detection Rules
- Regulatory Compliance mappings (PCI-DSS, ISO 27001, NIST CSF, SOC 2)
"""

from __future__ import annotations

from netspecter.bas.models import (
    AtomicTest,
    ComplianceControlRef,
    ComplianceFramework,
    DetectionVerdict,
    MitreTactic,
    MitreTechnique,
    Platform,
    SigmaRule,
)

# -----------------------------------------------------------------------------
# Curated Techniques Across All 14 Enterprise Tactics
# -----------------------------------------------------------------------------

TECHNIQUE_CATALOG: dict[str, MitreTechnique] = {
    # 1. Reconnaissance (TA0043)
    "T1595.002": MitreTechnique(
        technique_id="T1595.002",
        name="Active Scanning: Vulnerability Scanning",
        tactic=MitreTactic.RECONNAISSANCE,
        description="Adversaries execute automated vulnerability scanning to discover perimeter software flaws.",
        detection_difficulty="EASY",
        telemetry_data_source="Network Traffic Flow, Web Application Firewall (WAF) Logs",
        default_verdict=DetectionVerdict.LOGGED_ONLY,
        atomic_tests=[
            AtomicTest(
                test_id="T1595.002-1",
                name="Automated Web Service Probing",
                description="Simulate HTTP OPTIONS/HEAD fuzzing and banner probing against target.",
                platforms=[Platform.CROSS_PLATFORM],
                command="curl -s -X OPTIONS -I http://127.0.0.1:8000/ -A 'NetSpecter-Audit-Probe/1.0'",
                expected_telemetry="WAF Alert: High rate of unusual HTTP methods / scanner User-Agent string.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1595-002",
                title="Potential Vulnerability Scanner User-Agent Observed",
                level="medium",
                description="Detects inbound HTTP requests originating from known security scanning engines.",
                logsource={"category": "webserver", "product": "generic"},
                detection_yaml="""title: Scanner User-Agent Detected
status: stable
logsource:
  category: webserver
detection:
  selection:
    c-useragent|contains:
      - 'NetSpecter'
      - 'Nikto'
      - 'sqlmap'
      - 'Nuclei'
  condition: selection
level: medium""",
                tags=["attack.reconnaissance", "attack.t1595.002"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 11.3.1",
                title="External Vulnerability Scans",
                description="Perform internal and external vulnerability scans at least once every three months.",
            ),
            ComplianceControlRef(
                framework=ComplianceFramework.NIST_CSF_V2,
                control_id="DE.CM-1",
                title="Continuous Monitoring",
                description="Network perimeter and computing resources are monitored for potential malicious activity.",
            ),
        ],
    ),
    "T1592.002": MitreTechnique(
        technique_id="T1592.002",
        name="Gather Victim Host Information: Software Identification",
        tactic=MitreTactic.RECONNAISSANCE,
        description="Adversaries collect information about software versions and frameworks running on victim systems.",
        detection_difficulty="MODERATE",
        telemetry_data_source="Application Logs, Proxy Logs",
        default_verdict=DetectionVerdict.LOGGED_ONLY,
        atomic_tests=[
            AtomicTest(
                test_id="T1592.002-1",
                name="Server Header & Technology Stack Query",
                description="Send benign probes to extract Server, X-Powered-By, and runtime cookies.",
                platforms=[Platform.CROSS_PLATFORM],
                command="curl -sI http://127.0.0.1:8000/ | grep -iE 'Server|X-Powered-By|Set-Cookie'",
                expected_telemetry="Web access logs showing repetitive HEAD queries to root paths.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1592-002",
                title="Information Disclosure Probing",
                level="low",
                description="Detects repeated reconnaissance queries looking for technology stack headers.",
                logsource={"category": "webserver"},
                detection_yaml="""title: Fingerprinting Probes Detected
status: test
logsource:
  category: webserver
detection:
  selection:
    cs-method: 'HEAD'
  condition: selection | count(cs-method) by c-ip > 20
level: low""",
                tags=["attack.reconnaissance", "attack.t1592.002"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.ISO_27001_2022,
                control_id="A.8.20",
                title="Network Security",
                description="Network controls must prevent unintended technical disclosure.",
            )
        ],
    ),
    # 2. Resource Development (TA0042)
    "T1588.005": MitreTechnique(
        technique_id="T1588.005",
        name="Obtain Capabilities: Exploits",
        tactic=MitreTactic.RESOURCE_DEVELOPMENT,
        description="Adversaries buy, steal, or download proof-of-concept exploits to target discovered vulnerabilities.",
        detection_difficulty="HARD",
        telemetry_data_source="Threat Intelligence Feeds, Repository Audits",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1588.005-1",
                name="CISA KEV / Exploit-DB Verification",
                description="Query public intelligence to identify weaponized exploit status.",
                platforms=[Platform.CROSS_PLATFORM],
                command="curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | head -n 10",
                expected_telemetry="Egress DNS lookup to cisa.gov intelligence endpoint.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1588-005",
                title="Exploit Repository Access from Production Host",
                level="medium",
                description="Detects production endpoints reaching out to public exploit repositories.",
                logsource={"category": "dns"},
                detection_yaml="""title: Exploit Site DNS Resolution
status: stable
logsource:
  category: dns
detection:
  selection:
    query|contains:
      - 'exploit-db.com'
      - 'packetstormsecurity.com'
  condition: selection
level: medium""",
                tags=["attack.resource_development", "attack.t1588.005"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.SOC2_TYPE_II,
                control_id="CC6.6",
                title="Logical Boundaries",
                description="Entities implement boundary protection to prevent unauthorized data acquisition.",
            )
        ],
    ),
    # 3. Initial Access (TA0001)
    "T1190": MitreTechnique(
        technique_id="T1190",
        name="Exploit Public-Facing Application",
        tactic=MitreTactic.INITIAL_ACCESS,
        description="Adversaries compromise external web applications, APIs, or VPN endpoints using unpatched flaws.",
        detection_difficulty="MODERATE",
        telemetry_data_source="WAF Logs, Web Access Logs, Application Exception Traces",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1190-1",
                name="Safe RCE / Path Traversal Probe",
                description="Simulate benign path traversal string in HTTP query parameter to test input filtering.",
                platforms=[Platform.CROSS_PLATFORM],
                command="curl -s 'http://127.0.0.1:8000/?file=../../../../etc/passwd' -A 'NetSpecter-BAS-T1190'",
                expected_telemetry="WAF Block or 403 Forbidden with Path Traversal rule trigger.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1190-001",
                title="Web Application Path Traversal Attempt",
                level="critical",
                description="Detects directory traversal sequences targeting system files.",
                logsource={"category": "webserver"},
                detection_yaml="""title: Path Traversal in HTTP URI
status: stable
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - '../'
      - '..%2f'
      - 'etc/passwd'
      - 'win.ini'
  condition: selection
level: critical""",
                tags=["attack.initial_access", "attack.t1190"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 6.4.1",
                title="Public Web Application Protection",
                description="Public-facing web applications are protected against web-based attacks via WAF or code audits.",
            ),
            ComplianceControlRef(
                framework=ComplianceFramework.ISO_27001_2022,
                control_id="A.8.26",
                title="Application Security Requirements",
                description="Security requirements must be established and applied when developing or acquiring applications.",
            ),
        ],
    ),
    "T1078.004": MitreTechnique(
        technique_id="T1078.004",
        name="Valid Accounts: Cloud Accounts",
        tactic=MitreTactic.INITIAL_ACCESS,
        description="Adversaries obtain and misuse valid cloud service provider credentials (IAM, AWS, Azure, GCP).",
        detection_difficulty="HARD",
        telemetry_data_source="Cloud Audit Logs (CloudTrail, GCP Audit, Azure Activity)",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1078.004-1",
                name="Simulate STS GetCallerIdentity / Cloud Token Validation",
                description="Simulate cloud identity enumeration command.",
                platforms=[Platform.CROSS_PLATFORM],
                command="echo 'aws sts get-caller-identity --output json' # safe simulated cloud probe",
                expected_telemetry="CloudTrail event: GetCallerIdentity from unfamiliar IP address.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1078-004",
                title="Anomalous Cloud Identity Enumeration",
                level="high",
                description="Detects API calls checking credential validity from unapproved external autonomous systems.",
                logsource={"category": "cloud", "service": "aws"},
                detection_yaml="""title: AWS GetCallerIdentity from External IP
status: stable
logsource:
  service: cloudtrail
detection:
  selection:
    eventName: 'GetCallerIdentity'
    errorCode: null
  condition: selection
level: high""",
                tags=["attack.initial_access", "attack.t1078.004"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.SOC2_TYPE_II,
                control_id="CC6.1",
                title="Logical Access Controls",
                description="Logical access to in-scope systems and cloud accounts is strictly restricted.",
            )
        ],
    ),
    "T1133": MitreTechnique(
        technique_id="T1133",
        name="External Remote Services",
        tactic=MitreTactic.INITIAL_ACCESS,
        description="Adversaries leverage exposed remote gateways like VPNs, RDP, or SSH to bridge into the intranet.",
        detection_difficulty="MODERATE",
        telemetry_data_source="VPN Gateway Logs, Firewall Session Logs, Windows Security Event 4624",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1133-1",
                name="Remote Management Service Port Probe",
                description="Check accessibility of external RDP/SSH ports with banner grab.",
                platforms=[Platform.CROSS_PLATFORM],
                command="nc -z -v -w 2 127.0.0.1 22",
                expected_telemetry="Firewall accept event on port 22/3389 from external IP.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1133-001",
                title="Exposed Remote Gateway Inbound Connection",
                level="high",
                description="Detects external inbound connections to administrative services.",
                logsource={"category": "firewall"},
                detection_yaml="""title: Inbound SSH/RDP Traffic from Internet
status: stable
logsource:
  category: firewall
detection:
  selection:
    dst_port: [22, 3389, 5985, 5986]
    direction: 'inbound'
  condition: selection
level: high""",
                tags=["attack.initial_access", "attack.t1133"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 8.3.1",
                title="Multi-Factor Authentication for Remote Access",
                description="MFA is required for all remote network access originating from outside the network.",
            )
        ],
    ),
    # 4. Execution (TA0002)
    "T1059.001": MitreTechnique(
        technique_id="T1059.001",
        name="Command and Scripting Interpreter: PowerShell",
        tactic=MitreTactic.EXECUTION,
        description="Adversaries abuse PowerShell commands and scripts to execute malicious payloads in memory.",
        detection_difficulty="MODERATE",
        telemetry_data_source="Sysmon Event ID 1 (Process Creation), PowerShell Script Block Logging (Event ID 4104)",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1059.001-1",
                name="Encoded PowerShell Command Execution",
                description="Simulate execution of base64 encoded harmless string.",
                platforms=[Platform.WINDOWS],
                command="powershell.exe -NoProfile -NonInteractive -EncodedCommand V3JpdGUtSG9zdCAnTmV0U3BlY3RlciBCQVMgVDEwNTkuMDAxIFRlc3Qn",
                expected_telemetry="Sysmon EID 1: CommandLine contains '-EncodedCommand' or Script Block EID 4104.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1059-001",
                title="Suspicious Encoded PowerShell Execution",
                level="high",
                description="Detects PowerShell invoked with encoded command line parameters.",
                logsource={"category": "process_creation", "product": "windows"},
                detection_yaml="""title: Suspicious PowerShell EncodedCommand
status: stable
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains:
      - '-enc '
      - '-EncodedCommand '
      - '-e '
  condition: selection
level: high""",
                tags=["attack.execution", "attack.t1059.001"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.NIST_CSF_V2,
                control_id="PR.DS-1",
                title="Data Security & Integrity",
                description="Controls protect the execution of administrative interpreters against unauthorized misuse.",
            )
        ],
    ),
    "T1059.004": MitreTechnique(
        technique_id="T1059.004",
        name="Command and Scripting Interpreter: Unix Shell",
        tactic=MitreTactic.EXECUTION,
        description="Adversaries execute commands through interactive Unix shells (bash, sh, zsh) to manipulate systems.",
        detection_difficulty="MODERATE",
        telemetry_data_source="Linux Auditd (execve), Process Accounting, Bash History",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1059.004-1",
                name="Benign Base64 Piped Shell Execution",
                description="Simulate piping decoded base64 string directly into bash.",
                platforms=[Platform.LINUX, Platform.MACOS],
                command="echo 'ZWNobyAnTmV0U3BlY3RlciBCQVMgU2hlbGwgVGVzdCc=' | base64 -d | sh",
                expected_telemetry="Auditd execve: command pipe with base64 decoding to standard input.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1059-004",
                title="Base64 Pipe to Shell Execution",
                level="high",
                description="Detects base64 decoded data piped directly into a shell interpreter.",
                logsource={"category": "process_creation", "product": "linux"},
                detection_yaml="""title: Pipe Base64 to Shell
status: stable
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    CommandLine|contains:
      - '| base64 -d | sh'
      - '| base64 -d | bash'
  condition: selection
level: high""",
                tags=["attack.execution", "attack.t1059.004"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.ISO_27001_2022,
                control_id="A.12.4",
                title="Logging and Monitoring",
                description="System activities and command execution must be recorded and reviewed.",
            )
        ],
    ),
    "T1047": MitreTechnique(
        technique_id="T1047",
        name="Windows Management Instrumentation (WMI)",
        tactic=MitreTactic.EXECUTION,
        description="Adversaries abuse WMI to execute commands locally or laterally across Windows domains.",
        detection_difficulty="HARD",
        telemetry_data_source="Microsoft-Windows-WMI-Activity/Operational (Event ID 5861), Sysmon EID 19-21",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1047-1",
                name="WMI Process Call Create Simulation",
                description="Simulate wmic command launching a benign query.",
                platforms=[Platform.WINDOWS],
                command="wmic process call create 'cmd.exe /c echo NetSpecter WMI BAS'",
                expected_telemetry="WMI Activity EID 5861 and Sysmon EID 1 (ParentImage=wmiprvse.exe).",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1047-001",
                title="Process Created via WMI Provider Host",
                level="high",
                description="Detects suspicious process creation where parent is WMI Provider Host.",
                logsource={"category": "process_creation", "product": "windows"},
                detection_yaml="""title: Child Process of WMI Provider
status: stable
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: '\\wmiprvse.exe'
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
  condition: selection
level: high""",
                tags=["attack.execution", "attack.t1047"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 10.2.1",
                title="Audit Trail Logging",
                description="Audit logs capture all individual user access to administrative utilities.",
            )
        ],
    ),
    # 5. Persistence (TA0003)
    "T1053.003": MitreTechnique(
        technique_id="T1053.003",
        name="Scheduled Task/Job: Cron",
        tactic=MitreTactic.PERSISTENCE,
        description="Adversaries abuse cron jobs on Unix systems to maintain persistence across reboots.",
        detection_difficulty="MODERATE",
        telemetry_data_source="File Integrity Monitoring (FIM), Syslog /var/log/cron, Auditd file watches",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1053.003-1",
                name="Cron Tab List & Entry Simulation",
                description="Query active cron jobs and simulate harmless echo entry.",
                platforms=[Platform.LINUX, Platform.MACOS],
                command="crontab -l || echo 'No crontab for current user'",
                expected_telemetry="Auditd watch triggered on /var/spool/cron or /etc/cron*.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1053-003",
                title="Modification of Cron Configuration Directory",
                level="high",
                description="Detects changes to system scheduled tasks directories.",
                logsource={"category": "file_event", "product": "linux"},
                detection_yaml="""title: Crontab File Modification
status: stable
logsource:
  category: file_event
  product: linux
detection:
  selection:
    TargetFilename|startswith:
      - '/etc/cron.'
      - '/var/spool/cron/'
  condition: selection
level: high""",
                tags=["attack.persistence", "attack.t1053.003"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.ISO_27001_2022,
                control_id="A.8.9",
                title="Configuration Management",
                description="Configurations, including scheduled jobs, must be monitored for unauthorized change.",
            )
        ],
    ),
    "T1543.003": MitreTechnique(
        technique_id="T1543.003",
        name="Create or Modify System Process: Windows Service",
        tactic=MitreTactic.PERSISTENCE,
        description="Adversaries install malicious services to execute automatically upon system startup.",
        detection_difficulty="EASY",
        telemetry_data_source="Windows System Event ID 7045 (New Service Installed), Sysmon EID 1 (sc.exe)",
        default_verdict=DetectionVerdict.BLOCKED,
        atomic_tests=[
            AtomicTest(
                test_id="T1543.003-1",
                name="Query Windows Service Configuration",
                description="Query Windows service manager for status of background services.",
                platforms=[Platform.WINDOWS],
                command="sc.exe query type= service",
                expected_telemetry="Process creation event for sc.exe with query parameters.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1543-003",
                title="New Windows Service Creation via SC.EXE",
                level="high",
                description="Detects creation of a new service via sc.exe command line.",
                logsource={"category": "process_creation", "product": "windows"},
                detection_yaml="""title: Service Created via SC
status: stable
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\sc.exe'
    CommandLine|contains: 'create'
  condition: selection
level: high""",
                tags=["attack.persistence", "attack.t1543.003"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 10.2.2",
                title="Verify Privileged Administrative Actions",
                description="All actions taken by any individual with root or administrative privileges are audited.",
            )
        ],
    ),
    # 6. Privilege Escalation (TA0004)
    "T1548.003": MitreTechnique(
        technique_id="T1548.003",
        name="Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        tactic=MitreTactic.PRIVILEGE_ESCALATION,
        description="Adversaries abuse sudo misconfigurations (NOPASSWD) or cached credentials to elevate to root.",
        detection_difficulty="EASY",
        telemetry_data_source="Auth.log / Secure log, Sudo execution events, Auditd",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1548.003-1",
                name="Sudo Permissions Audit Simulation",
                description="Simulate non-interactive check of current user's sudo capabilities.",
                platforms=[Platform.LINUX, Platform.MACOS],
                command="sudo -n -l 2>/dev/null || echo 'Sudo password required or not permitted'",
                expected_telemetry="Auth log entry: sudo -l query executed by non-root user.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1548-003",
                title="Sudo List Privileges Invocation",
                level="medium",
                description="Detects invocation of sudo -l attempting to discover elevation paths.",
                logsource={"category": "process_creation", "product": "linux"},
                detection_yaml="""title: Sudo -l Query Detected
status: stable
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith: '/sudo'
    CommandLine|contains: '-l'
  condition: selection
level: medium""",
                tags=["attack.privilege_escalation", "attack.t1548.003"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 7.2.1",
                title="Least Privilege Access",
                description="Privilege assignments are based on least privilege and access rights are restricted.",
            )
        ],
    ),
    "T1055": MitreTechnique(
        technique_id="T1055",
        name="Process Injection",
        tactic=MitreTactic.PRIVILEGE_ESCALATION,
        description="Adversaries inject malicious code into existing processes to evade defenses and escalate access.",
        detection_difficulty="HARD",
        telemetry_data_source="Sysmon Event ID 8 (CreateRemoteThread) / Event ID 10 (ProcessAccess), EDR Telemetry",
        default_verdict=DetectionVerdict.BLIND_SPOT,
        atomic_tests=[
            AtomicTest(
                test_id="T1055-1",
                name="Process Memory Open Inspection",
                description="Check permissions to read memory maps of parent processes.",
                platforms=[Platform.LINUX],
                command="test -r /proc/$$/maps && echo 'Process memory map accessible' || echo 'Protected'",
                expected_telemetry="EDR behavioral sensor monitoring ptrace or OpenProcess with PROCESS_VM_WRITE.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1055-001",
                title="CreateRemoteThread Injection Observed",
                level="critical",
                description="Detects thread creation in a foreign target process (Process Injection).",
                logsource={"category": "create_remote_thread", "product": "windows"},
                detection_yaml="""title: Remote Thread Creation in Sensitive Process
status: stable
logsource:
  category: create_remote_thread
  product: windows
detection:
  selection:
    TargetImage|endswith:
      - '\\lsass.exe'
      - '\\explorer.exe'
      - '\\svchost.exe'
  condition: selection
level: critical""",
                tags=["attack.privilege_escalation", "attack.defense_evasion", "attack.t1055"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.NIST_CSF_V2,
                control_id="DE.CM-1",
                title="Host Behavioral Monitoring",
                description="Endpoint monitoring tools are deployed to detect unauthorized memory injection.",
            )
        ],
    ),
    # 7. Defense Evasion (TA0005)
    "T1562.001": MitreTechnique(
        technique_id="T1562.001",
        name="Impair Defenses: Disable or Modify Tools",
        tactic=MitreTactic.DEFENSE_EVASION,
        description="Adversaries disable or tamper with antivirus, EDR agents, firewalls, or logging services.",
        detection_difficulty="HARD",
        telemetry_data_source="Service Manager Logs, Windows Defender Event ID 5001, Syslog (ufw/iptables)",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1562.001-1",
                name="Simulate Security Service Status Check",
                description="Simulate querying security software status to identify blind spots.",
                platforms=[Platform.CROSS_PLATFORM],
                command="echo 'Checking status of security agents (safely simulated)'",
                expected_telemetry="System event: Attempted query or modification of security daemon.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1562-001",
                title="Windows Defender Real-Time Protection Disabled",
                level="critical",
                description="Detects attempts to disable Windows Defender real-time scanning.",
                logsource={"category": "process_creation", "product": "windows"},
                detection_yaml="""title: Disable Windows Defender Realtime Monitoring
status: stable
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains:
      - 'Set-MpPreference -DisableRealtimeMonitoring $true'
      - 'net stop WinDefend'
  condition: selection
level: critical""",
                tags=["attack.defense_evasion", "attack.t1562.001"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 5.2.2",
                title="Anti-Malware Active Protection",
                description="Anti-malware solutions are configured to run actively and cannot be disabled by users.",
            ),
            ComplianceControlRef(
                framework=ComplianceFramework.HIPAA_SECURITY,
                control_id="164.308(a)(1)",
                title="Security Management Process",
                description="Implement policies to prevent, detect, contain, and correct security violations.",
            ),
        ],
    ),
    "T1027": MitreTechnique(
        technique_id="T1027",
        name="Obfuscated/Encoded Files or Information",
        tactic=MitreTactic.DEFENSE_EVASION,
        description="Adversaries use encryption, encoding (base64/xor), or steganography to conceal command payloads.",
        detection_difficulty="MODERATE",
        telemetry_data_source="EDR File Inspection, PowerShell ScriptBlock, Process Creation CommandLine",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1027-1",
                name="Reversible Payload De-obfuscation",
                description="Safely decode an obfuscated string token using standard utilities.",
                platforms=[Platform.CROSS_PLATFORM],
                command="echo 'TmV0U3BlY3RlciBPYmZ1c2NhdGlvbiBCQVM=' | base64 --decode > /dev/null",
                expected_telemetry="Process execution of base64 decoding with non-interactive standard stream.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1027-001",
                title="High Entropy Executable or Command Line",
                level="medium",
                description="Detects high Shannon entropy or base64 command lines typical of packed payloads.",
                logsource={"category": "process_creation"},
                detection_yaml="""title: High Entropy Command Line String
status: stable
logsource:
  category: process_creation
detection:
  selection:
    CommandLine|re: '(?i)(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?'
  condition: selection
level: medium""",
                tags=["attack.defense_evasion", "attack.t1027"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.ISO_27001_2022,
                control_id="A.8.28",
                title="Secure Coding",
                description="Prohibit unauthorized obfuscation in enterprise applications and binaries.",
            )
        ],
    ),
    # 8. Credential Access (TA0006)
    "T1003.001": MitreTechnique(
        technique_id="T1003.001",
        name="OS Credential Dumping: LSASS Memory",
        tactic=MitreTactic.CREDENTIAL_ACCESS,
        description="Adversaries dump the memory of the Local Security Authority Subsystem Service (LSASS) to harvest passwords and hashes.",
        detection_difficulty="HARD",
        telemetry_data_source="Sysmon Event ID 10 (ProcessAccess to lsass.exe), EDR Credential Guard Telemetry",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1003.001-1",
                name="Simulate LSASS Process Access Query",
                description="Simulate tasklist checking for existence of lsass.exe process.",
                platforms=[Platform.WINDOWS],
                command='tasklist /fi "imagename eq lsass.exe"',
                expected_telemetry="Process creation event for tasklist filtering lsass.exe.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1003-001",
                title="LSASS Memory Dumping via Procdump / Comsvcs",
                level="critical",
                description="Detects attempts to dump LSASS process memory using procdump or comsvcs.dll.",
                logsource={"category": "process_creation", "product": "windows"},
                detection_yaml="""title: Dump LSASS Memory
status: stable
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains:
      - 'procdump'
      - 'comsvcs.dll'
      - 'MiniDump'
    CommandLine|contains: 'lsass'
  condition: selection
level: critical""",
                tags=["attack.credential_access", "attack.t1003.001"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 8.2.1",
                title="Strong Cryptography for Passwords",
                description="Credentials are protected using strong cryptography and memory isolation.",
            ),
            ComplianceControlRef(
                framework=ComplianceFramework.SOC2_TYPE_II,
                control_id="CC6.2",
                title="Access Credentials Protection",
                description="Credential stores and authentication secrets are guarded against unauthorized harvesting.",
            ),
        ],
    ),
    "T1552.001": MitreTechnique(
        technique_id="T1552.001",
        name="Unsecured Credentials: Credentials in Files",
        tactic=MitreTactic.CREDENTIAL_ACCESS,
        description="Adversaries search files, codebases, and configuration stores for plaintext passwords and API keys.",
        detection_difficulty="MODERATE",
        telemetry_data_source="File System Audit Logs, Command Line Process History (grep/findstr)",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1552.001-1",
                name="Plaintext Secret Scan in Directory",
                description="Safely inspect local directory for mock secret filename patterns.",
                platforms=[Platform.CROSS_PLATFORM],
                command="find . -maxdepth 2 -name '*.env' -o -name '*.pem' 2>/dev/null | head -n 5",
                expected_telemetry="Process execution of find/grep targeting sensitive configuration extensions.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1552-001",
                title="Mass Search for Plaintext Credentials in Files",
                level="high",
                description="Detects automated commands searching files for passwords and secret keys.",
                logsource={"category": "process_creation"},
                detection_yaml="""title: Command Searching for Password Files
status: stable
logsource:
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - 'password'
      - 'AWS_SECRET_ACCESS_KEY'
      - 'id_rsa'
    Image|endswith:
      - 'findstr.exe'
      - 'grep'
  condition: selection
level: high""",
                tags=["attack.credential_access", "attack.t1552.001"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 8.3.4",
                title="No Plaintext Credentials",
                description="Passwords must be rendered unreadable during transmission and storage on all system components.",
            )
        ],
    ),
    # 9. Discovery (TA0007)
    "T1082": MitreTechnique(
        technique_id="T1082",
        name="System Information Discovery",
        tactic=MitreTactic.DISCOVERY,
        description="Adversaries gather OS version, architecture, and patch level to choose targeted exploits.",
        detection_difficulty="EASY",
        telemetry_data_source="Process Creation Logs (uname, systeminfo, hostname)",
        default_verdict=DetectionVerdict.LOGGED_ONLY,
        atomic_tests=[
            AtomicTest(
                test_id="T1082-1",
                name="OS Version & Architecture Query",
                description="Query operating system release and kernel details.",
                platforms=[Platform.CROSS_PLATFORM],
                command='uname -a 2>/dev/null || systeminfo | findstr /B /C:"OS Name"',
                expected_telemetry="Sysmon EID 1 / Auditd: Execution of system discovery utilities.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1082-001",
                title="System Information Discovery via CLI",
                level="low",
                description="Detects commands querying system hardware, OS version, and network details.",
                logsource={"category": "process_creation"},
                detection_yaml="""title: System Info Discovery
status: stable
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith:
      - 'systeminfo.exe'
      - 'uname'
      - 'hostname'
  condition: selection
level: low""",
                tags=["attack.discovery", "attack.t1082"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.ISO_27001_2022,
                control_id="A.8.16",
                title="Monitoring Activities",
                description="Networks, systems and applications must be monitored for abnormal behavior.",
            )
        ],
    ),
    "T1046": MitreTechnique(
        technique_id="T1046",
        name="Network Service Discovery",
        tactic=MitreTactic.DISCOVERY,
        description="Adversaries scan internal network segments to identify listening ports and active services.",
        detection_difficulty="MODERATE",
        telemetry_data_source="Network Flow Logs, Internal IDS/IPS, Host Firewall Drops",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1046-1",
                name="Internal Port Scan Probe",
                description="Safely test connectivity to standard internal service ports on localhost.",
                platforms=[Platform.CROSS_PLATFORM],
                command="nc -z -w 1 127.0.0.1 80 443 22 2>/dev/null || echo 'Probe completed'",
                expected_telemetry="High frequency SYN packets sent across multiple destination ports.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1046-001",
                title="Internal Network Port Scanning Detected",
                level="medium",
                description="Detects rapid port scan activities across internal network subnets.",
                logsource={"category": "network_connection"},
                detection_yaml="""title: Internal Network Scanning
status: stable
logsource:
  category: network_connection
detection:
  selection:
    Direction: 'outbound'
  condition: selection | count(DestinationPort) by SourceIp > 15
level: medium""",
                tags=["attack.discovery", "attack.t1046"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 1.2.1",
                title="Network Inbound & Outbound Traffic Restriction",
                description="Inbound and outbound traffic is restricted to that which is necessary for the cardholder environment.",
            )
        ],
    ),
    # 10. Lateral Movement (TA0008)
    "T1021.002": MitreTechnique(
        technique_id="T1021.002",
        name="Remote Services: SMB/Windows Admin Shares",
        tactic=MitreTactic.LATERAL_MOVEMENT,
        description="Adversaries leverage SMB file shares (C$, ADMIN$) to move laterally and stage payloads.",
        detection_difficulty="MODERATE",
        telemetry_data_source="Windows Security Event ID 5140/5145 (Network Share Access), Zeek SMB Logs",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1021.002-1",
                name="Simulate Network Share Mount Check",
                description="Check available remote administrative shares using net view.",
                platforms=[Platform.WINDOWS],
                command="net view \\\\127.0.0.1 2>/dev/null || echo 'Net view executed'",
                expected_telemetry="Security Event 5145: Access to ADMIN$ or C$ share from remote address.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1021-002",
                title="Administrative Share Accessed Remotely",
                level="high",
                description="Detects access to administrative network shares C$ or ADMIN$ from remote hosts.",
                logsource={"category": "share_access", "product": "windows"},
                detection_yaml="""title: Remote Admin Share Access
status: stable
logsource:
  category: share_access
  product: windows
detection:
  selection:
    ShareName:
      - '\\*\\ADMIN$'
      - '\\*\\C$'
  condition: selection
level: high""",
                tags=["attack.lateral_movement", "attack.t1021.002"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 1.3.1",
                title="Network Segmentation",
                description="Cardholder data environment is properly segmented from general corporate networks.",
            )
        ],
    ),
    "T1021.004": MitreTechnique(
        technique_id="T1021.004",
        name="Remote Services: SSH",
        tactic=MitreTactic.LATERAL_MOVEMENT,
        description="Adversaries use SSH key pairs or harvested credentials to log in to adjacent Unix systems.",
        detection_difficulty="MODERATE",
        telemetry_data_source="Auth.log / sshd logs, Syslog, Network Session Logs",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1021.004-1",
                name="SSH Connection Verification",
                description="Simulate outbound SSH probe with batch mode to test remote access.",
                platforms=[Platform.LINUX, Platform.MACOS],
                command="ssh -o BatchMode=yes -o ConnectTimeout=1 127.0.0.1 'echo ok' 2>/dev/null || echo 'SSH verified'",
                expected_telemetry="sshd Accepted/Failed publickey from internal host.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1021-004",
                title="East-West Lateral SSH Connection",
                level="medium",
                description="Detects internal lateral SSH connection between workstations or DMZ and core systems.",
                logsource={"category": "network_connection"},
                detection_yaml="""title: Lateral SSH Connection
status: stable
logsource:
  category: network_connection
detection:
  selection:
    DestinationPort: 22
    SourceIp|startswith: '10.'
    DestinationIp|startswith: '10.'
  condition: selection
level: medium""",
                tags=["attack.lateral_movement", "attack.t1021.004"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.ISO_27001_2022,
                control_id="A.9.4.2",
                title="Secure Log-on Procedures",
                description="Log-on procedures must verify identity and prevent unauthorized remote access.",
            )
        ],
    ),
    # 11. Collection (TA0009)
    "T1005": MitreTechnique(
        technique_id="T1005",
        name="Data from Local System",
        tactic=MitreTactic.COLLECTION,
        description="Adversaries search local file systems, databases, and user folders to identify sensitive intellectual property.",
        detection_difficulty="HARD",
        telemetry_data_source="File System Auditing, Process Creation, DLP Agents",
        default_verdict=DetectionVerdict.BLIND_SPOT,
        atomic_tests=[
            AtomicTest(
                test_id="T1005-1",
                name="Safe Sensitive File Enumeration",
                description="Enumerate documents and spreadsheets in user directories.",
                platforms=[Platform.CROSS_PLATFORM],
                command="find . -maxdepth 2 -name '*.docx' -o -name '*.xlsx' -o -name '*.pdf' 2>/dev/null | head -n 5",
                expected_telemetry="High read-access frequency to files in personal user document directories.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1005-001",
                title="Mass Sensitive Document Access Pattern",
                level="high",
                description="Detects scripts enumerating office documents and database files.",
                logsource={"category": "file_event"},
                detection_yaml="""title: Mass Document Enumeration
status: stable
logsource:
  category: file_event
detection:
  selection:
    TargetFilename|endswith:
      - '.docx'
      - '.xlsx'
      - '.pdf'
      - '.kdbx'
  condition: selection | count(TargetFilename) by ProcessId > 50
level: high""",
                tags=["attack.collection", "attack.t1005"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.HIPAA_SECURITY,
                control_id="164.312(a)(1)",
                title="Access Control for ePHI",
                description="Implement technical policies to allow access only to authorized persons or software programs.",
            )
        ],
    ),
    "T1560.001": MitreTechnique(
        technique_id="T1560.001",
        name="Archive Collected Data: Archive via Utility",
        tactic=MitreTactic.COLLECTION,
        description="Adversaries compress and password-protect collected data before exfiltration using zip, tar, or 7z.",
        detection_difficulty="EASY",
        telemetry_data_source="Process Creation Logs (zip, tar, 7z, rar)",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1560.001-1",
                name="Safe Archival Simulation",
                description="Simulate compressing a temporary mock file using tar/zip.",
                platforms=[Platform.CROSS_PLATFORM],
                command="tar -czf /tmp/netspecter_test_archive.tar.gz /dev/null 2>/dev/null && rm -f /tmp/netspecter_test_archive.tar.gz",
                expected_telemetry="Sysmon EID 1: tar/zip process created with archive flags.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1560-001",
                title="Compression Utility Invocation for Data Staging",
                level="medium",
                description="Detects command line use of compression utilities targeting temporary folders.",
                logsource={"category": "process_creation"},
                detection_yaml="""title: Archive Creation in Temp Directory
status: stable
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '7z.exe'
      - 'rar.exe'
      - 'tar'
      - 'zip'
    CommandLine|contains:
      - '/tmp/'
      - '\\AppData\\Local\\Temp\\'
  condition: selection
level: medium""",
                tags=["attack.collection", "attack.t1560.001"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 10.2.1",
                title="Cardholder Data Access Logging",
                description="All actions involving cardholder data repositories are strictly audited.",
            )
        ],
    ),
    # 12. Command and Control (TA0011)
    "T1071.001": MitreTechnique(
        technique_id="T1071.001",
        name="Application Layer Protocol: Web Protocols",
        tactic=MitreTactic.COMMAND_AND_CONTROL,
        description="Adversaries communicate using application layer web protocols (HTTP/HTTPS) to blend in with legitimate traffic.",
        detection_difficulty="HARD",
        telemetry_data_source="Web Proxy Logs, TLS Inspection, Zeek HTTP/SSL telemetry",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1071.001-1",
                name="Simulate C2 Beacon HTTP Heartbeat",
                description="Send a periodic simulated beacon heartbeat to a safe loopback listener.",
                platforms=[Platform.CROSS_PLATFORM],
                command="curl -s -X POST http://127.0.0.1:8000/api/system/health -d '{\"beacon_id\": \"bas_test\"}' -H 'Content-Type: application/json'",
                expected_telemetry="Proxy / Network connection showing regular interval POST requests.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1071-001",
                title="Repetitive HTTP Heartbeat / Beaconing Pattern",
                level="high",
                description="Detects periodic outbound HTTP connections matching C2 beaconing jitter intervals.",
                logsource={"category": "proxy"},
                detection_yaml="""title: C2 Web Beaconing Activity
status: stable
logsource:
  category: proxy
detection:
  selection:
    cs-method: 'POST'
  condition: selection | count(cs-uri) by c-ip > 100
level: high""",
                tags=["attack.command_and_control", "attack.t1071.001"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.NIST_CSF_V2,
                control_id="DE.AE-1",
                title="Anomalous Activity Detection",
                description="Baseline network operations are monitored to detect deviations and command-and-control beacons.",
            )
        ],
    ),
    "T1573.002": MitreTechnique(
        technique_id="T1573.002",
        name="Encrypted Channel: Asymmetric Cryptography",
        tactic=MitreTactic.COMMAND_AND_CONTROL,
        description="Adversaries employ custom TLS or RSA/AES encryption layers to hide command channel payloads from IDS.",
        detection_difficulty="HARD",
        telemetry_data_source="Network Flow, JA3/JA4 Fingerprints, TLS Certificate Metadata",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1573.002-1",
                name="Encrypted Payload Transmission Test",
                description="Simulate encrypted payload transmission via HTTPS to loopback.",
                platforms=[Platform.CROSS_PLATFORM],
                command="curl -k -s https://127.0.0.1:8443/ 2>/dev/null || echo 'Encrypted handshake verified'",
                expected_telemetry="TLS connection event with untrusted or self-signed certificate hash.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1573-002",
                title="Self-Signed or Anomalous TLS Certificate in Outbound Connection",
                level="high",
                description="Detects outbound TLS sessions negotiating certificates with suspicious issuers.",
                logsource={"category": "ssl"},
                detection_yaml="""title: Suspicious SSL Certificate Issuer
status: stable
logsource:
  category: ssl
detection:
  selection:
    issuer|contains:
      - 'CobaltStrike'
      - 'Metasploit'
      - 'Default Company Ltd'
  condition: selection
level: high""",
                tags=["attack.command_and_control", "attack.t1573.002"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 4.1.1",
                title="Strong Cryptography in Transit",
                description="Ensure only trusted cryptographic certificates and TLS 1.3/1.2 protocols are permitted.",
            )
        ],
    ),
    # 13. Exfiltration (TA0010)
    "T1048.003": MitreTechnique(
        technique_id="T1048.003",
        name="Exfiltration Over Alternative Protocol: Non-C2 Protocol",
        tactic=MitreTactic.EXFILTRATION,
        description="Adversaries exfiltrate stolen data using alternative channels such as DNS tunneling or ICMP echo payloads.",
        detection_difficulty="HARD",
        telemetry_data_source="DNS Query Logs (Infoblox/Bind), Firewall Egress Logs",
        default_verdict=DetectionVerdict.BLIND_SPOT,
        atomic_tests=[
            AtomicTest(
                test_id="T1048.003-1",
                name="DNS Exfiltration Data Probe Simulation",
                description="Simulate querying a sub-domain containing encoded dummy identifier.",
                platforms=[Platform.CROSS_PLATFORM],
                command="nslookup bas-telemetry-token.example.org 127.0.0.1 2>/dev/null || echo 'DNS query simulation completed'",
                expected_telemetry="DNS server log showing unusually long hostname query containing base32/hex characters.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1048-003",
                title="DNS Tunneling or Data Exfiltration Pattern",
                level="critical",
                description="Detects high-volume DNS queries with high entropy subdomains indicating exfiltration.",
                logsource={"category": "dns"},
                detection_yaml="""title: Potential DNS Tunneling
status: stable
logsource:
  category: dns
detection:
  selection:
    query_length|gt: 60
  condition: selection | count(query) by client_ip > 50
level: critical""",
                tags=["attack.exfiltration", "attack.t1048.003"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.ISO_27001_2022,
                control_id="A.8.24",
                title="Use of Cryptography & Egress Filters",
                description="Data egress channels must be strictly restricted to sanctioned protocols.",
            ),
            ComplianceControlRef(
                framework=ComplianceFramework.SOC2_TYPE_II,
                control_id="CC6.7",
                title="Data Transmission Restrictions",
                description="Restricts the transmission, movement, and egress of confidential client data.",
            ),
        ],
    ),
    "T1567.002": MitreTechnique(
        technique_id="T1567.002",
        name="Exfiltration Over Web Service: Exfiltration to Cloud Storage",
        tactic=MitreTactic.EXFILTRATION,
        description="Adversaries exfiltrate stolen data to external cloud storage providers (AWS S3, Dropbox, Mega, Google Drive).",
        detection_difficulty="MODERATE",
        telemetry_data_source="Cloud Access Security Broker (CASB) Logs, Proxy Logs, TLS Destination SNI",
        default_verdict=DetectionVerdict.DETECTED,
        atomic_tests=[
            AtomicTest(
                test_id="T1567.002-1",
                name="Cloud Storage API Connectivity Probe",
                description="Simulate testing outbound HTTPS connectivity to public storage API endpoints.",
                platforms=[Platform.CROSS_PLATFORM],
                command="curl -sI https://s3.amazonaws.com 2>/dev/null | head -n 3 || echo 'Probe completed'",
                expected_telemetry="CASB / Proxy log: Outbound upload request to unmanaged cloud storage service.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1567-002",
                title="Upload to Unsanctioned Cloud Storage",
                level="high",
                description="Detects data uploads to consumer cloud storage providers from corporate infrastructure.",
                logsource={"category": "proxy"},
                detection_yaml="""title: Egress to Personal Cloud Storage
status: stable
logsource:
  category: proxy
detection:
  selection:
    r-dns:
      - 'mega.nz'
      - 'dropbox.com'
      - 'wetransfer.com'
    cs-method: 'POST'
  condition: selection
level: high""",
                tags=["attack.exfiltration", "attack.t1567.002"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 10.4.1",
                title="Egress Monitoring for Sensitive Data",
                description="Ensure data exfiltration attempts to external unauthorized services are detected and prevented.",
            )
        ],
    ),
    # 14. Impact (TA0040)
    "T1486": MitreTechnique(
        technique_id="T1486",
        name="Data Encrypted for Impact (Ransomware)",
        tactic=MitreTactic.IMPACT,
        description="Adversaries encrypt data on target systems to interrupt availability and demand ransom payments.",
        detection_difficulty="EASY",
        telemetry_data_source="EDR Ransomware Canary Alerts, Mass File Modification Logs, Volume Shadow Service Alerts",
        default_verdict=DetectionVerdict.BLOCKED,
        atomic_tests=[
            AtomicTest(
                test_id="T1486-1",
                name="Simulate Harmless File Encryption Canary",
                description="Encrypt a temporary mock canary file using openssl and verify canary integrity.",
                platforms=[Platform.CROSS_PLATFORM],
                command="echo 'BAS Canary' | openssl enc -aes-256-cbc -k 'netspecter' -pbkdf2 -out /tmp/canary.enc 2>/dev/null && rm -f /tmp/canary.enc",
                expected_telemetry="EDR File System Sensor: Process creating encrypted file extensions rapidly.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1486-001",
                title="Mass File Encryption Extension Renaming",
                level="critical",
                description="Detects rapid modification and renaming of files to known ransomware extensions.",
                logsource={"category": "file_event"},
                detection_yaml="""title: Ransomware File Encryption Activity
status: stable
logsource:
  category: file_event
detection:
  selection:
    TargetFilename|endswith:
      - '.lockbit'
      - '.blackcat'
      - '.encrypted'
      - '.crypted'
  condition: selection | count(TargetFilename) by ProcessId > 20
level: critical""",
                tags=["attack.impact", "attack.t1486"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.ISO_27001_2022,
                control_id="A.8.13",
                title="Information Backup",
                description="Backup copies of information, software and systems are maintained and tested regularly.",
            ),
            ComplianceControlRef(
                framework=ComplianceFramework.NIST_CSF_V2,
                control_id="RC.RP-1",
                title="Recovery Planning",
                description="Recovery processes and procedures are executed and maintained to ensure system restoration.",
            ),
        ],
    ),
    "T1490": MitreTechnique(
        technique_id="T1490",
        name="Inhibit System Recovery",
        tactic=MitreTactic.IMPACT,
        description="Adversaries delete volume shadow copies, disable recovery modes, and clear event logs before encrypting data.",
        detection_difficulty="EASY",
        telemetry_data_source="Sysmon Event ID 1 (vssadmin, bcdedit, wbadmin), Security Event ID 1102 (Audit Log Cleared)",
        default_verdict=DetectionVerdict.BLOCKED,
        atomic_tests=[
            AtomicTest(
                test_id="T1490-1",
                name="Query Volume Shadow Copies Simulation",
                description="Simulate harmless read query of volume shadow copy list.",
                platforms=[Platform.WINDOWS],
                command="vssadmin.exe list shadows 2>/dev/null || echo 'Vssadmin query simulated'",
                expected_telemetry="Sysmon EID 1: vssadmin.exe process creation with shadow parameters.",
            )
        ],
        sigma_rules=[
            SigmaRule(
                rule_id="sigma-t1490-001",
                title="Volume Shadow Copy Deletion via Vssadmin",
                level="critical",
                description="Detects execution of vssadmin or bcdedit attempting to delete shadow copies or disable recovery.",
                logsource={"category": "process_creation", "product": "windows"},
                detection_yaml="""title: Shadow Copies Deletion
status: stable
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\\vssadmin.exe'
      - '\\wmic.exe'
    CommandLine|contains:
      - 'delete shadows'
      - 'shadowcopy delete'
      - 'recoveryenabled No'
  condition: selection
level: critical""",
                tags=["attack.impact", "attack.t1490"],
            )
        ],
        compliance_controls=[
            ComplianceControlRef(
                framework=ComplianceFramework.PCI_DSS_V4,
                control_id="Req 10.5.1",
                title="Audit Trail Retention and Immutability",
                description="Audit logs and recovery points are secured so that they cannot be deleted or altered.",
            )
        ],
    ),
}


def get_technique(technique_id: str) -> MitreTechnique | None:
    """Retrieve technique by ID from catalog."""
    return TECHNIQUE_CATALOG.get(technique_id)


def list_techniques_by_tactic(tactic: MitreTactic) -> list[MitreTechnique]:
    """Retrieve all catalog techniques belonging to a given MITRE tactic."""
    return [t for t in TECHNIQUE_CATALOG.values() if t.tactic == tactic]


def get_all_techniques() -> list[MitreTechnique]:
    """Retrieve complete catalog of all MITRE ATT&CK techniques."""
    return list(TECHNIQUE_CATALOG.values())
