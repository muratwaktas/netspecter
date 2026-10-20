/**
 * NetSpecter Cyber Security Operations Center (SOC)
 * High-Performance Single-Page Interface Logic & Telemetry Engine
 */

(function () {
  'use strict';

  // Cross-origin and offline file:/// auto-routing
  const isLocalFile = window.location.protocol === 'file:' || !window.location.host;
  const API_BASE = isLocalFile ? 'http://127.0.0.1:8443' : '';

  if (isLocalFile && window.fetch) {
    const originalFetch = window.fetch.bind(window);
    window.fetch = function (url, options) {
      if (typeof url === 'string' && url.startsWith('/')) {
        url = API_BASE + url;
      }
      return originalFetch(url, options);
    };
  }

  function getWsUrl(path) {
    const host = isLocalFile ? '127.0.0.1:8443' : window.location.host;
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${protocol}//${host}${path}`;
  }

  // ==========================================
  // Application State
  // ==========================================
  const state = {
    activeView: 'overview',
    currentScanId: null,
    scans: [],
    currentScan: null,
    findings: [],
    templates: [],
    systemHealth: null,
    wsDashboard: null,
    wsScan: null,
    autoScrollLogs: true,
    physicsRunning: true,
    severityFilter: 'all',
    searchQuery: '',
    topology: {
      nodes: [],
      edges: [],
      dragNode: null,
      hoverNode: null,
      offsetX: 0,
      offsetY: 0,
      scale: 1,
      isPanning: false,
      panStartX: 0,
      panStartY: 0,
    },
  };

  // Color Palette Constants
  const THEME = {
    critical: '#f43f5e',
    high: '#fb923c',
    medium: '#facc15',
    low: '#06b6d4',
    info: '#38bdf8',
    clean: '#10b981',
    nodeTarget: '#8b5cf6',
    nodeIp: '#06b6d4',
    nodeService: '#10b981',
    nodeVuln: '#f43f5e',
    textMuted: '#94a3b8',
    bgCard: '#0f172a',
    bgDark: '#070a13',
  };

  // ==========================================
  // Initialization
  // ==========================================
  function initAll() {
    const inits = [
      ['Navigation', initNavigation],
      ['GlobalSearch', initGlobalSearch],
      ['QuickScan', initQuickScan],
      ['ScanStudio', initScanStudio],
      ['TerminalControls', initTerminalControls],
      ['ExportDropdown', initExportDropdown],
      ['SeverityFilter', initSeverityFilter],
      ['TemplateSearch', initTemplateSearch],
      ['TopologyCanvas', initTopologyCanvas],
      ['ThemeToggle', initThemeToggle],
      ['ProxySuite', initProxySuite],
      ['RepeaterSuite', initRepeaterSuite],
      ['ActiveDirectorySuite', initActiveDirectorySuite],
      ['AttackGraphSuite', initAttackGraphSuite],
      ['IntruderSuite', initIntruderSuite],
      ['C2Suite', initC2Suite],
      ['PayloadsSuite', initPayloadsSuite],
      ['CveSuite', initCveSuite],
      ['IotSuite', initIotSuite],
    ];
    for (const [name, fn] of inits) {
      try {
        if (typeof fn === 'function') fn();
      } catch (e) {
        console.warn(`Init ${name} error:`, e);
      }
    }

    // Connect WebSocket and fetch initial data safely
    try { connectDashboardWebSocket(); } catch (e) { console.warn(e); }
    try { fetchSystemHealth(); } catch (e) { console.warn(e); }
    try { fetchScans(); } catch (e) { console.warn(e); }
    try { fetchTemplates(); } catch (e) { console.warn(e); }
    try { fetchCveStats(); } catch (e) { console.warn(e); }

    // Background health heartbeat
    if (!isLocalFile) {
      setInterval(fetchSystemHealth, 8000);
      setInterval(fetchScans, 15000);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initAll);
  } else {
    initAll();
  }

  // ==========================================
  // Navigation & View Switching
  // ==========================================
  window.switchView = function (viewName) {
    state.activeView = viewName;

    // Update sidebar buttons
    document.querySelectorAll('.nav-item').forEach((btn) => {
      if (btn.getAttribute('data-view') === viewName) {
        btn.classList.add('active');
      } else {
        btn.classList.remove('active');
      }
    });

    // Update view panels
    document.querySelectorAll('.view-panel').forEach((panel) => {
      if (panel.id === `view-${viewName}`) {
        panel.classList.add('active');
      } else {
        panel.classList.remove('active');
      }
    });

    // Trigger view-specific refreshes safely
    try {
      if (viewName === 'overview') {
        renderOverviewCharts();
      } else if (viewName === 'topology') {
        resizeTopologyCanvas();
        if (!state.topology.nodes.length && state.currentScanId) {
          loadScanTopology(state.currentScanId);
        }
      } else if (viewName === 'findings') {
        renderFindingsTable();
      } else if (viewName === 'templates' && !state.templates.length) {
        fetchTemplates();
      } else if (viewName === 'attackgraph') {
        refreshAttackGraphScansList();
      } else if (viewName === 'intruder') {
        fetchIntruderWordlists();
      } else if (viewName === 'c2') {
        fetchC2Profiles();
        fetchC2Ttps();
      } else if (viewName === 'payloads') {
        refreshPayloadsWorkspace();
      } else if (viewName === 'standards') {
        fetchStandardsAndRules();
      } else if (viewName === 'cve') {
        fetchCveStats();
        fetchCveCatalog();
      } else if (viewName === 'bas') {
        fetchBasProfiles();
        refreshBasScansList();
        fetchBasMatrix();
      } else if (viewName === 'remediation') {
        refreshRemediationScansList();
        loadRemediationBundle();
      } else if (viewName === 'iot') {
        refreshIotDevices();
        fetchIotProfiles();
        fetchIotSignatures();
      }
    } catch (err) {
      console.warn(`Error updating view ${viewName}:`, err);
    }
  };

  function initNavigation() {
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => {
        const targetView = btn.getAttribute('data-view');
        if (targetView) switchView(targetView);
      });
    });
  }

  // ==========================================
  // WebSocket Management
  // ==========================================
  function connectDashboardWebSocket() {
    const wsUrl = getWsUrl('/ws/dashboard');
    const statusEl = document.getElementById('ws-connection-status');

    try {
      if (state.wsDashboard) state.wsDashboard.close();
      const ws = new WebSocket(wsUrl);
      state.wsDashboard = ws;

      ws.onopen = () => {
        if (statusEl) {
          statusEl.textContent = 'SOC Engine Live';
          statusEl.style.color = '#10b981';
        }
      };

      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          handleDashboardEvent(data);
        } catch (e) {
          console.error('Failed to parse WS dashboard event:', e);
        }
      };

      ws.onclose = () => {
        if (statusEl) {
          if (isLocalFile) {
            statusEl.textContent = 'Interactive Demo Mode';
            statusEl.style.color = '#00f2fe';
          } else {
            statusEl.textContent = 'Reconnecting...';
            statusEl.style.color = '#fb923c';
            setTimeout(connectDashboardWebSocket, 3000);
          }
        }
      };

      ws.onerror = () => {
        if (statusEl) {
          if (isLocalFile) {
            statusEl.textContent = 'Interactive Demo Mode';
            statusEl.style.color = '#00f2fe';
          } else {
            statusEl.textContent = 'Connection Error';
            statusEl.style.color = '#f43f5e';
          }
        }
      };
    } catch (err) {
      if (statusEl && isLocalFile) {
        statusEl.textContent = 'Interactive Demo Mode';
        statusEl.style.color = '#00f2fe';
      }
    }
  }

  function connectScanWebSocket(scanId) {
    if (state.wsScan) {
      try {
        state.wsScan.close();
      } catch (e) {}
    }

    const wsUrl = getWsUrl(`/ws/scans/${scanId}`);

    const ws = new WebSocket(wsUrl);
    state.wsScan = ws;

    const liveDot = document.getElementById('sidebar-live-dot');
    if (liveDot) liveDot.style.display = 'inline-block';

    ws.onopen = () => {
      appendTerminalLog('sys', `Subscribed to live real-time stream for audit ID: ${scanId}`);
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        handleScanEvent(msg);
      } catch (e) {
        console.error('Failed to parse WS scan event:', e);
      }
    };

    ws.onclose = () => {
      if (liveDot) liveDot.style.display = 'none';
    };
  }

  function handleDashboardEvent(event) {
    if (event.type === 'scan_started' || event.type === 'scan_completed' || event.type === 'scan_failed') {
      fetchScans();
      fetchSystemHealth();
    }
    if (event.type === 'scan_completed' && event.scan_id === state.currentScanId) {
      loadScanDetail(state.currentScanId);
    }
  }

  function handleScanEvent(msg) {
    const type = msg.type;
    const payload = msg.payload || {};

    if (type === 'log') {
      appendTerminalLog(payload.level || 'info', payload.message || '', payload.timestamp);
    } else if (type === 'progress') {
      updateMonitorProgress(payload.percent || 0, payload.phase || '', payload.status || 'RUNNING');
    } else if (type === 'finding') {
      appendFindingToLiveView(payload);
    } else if (type === 'completed') {
      updateMonitorProgress(100, 'Audit Completed Successfully', 'COMPLETED');
      appendTerminalLog('success', 'Security audit execution finalized.');
      loadScanDetail(state.currentScanId);
      fetchScans();
      const cancelBtn = document.getElementById('cancel-scan-btn');
      if (cancelBtn) cancelBtn.style.display = 'none';
      const exportBtn = document.getElementById('export-btn');
      if (exportBtn) exportBtn.style.display = 'inline-flex';
    } else if (type === 'failed') {
      updateMonitorProgress(payload.percent || 0, `Execution Error: ${payload.error || 'Unknown'}`, 'FAILED');
      appendTerminalLog('error', `Scan failed: ${payload.error || 'Unknown error'}`);
      const cancelBtn = document.getElementById('cancel-scan-btn');
      if (cancelBtn) cancelBtn.style.display = 'none';
    }
  }

  // ==========================================
  // Terminal Log Viewer
  // ==========================================
  function appendTerminalLog(level, text, timestamp) {
    const term = document.getElementById('terminal-body');
    if (!term) return;

    const timeStr = timestamp ? new Date(timestamp).toLocaleTimeString() : new Date().toLocaleTimeString();

    const row = document.createElement('div');
    row.className = `log-line log-${(level || 'info').toLowerCase()}`;

    const timeSpan = document.createElement('span');
    timeSpan.className = 'log-time';
    timeSpan.textContent = `[${timeStr}]`;

    const tagSpan = document.createElement('span');
    tagSpan.className = 'log-tag';
    tagSpan.textContent = `[${(level || 'INFO').toUpperCase()}]`;

    const textSpan = document.createElement('span');
    textSpan.className = 'log-text';
    textSpan.textContent = ` ${text}`;

    row.appendChild(timeSpan);
    row.appendChild(tagSpan);
    row.appendChild(textSpan);
    term.appendChild(row);

    if (state.autoScrollLogs) {
      term.scrollTop = term.scrollHeight;
    }
  }

  window.clearTerminal = function () {
    const term = document.getElementById('terminal-body');
    if (term) {
      term.innerHTML = '<div class="log-line log-info"><span class="log-time">[' + new Date().toLocaleTimeString() + ']</span> Terminal cleared.</div>';
    }
  };

  function initTerminalControls() {
    const scrollCheckbox = document.getElementById('autoscroll-toggle');
    if (scrollCheckbox) {
      scrollCheckbox.addEventListener('change', (e) => {
        state.autoScrollLogs = e.target.checked;
      });
    }
  }

  // ==========================================
  // Live Monitor Progress & Stats
  // ==========================================
  function updateMonitorProgress(percent, phaseText, statusText) {
    const pct = Math.max(0, Math.min(100, Math.round(percent)));
    const pctEl = document.getElementById('monitor-percent');
    const statusEl = document.getElementById('monitor-status');
    const phaseEl = document.getElementById('monitor-phase');
    const bar = document.getElementById('radial-bar');

    if (pctEl) pctEl.textContent = `${pct}%`;
    if (statusEl) statusEl.textContent = statusText || 'RUNNING';
    if (phaseEl && phaseText) phaseEl.textContent = phaseText;

    if (bar) {
      // Circumference for r=70 is 2 * PI * 70 = 439.82
      const circumference = 439.82;
      const offset = circumference - (pct / 100) * circumference;
      bar.style.strokeDashoffset = offset;
      if (statusText === 'COMPLETED') {
        bar.style.stroke = THEME.clean;
      } else if (statusText === 'FAILED') {
        bar.style.stroke = THEME.critical;
      } else {
        bar.style.stroke = 'url(#gradient-accent)';
      }
    }
  }

  function appendFindingToLiveView(finding) {
    if (!finding) return;
    const sev = (finding.severity || 'INFO').toUpperCase();

    // Increment live finding counters
    const critEl = document.getElementById('live-crit-count');
    const highEl = document.getElementById('live-high-count');
    const medEl = document.getElementById('live-med-count');
    const lowEl = document.getElementById('live-low-count');

    if (sev === 'CRITICAL' && critEl) critEl.textContent = parseInt(critEl.textContent || '0') + 1;
    else if (sev === 'HIGH' && highEl) highEl.textContent = parseInt(highEl.textContent || '0') + 1;
    else if (sev === 'MEDIUM' && medEl) medEl.textContent = parseInt(medEl.textContent || '0') + 1;
    else if (lowEl) lowEl.textContent = parseInt(lowEl.textContent || '0') + 1;

    // Log finding to terminal
    appendTerminalLog('finding', `[VULN DETECTED] [${sev}] ${finding.title || finding.id} -> ${finding.url || finding.host || ''}`);
  }

  // ==========================================
  // Scan Launch & Quick Actions
  // ==========================================
  function initQuickScan() {
    const input = document.getElementById('quick-target-input');
    const btn = document.getElementById('quick-launch-btn');

    const handleQuick = () => {
      const target = (input.value || '').trim();
      if (!target) {
        alert('Please enter a target URL or IP address.');
        return;
      }
      launchScan({
        target: target,
        profile: 'full',
        ports: 'top20',
        concurrency: 10,
        include_secrets: true,
        include_surface: true,
      });
      input.value = '';
    };

    if (btn) btn.addEventListener('click', handleQuick);
    if (input) {
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') handleQuick();
      });
    }
  }

  function initScanStudio() {
    const form = document.getElementById('scan-form');
    const concurrencySlider = document.getElementById('scan-concurrency');
    const concurrencyVal = document.getElementById('concurrency-val');

    if (concurrencySlider && concurrencyVal) {
      concurrencySlider.addEventListener('input', (e) => {
        concurrencyVal.textContent = e.target.value;
      });
    }

    if (form) {
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        const target = document.getElementById('scan-target').value.trim();
        const profileEl = document.querySelector('input[name="scan-profile"]:checked');
        const profile = profileEl ? profileEl.value : 'full';
        const ports = document.getElementById('scan-ports').value.trim() || 'top20';
        const concurrency = parseInt(document.getElementById('scan-concurrency').value || '10');
        const tags = document.getElementById('scan-template-tags').value.trim();
        const secrets = document.getElementById('scan-inc-secrets').checked;
        const surface = document.getElementById('scan-inc-surface').checked;

        launchScan({
          target: target,
          profile: profile,
          ports: ports,
          concurrency: concurrency,
          template_tags: tags ? tags.split(',').map((t) => t.trim()) : [],
          include_secrets: secrets,
          include_surface: surface,
        });
      });
    }

    const cancelBtn = document.getElementById('cancel-scan-btn');
    if (cancelBtn) {
      cancelBtn.addEventListener('click', () => {
        if (state.currentScanId) {
          fetch(`/api/scans/${state.currentScanId}/cancel`, { method: 'POST' })
            .then(() => {
              appendTerminalLog('warn', 'Cancellation request submitted.');
              cancelBtn.style.display = 'none';
            })
            .catch((err) => console.error('Cancel failed:', err));
        }
      });
    }
  }

  function launchScan(payload) {
    const submitBtn = document.getElementById('submit-scan-btn');
    if (submitBtn) submitBtn.disabled = true;

    fetch('/api/scans/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP error ${res.status}`);
        return res.json();
      })
      .then((data) => {
        state.currentScanId = data.scan_id;

        // Reset live counters
        document.getElementById('live-crit-count').textContent = '0';
        document.getElementById('live-high-count').textContent = '0';
        document.getElementById('live-med-count').textContent = '0';
        document.getElementById('live-low-count').textContent = '0';

        // Update target subtitle
        const sub = document.getElementById('monitor-target-subtitle');
        if (sub) sub.textContent = `Target: ${payload.target} | Scan ID: ${data.scan_id} (${payload.profile})`;

        // Show cancel button, hide export button initially
        const cancelBtn = document.getElementById('cancel-scan-btn');
        if (cancelBtn) cancelBtn.style.display = 'inline-flex';
        const exportBtn = document.getElementById('export-btn');
        if (exportBtn) exportBtn.style.display = 'none';

        // Connect WebSocket for scan
        connectScanWebSocket(data.scan_id);

        // Switch to live monitor view
        switchView('monitor');
      })
      .catch((err) => {
        alert(`Failed to launch scan: ${err.message}`);
      })
      .finally(() => {
        if (submitBtn) submitBtn.disabled = false;
      });
  }

  // ==========================================
  // REST API Client
  // ==========================================
  function fetchSystemHealth() {
    fetch('/api/system/health')
      .then((res) => res.json())
      .then((data) => {
        state.systemHealth = data;
        const uptimeEl = document.getElementById('system-uptime-text');
        if (uptimeEl) {
          const uptimeSec = data.uptime_seconds || 0;
          const mins = Math.floor(uptimeSec / 60);
          const hrs = Math.floor(mins / 60);
          uptimeEl.textContent = `Uptime: ${hrs > 0 ? hrs + 'h ' : ''}${mins % 60}m | Engine: ${data.engine_status || 'OK'}`;
        }
      })
      .catch((err) => console.warn('Health check failed:', err));
  }

  function fetchScans() {
    fetch('/api/scans')
      .then((res) => res.json())
      .then((data) => {
        state.scans = data.scans || [];
        renderScansTable(state.scans);
        updateOverviewKpis(state.scans);
        renderOverviewCharts();
      })
      .catch((err) => {
        console.warn('Fetch scans failed (loading demo telemetry):', err);
        loadDemoTelemetry();
      });
  }

  function loadDemoTelemetry() {
    if (state.scans && state.scans.length > 0) return;
    const demoScan = {
      id: 'demo-enterprise-01',
      scan_id: 'demo-enterprise-01',
      target: 'https://gateway.fintech-cloud.internal',
      profile: 'FULL',
      status: 'COMPLETED',
      created_at: new Date(Date.now() - 3600000).toISOString(),
      duration_seconds: 14.2,
      progress: 100,
      risk_score: 8.8,
      critical_count: 3,
      high_count: 2,
      medium_count: 1,
      low_count: 1,
      info_count: 0,
      hosts_discovered: 4,
      ports_open: 7,
      summary: {
        target: 'https://gateway.fintech-cloud.internal',
        status: 'COMPLETED',
        total_findings: 5,
        critical_count: 1,
        high_count: 2,
        medium_count: 1,
        low_count: 1,
        info_count: 0,
        threat_score: 8.8,
        total_hosts_probed: 4,
        hosts_up: 4,
        open_ports_count: 7,
      },
      findings: [
        {
          id: 'VULN-001',
          title: 'Remote Code Execution (RCE) via Spring Boot Actuator Heapdump',
          severity: 'CRITICAL',
          category: 'Remote Code Execution',
          endpoint: 'https://gateway.fintech-cloud.internal/actuator/heapdump',
          cwe_id: 'CWE-94',
          description: 'Spring Boot actuator debug endpoint exposed without authentication, leaking process memory and active credentials.',
          remediation: 'Restrict access to actuator endpoints and set management.endpoints.web.exposure.include=health,info.'
        },
        {
          id: 'VULN-002',
          title: 'JWT Algorithm Confusion (RS256 to HS256 Public Key Sign)',
          severity: 'HIGH',
          category: 'Broken Authentication',
          endpoint: 'https://gateway.fintech-cloud.internal/api/v1/auth/token',
          cwe_id: 'CWE-347',
          description: 'Server accepts HMAC-SHA256 signature signed with public RSA key, allowing arbitrary token forgery and authentication bypass.',
          remediation: 'Explicitly enforce the expected verification algorithm in JWT parser.'
        },
        {
          id: 'VULN-003',
          title: 'Server-Side Template Injection (SSTI) in Search Parameter',
          severity: 'HIGH',
          category: 'Injection',
          endpoint: 'https://gateway.fintech-cloud.internal/profile?greeting={{7*7}}',
          cwe_id: 'CWE-1336',
          description: 'Template syntax reflected and evaluated dynamically into 49, enabling arbitrary object traversal.',
          remediation: 'Disable dynamic string interpolation in template engine context.'
        },
        {
          id: 'VULN-004',
          title: 'Missing Content-Security-Policy (CSP) & HSTS Preload',
          severity: 'MEDIUM',
          category: 'Security Misconfiguration',
          endpoint: 'https://gateway.fintech-cloud.internal/',
          cwe_id: 'CWE-693',
          description: 'Strict-Transport-Security lacks preload directive and Content-Security-Policy header is absent.',
          remediation: 'Deploy a strict Content-Security-Policy header and include includeSubDomains; preload in HSTS.'
        },
        {
          id: 'VULN-005',
          title: 'Sensitive File Exposure: .env Environment File Leaked',
          severity: 'LOW',
          category: 'Information Disclosure',
          endpoint: 'https://gateway.fintech-cloud.internal/.env',
          cwe_id: 'CWE-200',
          description: 'Sensitive environment file accessible via web root containing internal hostnames.',
          remediation: 'Block web server ingress to dotfiles and configuration directories.'
        },
        {
          id: 'VULN-006',
          title: 'Error-Based SQL Injection in Parameter \'account_id\' (PostgreSQL)',
          severity: 'CRITICAL',
          category: 'SQL Injection',
          endpoint: 'https://gateway.fintech-cloud.internal/api/v1/ledger?account_id=1001\'',
          parameter: 'account_id',
          cwe_id: 'CWE-89',
          description: 'Parameter account_id caused PostgreSQL syntax error: unterminated quoted string. Raw input concatenated without prepared statements.',
          remediation: 'Use parameterized queries / prepared statements with strict variable binding.'
        },
        {
          id: 'VULN-007',
          title: 'Reflected Cross-Site Scripting (XSS) in Parameter \'query\'',
          severity: 'HIGH',
          category: 'Cross-Site Scripting (XSS)',
          endpoint: 'https://gateway.fintech-cloud.internal/search?query=nsxss<img+src=x+onerror=1>',
          parameter: 'query',
          cwe_id: 'CWE-79',
          description: 'User input in parameter query reflects unencoded HTML tags and attributes directly into the DOM.',
          remediation: 'Apply contextual HTML entity encoding and enforce a strict Content-Security-Policy (CSP).'
        },
        {
          id: 'VULN-008',
          title: 'Path Traversal / Local File Inclusion in Parameter \'doc\'',
          severity: 'CRITICAL',
          category: 'Path Traversal',
          endpoint: 'https://gateway.fintech-cloud.internal/view?doc=../../../../etc/passwd',
          parameter: 'doc',
          cwe_id: 'CWE-22',
          description: 'Directory traversal sequence permitted reading /etc/passwd root account record.',
          remediation: 'Whitelist permitted filenames and resolve canonical absolute paths before file open operations.'
        }
      ],
      topology: {
        nodes: [
          { id: 'gateway.fintech-cloud.internal', label: 'gateway.fintech-cloud.internal', type: 'target', severity: 'HIGH' },
          { id: '10.100.4.15', label: '10.100.4.15', type: 'ip', severity: 'INFO' },
          { id: '10.100.4.15:443', label: '443/HTTPS (Nginx)', type: 'service', severity: 'INFO' },
          { id: '10.100.4.15:8080', label: '8080/HTTP (Spring Boot)', type: 'service', severity: 'CRITICAL' },
          { id: '10.100.4.20:5432', label: '5432/PostgreSQL', type: 'service', severity: 'HIGH' }
        ],
        edges: [
          { source: 'gateway.fintech-cloud.internal', target: '10.100.4.15', label: 'RESOLVES_TO' },
          { source: '10.100.4.15', target: '10.100.4.15:443', label: 'EXPOSES' },
          { source: '10.100.4.15', target: '10.100.4.15:8080', label: 'EXPOSES' },
          { source: '10.100.4.15:8080', target: '10.100.4.20:5432', label: 'INTERNAL_PIVOT' }
        ]
      }
    };
    state.scans = [demoScan];
    state.currentScan = demoScan;
    state.currentScanId = demoScan.id;
    state.findings = demoScan.findings;
    renderScansTable(state.scans);
    updateOverviewKpis(state.scans);
    renderOverviewCharts();
    renderFindingsTable();
    setTopologyGraph(demoScan.topology);
    const badge = document.getElementById('sidebar-vuln-count');
    if (badge) badge.textContent = demoScan.findings.length;
  }

  function loadScanDetail(scanId) {
    fetch(`/api/scans/${scanId}`)
      .then((res) => res.json())
      .then((data) => {
        state.currentScan = data;
        state.findings = data.findings || [];

        // Update badge counter in sidebar
        const badge = document.getElementById('sidebar-vuln-count');
        if (badge) badge.textContent = state.findings.length;

        // Render findings
        renderFindingsTable();

        // Load topology if available
        if (data.topology) {
          setTopologyGraph(data.topology);
        } else {
          loadScanTopology(scanId);
        }

        // Show export button if completed
        const exportBtn = document.getElementById('export-btn');
        if (exportBtn && (data.status === 'COMPLETED' || data.status === 'FAILED')) {
          exportBtn.style.display = 'inline-flex';
        }
      })
      .catch((err) => console.error('Load scan detail failed:', err));
  }

  function loadScanTopology(scanId) {
    fetch(`/api/scans/${scanId}/topology`)
      .then((res) => res.json())
      .then((topo) => {
        setTopologyGraph(topo);
      })
      .catch((err) => console.warn('Fetch topology failed:', err));
  }

  function fetchTemplates() {
    fetch('/api/templates')
      .then((res) => res.json())
      .then((data) => {
        state.templates = data.templates || [];
        renderTemplatesGrid(state.templates);
      })
      .catch((err) => console.warn('Fetch templates failed:', err));
  }

  // ==========================================
  // Overview KPIs & Visualizations
  // ==========================================
  function updateOverviewKpis(scans) {
    let critHighCount = 0;
    let hostsCount = 0;
    let portsCount = 0;
    let maxRisk = 0;

    scans.forEach((s) => {
      critHighCount += (s.critical_count || 0) + (s.high_count || 0);
      hostsCount += s.hosts_discovered || 1;
      portsCount += s.ports_open || 0;
      if ((s.risk_score || 0) > maxRisk) maxRisk = s.risk_score;
    });

    const critEl = document.getElementById('kpi-crit-high');
    const hostsEl = document.getElementById('kpi-hosts');
    const portsEl = document.getElementById('kpi-open-ports');
    const scoreEl = document.getElementById('kpi-threat-score');
    const badge = document.getElementById('scans-count-badge');

    if (critEl) critEl.textContent = critHighCount;
    if (hostsEl) hostsEl.textContent = hostsCount;
    if (portsEl) portsEl.textContent = portsCount;
    if (scoreEl) scoreEl.textContent = maxRisk.toFixed(1);
    if (badge) badge.textContent = `${scans.length} Runs`;
  }

  function renderScansTable(scans) {
    const tbody = document.getElementById('scans-tbody');
    if (!tbody) return;

    if (!scans || scans.length === 0) {
      tbody.innerHTML = '<tr><td colspan="9" class="text-center py-4 text-muted">No scan tasks recorded yet. Launch your first audit above!</td></tr>';
      return;
    }

    tbody.innerHTML = scans
      .map((s) => {
        const scanId = s.scan_id || s.id || 'demo-scan';
        const progress = Math.round(s.progress !== undefined ? s.progress : 100);
        const statusBadge = getStatusBadgeHtml(s.status || 'COMPLETED');
        const dur = s.duration_seconds ? `${s.duration_seconds.toFixed(1)}s` : 'Active';
        const totalFindings = (s.critical_count || 0) + (s.high_count || 0) + (s.medium_count || 0) + (s.low_count || 0);

        return `
        <tr>
          <td><code class="code-pill">${scanId.substring(0, 8)}</code></td>
          <td><strong>${escapeHtml(s.target || 'target')}</strong></td>
          <td><span class="badge badge-profile">${escapeHtml(s.profile || 'FULL')}</span></td>
          <td>${statusBadge}</td>
          <td>
            <div class="table-progress">
              <div class="table-progress-bar" style="width: ${progress}%"></div>
              <span>${progress}%</span>
            </div>
          </td>
          <td>
            <span class="finding-pill ${(s.critical_count || 0) > 0 ? 'pill-crit' : ''}">${totalFindings} findings</span>
          </td>
          <td><strong class="text-purple">${(s.risk_score || 0).toFixed(1)}</strong></td>
          <td>${dur}</td>
          <td>
            <div class="table-actions">
              <button class="btn btn-xs btn-secondary" onclick="inspectScan('${scanId}')">Inspect</button>
              <button class="btn btn-xs btn-primary" onclick="inspectScanLive('${scanId}')">Monitor</button>
              <button class="btn btn-xs btn-secondary" title="Export Executive Pentest Report" onclick="window.open('/api/scans/${scanId}/export/executive', '_blank')">📊 Exec</button>
            </div>
          </td>
        </tr>
      `;
      })
      .join('');
  }

  window.inspectScan = function (scanId) {
    state.currentScanId = scanId;
    loadScanDetail(scanId);
    switchView('findings');
  };

  window.inspectScanLive = function (scanId) {
    state.currentScanId = scanId;
    const scan = state.scans.find((s) => (s.scan_id || s.id) === scanId);
    if (scan) {
      const sub = document.getElementById('monitor-target-subtitle');
      if (sub) sub.textContent = `Target: ${scan.target} | Scan ID: ${scanId} (${scan.profile})`;
      updateMonitorProgress(scan.progress !== undefined ? scan.progress : 100, `Inspecting ${scan.target}`, scan.status);
    }
    connectScanWebSocket(scanId);
    loadScanDetail(scanId);
    switchView('monitor');
  };

  function getStatusBadgeHtml(status) {
    const s = (status || '').toUpperCase();
    if (s === 'COMPLETED') return '<span class="badge badge-clean">Completed</span>';
    if (s === 'RUNNING') return '<span class="badge badge-running">Running...</span>';
    if (s === 'FAILED') return '<span class="badge badge-critical">Failed</span>';
    if (s === 'CANCELLED') return '<span class="badge badge-warning">Cancelled</span>';
    return `<span class="badge badge-secondary">${s}</span>`;
  }

  // ==========================================
  // Canvas Donut & Bar Charts (Pure Vanilla JS)
  // ==========================================
  function renderOverviewCharts() {
    renderSeverityDonut();
    renderCategoryBars();
  }

  function renderSeverityDonut() {
    const canvas = document.getElementById('severity-donut-chart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    // Aggregate findings across scans or current scan
    let crit = 0,
      high = 0,
      med = 0,
      low = 0;
    state.scans.forEach((s) => {
      crit += s.critical_count || 0;
      high += s.high_count || 0;
      med += s.medium_count || 0;
      low += s.low_count || 0;
    });

    const total = crit + high + med + low;
    const data = [
      { label: 'Critical', value: crit, color: THEME.critical },
      { label: 'High', value: high, color: THEME.high },
      { label: 'Medium', value: med, color: THEME.medium },
      { label: 'Low/Info', value: low, color: THEME.low },
    ];

    const width = canvas.width;
    const height = canvas.height;
    ctx.clearRect(0, 0, width, height);

    const centerX = width / 2;
    const centerY = height / 2;
    const outerRadius = Math.min(centerX, centerY) - 15;
    const innerRadius = outerRadius * 0.65;

    if (total === 0) {
      // Empty donut placeholder
      ctx.beginPath();
      ctx.arc(centerX, centerY, outerRadius, 0, 2 * Math.PI);
      ctx.arc(centerX, centerY, innerRadius, 2 * Math.PI, 0, true);
      ctx.fillStyle = '#1e293b';
      ctx.fill();

      ctx.fillStyle = THEME.textMuted;
      ctx.font = '13px Inter, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('No Findings Yet', centerX, centerY);
      return;
    }

    let startAngle = -Math.PI / 2;
    data.forEach((seg) => {
      if (seg.value === 0) return;
      const sliceAngle = (seg.value / total) * 2 * Math.PI;

      ctx.beginPath();
      ctx.arc(centerX, centerY, outerRadius, startAngle, startAngle + sliceAngle);
      ctx.arc(centerX, centerY, innerRadius, startAngle + sliceAngle, startAngle, true);
      ctx.closePath();
      ctx.fillStyle = seg.color;
      ctx.fill();

      startAngle += sliceAngle;
    });

    // Center total badge
    ctx.fillStyle = '#0f172a';
    ctx.beginPath();
    ctx.arc(centerX, centerY, innerRadius - 2, 0, 2 * Math.PI);
    ctx.fill();

    ctx.fillStyle = '#f8fafc';
    ctx.font = 'bold 22px Inter, sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(`${total}`, centerX, centerY - 6);

    ctx.fillStyle = THEME.textMuted;
    ctx.font = '10px Inter, sans-serif';
    ctx.fillText('FINDINGS', centerX, centerY + 14);

    // Update legend DOM
    const legendEl = document.getElementById('severity-legend');
    if (legendEl) {
      legendEl.innerHTML = data
        .map(
          (d) => `
        <div class="legend-chip">
          <span class="legend-color-box" style="background-color: ${d.color}"></span>
          <span>${d.label}: <strong>${d.value}</strong></span>
        </div>
      `
        )
        .join('');
    }
  }

  function renderCategoryBars() {
    const canvas = document.getElementById('category-bar-chart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const width = canvas.width;
    const height = canvas.height;
    ctx.clearRect(0, 0, width, height);

    // Count categories from findings
    const catCounts = {};
    state.findings.forEach((f) => {
      const cat = f.category || 'General';
      catCounts[cat] = (catCounts[cat] || 0) + 1;
    });

    // Fallback if current scan has no findings, use mock default categories
    let entries = Object.entries(catCounts);
    if (entries.length === 0) {
      entries = [
        ['Injection / RCE', 0],
        ['Configuration Flaws', 0],
        ['Cryptographic', 0],
        ['Leaked Secrets', 0],
        ['Open Ports', 0],
      ];
    }

    entries.sort((a, b) => b[1] - a[1]);
    const maxVal = Math.max(1, Math.max(...entries.map((e) => e[1])));

    const barHeight = 22;
    const gap = 14;
    const labelWidth = 140;
    const startX = labelWidth + 10;
    const maxBarWidth = width - startX - 45;

    entries.slice(0, 5).forEach(([label, count], i) => {
      const y = 20 + i * (barHeight + gap);
      const barW = (count / maxVal) * maxBarWidth;

      // Label text
      ctx.fillStyle = '#cbd5e1';
      ctx.font = '12px Inter, sans-serif';
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';
      ctx.fillText(label.length > 18 ? label.substring(0, 16) + '..' : label, labelWidth, y + barHeight / 2);

      // Background track
      ctx.fillStyle = '#1e293b';
      roundRect(ctx, startX, y, maxBarWidth, barHeight, 4);
      ctx.fill();

      // Foreground bar
      if (barW > 0) {
        const gradient = ctx.createLinearGradient(startX, y, startX + barW, y);
        gradient.addColorStop(0, '#6366f1');
        gradient.addColorStop(1, '#06b6d4');
        ctx.fillStyle = gradient;
        roundRect(ctx, startX, y, Math.max(8, barW), barHeight, 4);
        ctx.fill();
      }

      // Count label
      ctx.fillStyle = '#94a3b8';
      ctx.textAlign = 'left';
      ctx.fillText(`${count}`, startX + maxBarWidth + 10, y + barHeight / 2);
    });
  }

  function roundRect(ctx, x, y, width, height, radius) {
    ctx.beginPath();
    ctx.moveTo(x + radius, y);
    ctx.lineTo(x + width - radius, y);
    ctx.quadraticCurveTo(x + width, y, x + width, y + radius);
    ctx.lineTo(x + width, y + height - radius);
    ctx.quadraticCurveTo(x + width, y + height, x + width - radius, y + height);
    ctx.lineTo(x + radius, y + height);
    ctx.quadraticCurveTo(x, y + height, x, y + height - radius);
    ctx.lineTo(x, y + radius);
    ctx.quadraticCurveTo(x, y, x + radius, y);
    ctx.closePath();
  }

  // ==========================================
  // Findings Matrix & Details Drawer
  // ==========================================
  function initSeverityFilter() {
    const filter = document.getElementById('severity-filter');
    if (filter) {
      filter.addEventListener('change', (e) => {
        state.severityFilter = e.target.value;
        renderFindingsTable();
      });
    }
  }

  function renderFindingsTable() {
    const tbody = document.getElementById('findings-tbody');
    if (!tbody) return;

    let items = state.findings || [];

    // Filter by severity
    if (state.severityFilter !== 'all') {
      if (state.severityFilter === 'LOW') {
        items = items.filter((f) => {
          const s = (f.severity || '').toUpperCase();
          return s === 'LOW' || s === 'INFO';
        });
      } else {
        items = items.filter((f) => (f.severity || '').toUpperCase() === state.severityFilter);
      }
    }

    // Filter by search query
    if (state.searchQuery) {
      const q = state.searchQuery.toLowerCase();
      items = items.filter((f) => (f.title || '').toLowerCase().includes(q) || (f.url || '').toLowerCase().includes(q) || (f.category || '').toLowerCase().includes(q));
    }

    if (items.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="text-center py-4 text-muted">No findings matched current filter criteria.</td></tr>';
      return;
    }

    tbody.innerHTML = items
      .map((f, idx) => {
        const sev = (f.severity || 'INFO').toUpperCase();
        const sevClass = `badge-${sev.toLowerCase()}`;
        const targetUrl = f.endpoint || f.url || f.host || 'N/A';

        return `
        <tr>
          <td><span class="badge ${sevClass}">${sev}</span></td>
          <td>
            <div class="finding-title-wrap">
              <strong>${escapeHtml(f.title || f.id || 'Vulnerability')}</strong>
              <small class="text-muted d-block">${escapeHtml((f.description || '').substring(0, 80))}${f.description && f.description.length > 80 ? '...' : ''}</small>
            </div>
          </td>
          <td><span class="badge badge-secondary">${escapeHtml(f.category || 'General')}</span></td>
          <td><code class="code-pill">${escapeHtml(targetUrl)}</code></td>
          <td>
            ${f.cwe_id ? `<span class="cwe-pill">${escapeHtml(f.cwe_id)}</span>` : '<span class="text-muted">-</span>'}
          </td>
          <td>
            <button class="btn btn-xs btn-primary" onclick="openFindingDrawer(${idx})">View Evidence</button>
          </td>
        </tr>
      `;
      })
      .join('');
  }

  window.openFindingDrawer = function (index) {
    const f = state.findings[index];
    if (!f) return;

    const drawer = document.getElementById('details-drawer');
    const overlay = document.getElementById('drawer-overlay');
    const titleEl = document.getElementById('drawer-title');
    const bodyEl = document.getElementById('drawer-body');

    if (!drawer || !bodyEl) return;

    const sev = (f.severity || 'INFO').toUpperCase();
    titleEl.textContent = f.title || 'Security Finding Details';

    const targetUrl = f.endpoint || f.url || f.target_url || 'https://target';
    let curlCmd = `curl -i -k -X GET "${targetUrl}"`;
    if (f.parameter) {
      curlCmd = `# Vulnerable Parameter: ${f.parameter}\ncurl -i -k -X GET "${targetUrl}"`;
    } else if (f.cve_id) {
      curlCmd = `# Proof of Concept for ${f.cve_id}\ncurl -i -k "${targetUrl}"`;
    }

    bodyEl.innerHTML = `
      <div class="drawer-section">
        <div class="d-flex gap-2 align-items-center mb-3">
          <span class="badge badge-${sev.toLowerCase()}">${sev}</span>
          ${f.cvss_score ? `<span class="badge badge-score">CVSS ${f.cvss_score}</span>` : ''}
          ${f.cve_id ? `<span class="badge badge-cve">${escapeHtml(f.cve_id)}</span>` : ''}
          ${f.cwe_id ? `<span class="badge badge-cwe">${escapeHtml(f.cwe_id)}</span>` : ''}
        </div>
        <p class="drawer-desc">${escapeHtml(f.description || 'No detailed narrative provided.')}</p>
      </div>

      <div class="drawer-section">
        <h4 class="drawer-section-title">Affected Asset & Endpoint</h4>
        <div class="code-block">${escapeHtml(f.url || f.host || 'N/A')}</div>
      </div>

      ${
        f.evidence
          ? `
      <div class="drawer-section">
        <h4 class="drawer-section-title">Extraction Evidence & Raw Payload</h4>
        <pre class="code-block">${escapeHtml(typeof f.evidence === 'string' ? f.evidence : JSON.stringify(f.evidence, null, 2))}</pre>
      </div>
      `
          : ''
      }

      <div class="drawer-section">
        <h4 class="drawer-section-title">Reproducible Curl Command</h4>
        <div class="curl-box">
          <pre class="code-block"><code>${escapeHtml(curlCmd)}</code></pre>
          <button class="btn btn-xs btn-secondary btn-copy" onclick="navigator.clipboard.writeText('${escapeHtml(curlCmd)}'); this.textContent='Copied!';">Copy Curl</button>
        </div>
      </div>

      <div class="drawer-section">
        <h4 class="drawer-section-title">Remediation & Hardening Recommendations</h4>
        <div class="remediation-box">
          <p>${escapeHtml(f.remediation || 'Apply vendor security patches, restrict network perimeter access, and audit associated credentials.')}</p>
          <div class="mt-2">
            <button class="btn btn-sm btn-primary" onclick="closeDrawer(); switchView('remediation');">🛠️ Open Remediation & Patch Synthesizer</button>
          </div>
        </div>
      </div>
    `;

    drawer.classList.add('open');
    if (overlay) overlay.classList.add('open');
  };

  window.closeDrawer = function () {
    const drawer = document.getElementById('details-drawer');
    const overlay = document.getElementById('drawer-overlay');
    if (drawer) drawer.classList.remove('open');
    if (overlay) overlay.classList.remove('open');
  };

  // ==========================================
  // Interactive Attack Surface Topology Graph
  // (Physics Spring-Embedder Simulation on Canvas)
  // ==========================================
  function initTopologyCanvas() {
    const canvas = document.getElementById('topology-canvas');
    if (!canvas) return;

    resizeTopologyCanvas();
    window.addEventListener('resize', resizeTopologyCanvas);

    // Mouse drag & interaction listeners
    canvas.addEventListener('mousedown', (e) => {
      const rect = canvas.getBoundingClientRect();
      const mouseX = (e.clientX - rect.left - state.topology.offsetX) / state.topology.scale;
      const mouseY = (e.clientY - rect.top - state.topology.offsetY) / state.topology.scale;

      // Find clicked node
      const clicked = findNodeAt(mouseX, mouseY);
      if (clicked) {
        state.topology.dragNode = clicked;
        clicked.fx = mouseX;
        clicked.fy = mouseY;
      } else {
        state.topology.isPanning = true;
        state.topology.panStartX = e.clientX - state.topology.offsetX;
        state.topology.panStartY = e.clientY - state.topology.offsetY;
      }
    });

    canvas.addEventListener('mousemove', (e) => {
      const rect = canvas.getBoundingClientRect();
      const mouseX = (e.clientX - rect.left - state.topology.offsetX) / state.topology.scale;
      const mouseY = (e.clientY - rect.top - state.topology.offsetY) / state.topology.scale;

      if (state.topology.dragNode) {
        state.topology.dragNode.x = mouseX;
        state.topology.dragNode.y = mouseY;
        state.topology.dragNode.fx = mouseX;
        state.topology.dragNode.fy = mouseY;
      } else if (state.topology.isPanning) {
        state.topology.offsetX = e.clientX - state.topology.panStartX;
        state.topology.offsetY = e.clientY - state.topology.panStartY;
      } else {
        const hover = findNodeAt(mouseX, mouseY);
        state.topology.hoverNode = hover;
        canvas.style.cursor = hover ? 'pointer' : 'default';
      }
    });

    const stopDrag = () => {
      if (state.topology.dragNode) {
        state.topology.dragNode.fx = null;
        state.topology.dragNode.fy = null;
        state.topology.dragNode = null;
      }
      state.topology.isPanning = false;
    };

    canvas.addEventListener('mouseup', stopDrag);
    canvas.addEventListener('mouseleave', stopDrag);

    // Click on node to inspect
    canvas.addEventListener('click', (e) => {
      const rect = canvas.getBoundingClientRect();
      const mouseX = (e.clientX - rect.left - state.topology.offsetX) / state.topology.scale;
      const mouseY = (e.clientY - rect.top - state.topology.offsetY) / state.topology.scale;
      const clicked = findNodeAt(mouseX, mouseY);
      if (clicked) {
        openNodeInspector(clicked);
      }
    });

    // Zoom on wheel
    canvas.addEventListener('wheel', (e) => {
      e.preventDefault();
      const zoomFactor = e.deltaY < 0 ? 1.1 : 0.9;
      state.topology.scale = Math.max(0.3, Math.min(3.0, state.topology.scale * zoomFactor));
    });

    // Launch simulation loop
    requestAnimationFrame(renderTopologyLoop);
  }

  function resizeTopologyCanvas() {
    const canvas = document.getElementById('topology-canvas');
    if (!canvas) return;
    const parent = canvas.parentElement;
    if (parent) {
      canvas.width = parent.clientWidth || 1000;
      canvas.height = 600;
    }
  }

  function findNodeAt(x, y) {
    const nodes = state.topology.nodes;
    for (let i = nodes.length - 1; i >= 0; i--) {
      const n = nodes[i];
      const dx = n.x - x;
      const dy = n.y - y;
      if (dx * dx + dy * dy <= (n.radius + 5) * (n.radius + 5)) {
        return n;
      }
    }
    return null;
  }

  function setTopologyGraph(topo) {
    if (!topo) return;
    const canvas = document.getElementById('topology-canvas');
    const width = canvas ? canvas.width : 1000;
    const height = canvas ? canvas.height : 600;

    const nodes = (topo.nodes || []).map((n, i) => {
      const angle = (i / Math.max(1, topo.nodes.length)) * 2 * Math.PI;
      const dist = 120 + Math.random() * 150;
      let radius = 18;
      let color = THEME.nodeTarget;

      if (n.type === 'target') {
        radius = 26;
        color = THEME.nodeTarget;
      } else if (n.type === 'ip') {
        radius = 20;
        color = THEME.nodeIp;
      } else if (n.type === 'service') {
        radius = 16;
        color = THEME.nodeService;
      } else if (n.type === 'vuln') {
        radius = 18;
        color = THEME.nodeVuln;
      }

      return {
        id: n.id,
        label: n.label,
        type: n.type,
        details: n.details || {},
        x: width / 2 + Math.cos(angle) * dist,
        y: height / 2 + Math.sin(angle) * dist,
        vx: 0,
        vy: 0,
        fx: null,
        fy: null,
        radius: radius,
        color: color,
      };
    });

    // Map edges with references to node objects
    const nodeMap = new Map();
    nodes.forEach((n) => nodeMap.set(n.id, n));

    const edges = (topo.edges || [])
      .map((e) => ({
        source: nodeMap.get(e.source),
        target: nodeMap.get(e.target),
        label: e.label || '',
      }))
      .filter((e) => e.source && e.target);

    state.topology.nodes = nodes;
    state.topology.edges = edges;
    resetGraphView();
  }

  window.resetGraphView = function () {
    state.topology.offsetX = 0;
    state.topology.offsetY = 0;
    state.topology.scale = 1;
  };

  window.togglePhysics = function () {
    state.physicsRunning = !state.physicsRunning;
    const btn = document.querySelector('button[onclick="togglePhysics()"]');
    if (btn) {
      btn.textContent = state.physicsRunning ? '⚛️ Pause Physics' : '▶️ Resume Physics';
    }
  };

  function renderTopologyLoop() {
    const canvas = document.getElementById('topology-canvas');
    if (canvas && canvas.offsetParent !== null) {
      const ctx = canvas.getContext('2d');
      if (ctx) {
        if (state.physicsRunning) {
          stepForcePhysics(state.topology.nodes, state.topology.edges, canvas.width, canvas.height);
        }
        drawTopologyGraph(ctx, canvas.width, canvas.height);
      }
    }
    requestAnimationFrame(renderTopologyLoop);
  }

  function stepForcePhysics(nodes, edges, width, height) {
    const repulsion = 1400;
    const springLen = 95;
    const springK = 0.04;
    const centerK = 0.01;
    const damping = 0.88;

    const cx = width / 2;
    const cy = height / 2;

    // Repulsion between all node pairs
    for (let i = 0; i < nodes.length; i++) {
      const n1 = nodes[i];
      for (let j = i + 1; j < nodes.length; j++) {
        const n2 = nodes[j];
        const dx = n2.x - n1.x;
        const dy = n2.y - n1.y;
        const distSq = Math.max(100, dx * dx + dy * dy);
        const dist = Math.sqrt(distSq);
        const force = repulsion / distSq;

        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;

        if (!n1.fx) {
          n1.vx -= fx;
          n1.vy -= fy;
        }
        if (!n2.fx) {
          n2.vx += fx;
          n2.vy += fy;
        }
      }

      // Center gravitation
      if (!n1.fx) {
        n1.vx += (cx - n1.x) * centerK;
        n1.vy += (cy - n1.y) * centerK;
      }
    }

    // Spring attraction along edges
    edges.forEach((e) => {
      const n1 = e.source;
      const n2 = e.target;
      const dx = n2.x - n1.x;
      const dy = n2.y - n1.y;
      const dist = Math.max(1, Math.sqrt(dx * dx + dy * dy));
      const delta = dist - springLen;
      const force = delta * springK;

      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;

      if (!n1.fx) {
        n1.vx += fx;
        n1.vy += fy;
      }
      if (!n2.fx) {
        n2.vx -= fx;
        n2.vy -= fy;
      }
    });

    // Update positions
    nodes.forEach((n) => {
      if (n.fx !== null) {
        n.x = n.fx;
        n.y = n.fy;
        n.vx = 0;
        n.vy = 0;
      } else {
        n.vx *= damping;
        n.vy *= damping;
        n.x += n.vx;
        n.y += n.vy;
      }
    });
  }

  function drawTopologyGraph(ctx, width, height) {
    ctx.clearRect(0, 0, width, height);

    ctx.save();
    ctx.translate(state.topology.offsetX, state.topology.offsetY);
    ctx.scale(state.topology.scale, state.topology.scale);

    // Draw edges
    state.topology.edges.forEach((e) => {
      ctx.beginPath();
      ctx.moveTo(e.source.x, e.source.y);
      ctx.lineTo(e.target.x, e.target.y);
      ctx.strokeStyle = '#334155';
      ctx.lineWidth = 1.5;
      ctx.stroke();

      if (e.label) {
        const midX = (e.source.x + e.target.x) / 2;
        const midY = (e.source.y + e.target.y) / 2;
        ctx.fillStyle = '#64748b';
        ctx.font = '9px JetBrains Mono, monospace';
        ctx.textAlign = 'center';
        ctx.fillText(e.label, midX, midY - 3);
      }
    });

    // Draw nodes
    state.topology.nodes.forEach((n) => {
      const isHover = state.topology.hoverNode === n;

      // Outer glow for hovered or vuln nodes
      if (isHover || n.type === 'vuln') {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius + (isHover ? 6 : 4), 0, 2 * Math.PI);
        ctx.fillStyle = n.type === 'vuln' ? 'rgba(244, 63, 94, 0.25)' : 'rgba(99, 102, 241, 0.3)';
        ctx.fill();
      }

      // Main circle
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.radius, 0, 2 * Math.PI);
      ctx.fillStyle = n.color;
      ctx.fill();
      ctx.strokeStyle = isHover ? '#ffffff' : '#0f172a';
      ctx.lineWidth = 2.5;
      ctx.stroke();

      // Node label
      ctx.fillStyle = '#f8fafc';
      ctx.font = `${n.type === 'target' ? 'bold 12px' : '11px'} Inter, sans-serif`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'top';
      ctx.fillText(n.label, n.x, n.y + n.radius + 4);
    });

    ctx.restore();
  }

  function openNodeInspector(node) {
    const drawer = document.getElementById('details-drawer');
    const overlay = document.getElementById('drawer-overlay');
    const titleEl = document.getElementById('drawer-title');
    const bodyEl = document.getElementById('drawer-body');

    if (!drawer || !bodyEl) return;

    titleEl.textContent = `Asset Node: ${node.label}`;
    bodyEl.innerHTML = `
      <div class="drawer-section">
        <div class="d-flex gap-2 align-items-center mb-3">
          <span class="badge badge-${node.type === 'vuln' ? 'critical' : 'primary'}">${(node.type || 'NODE').toUpperCase()}</span>
          <span class="code-pill">${node.id}</span>
        </div>
        <p class="drawer-desc">Network entity discovered during NetSpecter surface topology analysis.</p>
      </div>

      <div class="drawer-section">
        <h4 class="drawer-section-title">Telemetry Attributes</h4>
        <pre class="code-block">${escapeHtml(JSON.stringify(node.details || {}, null, 2))}</pre>
      </div>
    `;

    drawer.classList.add('open');
    if (overlay) overlay.classList.add('open');
  }

  // ==========================================
  // Nuclei Templates Library Browser
  // ==========================================
  function initTemplateSearch() {
    const searchInput = document.getElementById('template-search-input');
    if (searchInput) {
      searchInput.addEventListener('input', (e) => {
        const query = e.target.value.toLowerCase().trim();
        const filtered = state.templates.filter((t) => (t.id || '').toLowerCase().includes(query) || (t.name || '').toLowerCase().includes(query) || (t.tags || []).some((tag) => tag.toLowerCase().includes(query)));
        renderTemplatesGrid(filtered);
      });
    }
  }

  function renderTemplatesGrid(templates) {
    const grid = document.getElementById('templates-grid');
    if (!grid) return;

    if (!templates || templates.length === 0) {
      grid.innerHTML = '<div class="col-12 text-center py-5 text-muted">No declarative templates found.</div>';
      return;
    }

    grid.innerHTML = templates
      .map((t) => {
        const sev = (t.severity || 'INFO').toUpperCase();
        const tags = (t.tags || []).slice(0, 4);

        return `
        <div class="glass-panel template-card">
          <div class="template-header">
            <span class="badge badge-${sev.toLowerCase()}">${sev}</span>
            <span class="template-proto">${escapeHtml(t.protocol || 'HTTP')}</span>
          </div>
          <h4 class="template-title">${escapeHtml(t.name || t.id)}</h4>
          <code class="template-id">${escapeHtml(t.id)}</code>
          <p class="template-desc">${escapeHtml((t.description || 'No description provided.').substring(0, 100))}...</p>
          <div class="template-tags">
            ${tags.map((tag) => `<span class="tag-pill">${escapeHtml(tag)}</span>`).join('')}
          </div>
        </div>
      `;
      })
      .join('');
  }

  // ==========================================
  // Report Export Actions
  // ==========================================
  function initExportDropdown() {
    const btn = document.getElementById('export-btn');
    const dropdown = document.getElementById('export-dropdown');
    if (btn && dropdown) {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        dropdown.classList.toggle('show');
      });

      document.addEventListener('click', () => {
        dropdown.classList.remove('show');
      });
    }
  }

  window.exportReport = function (format) {
    if (!state.currentScanId) {
      alert('Please select or execute an audit task first.');
      return;
    }
    const url = `/api/scans/${state.currentScanId}/export/${format}`;
    window.open(url, '_blank');
  };

  // ==========================================
  // Global Search & Theme Toggle
  // ==========================================
  function initGlobalSearch() {
    const input = document.getElementById('global-search-input');
    if (input) {
      input.addEventListener('input', (e) => {
        state.searchQuery = e.target.value.trim();
        if (state.activeView === 'findings') {
          renderFindingsTable();
        }
      });

      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          switchView('findings');
        }
      });
    }
  }

  function initThemeToggle() {
    const btn = document.getElementById('theme-toggle');
    if (btn) {
      btn.addEventListener('click', () => {
        document.body.classList.toggle('high-contrast');
        btn.textContent = document.body.classList.contains('high-contrast') ? '☀️' : '🌙';
      });
    }
  }

  // ==========================================
  // MITM Proxy & Interceptor Suite
  // ==========================================
  let proxyWs = null;
  let interceptWs = null;
  let activeInterceptFlow = null;
  let proxyFlows = [];
  let selectedFlow = null;

  function initProxySuite() {
    const startStopBtn = document.getElementById('btn-proxy-start-stop');
    const interceptBtn = document.getElementById('btn-intercept-toggle');
    const clearBtn = document.getElementById('btn-proxy-clear');
    const portInput = document.getElementById('proxy-port-input');
    const filterInput = document.getElementById('proxy-filter-search');
    const filterMethod = document.getElementById('proxy-filter-method');

    // Intercept action buttons
    const fwdBtn = document.getElementById('btn-intercept-forward');
    const dropBtn = document.getElementById('btn-intercept-drop');
    const fwdEditBtn = document.getElementById('btn-intercept-forward-edited');
    const toRepeaterBtn = document.getElementById('btn-intercept-to-repeater');
    const flowToRepeaterBtn = document.getElementById('btn-flow-to-repeater');

    // Tab buttons in inspector
    document.querySelectorAll('.inspector-tabs .tab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.inspector-tabs .tab-btn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.flow-inspector-panel .tab-content').forEach(c => c.classList.remove('active'));
        btn.classList.add('active');
        const targetTab = btn.getAttribute('data-tab');
        const content = document.getElementById(targetTab);
        if (content) content.classList.add('active');
      });
    });

    // Check status
    fetchProxyStatus();
    fetchProxyFlows();
    connectProxyWebSockets();

    // Start/Stop
    if (startStopBtn) {
      startStopBtn.addEventListener('click', async () => {
        const isRunning = startStopBtn.classList.contains('btn-danger');
        if (isRunning) {
          await fetch('/api/proxy/stop', { method: 'POST' });
        } else {
          const port = parseInt(portInput.value, 10) || 8080;
          await fetch('/api/proxy/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ host: '127.0.0.1', port: port })
          });
        }
        await fetchProxyStatus();
      });
    }

    // Toggle Intercept
    if (interceptBtn) {
      interceptBtn.addEventListener('click', async () => {
        const isInterceptOn = interceptBtn.classList.contains('btn-warning');
        const nextState = !isInterceptOn;
        const res = await fetch('/api/proxy/intercept/toggle', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled: nextState })
        });
        const data = await res.json();
        updateInterceptUi(data.intercept_enabled);
      });
    }

    // Clear Flows
    if (clearBtn) {
      clearBtn.addEventListener('click', async () => {
        await fetch('/api/proxy/flows', { method: 'DELETE' });
        proxyFlows = [];
        renderProxyFlows();
      });
    }

    // Filter listeners
    if (filterInput) filterInput.addEventListener('input', renderProxyFlows);
    if (filterMethod) filterMethod.addEventListener('change', renderProxyFlows);

    // Intercept Actions
    if (fwdBtn) {
      fwdBtn.addEventListener('click', () => sendInterceptDecision('FORWARD'));
    }
    if (dropBtn) {
      dropBtn.addEventListener('click', () => sendInterceptDecision('DROP'));
    }
    if (fwdEditBtn) {
      fwdEditBtn.addEventListener('click', () => {
        const method = document.getElementById('intercept-edit-method').value;
        const url = document.getElementById('intercept-edit-url').value;
        const rawHeaders = document.getElementById('intercept-edit-headers').value;
        const body = document.getElementById('intercept-edit-body').value;
        let headers = {};
        try {
          headers = JSON.parse(rawHeaders);
        } catch {
          rawHeaders.split('\n').forEach(line => {
            const idx = line.indexOf(':');
            if (idx !== -1) headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
          });
        }
        sendInterceptDecision('FORWARD_EDITED', { method, url, headers, body });
      });
    }

    // Bridge to Repeater
    if (toRepeaterBtn) {
      toRepeaterBtn.addEventListener('click', () => {
        if (!activeInterceptFlow) return;
        const req = activeInterceptFlow.request;
        sendToRepeater(req.method, req.url, req.headers, document.getElementById('intercept-edit-body').value || '');
      });
    }
    if (flowToRepeaterBtn) {
      flowToRepeaterBtn.addEventListener('click', () => {
        if (!selectedFlow) return;
        const req = selectedFlow.request;
        let bodyStr = '';
        if (req.body) {
          try {
            bodyStr = typeof req.body === 'string' ? req.body : JSON.stringify(req.body, null, 2);
          } catch {
            bodyStr = String(req.body);
          }
        }
        sendToRepeater(req.method, req.url, req.headers, bodyStr);
      });
    }
  }

  async function fetchProxyStatus() {
    try {
      const res = await fetch('/api/proxy/status');
      if (!res.ok) return;
      const data = await res.json();
      const badge = document.getElementById('proxy-status-badge');
      const startBtn = document.getElementById('btn-proxy-start-stop');
      const portInput = document.getElementById('proxy-port-input');

      if (data.is_running) {
        badge.className = 'proxy-status-pill pill-online';
        badge.textContent = `Proxy: Online (${data.port})`;
        startBtn.textContent = '⏹️ Stop Proxy';
        startBtn.className = 'btn btn-danger btn-sm';
        portInput.disabled = true;
      } else {
        badge.className = 'proxy-status-pill pill-offline';
        badge.textContent = 'Proxy: Offline';
        startBtn.textContent = '🚀 Start Proxy';
        startBtn.className = 'btn btn-primary btn-sm';
        portInput.disabled = false;
      }

      updateInterceptUi(data.intercept_enabled);
      if (data.intercept_queue_size > 0) {
        fetchInterceptQueue();
      }
    } catch {}
  }

  function updateInterceptUi(isEnabled) {
    const interceptBtn = document.getElementById('btn-intercept-toggle');
    const badgeCount = document.getElementById('sidebar-intercept-count');
    if (!interceptBtn) return;
    if (isEnabled) {
      interceptBtn.textContent = '⏸️ Intercept: ON';
      interceptBtn.className = 'btn btn-warning btn-sm';
      if (badgeCount) badgeCount.style.display = 'inline-block';
    } else {
      interceptBtn.textContent = '⏸️ Intercept: OFF';
      interceptBtn.className = 'btn btn-secondary btn-sm';
      if (badgeCount) badgeCount.style.display = 'none';
      document.getElementById('intercept-banner').style.display = 'none';
    }
  }

  async function fetchProxyFlows() {
    try {
      const res = await fetch('/api/proxy/flows?limit=150');
      if (!res.ok) return;
      const data = await res.json();
      proxyFlows = data.flows || [];
      renderProxyFlows();
    } catch {}
  }

  function renderProxyFlows() {
    const tbody = document.getElementById('proxy-tbody');
    const filterText = (document.getElementById('proxy-filter-search')?.value || '').toLowerCase();
    const filterMethod = document.getElementById('proxy-filter-method')?.value || 'ALL';
    const counterText = document.getElementById('proxy-flows-summary');

    if (!tbody) return;
    tbody.innerHTML = '';

    const filtered = proxyFlows.filter(flow => {
      const req = flow.request || {};
      if (filterMethod !== 'ALL' && req.method !== filterMethod) return false;
      if (filterText) {
        const matchStr = `${req.method} ${req.host} ${req.path} ${flow.response?.status_code || ''}`.toLowerCase();
        if (!matchStr.includes(filterText)) return false;
      }
      return true;
    });

    if (counterText) {
      counterText.textContent = `Showing ${filtered.length} of ${proxyFlows.length} flows`;
    }

    if (filtered.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="text-center py-4 text-muted">No flows match the filter criteria.</td></tr>';
      return;
    }

    filtered.forEach((flow, idx) => {
      const tr = document.createElement('tr');
      tr.className = 'proxy-row';
      if (selectedFlow && selectedFlow.flow_id === flow.flow_id) tr.classList.add('selected');

      const req = flow.request || {};
      const res = flow.response || {};
      const mClass = `badge-method-${(req.method || 'get').toLowerCase()}`;
      const statusColor = res.status_code >= 500 ? 'text-danger' : res.status_code >= 400 ? 'text-warning' : res.status_code >= 300 ? 'text-info' : 'text-success';

      tr.innerHTML = `
        <td style="color: var(--text-dim);">${idx + 1}</td>
        <td><span class="badge ${mClass}">${escapeHtml(req.method || 'GET')}</span></td>
        <td style="font-family: var(--font-mono); font-size: 0.8rem;">${escapeHtml(req.host || '')}</td>
        <td style="font-family: var(--font-mono); font-size: 0.8rem; max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(req.path || '/')}</td>
        <td class="${statusColor}" style="font-weight: 700;">${res.status_code || '...'}</td>
        <td style="color: var(--text-muted); font-size: 0.8rem;">${flow.response_size_bytes ? `${flow.response_size_bytes} B` : '--'}</td>
        <td style="color: var(--text-muted); font-size: 0.8rem;">${flow.duration_ms ? `${flow.duration_ms} ms` : '--'}</td>
      `;

      tr.addEventListener('click', () => {
        document.querySelectorAll('.proxy-row').forEach(r => r.classList.remove('selected'));
        tr.classList.add('selected');
        selectedFlow = flow;
        displayFlowInInspector(flow);
      });

      tbody.appendChild(tr);
    });
  }

  function displayFlowInInspector(flow) {
    const req = flow.request || {};
    const res = flow.response || {};
    const reqUrl = document.getElementById('inspector-req-url');
    const reqHeaders = document.getElementById('inspector-req-headers');
    const reqBody = document.getElementById('inspector-req-body');
    const resStatus = document.getElementById('inspector-res-status');
    const resHeaders = document.getElementById('inspector-res-headers');
    const resBody = document.getElementById('inspector-res-body');
    const toRepBtn = document.getElementById('btn-flow-to-repeater');

    if (toRepBtn) toRepBtn.style.display = 'inline-block';
    if (reqUrl) reqUrl.textContent = `${req.method} ${req.url}`;
    if (reqHeaders) reqHeaders.textContent = JSON.stringify(req.headers || {}, null, 2);
    if (reqBody) {
      reqBody.textContent = req.body ? (typeof req.body === 'string' ? req.body : JSON.stringify(req.body, null, 2)) : '(Empty Body)';
    }

    if (resStatus) resStatus.textContent = res.status_code ? `Status: ${res.status_code} (${flow.duration_ms || 0} ms)` : 'Response Pending...';
    if (resHeaders) resHeaders.textContent = JSON.stringify(res.headers || {}, null, 2);
    if (resBody) {
      resBody.textContent = res.body ? (typeof res.body === 'string' ? res.body : JSON.stringify(res.body, null, 2)) : '(No Response Body)';
    }
  }

  async function fetchInterceptQueue() {
    try {
      const res = await fetch('/api/proxy/intercept/queue');
      if (!res.ok) return;
      const data = await res.json();
      const badgeCount = document.getElementById('sidebar-intercept-count');
      if (badgeCount) badgeCount.textContent = data.pending_count || '0';

      if (data.queue && data.queue.length > 0) {
        showInterceptBanner(data.queue[0]);
      } else {
        document.getElementById('intercept-banner').style.display = 'none';
      }
    } catch {}
  }

  function showInterceptBanner(flow) {
    activeInterceptFlow = flow;
    const banner = document.getElementById('intercept-banner');
    const flowIdBadge = document.getElementById('intercept-flow-id');
    const methodSelect = document.getElementById('intercept-edit-method');
    const urlInput = document.getElementById('intercept-edit-url');
    const headersArea = document.getElementById('intercept-edit-headers');
    const bodyArea = document.getElementById('intercept-edit-body');

    if (!banner) return;
    banner.style.display = 'block';
    if (flowIdBadge) flowIdBadge.textContent = flow.flow_id;
    const req = flow.request || {};
    if (methodSelect) methodSelect.value = req.method || 'GET';
    if (urlInput) urlInput.value = req.url || '';
    if (headersArea) headersArea.value = JSON.stringify(req.headers || {}, null, 2);
    if (bodyArea) bodyArea.value = req.body || '';
  }

  async function sendInterceptDecision(action, modifiedData = null) {
    if (!activeInterceptFlow) return;
    const payload = {
      flow_id: activeInterceptFlow.flow_id,
      action: action
    };
    if (modifiedData) {
      payload.modified_method = modifiedData.method;
      payload.modified_url = modifiedData.url;
      payload.modified_headers = modifiedData.headers;
      payload.modified_body = modifiedData.body;
    }

    try {
      await fetch('/api/proxy/intercept/decision', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      document.getElementById('intercept-banner').style.display = 'none';
      activeInterceptFlow = null;
      fetchInterceptQueue();
    } catch {}
  }

  function connectProxyWebSockets() {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;

    // Traffic stream
    try {
      proxyWs = new WebSocket(`${proto}//${host}/api/proxy/ws/traffic`);
      proxyWs.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          if (msg.event === 'flow' && msg.data) {
            proxyFlows.unshift(msg.data);
            if (proxyFlows.length > 500) proxyFlows.pop();
            renderProxyFlows();
          }
        } catch {}
      };
      proxyWs.onclose = () => setTimeout(connectProxyWebSockets, 5000);
    } catch {}

    // Intercept breakpoint stream
    try {
      interceptWs = new WebSocket(`${proto}//${host}/api/proxy/ws/intercept`);
      interceptWs.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          if (msg.event === 'intercept_hold' && msg.data) {
            showInterceptBanner(msg.data);
            const badgeCount = document.getElementById('sidebar-intercept-count');
            if (badgeCount) {
              const cur = parseInt(badgeCount.textContent, 10) || 0;
              badgeCount.textContent = cur + 1;
            }
          }
        } catch {}
      };
    } catch {}
  }

  // ==========================================
  // Burp Suite-Style Repeater Workbench
  // ==========================================
  function initRepeaterSuite() {
    const sendBtn = document.getElementById('btn-repeater-send');
    const urlInput = document.getElementById('repeater-url-input');
    const headersInput = document.getElementById('repeater-headers-input');
    const bodyInput = document.getElementById('repeater-body-input');
    const methodSelect = document.getElementById('repeater-method-select');

    async function executeRepeater() {
      const url = urlInput.value.trim();
      if (!url) return;
      const method = methodSelect.value;
      const rawHeaders = headersInput.value.trim();
      const body = bodyInput.value;

      let headers = {};
      if (rawHeaders) {
        try {
          headers = JSON.parse(rawHeaders);
        } catch {
          rawHeaders.split('\n').forEach(line => {
            const idx = line.indexOf(':');
            if (idx !== -1) headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
          });
        }
      }

      sendBtn.disabled = true;
      sendBtn.textContent = '⏳ Sending...';
      const statusTag = document.getElementById('repeater-status-tag');
      const timeTag = document.getElementById('repeater-time-tag');
      const sizeTag = document.getElementById('repeater-size-tag');
      const resHeaders = document.getElementById('repeater-res-headers');
      const resBody = document.getElementById('repeater-res-body');

      try {
        const res = await fetch('/api/proxy/repeater/send', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            method: method,
            url: url,
            headers: headers,
            body: body,
          })
        });

        const data = await res.json();
        if (res.ok) {
          statusTag.textContent = `${data.status_code} ${data.reason_phrase}`;
          statusTag.className = data.status_code >= 400 ? 'badge badge-warning' : 'badge badge-success';
          timeTag.textContent = `${data.elapsed_ms} ms`;
          sizeTag.textContent = `${data.bytes_received} B`;
          resHeaders.textContent = JSON.stringify(data.headers || {}, null, 2);
          try {
            resBody.textContent = JSON.stringify(JSON.parse(data.body), null, 2);
          } catch {
            resBody.textContent = data.body || '(Empty body)';
          }
        } else {
          statusTag.textContent = `Error ${res.status}`;
          statusTag.className = 'badge badge-danger';
          resBody.textContent = data.detail || 'Request failed';
        }
      } catch (err) {
        statusTag.textContent = 'Network Error';
        statusTag.className = 'badge badge-danger';
        resBody.textContent = String(err);
      } finally {
        sendBtn.disabled = false;
        sendBtn.textContent = '⚡ Send Request (Ctrl+Enter)';
      }
    }

    if (sendBtn) sendBtn.addEventListener('click', executeRepeater);

    // Keyboard shortcut Ctrl+Enter / Cmd+Enter
    window.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        if (state.activeView === 'repeater') {
          e.preventDefault();
          executeRepeater();
        }
      }
    });
  }

  function sendToRepeater(method, url, headers, body) {
    window.switchView('repeater');
    const methodSelect = document.getElementById('repeater-method-select');
    const urlInput = document.getElementById('repeater-url-input');
    const headersInput = document.getElementById('repeater-headers-input');
    const bodyInput = document.getElementById('repeater-body-input');

    if (methodSelect) methodSelect.value = (method || 'GET').toUpperCase();
    if (urlInput) urlInput.value = url || '';
    if (headersInput) headersInput.value = typeof headers === 'object' ? JSON.stringify(headers, null, 2) : String(headers || '');
    if (bodyInput) bodyInput.value = body || '';
  }

  // ==========================================
  // Active Directory Attack Graph Suite
  // ==========================================
  let adReport = null;
  let adTopology = null;

  function initActiveDirectorySuite() {
    const reloadBtn = document.getElementById('btn-ad-reload-mock');
    const calcPathBtn = document.getElementById('btn-ad-calc-path');

    if (reloadBtn) {
      reloadBtn.addEventListener('click', async () => {
        reloadBtn.disabled = true;
        reloadBtn.textContent = '🔄 Simulating Domain...';
        await fetch('/api/ad/mock/reload', { method: 'POST' });
        await fetchAdOverview();
        await fetchAdTopology();
        reloadBtn.disabled = false;
        reloadBtn.textContent = '🔄 Reload Domain Sim';
      });
    }

    if (calcPathBtn) {
      calcPathBtn.addEventListener('click', calculateAdAttackPath);
    }

    fetchAdOverview();
    fetchAdTopology();
  }

  async function fetchAdOverview() {
    try {
      const res = await fetch('/api/ad/overview');
      if (!res.ok) return;
      adReport = await res.json();

      document.getElementById('ad-kpi-domain').textContent = adReport.domain_name || 'CORP.LOCAL';
      document.getElementById('ad-kpi-counts').textContent = `${adReport.total_users} / ${adReport.total_groups} / ${adReport.total_computers}`;
      document.getElementById('ad-kpi-kerberoast').textContent = adReport.kerberoastable_accounts?.length || 0;
      document.getElementById('ad-kpi-asrep').textContent = adReport.asrep_roastable_accounts?.length || 0;
      document.getElementById('ad-kpi-paths').textContent = adReport.attack_paths?.length || 0;

      // Populate choke points table
      renderAdChokePoints(adReport.choke_points || []);
    } catch {}
  }

  async function fetchAdTopology() {
    try {
      const res = await fetch('/api/ad/topology');
      if (!res.ok) return;
      adTopology = await res.json();

      const sourceSelect = document.getElementById('ad-source-select');
      const targetSelect = document.getElementById('ad-target-select');
      if (!sourceSelect || !targetSelect) return;

      sourceSelect.innerHTML = '';
      targetSelect.innerHTML = '';

      const nodes = adTopology.nodes || [];
      const hvts = new Set(adTopology.high_value_targets || []);

      nodes.forEach(n => {
        const opt = document.createElement('option');
        opt.value = n.id;
        opt.textContent = `${n.label} (${n.type})`;
        if (!hvts.has(n.id)) {
          sourceSelect.appendChild(opt);
        }

        const optTarget = document.createElement('option');
        optTarget.value = n.id;
        optTarget.textContent = `${n.label} (${n.type})`;
        if (hvts.has(n.id) || n.type === 'Group' || n.type === 'Domain') {
          targetSelect.appendChild(optTarget);
        }
      });

      // Default selections
      if (sourceSelect.options.length > 0) sourceSelect.selectedIndex = 0;
      if (targetSelect.options.length > 0) targetSelect.selectedIndex = 0;
    } catch {}
  }

  async function calculateAdAttackPath() {
    const srcSid = document.getElementById('ad-source-select')?.value;
    const tgtSid = document.getElementById('ad-target-select')?.value;
    const container = document.getElementById('ad-path-result');
    if (!srcSid || !tgtSid || !container) return;

    container.innerHTML = '<div class="text-center py-4 text-cyan">⚡ Calculating shortest Dijkstra attack path...</div>';

    try {
      const res = await fetch('/api/ad/paths', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source_sid: srcSid, target_sid: tgtSid })
      });
      const data = await res.json();
      const path = data.shortest_path;

      if (!path || !path.steps || path.steps.length === 0) {
        container.innerHTML = `
          <div class="glass-panel" style="padding: 16px; border-left: 4px solid var(--color-success);">
            <strong>✓ No Attack Path Found:</strong> No DACL or transitive membership path connects '${escapeHtml(srcSid)}' to '${escapeHtml(tgtSid)}'.
          </div>
        `;
        return;
      }

      let html = `
        <div style="margin-bottom: 16px;">
          <strong style="color: var(--color-critical); font-size: 1.1rem;">🚨 Attack Path Confirmed:</strong>
          <span style="color: var(--text-muted); font-size: 0.9rem;">${path.hop_count} hops, Risk Score: <strong style="color: var(--color-warning);">${path.risk_score}/10</strong></span>
        </div>
      `;

      path.steps.forEach(step => {
        html += `
          <div class="attack-step-card">
            <div class="attack-step-header">
              <span class="attack-step-title">
                <span class="badge badge-warning">Step ${step.step_number}</span>
                <span style="color: var(--color-cyan);">${escapeHtml(step.from_name)}</span>
                <span style="color: var(--text-dim);">➔</span>
                <span style="color: var(--color-critical);">${escapeHtml(step.to_name)}</span>
              </span>
              <span class="badge badge-purple">${escapeHtml(step.edge_type)}</span>
            </div>
            <div style="font-size: 0.85rem; color: var(--text-muted);">${escapeHtml(step.description)}</div>
            ${step.abuse_command ? `<div class="attack-cmd-box">${escapeHtml(step.abuse_command)}</div>` : ''}
          </div>
        `;
      });

      html += `
        <div class="glass-panel" style="padding: 12px; margin-top: 12px; border-left: 3px solid var(--color-success); font-size: 0.85rem;">
          <strong style="color: var(--color-success);">🛡️ Remediation Advice:</strong> ${escapeHtml(path.mitigation)}
        </div>
      `;

      container.innerHTML = html;
    } catch (err) {
      container.innerHTML = `<div class="text-danger py-4">Error calculating path: ${escapeHtml(String(err))}</div>`;
    }
  }

  function renderAdChokePoints(chokePoints) {
    const tbody = document.getElementById('ad-choke-tbody');
    if (!tbody) return;
    if (chokePoints.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="text-center py-4 text-muted">No structural choke points detected.</td></tr>';
      return;
    }

    tbody.innerHTML = '';
    chokePoints.forEach(cp => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td style="font-weight: 700; color: #fff;">${escapeHtml(cp.node_name)}</td>
        <td><span class="badge badge-info">${escapeHtml(cp.node_type)}</span></td>
        <td class="text-center" style="font-weight: 700; color: var(--color-success);">${cp.paths_intersected} paths</td>
        <td class="text-center" style="font-weight: 700; color: var(--color-warning);">${cp.impact_score}/10</td>
        <td style="font-size: 0.8rem; color: var(--text-muted);">${escapeHtml(cp.recommendation)}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  // ==========================================
  // Executive Pentest Report Fast Export
  // ==========================================
  window.exportLatestExecutiveReport = function () {
    let targetScanId = state.currentScanId;
    if (!targetScanId && state.scans && state.scans.length > 0) {
      const completed = state.scans.find(s => s.status === 'COMPLETED');
      if (completed) targetScanId = completed.scan_id;
      else targetScanId = state.scans[0].scan_id;
    }

    if (!targetScanId) {
      alert('No recorded scans found. Please launch or complete an audit task first.');
      return;
    }

    window.open(`/api/scans/${targetScanId}/export/executive`, '_blank');
  };

  // ==========================================
  // Autonomous Attack Graph, What-If Simulation & Remediation Suite
  // ==========================================
  const attackGraphState = {
    currentScanId: null,
    currentRemediations: null,
    currentPatches: [],
  };

  function initAttackGraphSuite() {
    const scanSelect = document.getElementById('attackgraph-scan-select');
    const recomputeBtn = document.getElementById('btn-recompute-attackgraph');
    const copyMermaidBtn = document.getElementById('btn-copy-ag-mermaid');
    const whatifBtn = document.getElementById('btn-ag-run-whatif');
    const whatifInput = document.getElementById('ag-whatif-input');
    const patchSelect = document.getElementById('ag-patch-select');

    if (scanSelect) {
      scanSelect.addEventListener('change', () => {
        const val = scanSelect.value;
        if (val) loadAttackGraphData(val);
      });
    }

    if (recomputeBtn) {
      recomputeBtn.addEventListener('click', () => {
        let scanId = scanSelect ? scanSelect.value : null;
        if (!scanId && state.currentScanId) scanId = state.currentScanId;
        if (!scanId && state.scans && state.scans.length > 0) scanId = state.scans[0].scan_id;

        if (!scanId) {
          alert('Please select or launch an audit task first to compute attack graph.');
          return;
        }
        loadAttackGraphData(scanId);
      });
    }

    if (copyMermaidBtn) {
      copyMermaidBtn.addEventListener('click', () => {
        const pre = document.getElementById('ag-mermaid-code');
        if (pre && pre.textContent) {
          navigator.clipboard.writeText(pre.textContent).then(() => {
            const originalText = copyMermaidBtn.textContent;
            copyMermaidBtn.textContent = '✅ Copied!';
            setTimeout(() => { copyMermaidBtn.textContent = originalText; }, 2000);
          }).catch(() => {
            alert('Could not copy to clipboard.');
          });
        }
      });
    }

    if (whatifBtn) {
      whatifBtn.addEventListener('click', () => {
        const target = whatifInput ? whatifInput.value.trim() : '';
        if (!target) {
          alert('Please enter a CVE ID (e.g. CVE-2024-6387) or Node endpoint to simulate.');
          return;
        }
        const scanId = attackGraphState.currentScanId || (scanSelect ? scanSelect.value : null) || state.currentScanId;
        if (!scanId) {
          alert('Please load an audit task first.');
          return;
        }
        runWhatIfSimulation(scanId, target);
      });
    }

    if (whatifInput) {
      whatifInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          if (whatifBtn) whatifBtn.click();
        }
      });
    }

    if (patchSelect) {
      patchSelect.addEventListener('change', () => {
        updateActiveRemediationCode(patchSelect.value);
      });
    }
  }

  function refreshAttackGraphScansList() {
    const select = document.getElementById('attackgraph-scan-select');
    if (!select) return;

    const currentVal = select.value;
    select.innerHTML = '<option value="">Select Audit Task...</option>';
    (state.scans || []).forEach(s => {
      const opt = document.createElement('option');
      opt.value = s.scan_id;
      opt.textContent = `${s.target} (${s.scan_id.substring(0, 8)}) - ${s.status}`;
      if (s.scan_id === state.currentScanId || s.scan_id === currentVal) {
        opt.selected = true;
      }
      select.appendChild(opt);
    });

    let selectedScan = select.value;
    if (!selectedScan && state.currentScanId) {
      select.value = state.currentScanId;
      selectedScan = state.currentScanId;
    }
    if (selectedScan) {
      loadAttackGraphData(selectedScan);
    }
  }

  async function loadAttackGraphData(scanId) {
    attackGraphState.currentScanId = scanId;
    const container = document.getElementById('ag-path-container');
    const chokeTbody = document.getElementById('ag-choke-tbody');
    const mermaidCode = document.getElementById('ag-mermaid-code');
    const kpiNodes = document.getElementById('ag-kpi-nodes');
    const kpiPaths = document.getElementById('ag-kpi-paths');
    const kpiTtc = document.getElementById('ag-kpi-ttc');
    const kpiNoise = document.getElementById('ag-kpi-noise');

    if (container) container.innerHTML = '<div class="text-center py-4 text-muted">Computing multi-hop attack paths and Dijkstra optimal route...</div>';

    try {
      const res = await fetch(`/api/scans/${scanId}/attack-graph`);
      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.detail || `HTTP ${res.status}`);
      }

      const data = await res.json();
      const graph = data.graph || { nodes: [], edges: [], choke_points: [] };
      const sim = data.simulation || {};
      const optimal = sim.optimal_path || null;

      // Update KPIs
      if (kpiNodes) kpiNodes.textContent = graph.nodes ? graph.nodes.length : 0;
      if (kpiPaths) kpiPaths.textContent = sim.paths_evaluated !== undefined ? sim.paths_evaluated : (graph.paths ? graph.paths.length : 0);
      if (kpiTtc) kpiTtc.textContent = optimal ? `${optimal.total_ttc_minutes.toFixed(1)}m` : '0.0m';
      if (kpiNoise) kpiNoise.textContent = optimal ? `${optimal.cumulative_noise_score.toFixed(1)}/10` : '0.0/10';

      // Update Mermaid code box
      if (mermaidCode) {
        mermaidCode.textContent = data.mermaid || 'flowchart TD\n    %% No attack graph edges available';
      }

      // Render Optimal Path Steps
      if (container) {
        if (!optimal || !optimal.steps || optimal.steps.length === 0) {
          container.innerHTML = '<div class="text-center py-4 text-muted">No exploitable multi-hop paths found from perimeter to crown jewels.</div>';
        } else {
          let html = `
            <div style="margin-bottom: 14px;">
              <strong style="color: var(--color-warning);">Path Summary:</strong>
              <span style="color: var(--text-muted); font-size: 0.85rem;">
                Hops: <strong>${optimal.steps.length}</strong> | 
                Time-to-Compromise: <strong style="color: var(--color-cyan);">${optimal.total_ttc_minutes.toFixed(1)} min</strong> | 
                Noise Score: <strong style="color: var(--color-critical);">${optimal.cumulative_noise_score.toFixed(1)}/10</strong>
              </span>
            </div>
          `;

          optimal.steps.forEach((step, idx) => {
            const edge = step.edge || {};
            const action = edge.action || edge.label || 'Pivot / Lateral Hop';
            const ttc = step.step_ttc_minutes !== undefined ? `${step.step_ttc_minutes.toFixed(1)}m` : '';
            const noise = step.step_noise_score !== undefined ? `${step.step_noise_score.toFixed(1)} noise` : '';

            html += `
              <div class="attack-chain-step">
                <span class="badge badge-warning">Hop ${idx + 1}</span>
                <span class="attack-chain-node-badge">${escapeHtml(step.from_node)}</span>
                <span class="attack-chain-arrow">➔</span>
                <span class="attack-chain-node-badge" style="color: var(--color-critical); border-color: rgba(239, 68, 68, 0.4);">${escapeHtml(step.to_node)}</span>
                <div style="flex: 1; margin-left: 10px; font-size: 0.85rem;">
                  <strong>${escapeHtml(action)}</strong>
                  <span style="color: var(--text-muted); font-size: 0.75rem; margin-left: 8px;">(${ttc} | ${noise})</span>
                </div>
              </div>
            `;
          });

          container.innerHTML = html;
        }
      }

      // Render Choke Points Table with single-click What-If button
      if (chokeTbody) {
        const chokePoints = graph.choke_points || [];
        if (chokePoints.length === 0) {
          chokeTbody.innerHTML = '<tr><td colspan="4" class="text-center py-4 text-muted">No high-centrality choke points detected.</td></tr>';
        } else {
          chokeTbody.innerHTML = chokePoints.map(cp => `
            <tr>
              <td>
                <div class="d-flex align-items-center gap-2">
                  <strong style="color: var(--color-cyan);">${escapeHtml(cp.node_id || cp.node_name)}</strong>
                  <button class="btn btn-xs btn-outline" onclick="quickSimulateWhatIf('${escapeHtml(cp.node_id || cp.node_name)}')">🧪 Simulate</button>
                </div>
              </td>
              <td><span class="badge badge-purple">${(cp.betweenness_centrality || cp.centrality || 0).toFixed(3)}</span></td>
              <td><strong style="color: var(--color-clean);">${cp.paths_broken !== undefined ? cp.paths_broken : (cp.paths_intersected || 1)} paths severed</strong></td>
              <td style="font-size: 0.8rem; color: var(--text-muted);">${escapeHtml(cp.recommendation || cp.remediation || 'Harden credential hygiene and restrict lateral ingress routes.')}</td>
            </tr>
          `).join('');
        }
      }

      // Load Turnkey Remediations
      loadAttackRemediations(scanId);

    } catch (err) {
      if (container) container.innerHTML = `<div class="text-danger py-4 text-center">Failed to load attack graph: ${escapeHtml(err.message)}</div>`;
      if (chokeTbody) chokeTbody.innerHTML = '<tr><td colspan="4" class="text-center py-4 text-danger">Error loading choke points.</td></tr>';
    }
  }

  async function loadAttackRemediations(scanId) {
    const patchSelect = document.getElementById('ag-patch-select');
    const codePre = document.getElementById('ag-remediation-code');

    try {
      const res = await fetch(`/api/attack/remediations/${scanId}`);
      if (!res.ok) return;

      const data = await res.json();
      attackGraphState.currentRemediations = data;
      attackGraphState.currentPatches = data.patches || [];

      if (patchSelect) {
        patchSelect.innerHTML = '<option value="__ansible__">Ansible Playbook (site_remediation.yml)</option>';
        (data.patches || []).forEach(p => {
          const opt = document.createElement('option');
          opt.value = p.file_name;
          opt.textContent = `${p.file_name} (${(p.patch_type || 'bash').toUpperCase()})`;
          patchSelect.appendChild(opt);
        });
      }

      updateActiveRemediationCode('__ansible__');
    } catch (e) {
      console.warn('Failed to load remediations for scan:', e);
    }
  }

  function updateActiveRemediationCode(selectedKey) {
    const codePre = document.getElementById('ag-remediation-code');
    if (!codePre) return;

    const rem = attackGraphState.currentRemediations;
    if (!rem) {
      codePre.textContent = '# No remediations synthesized for current graph.';
      return;
    }

    if (selectedKey === '__ansible__') {
      codePre.textContent = rem.ansible_playbook || '# Ansible playbook empty';
    } else {
      const match = (attackGraphState.currentPatches || []).find(p => p.file_name === selectedKey);
      if (match) {
        codePre.textContent = match.script_content || match.code || '# Patch script content';
      } else {
        codePre.textContent = '# Patch not found';
      }
    }
  }

  async function runWhatIfSimulation(scanId, target) {
    const resultBox = document.getElementById('ag-whatif-result');
    if (!resultBox) return;

    resultBox.style.display = 'block';
    resultBox.innerHTML = '<div class="text-cyan text-xs">Simulating adversary path re-routing and graph modification...</div>';

    try {
      const payload = target.toUpperCase().startsWith('CVE-') ? { cve_id: target } : { node_id: target };
      const res = await fetch(`/api/attack/simulation/${scanId}/what-if`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.detail || `HTTP ${res.status}`);
      }

      const data = await res.json();
      const riskDrop = (data.risk_reduction_percentage || 0).toFixed(1);
      const isZeroResidual = data.residual_viable_paths === 0;

      resultBox.innerHTML = `
        <div class="d-flex align-items-center justify-between mb-2">
          <span class="badge badge-clean">Patch Target: ${escapeHtml(data.patched_target || target)}</span>
          <strong style="color: var(--color-clean); font-size: 1.15rem;">${riskDrop}% Attack Risk Eliminated</strong>
        </div>
        <div class="mb-2 text-xs" style="color: var(--text-muted);">
          Paths severed: <strong style="color: var(--color-cyan);">${data.paths_severed}</strong> / Initial: ${data.initial_viable_paths} | Residual viable paths: <strong style="${isZeroResidual ? 'color: var(--color-clean);' : 'color: var(--color-critical);'}">${data.residual_viable_paths}</strong>
        </div>
        <div class="p-2 border-radius-sm" style="background: rgba(15, 23, 42, 0.8); border-left: 3px solid ${isZeroResidual ? '#10b981' : '#f59e0b'}; font-size: 0.8rem; color: ${isZeroResidual ? '#10b981' : '#fb923c'};">
          ${isZeroResidual ? '🛡️ SUCCESS: Threat actor is completely severed from all lateral routes and high-value objectives!' : '⚠️ NOTE: Residual secondary attack paths still exist. Apply secondary choke point mitigations.'}
        </div>
      `;
    } catch (err) {
      resultBox.innerHTML = `<div class="text-danger text-xs">Simulation error: ${escapeHtml(err.message)}</div>`;
    }
  }

  window.quickSimulateWhatIf = function (target) {
    const input = document.getElementById('ag-whatif-input');
    if (input) input.value = target;
    const scanId = attackGraphState.currentScanId || state.currentScanId;
    if (scanId) {
      runWhatIfSimulation(scanId, target);
    }
  };

  window.copyActiveRemediationScript = function () {
    const pre = document.getElementById('ag-remediation-code');
    const btn = document.getElementById('btn-copy-ag-playbook');
    if (pre && pre.textContent) {
      navigator.clipboard.writeText(pre.textContent).then(() => {
        if (btn) {
          const orig = btn.textContent;
          btn.textContent = '✅ Copied!';
          setTimeout(() => { btn.textContent = orig; }, 2000);
        }
      }).catch(() => alert('Failed to copy to clipboard.'));
    }
  };

  window.downloadActiveRemediationScript = function () {
    const pre = document.getElementById('ag-remediation-code');
    const select = document.getElementById('ag-patch-select');
    if (!pre || !pre.textContent) return;

    const fileName = select && select.value && select.value !== '__ansible__' ? select.value : 'site_remediation.yml';
    const blob = new Blob([pre.textContent], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // ==========================================
  // Threat Intelligence & CVE Catalog Suite
  // ==========================================
  function initCveSuite() {
    const searchInput = document.getElementById('cve-search-input');
    const minCvssInput = document.getElementById('cve-min-cvss');
    const filterKevCheck = document.getElementById('cve-filter-kev');
    const evalVerInput = document.getElementById('cve-eval-version');
    const evalBannerInput = document.getElementById('cve-eval-banner');

    if (searchInput) {
      searchInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') fetchCveCatalog();
      });
    }

    if (minCvssInput) {
      minCvssInput.addEventListener('change', fetchCveCatalog);
    }

    if (filterKevCheck) {
      filterKevCheck.addEventListener('change', fetchCveCatalog);
    }

    if (evalVerInput) {
      evalVerInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') runCveVersionEvaluation();
      });
    }

    if (evalBannerInput) {
      evalBannerInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') runCveVersionEvaluation();
      });
    }
  }

  async function fetchCveStats() {
    const kpiKev = document.getElementById('cve-kpi-kev');
    const kpiWeap = document.getElementById('cve-kpi-weaponized');
    const kpiEpss = document.getElementById('cve-kpi-epss');
    const kpiTotal = document.getElementById('cve-kpi-total');
    const badge = document.getElementById('sidebar-cve-badge');

    try {
      const res = await fetch('/api/cve/stats');
      if (!res.ok) return;
      const data = await res.json();

      if (kpiKev) kpiKev.textContent = data.cisa_kev_count || 0;
      if (kpiWeap) kpiWeap.textContent = data.weaponized_count || 0;
      if (kpiEpss) kpiEpss.textContent = data.high_epss_count || 0;
      if (kpiTotal) kpiTotal.textContent = data.total_cves || 0;

      if (badge && data.cisa_kev_count > 0) {
        badge.textContent = data.cisa_kev_count;
        badge.style.display = 'inline-block';
      }
    } catch (e) {
      console.warn('fetchCveStats error:', e);
    }
  }

  async function fetchCveCatalog() {
    const tbody = document.getElementById('cve-catalog-tbody');
    const qInput = document.getElementById('cve-search-input');
    const cvssInput = document.getElementById('cve-min-cvss');
    const kevCheck = document.getElementById('cve-filter-kev');

    if (tbody) tbody.innerHTML = '<tr><td colspan="7" class="text-center py-4 text-muted">Querying Threat Intelligence records...</td></tr>';

    try {
      const query = qInput ? encodeURIComponent(qInput.value.trim()) : '';
      const minCvss = cvssInput ? parseFloat(cvssInput.value || '0') : 0;
      const kev = kevCheck ? kevCheck.checked : false;

      let url = `/api/cve/search?min_cvss=${minCvss}&cisa_kev=${kev}`;
      if (query) url += `&q=${query}`;

      const res = await fetch(url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);

      const data = await res.json();
      const records = data.results || [];

      if (tbody) {
        if (records.length === 0) {
          tbody.innerHTML = '<tr><td colspan="7" class="text-center py-4 text-muted">No matching CVE vulnerabilities found.</td></tr>';
          return;
        }

        tbody.innerHTML = records.map(r => {
          const cvss = r.cvss_score || 0;
          const cvssClass = cvss >= 9.0 ? 'text-critical' : cvss >= 7.0 ? 'text-warning' : 'text-cyan';
          const epssPct = ((r.epss_score || 0) * 100).toFixed(1);

          return `
            <tr>
              <td><strong class="text-cyan font-mono">${escapeHtml(r.cve_id)}</strong></td>
              <td>${escapeHtml((r.vendor || '') + ' ' + (r.product || ''))}</td>
              <td><strong class="${cvssClass}">${cvss.toFixed(1)}</strong></td>
              <td>
                <span class="badge ${r.epss_score >= 0.5 ? 'badge-critical' : 'badge-primary'}">${epssPct}%</span>
              </td>
              <td>${r.is_cisa_kev ? '<span class="badge badge-critical">CISA KEV</span>' : '<span class="text-muted text-xs">No</span>'}</td>
              <td>${r.weaponized ? '<span class="badge badge-warning">⚡ Weaponized</span>' : '<span class="text-muted text-xs">No</span>'}</td>
              <td class="text-xs text-muted" style="max-width: 300px; white-space: normal;">${escapeHtml(r.summary || r.description || '')}</td>
            </tr>
          `;
        }).join('');
      }
    } catch (e) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="7" class="text-center py-4 text-danger">Failed to load CVE catalog: ${escapeHtml(e.message)}</td></tr>`;
    }
  }

  async function runCveVersionEvaluation() {
    const prodInput = document.getElementById('cve-eval-product');
    const verInput = document.getElementById('cve-eval-version');
    const srvInput = document.getElementById('cve-eval-service');
    const bannerInput = document.getElementById('cve-eval-banner');
    const resBox = document.getElementById('cve-eval-result');

    if (!resBox) return;
    resBox.style.display = 'block';
    resBox.innerHTML = '<div class="text-cyan text-xs">Matching software telemetry against CVE version boundaries...</div>';

    const payload = {
      product: prodInput ? prodInput.value.trim() : null,
      version: verInput ? verInput.value.trim() : null,
      service: srvInput ? srvInput.value.trim() : 'http',
      banner: bannerInput ? bannerInput.value.trim() : null,
      target: '127.0.0.1',
      port: 80,
    };

    try {
      const res = await fetch('/api/cve/lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const cves = data.cves || [];

      if (cves.length === 0) {
        resBox.innerHTML = `
          <div class="p-3 border-radius-sm" style="background: rgba(16, 185, 129, 0.1); border-left: 3px solid #10b981;">
            <strong style="color: #10b981;">✅ No known weaponized CVEs matched!</strong>
            <p class="text-xs text-muted mt-1 mb-0">${escapeHtml(data.product || payload.product || 'Target')} version ${escapeHtml(data.version || payload.version || '')} appears patched against indexed catalog threats.</p>
          </div>
        `;
        return;
      }

      let cveCards = cves.map(c => `
        <div class="glass-panel p-2 mb-2" style="border-left: 3px solid #ef4444;">
          <div class="d-flex align-items-center justify-between">
            <strong class="text-critical font-mono">${escapeHtml(c.cve_id)}</strong>
            <div class="d-flex gap-2">
              <span class="badge badge-critical">CVSS ${c.cvss_score || 'N/A'}</span>
              ${c.is_cisa_kev ? '<span class="badge badge-warning">CISA KEV</span>' : ''}
              ${c.weaponized ? '<span class="badge badge-purple">PoC Exists</span>' : ''}
            </div>
          </div>
          <p class="text-xs text-muted mt-1 mb-1">${escapeHtml(c.summary || c.description || '')}</p>
          <div class="text-xs" style="color: var(--color-cyan);">Remediation: ${escapeHtml(c.remediation || 'Upgrade to latest vendor security release.')}</div>
        </div>
      `).join('');

      resBox.innerHTML = `
        <div class="d-flex align-items-center justify-between mb-2">
          <strong class="text-critical">⚠️ ${cves.length} Critical Vulnerabilities Detected in Target Service!</strong>
          <span class="badge badge-critical">Exploitable</span>
        </div>
        ${cveCards}
      `;
    } catch (err) {
      resBox.innerHTML = `<div class="text-danger text-xs">Evaluation failed: ${escapeHtml(err.message)}</div>`;
    }
  }

  window.setCvePreset = function (prod, ver, srv) {
    const prodInput = document.getElementById('cve-eval-product');
    const verInput = document.getElementById('cve-eval-version');
    const srvInput = document.getElementById('cve-eval-service');
    if (prodInput) prodInput.value = prod;
    if (verInput) verInput.value = ver;
    if (srvInput) srvInput.value = srv;
    runCveVersionEvaluation();
  };

  window.syncThreatFeeds = async function () {
    const btn = document.getElementById('btn-cve-sync');
    if (btn) btn.textContent = '🔄 Syncing Feeds...';

    try {
      const res = await fetch('/api/cve/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ offline: false }),
      });
      if (res.ok) {
        alert('CISA KEV & EPSS threat feeds successfully synchronized!');
        fetchCveStats();
        fetchCveCatalog();
      } else {
        alert('Feed sync encountered an error.');
      }
    } catch (e) {
      alert(`Sync failed: ${e.message}`);
    } finally {
      if (btn) btn.textContent = '🔄 Sync Threat Feeds';
    }
  };

  window.runCveVersionEvaluation = runCveVersionEvaluation;
  window.fetchCveCatalog = fetchCveCatalog;
  window.fetchCveStats = fetchCveStats;


  // ==========================================
  // Web Intruder & Fuzzing Workbench Suite
  // ==========================================
  const intruderState = {
    activeJobId: null,
    pollTimer: null,
    results: [],
    anomaliesCount: 0,
    wordlists: [],
  };

  function initIntruderSuite() {
    const payloadSourceSelect = document.getElementById('intruder-payload-source');
    const groupPreset = document.getElementById('intruder-group-preset');
    const groupCustom = document.getElementById('intruder-group-custom');
    const groupNumbers = document.getElementById('intruder-group-numbers');
    const concurrencySlider = document.getElementById('intruder-concurrency');
    const concurrencyVal = document.getElementById('intruder-concurrency-val');
    const jitterSlider = document.getElementById('intruder-jitter');
    const jitterVal = document.getElementById('intruder-jitter-val');
    const addMarkerBtn = document.getElementById('btn-intruder-add-marker');
    const clearMarkersBtn = document.getElementById('btn-intruder-clear-markers');
    const startBtn = document.getElementById('btn-intruder-start');
    const stopBtn = document.getElementById('btn-intruder-stop');
    const clearBtn = document.getElementById('btn-intruder-clear');
    const filterAnomalies = document.getElementById('intruder-filter-anomalies');

    if (payloadSourceSelect) {
      payloadSourceSelect.addEventListener('change', () => {
        const val = payloadSourceSelect.value;
        if (groupPreset) groupPreset.style.display = val === 'preset' ? 'block' : 'none';
        if (groupCustom) groupCustom.style.display = val === 'custom' ? 'block' : 'none';
        if (groupNumbers) groupNumbers.style.display = val === 'numbers' ? 'grid' : 'none';
      });
    }

    if (concurrencySlider && concurrencyVal) {
      concurrencySlider.addEventListener('input', (e) => {
        concurrencyVal.textContent = e.target.value;
      });
    }

    if (jitterSlider && jitterVal) {
      jitterSlider.addEventListener('input', (e) => {
        jitterVal.textContent = e.target.value;
      });
    }

    if (addMarkerBtn) {
      addMarkerBtn.addEventListener('click', () => {
        const textarea = document.getElementById('intruder-template-raw');
        if (!textarea) return;
        const start = textarea.selectionStart;
        const end = textarea.selectionEnd;
        const text = textarea.value;

        if (start !== end) {
          const selected = text.substring(start, end);
          textarea.value = text.substring(0, start) + `§${selected}§` + text.substring(end);
          textarea.selectionStart = start;
          textarea.selectionEnd = end + 2;
        } else {
          textarea.value = text.substring(0, start) + '§§' + text.substring(end);
          textarea.selectionStart = start + 1;
          textarea.selectionEnd = start + 1;
        }
        textarea.focus();
      });
    }

    if (clearMarkersBtn) {
      clearMarkersBtn.addEventListener('click', () => {
        const textarea = document.getElementById('intruder-template-raw');
        if (!textarea) return;
        textarea.value = textarea.value.replace(/§/g, '');
        textarea.focus();
      });
    }

    if (startBtn) {
      startBtn.addEventListener('click', launchIntruderAttack);
    }

    if (stopBtn) {
      stopBtn.addEventListener('click', stopIntruderAttack);
    }

    if (clearBtn) {
      clearBtn.addEventListener('click', () => {
        intruderState.results = [];
        renderIntruderResultsTable();
      });
    }

    if (filterAnomalies) {
      filterAnomalies.addEventListener('change', () => {
        renderIntruderResultsTable();
      });
    }
  }

  async function fetchIntruderWordlists() {
    try {
      const res = await fetch('/api/intruder/wordlists');
      if (res.ok) {
        const data = await res.json();
        intruderState.wordlists = data.wordlists || [];
        const select = document.getElementById('intruder-wordlist-select');
        if (select && intruderState.wordlists.length > 0) {
          select.innerHTML = intruderState.wordlists.map(w => `
            <option value="${w.id}">${w.id} (${w.count} payloads)</option>
          `).join('');
        }
      }
    } catch (err) {
      console.warn('Failed to load intruder wordlists:', err);
    }
  }

  async function launchIntruderAttack() {
    const targetUrl = (document.getElementById('intruder-target-url')?.value || '').trim();
    const attackMode = document.getElementById('intruder-attack-mode')?.value || 'sniper';
    const payloadSource = document.getElementById('intruder-payload-source')?.value || 'preset';
    const templateRaw = document.getElementById('intruder-template-raw')?.value || '';
    const concurrency = parseInt(document.getElementById('intruder-concurrency')?.value || '10');
    const jitter = parseInt(document.getElementById('intruder-jitter')?.value || '0');

    if (!templateRaw.includes('§')) {
      alert('Your template has no payload positions defined. Highlight a parameter and click "§ Add Marker §" first.');
      return;
    }

    const payload = {
      template_raw: templateRaw,
      target_url: targetUrl,
      attack_mode: attackMode,
      concurrency: concurrency,
      jitter_ms: jitter,
    };

    if (payloadSource === 'preset') {
      payload.wordlist_id = document.getElementById('intruder-wordlist-select')?.value || 'sqli_auth_bypass';
    } else if (payloadSource === 'custom') {
      const rawCustom = document.getElementById('intruder-custom-payloads')?.value || '';
      payload.payloads = rawCustom.split('\n').map(l => l.trim()).filter(Boolean);
      if (payload.payloads.length === 0) {
        alert('Please provide at least one custom payload in the textarea.');
        return;
      }
    } else if (payloadSource === 'numbers') {
      payload.range_min = parseInt(document.getElementById('intruder-range-min')?.value || '1');
      payload.range_max = parseInt(document.getElementById('intruder-range-max')?.value || '20');
      payload.range_step = parseInt(document.getElementById('intruder-range-step')?.value || '1');
    }

    const startBtn = document.getElementById('btn-intruder-start');
    const stopBtn = document.getElementById('btn-intruder-stop');
    if (startBtn) startBtn.disabled = true;
    if (stopBtn) stopBtn.disabled = false;

    try {
      const res = await fetch('/api/intruder/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.detail || `HTTP ${res.status}`);
      }

      const jobData = await res.json();
      intruderState.activeJobId = jobData.job_id;
      intruderState.results = [];

      // Start live polling of results
      if (intruderState.pollTimer) clearInterval(intruderState.pollTimer);
      intruderState.pollTimer = setInterval(pollIntruderJob, 1000);
      pollIntruderJob();
    } catch (err) {
      alert(`Intruder attack launch failed: ${err.message}`);
      if (startBtn) startBtn.disabled = false;
      if (stopBtn) stopBtn.disabled = true;
    }
  }

  async function pollIntruderJob() {
    if (!intruderState.activeJobId) return;

    try {
      const [statusRes, resultsRes] = await Promise.all([
        fetch(`/api/intruder/jobs/${intruderState.activeJobId}`),
        fetch(`/api/intruder/jobs/${intruderState.activeJobId}/results?limit=500`),
      ]);

      if (!statusRes.ok || !resultsRes.ok) return;

      const statusData = await statusRes.json();
      const resultsData = await resultsRes.json();

      const summary = statusData.summary || {};
      intruderState.results = resultsData.results || [];
      intruderState.anomaliesCount = statusData.anomalies_count || 0;

      // Update KPIs
      const sentEl = document.getElementById('intruder-kpi-sent');
      const rpsEl = document.getElementById('intruder-kpi-rps');
      const anomaliesEl = document.getElementById('intruder-kpi-anomalies');
      const errorsEl = document.getElementById('intruder-kpi-errors');
      const badgeEl = document.getElementById('sidebar-intruder-badge');

      if (sentEl) sentEl.textContent = summary.requests_sent || intruderState.results.length;
      if (rpsEl) rpsEl.textContent = (summary.requests_per_sec || 0).toFixed(1);
      if (anomaliesEl) anomaliesEl.textContent = intruderState.anomaliesCount;
      if (errorsEl) errorsEl.textContent = summary.errors_count || 0;

      if (badgeEl) {
        if (intruderState.anomaliesCount > 0) {
          badgeEl.style.display = 'inline-block';
          badgeEl.textContent = intruderState.anomaliesCount;
        } else {
          badgeEl.style.display = 'none';
        }
      }

      renderIntruderResultsTable();

      // Check if job completed
      if (summary.status === 'COMPLETED' || summary.status === 'CANCELLED' || summary.status === 'FAILED') {
        if (intruderState.pollTimer) clearInterval(intruderState.pollTimer);
        intruderState.pollTimer = null;
        const startBtn = document.getElementById('btn-intruder-start');
        const stopBtn = document.getElementById('btn-intruder-stop');
        if (startBtn) startBtn.disabled = false;
        if (stopBtn) stopBtn.disabled = true;
      }
    } catch (err) {
      console.warn('Error polling intruder job:', err);
    }
  }

  async function stopIntruderAttack() {
    if (!intruderState.activeJobId) return;
    try {
      await fetch(`/api/intruder/jobs/${intruderState.activeJobId}/stop`, { method: 'POST' });
    } catch (err) {
      console.warn('Failed to stop intruder job:', err);
    }
  }

  function renderIntruderResultsTable() {
    const tbody = document.getElementById('intruder-results-tbody');
    if (!tbody) return;

    let items = intruderState.results;
    const filterAnomalies = document.getElementById('intruder-filter-anomalies')?.checked;
    if (filterAnomalies) {
      items = items.filter(r => r.is_anomaly);
    }

    if (items.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" class="text-center py-4 text-muted">No fuzzing results to display yet.</td></tr>';
      return;
    }

    tbody.innerHTML = items.map((r, i) => {
      const statusCode = r.response_status || 0;
      let statusBadge = `<span class="badge badge-info">${statusCode}</span>`;
      if (statusCode >= 200 && statusCode < 300) statusBadge = `<span class="badge badge-clean">${statusCode}</span>`;
      else if (statusCode >= 300 && statusCode < 400) statusBadge = `<span class="badge badge-warning">${statusCode}</span>`;
      else if (statusCode >= 400 && statusCode < 500) statusBadge = `<span class="badge badge-purple">${statusCode}</span>`;
      else if (statusCode >= 500) statusBadge = `<span class="badge badge-critical">${statusCode}</span>`;

      // Anomaly badges
      const flags = r.anomaly_reasons || [];
      const flagsHtml = flags.map(flag => {
        let cls = 'pill-anomaly';
        if (flag.includes('TIMING')) cls += ' anomaly-timing';
        else if (flag.includes('STATUS')) cls += ' anomaly-status';
        return `<span class="${cls}">${escapeHtml(flag)}</span>`;
      }).join(' ');

      const payloadStr = Array.isArray(r.payload_values) ? r.payload_values.join(', ') : (r.payload_values || '');
      const deltaSign = r.length_delta > 0 ? `+${r.length_delta}` : `${r.length_delta || 0}`;

      return `
        <tr>
          <td><code class="code-pill">${r.request_id || i + 1}</code></td>
          <td><strong style="color: var(--color-cyan);">${escapeHtml(payloadStr)}</strong></td>
          <td>${statusBadge}</td>
          <td>${r.response_length} B</td>
          <td><strong style="color: ${r.length_delta !== 0 ? 'var(--color-warning)' : 'var(--text-muted)'};">${deltaSign}</strong></td>
          <td>${(r.response_time_ms || 0).toFixed(1)} ms</td>
          <td>${flagsHtml || '<span style="color: var(--text-dim); font-size: 0.75rem;">None</span>'}</td>
          <td>
            <button class="btn btn-xs btn-secondary" onclick="inspectIntruderResult(${i})">Inspect</button>
            <button class="btn btn-xs btn-primary" onclick="sendIntruderToRepeater(${i})">Repeater</button>
          </td>
        </tr>
      `;
    }).join('');
  }

  window.inspectIntruderResult = function(index) {
    const item = intruderState.results[index];
    if (!item) return;

    const drawer = document.getElementById('details-drawer');
    const overlay = document.getElementById('drawer-overlay');
    const title = document.getElementById('drawer-title');
    const body = document.getElementById('drawer-body');
    if (!drawer || !body) return;

    if (title) title.textContent = `Intruder Request #${item.request_id || index + 1}`;

    body.innerHTML = `
      <div class="drawer-section">
        <span class="drawer-section-label">PAYLOAD VALUES</span>
        <code class="code-pill text-cyan">${escapeHtml(JSON.stringify(item.payload_values))}</code>
      </div>

      <div class="drawer-section">
        <span class="drawer-section-label">RESPONSE METRICS</span>
        <div class="kpi-mini-group mt-2">
          <span class="badge badge-clean">Status: ${item.response_status}</span>
          <span class="badge badge-info">Length: ${item.response_length} bytes</span>
          <span class="badge badge-warning">Delta: ${item.length_delta} bytes</span>
          <span class="badge badge-purple">Time: ${(item.response_time_ms || 0).toFixed(2)} ms</span>
        </div>
      </div>

      <div class="drawer-section">
        <span class="drawer-section-label">DIFFERENTIAL ANOMALY FLAGS</span>
        <div class="mt-2">
          ${(item.anomaly_reasons || []).map(r => `<span class="pill-anomaly">${escapeHtml(r)}</span>`).join(' ') || '<span class="text-muted">No anomalies detected.</span>'}
        </div>
      </div>

      <div class="drawer-section">
        <span class="drawer-section-label">RAW GENERATED REQUEST</span>
        <pre class="code-block font-mono" style="max-height: 200px; overflow-y: auto;">${escapeHtml(item.rendered_request || 'N/A')}</pre>
      </div>

      <div class="drawer-section">
        <span class="drawer-section-label">RESPONSE BODY SNIPPET</span>
        <pre class="code-block font-mono" style="max-height: 200px; overflow-y: auto;">${escapeHtml(item.response_body_snippet || 'N/A')}</pre>
      </div>
    `;

    drawer.classList.add('open');
    if (overlay) overlay.classList.add('open');
  };

  window.sendIntruderToRepeater = function(index) {
    const item = intruderState.results[index];
    if (!item) return;

    const targetUrl = document.getElementById('intruder-target-url')?.value || '';
    const repUrl = document.getElementById('repeater-url');
    if (repUrl && targetUrl) repUrl.value = targetUrl;

    const repBody = document.getElementById('repeater-body');
    if (repBody && item.rendered_request) {
      const parts = item.rendered_request.split('\r\n\r\n');
      if (parts.length > 1) {
        repBody.value = parts.slice(1).join('\r\n\r\n');
      } else {
        const lfParts = item.rendered_request.split('\n\n');
        if (lfParts.length > 1) repBody.value = lfParts.slice(1).join('\n\n');
      }
    }

    switchView('repeater');
  };

  // ==========================================
  // Malleable C2 & Lateral Simulator Suite
  // ==========================================
  const c2State = {
    selectedProfile: 'apt29_cozy_bear',
    profiles: [],
    ttps: [],
  };

  function initC2Suite() {
    const beaconTestBtn = document.getElementById('btn-c2-beacon-test');
    const simulateBtn = document.getElementById('btn-c2-simulate');

    if (beaconTestBtn) {
      beaconTestBtn.addEventListener('click', runBeaconHeartbeatTest);
    }

    if (simulateBtn) {
      simulateBtn.addEventListener('click', runLateralSimulation);
    }
  }

  window.selectC2Profile = function(profileName) {
    c2State.selectedProfile = profileName;
    document.querySelectorAll('.c2-profile-card').forEach(card => {
      if (card.getAttribute('data-profile') === profileName) {
        card.classList.add('active');
      } else {
        card.classList.remove('active');
      }
    });

    const badge = document.getElementById('c2-beacon-profile-badge');
    if (badge) badge.textContent = profileName.toUpperCase().replace(/_/g, ' ');
  };

  async function fetchC2Profiles() {
    try {
      const res = await fetch('/api/c2/profiles');
      if (res.ok) {
        const data = await res.json();
        c2State.profiles = data.profiles || [];
      }
    } catch (err) {
      console.warn('Failed to load C2 profiles:', err);
    }
  }

  async function fetchC2Ttps() {
    try {
      const res = await fetch('/api/c2/ttps');
      if (res.ok) {
        const data = await res.json();
        c2State.ttps = data.techniques || [];
        renderC2TtpsTable(c2State.ttps);
      }
    } catch (err) {
      console.warn('Failed to load C2 TTPs catalog:', err);
    }
  }

  function renderC2TtpsTable(techniques) {
    const tbody = document.getElementById('c2-ttps-tbody');
    if (!tbody) return;

    if (!techniques || techniques.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="text-center py-4 text-muted">No lateral techniques defined.</td></tr>';
      return;
    }

    tbody.innerHTML = techniques.map(t => {
      const sysmonBadges = (t.sysmon_events || []).map(id => `<span class="edr-tag">Sysmon ${id}</span>`).join(' ');
      const winBadges = (t.windows_events || []).map(id => `<span class="badge badge-info">Sec ${id}</span>`).join(' ');
      
      let riskBadge = `<span class="badge badge-warning">${t.detection_risk}</span>`;
      if (t.detection_risk === 'HIGH') riskBadge = `<span class="badge badge-critical">HIGH RISK</span>`;
      else if (t.detection_risk === 'LOW') riskBadge = `<span class="badge badge-clean">LOW NOISE</span>`;

      return `
        <tr>
          <td><strong style="color: #fff;">${escapeHtml(t.technique_name)}</strong></td>
          <td><code class="code-pill text-cyan">${escapeHtml(t.mitre_id)}</code></td>
          <td><code style="font-size: 0.8rem; color: #cbd5e1;">${escapeHtml(t.process)}</code></td>
          <td style="font-size: 0.8rem; color: var(--text-muted);">${escapeHtml(t.network)}</td>
          <td>${sysmonBadges || 'None'}</td>
          <td>${winBadges || 'None'}</td>
          <td>${riskBadge}</td>
        </tr>
      `;
    }).join('');
  }

  async function runBeaconHeartbeatTest() {
    const display = document.getElementById('c2-beacon-display');
    const profile = c2State.selectedProfile || 'apt29_cozy_bear';
    const entryIp = document.getElementById('c2-entry-ip')?.value || '10.100.4.15';

    if (display) display.innerHTML = '<div class="text-center py-4 text-muted">Synthesizing adversary beacon heartbeat telemetry...</div>';

    try {
      const res = await fetch('/api/c2/beacon-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ profile_name: profile, host_ip: entryIp }),
      });

      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.detail || `HTTP ${res.status}`);
      }

      const data = await res.json();
      const checkin = data.checkin || {};

      let headersStr = '';
      if (checkin.headers) {
        headersStr = Object.entries(checkin.headers).map(([k, v]) => `${k}: ${v}`).join('\n');
      }

      display.innerHTML = `
        <div class="c2-packet-box">
          <div style="color: var(--color-cyan); margin-bottom: 8px;">
            <strong>[+] ADVERSARY BEACON CHECK-IN SYNTHESIZED</strong>
          </div>
          <div style="margin-bottom: 6px;"><strong>Protocol:</strong> <span style="color: #fff;">${escapeHtml(checkin.protocol)}</span></div>
          <div style="margin-bottom: 6px;"><strong>Adversary Group:</strong> <span style="color: var(--color-purple);">${escapeHtml(checkin.adversary_group)}</span></div>
          <div style="margin-bottom: 6px;"><strong>Calculated Sleep Delay:</strong> <span style="color: var(--color-warning);">${checkin.sleep_jitter_sec}s</span> (Jitter factor applied)</div>
          <div style="margin-bottom: 6px;"><strong>Disguised Target URI:</strong> <span style="color: #38bdf8;">${escapeHtml(checkin.uri)}</span></div>
          <div style="margin-bottom: 6px;"><strong>User-Agent:</strong> <span style="color: var(--text-muted);">${escapeHtml(checkin.user_agent)}</span></div>
          <div style="margin-top: 10px;">
            <strong style="color: var(--text-muted);">HTTP Headers Emulated:</strong>
            <pre style="margin-top: 4px; color: #94a3b8; font-size: 0.75rem;">${escapeHtml(headersStr || 'N/A')}</pre>
          </div>
          <div style="margin-top: 10px; border-top: 1px solid rgba(255, 255, 255, 0.08); padding-top: 8px;">
            <strong style="color: var(--color-clean);">Check-In Status:</strong> ${escapeHtml(checkin.status)} | Infiltration Payload: ${escapeHtml(checkin.payload_mask)}
          </div>
        </div>
      `;
    } catch (err) {
      if (display) display.innerHTML = `<div class="text-danger py-4 text-center">Beacon test failed: ${escapeHtml(err.message)}</div>`;
    }
  }

  async function runLateralSimulation() {
    const resultsContainer = document.getElementById('c2-lateral-results');
    const badge = document.getElementById('c2-lat-status-badge');
    const targetOrg = document.getElementById('c2-target-org')?.value || 'Enterprise Target Corp';
    const entryIp = document.getElementById('c2-entry-ip')?.value || '10.100.4.15';
    const objective = document.getElementById('c2-objective')?.value || 'Active Directory Domain Controller (DC01)';
    const profile = c2State.selectedProfile || 'apt29_cozy_bear';

    if (badge) badge.textContent = 'Simulating...';
    if (resultsContainer) resultsContainer.innerHTML = '<div class="text-center py-4 text-muted">Simulating adversary pivoting through DMZ, internal SOCKS proxy, and DC takeover...</div>';

    try {
      const res = await fetch('/api/c2/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target_org: targetOrg,
          profile_name: profile,
          entry_ip: entryIp,
          target_objective: objective,
        }),
      });

      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.detail || `HTTP ${res.status}`);
      }

      const report = await res.json();
      if (badge) badge.textContent = 'PWNED (Crown Jewel Compromised)';

      const beacons = report.active_beacons || report.compromised_hops || [];
      const plan = report.lateral_plans && report.lateral_plans[0] ? report.lateral_plans[0] : null;
      const planHops = plan ? plan.hops : [];
      const edrFootprints = report.edr_detection_matrix || report.edr_footprint_events || [];

      let hopsHtml = '';
      if (planHops.length > 0) {
        planHops.forEach((hop, i) => {
          hopsHtml += `
            <div class="c2-hop-card">
              <div class="c2-hop-badge">${hop.step_number || i + 1}</div>
              <div class="c2-hop-content">
                <div class="c2-hop-header">
                  <span class="c2-hop-title">${escapeHtml(hop.source_host)} ➔ ${escapeHtml(hop.target_host)}</span>
                  <span class="badge badge-purple">${escapeHtml(hop.target_zone)}</span>
                </div>
                <div class="c2-hop-desc">
                  Technique: <strong style="color: var(--color-warning);">${escapeHtml(hop.technique_name)}</strong> | 
                  Creds: <code class="code-pill">${escapeHtml(hop.required_credentials)}</code> | 
                  Noise: <strong style="color: ${hop.estimated_noise_level === 'Stealthy' ? 'var(--color-clean)' : 'var(--color-critical)'};">${escapeHtml(hop.estimated_noise_level)}</strong>
                </div>
              </div>
            </div>
          `;
        });
      } else {
        beacons.forEach((b, i) => {
          hopsHtml += `
            <div class="c2-hop-card">
              <div class="c2-hop-badge">${i + 1}</div>
              <div class="c2-hop-content">
                <div class="c2-hop-header">
                  <span class="c2-hop-title">${escapeHtml(b.host_ip)} (${escapeHtml(b.hostname)})</span>
                  <span class="badge badge-purple">${escapeHtml(b.zone)}</span>
                </div>
                <div class="c2-hop-desc">
                  Account: <strong style="color: var(--color-cyan);">${escapeHtml(b.username)}</strong>
                  ${b.is_elevated ? ' | <span class="badge badge-critical">SYSTEM / DOMAIN ADMIN</span>' : ''}
                </div>
              </div>
            </div>
          `;
        });
      }

      let edrSummaryHtml = '';
      if (edrFootprints.length > 0) {
        edrSummaryHtml = `
          <div class="glass-panel" style="padding: 14px; margin-top: 14px; border-left: 3px solid var(--color-critical);">
            <strong style="color: var(--color-critical);">🚨 EDR Telemetry Detections Triggered (${edrFootprints.length} techniques):</strong>
            <div class="c2-edr-tags mt-2">
              ${edrFootprints.map(ev => `<span class="edr-tag">${escapeHtml(ev.technique || ev.provider || 'Sysmon')}: Risk ${escapeHtml(ev.risk || ev.detection_risk || 'DETECTED')}</span>`).join('')}
            </div>
          </div>
        `;
      }

      resultsContainer.innerHTML = `
        <div style="margin-bottom: 14px;">
          <strong style="color: var(--color-cyan);">Adversary Emulated:</strong> ${escapeHtml(report.adversary_profile || report.adversary_group)} | 
          <strong style="color: var(--color-clean);">Compromised Hosts:</strong> ${beacons.length} Endpoints | 
          <strong style="color: var(--color-warning);">Target Org:</strong> ${escapeHtml(report.target_organization || targetOrg)}
        </div>
        <div class="c2-timeline">
          ${hopsHtml}
        </div>
        ${edrSummaryHtml}
      `;
    } catch (err) {
      if (badge) badge.textContent = 'Error';
      if (resultsContainer) resultsContainer.innerHTML = `<div class="text-danger py-4 text-center">Simulation failed: ${escapeHtml(err.message)}</div>`;
    }
  }

  // ==========================================
  // Weaponized Payloads & Web Shell Listener Suite
  // ==========================================
  let cachedPolyglots = [];
  let activeTerminalWs = null;
  let activeTerminalSessionId = null;

  function initPayloadsSuite() {
    window.switchPayloadTab = switchPayloadTab;
    window.onPayloadLanguageChange = onPayloadLanguageChange;
    window.generateWeaponizedPayload = generateWeaponizedPayload;
    window.resetPayloadDefaults = resetPayloadDefaults;
    window.quickStartCurrentListener = quickStartCurrentListener;
    window.filterPolyglots = filterPolyglots;
    window.startCustomListener = startCustomListener;
    window.stopAllListeners = stopAllListeners;
    window.connectTerminalSession = connectTerminalSession;
    window.sendTerminalCommand = sendTerminalCommand;
    window.sendQuickCommand = sendQuickCommand;
    window.clearTerminalScreen = clearTerminalScreen;
    window.terminateActiveSession = terminateActiveSession;
    window.handleTerminalKey = handleTerminalKey;
    window.copyTextFromElement = copyTextFromElement;
    window.refreshPayloadsWorkspace = refreshPayloadsWorkspace;
  }

  function refreshPayloadsWorkspace() {
    loadPolyglotsCatalog();
    loadListenersAndSessions();
    generateWeaponizedPayload();
  }

  function switchPayloadTab(tabName) {
    document.querySelectorAll('.tab-pill').forEach(btn => {
      if (btn.id === `tab-btn-${tabName}`) {
        btn.classList.add('active');
      } else {
        btn.classList.remove('active');
      }
    });

    document.querySelectorAll('.payload-tab-content').forEach(el => {
      el.style.display = 'none';
    });

    const activeEl = document.getElementById(`payload-tab-${tabName}`);
    if (activeEl) activeEl.style.display = 'block';

    if (tabName === 'polyglots' && cachedPolyglots.length === 0) {
      loadPolyglotsCatalog();
    } else if (tabName === 'listener') {
      loadListenersAndSessions();
    }
  }

  function onPayloadLanguageChange() {
    const lang = document.getElementById('payload-language')?.value || 'bash';
    const binaryInput = document.getElementById('payload-binary');
    const platSelect = document.getElementById('payload-platform');
    const encSelect = document.getElementById('payload-encoding');

    if (lang === 'powershell') {
      if (binaryInput) binaryInput.value = 'powershell.exe';
      if (platSelect) platSelect.value = 'windows';
      if (encSelect) encSelect.value = 'powershell_base64';
    } else if (lang === 'python') {
      if (binaryInput) binaryInput.value = '/bin/bash';
      if (platSelect) platSelect.value = 'linux';
      if (encSelect && encSelect.value === 'powershell_base64') encSelect.value = 'raw';
    } else {
      if (binaryInput) binaryInput.value = '/bin/bash';
      if (platSelect) platSelect.value = 'linux';
      if (encSelect && encSelect.value === 'powershell_base64') encSelect.value = 'raw';
    }

    generateWeaponizedPayload();
  }

  async function generateWeaponizedPayload() {
    const lhost = document.getElementById('payload-lhost')?.value || '10.10.14.2';
    const lport = parseInt(document.getElementById('payload-lport')?.value || '4444', 10);
    const language = document.getElementById('payload-language')?.value || 'bash';
    const platform = document.getElementById('payload-platform')?.value || 'linux';
    const shellType = document.getElementById('payload-type')?.value || 'reverse_tcp';
    const encoding = document.getElementById('payload-encoding')?.value || 'raw';
    const binary = document.getElementById('payload-binary')?.value || '/bin/bash';

    const quickPortEl = document.getElementById('quick-listen-port');
    if (quickPortEl) quickPortEl.textContent = lport;

    const badge = document.getElementById('payload-status-badge');
    if (badge) badge.textContent = 'Generating...';

    try {
      const res = await fetch('/api/payloads/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          lhost: lhost,
          lport: lport,
          language: language,
          platform: platform,
          shell_type: shellType,
          encoding: encoding,
          shell_binary: binary,
        }),
      });

      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();

      const rawEl = document.getElementById('payload-raw-output');
      const encEl = document.getElementById('payload-encoded-output');
      const listEl = document.getElementById('payload-listener-cmd');

      if (rawEl) rawEl.textContent = data.raw_payload;
      if (encEl) encEl.textContent = data.encoded_payload;
      if (listEl) listEl.textContent = data.listener_command;
      if (badge) {
        badge.textContent = data.is_encrypted ? 'TLS Encrypted' : 'Ready';
        badge.className = data.is_encrypted ? 'panel-badge badge-purple' : 'panel-badge badge-green';
      }
    } catch (err) {
      if (badge) {
        badge.textContent = 'Error';
        badge.className = 'panel-badge badge-danger';
      }
      console.error('Failed to generate payload:', err);
    }
  }

  function resetPayloadDefaults() {
    const lhost = document.getElementById('payload-lhost');
    const lport = document.getElementById('payload-lport');
    const lang = document.getElementById('payload-language');
    const plat = document.getElementById('payload-platform');
    const stype = document.getElementById('payload-type');
    const enc = document.getElementById('payload-encoding');
    const bin = document.getElementById('payload-binary');

    if (lhost) lhost.value = '10.10.14.2';
    if (lport) lport.value = '4444';
    if (lang) lang.value = 'bash';
    if (plat) plat.value = 'linux';
    if (stype) stype.value = 'reverse_tcp';
    if (enc) enc.value = 'raw';
    if (bin) bin.value = '/bin/bash';

    generateWeaponizedPayload();
  }

  async function quickStartCurrentListener() {
    const lport = parseInt(document.getElementById('payload-lport')?.value || '4444', 10);
    try {
      const res = await fetch('/api/payloads/listeners/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ port: lport, host: '0.0.0.0' }),
      });
      const data = await res.json();
      if (data.success) {
        switchPayloadTab('listener');
        loadListenersAndSessions();
      } else {
        alert(data.message || data.error || 'Failed to start listener');
      }
    } catch (err) {
      alert('Error starting listener: ' + err.message);
    }
  }

  async function loadPolyglotsCatalog() {
    const container = document.getElementById('polyglots-grid');
    if (!container) return;

    try {
      const res = await fetch('/api/payloads/polyglots');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      cachedPolyglots = data.polyglots || [];
      renderPolyglotCards(cachedPolyglots);
    } catch (err) {
      container.innerHTML = `<div class="text-danger py-4 text-center">Failed to load polyglots: ${escapeHtml(err.message)}</div>`;
    }
  }

  function filterPolyglots(category) {
    document.querySelectorAll('#polyglot-category-filters .filter-pill').forEach(btn => {
      if (btn.textContent.trim().toLowerCase() === category.toLowerCase()) {
        btn.classList.add('active');
      } else {
        btn.classList.remove('active');
      }
    });

    if (category === 'all') {
      renderPolyglotCards(cachedPolyglots);
    } else {
      const filtered = cachedPolyglots.filter(p => p.category.toLowerCase() === category.toLowerCase());
      renderPolyglotCards(filtered);
    }
  }

  function renderPolyglotCards(polyglots) {
    const container = document.getElementById('polyglots-grid');
    if (!container) return;

    if (polyglots.length === 0) {
      container.innerHTML = '<div class="text-muted text-center py-4">No polyglots found for selected category.</div>';
      return;
    }

    container.innerHTML = polyglots.map(p => `
      <div class="polyglot-card">
        <div class="polyglot-card-header">
          <div>
            <div class="polyglot-title">${escapeHtml(p.name)}</div>
            <div class="text-xs text-muted">Author: ${escapeHtml(p.author_reference || 'Red Team')}</div>
          </div>
          <span class="panel-badge badge-cyan">${escapeHtml(p.category.toUpperCase())}</span>
        </div>
        <div class="polyglot-desc">${escapeHtml(p.description)}</div>
        <div class="polyglot-tag-list">
          ${(p.contexts_bypassed || []).slice(0, 4).map(c => `<span class="polyglot-tag">${escapeHtml(c)}</span>`).join('')}
        </div>
        <div class="d-flex justify-between align-center mt-2 mb-1">
          <span class="text-xs text-muted font-bold">PAYLOAD STRING:</span>
          <button class="btn btn-xs btn-outline" onclick="navigator.clipboard.writeText(${JSON.stringify(p.payload)})">📋 Copy</button>
        </div>
        <div class="polyglot-code-preview">${escapeHtml(p.payload)}</div>
      </div>
    `).join('');
  }

  async function loadListenersAndSessions() {
    const listenersContainer = document.getElementById('active-listeners-container');
    const sessionsTbody = document.getElementById('shell-sessions-tbody');
    const listenersBadge = document.getElementById('listeners-count-badge');
    const tabBadge = document.getElementById('tab-active-sessions-count');
    const sidebarBadge = document.getElementById('sidebar-sessions-badge');

    try {
      const [listRes, sessRes] = await Promise.all([
        fetch('/api/payloads/listeners'),
        fetch('/api/payloads/sessions'),
      ]);

      const listData = await listRes.json();
      const sessData = await sessRes.json();

      const listeners = listData.listeners || [];
      const sessions = sessData.sessions || [];

      // Update badges
      if (listenersBadge) listenersBadge.textContent = `${listeners.length} Active`;
      const activeSessions = sessions.filter(s => s.status === 'connected');
      if (tabBadge) {
        tabBadge.textContent = activeSessions.length;
        tabBadge.style.display = activeSessions.length > 0 ? 'inline-block' : 'none';
      }
      if (sidebarBadge) {
        sidebarBadge.textContent = activeSessions.length;
        sidebarBadge.style.display = activeSessions.length > 0 ? 'inline-block' : 'none';
      }

      // Render Listeners
      if (listenersContainer) {
        if (listeners.length === 0) {
          listenersContainer.innerHTML = '<div class="text-muted text-sm py-2">No active background listeners.</div>';
        } else {
          listenersContainer.innerHTML = listeners.map(l => `
            <div class="listener-pill">
              <div>
                <strong style="color: var(--color-clean);">TCP Port ${l.port}</strong>
                <span class="text-xs text-muted ml-2">(${l.active_sessions_count} connected session${l.active_sessions_count === 1 ? '' : 's'})</span>
              </div>
              <button class="btn btn-xs btn-danger" onclick="stopSingleListener(${l.port})">Stop</button>
            </div>
          `).join('');
        }
      }

      // Render Sessions
      if (sessionsTbody) {
        if (sessions.length === 0) {
          sessionsTbody.innerHTML = '<tr><td colspan="5" class="text-center py-3 text-muted">Awaiting incoming reverse shells...</td></tr>';
        } else {
          sessionsTbody.innerHTML = sessions.map(s => `
            <tr class="${s.session_id === activeTerminalSessionId ? 'selected-row' : ''}">
              <td><strong style="color: var(--color-cyan); font-family: var(--font-mono);">${escapeHtml(s.session_id)}</strong></td>
              <td><code>${escapeHtml(s.client_ip)}:${escapeHtml(s.client_port)}</code></td>
              <td><span class="badge badge-purple">${escapeHtml(s.listener_port)}</span></td>
              <td>
                <span class="badge ${s.status === 'connected' ? 'badge-success' : 'badge-danger'}">
                  ${escapeHtml(s.status.toUpperCase())}
                </span>
              </td>
              <td>
                <div class="d-flex gap-1">
                  ${s.status === 'connected' ? `
                    <button class="btn btn-xs btn-primary" onclick="connectTerminalSession('${escapeHtml(s.session_id)}', '${escapeHtml(s.client_ip)}')">Interact</button>
                    <button class="btn btn-xs btn-danger" onclick="closeRemoteSession('${escapeHtml(s.session_id)}')">&times;</button>
                  ` : `
                    <span class="text-xs text-muted">Closed</span>
                  `}
                </div>
              </td>
            </tr>
          `).join('');
        }
      }
    } catch (err) {
      console.warn('Failed to load listeners and sessions:', err);
    }
  }

  async function startCustomListener() {
    const portInput = document.getElementById('custom-listener-port');
    const port = parseInt(portInput?.value || '4444', 10);
    try {
      const res = await fetch('/api/payloads/listeners/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ port: port, host: '0.0.0.0' }),
      });
      const data = await res.json();
      if (data.success) {
        loadListenersAndSessions();
      } else {
        alert(data.message || data.error || 'Failed to start listener');
      }
    } catch (err) {
      alert('Error starting listener: ' + err.message);
    }
  }

  async function stopSingleListener(port) {
    try {
      await fetch('/api/payloads/listeners/stop', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ port: port }),
      });
      loadListenersAndSessions();
    } catch (err) {
      alert('Failed to stop listener: ' + err.message);
    }
  }

  async function stopAllListeners() {
    try {
      const res = await fetch('/api/payloads/listeners');
      const data = await res.json();
      const listeners = data.listeners || [];
      await Promise.all(listeners.map(l => fetch('/api/payloads/listeners/stop', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ port: l.port }),
      })));
      loadListenersAndSessions();
    } catch (err) {
      alert('Failed to stop all listeners: ' + err.message);
    }
  }

  async function closeRemoteSession(sessionId) {
    try {
      await fetch(`/api/payloads/sessions/${sessionId}`, { method: 'DELETE' });
      if (activeTerminalSessionId === sessionId) {
        activeTerminalSessionId = null;
        const label = document.getElementById('terminal-session-label');
        if (label) label.textContent = 'Console: Disconnected';
      }
      loadListenersAndSessions();
    } catch (err) {
      console.error('Failed to close session:', err);
    }
  }

  function connectTerminalSession(sessionId, clientIp) {
    activeTerminalSessionId = sessionId;
    const label = document.getElementById('terminal-session-label');
    const promptStr = document.getElementById('terminal-prompt-str');
    const screen = document.getElementById('terminal-screen-box');

    if (label) label.textContent = `Active Shell: ${sessionId} (${clientIp})`;
    if (promptStr) promptStr.textContent = `${clientIp}>`;

    if (screen) {
      screen.innerHTML += `\n<span style="color: #00f2fe;">[+] Connected to reverse shell session ${escapeHtml(sessionId)} from ${escapeHtml(clientIp)}</span>\n`;
      screen.scrollTop = screen.scrollHeight;
    }

    if (activeTerminalWs) {
      try { activeTerminalWs.close(); } catch (e) {}
    }

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/api/payloads/ws/${sessionId}`;

    try {
      const ws = new WebSocket(wsUrl);
      activeTerminalWs = ws;
      ws.onmessage = (event) => {
        if (screen) {
          screen.textContent += event.data;
          screen.scrollTop = screen.scrollHeight;
        }
      };
      ws.onclose = () => {
        if (screen) {
          screen.innerHTML += `\n<span style="color: #ef4444;">[-] Session ${escapeHtml(sessionId)} connection closed.</span>\n`;
          screen.scrollTop = screen.scrollHeight;
        }
      };
    } catch (err) {
      console.warn('WS terminal fallback to HTTP:', err);
    }

    loadListenersAndSessions();
  }

  async function sendTerminalCommand() {
    const input = document.getElementById('terminal-cmd-input');
    const cmd = input?.value || '';
    if (!cmd.trim() || !activeTerminalSessionId) return;

    if (input) input.value = '';

    const screen = document.getElementById('terminal-screen-box');
    if (screen) {
      screen.innerHTML += `<span style="color: #38bdf8;">$ ${escapeHtml(cmd)}</span>\n`;
      screen.scrollTop = screen.scrollHeight;
    }

    if (activeTerminalWs && activeTerminalWs.readyState === WebSocket.OPEN) {
      activeTerminalWs.send(cmd + '\n');
    } else {
      try {
        const res = await fetch(`/api/payloads/sessions/${activeTerminalSessionId}/command`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ command: cmd, timeout: 2.5 }),
        });
        const data = await res.json();
        if (screen && data.output) {
          screen.textContent += data.output;
          screen.scrollTop = screen.scrollHeight;
        }
      } catch (err) {
        if (screen) {
          screen.innerHTML += `<span style="color: #ef4444;">Error dispatching command: ${escapeHtml(err.message)}</span>\n`;
        }
      }
    }
  }

  function sendQuickCommand(cmd) {
    const input = document.getElementById('terminal-cmd-input');
    if (input) input.value = cmd;
    sendTerminalCommand();
  }

  function handleTerminalKey(event) {
    if (event.key === 'Enter') {
      event.preventDefault();
      sendTerminalCommand();
    }
  }

  function clearTerminalScreen() {
    const screen = document.getElementById('terminal-screen-box');
    if (screen) {
      screen.innerHTML = '<div class="terminal-banner">[NetSpecter Web SOC Interactive Shell Console]</div>';
    }
  }

  function terminateActiveSession() {
    if (activeTerminalSessionId) {
      closeRemoteSession(activeTerminalSessionId);
    }
  }

  function copyTextFromElement(elementId) {
    const el = document.getElementById(elementId);
    if (!el) return;
    const text = el.textContent || el.innerText;
    navigator.clipboard.writeText(text).then(() => {
      const originalBg = el.style.backgroundColor;
      el.style.backgroundColor = 'rgba(0, 242, 254, 0.2)';
      setTimeout(() => {
        el.style.backgroundColor = originalBg;
      }, 300);
    });
  }

  // ==========================================
  // Utilities
  // ==========================================
  function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
  }

  // ==========================================
  // Security Standards & Crypto Workbench Suite
  // ==========================================
  const standardsState = {
    rules: [],
    activeTab: 'standards-matrix',
    complianceReport: null,
  };

  async function fetchStandardsAndRules() {
    try {
      const resp = await fetch('/api/standards/rules');
      if (!resp.ok) return;
      const data = await resp.json();
      standardsState.rules = data.rules || [];
      renderStandardsRulesTable(standardsState.rules);
      const totalEl = document.getElementById('standards-total-count');
      if (totalEl) totalEl.textContent = `${data.total} Rules`;
    } catch (e) {
      console.error('Failed to load standards rules:', e);
    }
  }

  function switchStandardsTab(tabName) {
    standardsState.activeTab = tabName;
    document.querySelectorAll('.tab-pill').forEach((btn) => {
      if (btn.id === `tab-btn-${tabName}`) {
        btn.classList.add('active');
      } else {
        btn.classList.remove('active');
      }
    });

    document.querySelectorAll('.standards-subview').forEach((view) => {
      if (view.id === `subview-${tabName}`) {
        view.style.display = 'block';
      } else {
        view.style.display = 'none';
      }
    });
  }

  function renderStandardsRulesTable(rules) {
    const tbody = document.getElementById('standards-rules-tbody');
    if (!tbody) return;
    if (!rules || !rules.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="text-center text-muted p-3">No standards rules loaded.</td></tr>';
      return;
    }

    tbody.innerHTML = rules.map((r) => `
      <tr>
        <td><code>${escapeHtml(r.id)}</code></td>
        <td class="font-semibold text-light">${escapeHtml(r.title)}</td>
        <td><span class="badge badge-outline">${escapeHtml(r.category)}</span></td>
        <td><span class="badge badge-info">${escapeHtml(r.level)}</span></td>
        <td><span class="badge badge-warning text-xs">${escapeHtml(r.owasp_mapping.split('-')[0])}</span> <code class="text-xs text-muted">${escapeHtml(r.cwe_id)}</code></td>
        <td><span class="badge badge-clean">Verified Baseline</span></td>
        <td>
          <button class="btn btn-xs btn-outline" onclick="showStandardDetails('${r.id}')">Details</button>
        </td>
      </tr>
    `).join('');
  }

  function filterStandardsRules() {
    const query = (document.getElementById('standards-search-input')?.value || '').toLowerCase();
    const filtered = standardsState.rules.filter((r) =>
      r.id.toLowerCase().includes(query) ||
      r.title.toLowerCase().includes(query) ||
      r.category.toLowerCase().includes(query) ||
      r.owasp_mapping.toLowerCase().includes(query) ||
      r.cwe_id.toLowerCase().includes(query)
    );
    renderStandardsRulesTable(filtered);
  }

  window.showStandardDetails = function (ruleId) {
    const rule = standardsState.rules.find((r) => r.id === ruleId);
    if (!rule) return;
    openDrawer(`Rule Details: ${rule.id}`, `
      <div class="p-3">
        <h4 class="text-cyan mb-2">${escapeHtml(rule.title)}</h4>
        <div class="mb-3">
          <span class="badge badge-outline mr-1">${escapeHtml(rule.category)}</span>
          <span class="badge badge-info mr-1">${escapeHtml(rule.level)}</span>
          <span class="badge badge-warning">${escapeHtml(rule.owasp_mapping)}</span>
        </div>
        <p class="text-light mb-3">${escapeHtml(rule.description)}</p>
        <div class="glass-panel p-2 mb-3">
          <strong class="text-muted text-xs d-block mb-1">MANDATORY REQUIREMENT:</strong>
          <div class="text-green text-sm">${escapeHtml(rule.requirement)}</div>
        </div>
        <div class="glass-panel p-2">
          <strong class="text-muted text-xs d-block mb-1">REMEDIATION GUIDANCE:</strong>
          <div class="text-cyan text-sm">${escapeHtml(rule.remediation)}</div>
        </div>
      </div>
    `);
  };

  async function evaluateTargetCompliance() {
    const target = prompt('Enter target URL to evaluate standards compliance:', 'https://example.com');
    if (!target) return;

    try {
      const resp = await fetch('/api/standards/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_url: target, findings: [] }),
      });
      if (!resp.ok) throw new Error('Compliance evaluation failed');
      const data = await resp.json();
      standardsState.complianceReport = data;

      const scoreEl = document.getElementById('standards-compliance-score');
      if (scoreEl) scoreEl.textContent = `${data.compliance_score_percent}%`;

      const gapEl = document.getElementById('standards-gap-count');
      if (gapEl) gapEl.textContent = `${data.failed_rules_count} Gaps`;

      alert(`Compliance evaluation completed for ${target}.\nCompliance Score: ${data.compliance_score_percent}%\nPassed: ${data.passed_rules_count} / ${data.total_rules}`);
    } catch (e) {
      alert(`Error evaluating compliance: ${e.message}`);
    }
  }

  function handleJwtInputChange() {
    const val = (document.getElementById('jwt-input-token')?.value || '').trim();
    const countEl = document.getElementById('jwt-length-counter');
    if (countEl) countEl.textContent = `Length: ${val.length} chars`;

    const parts = val.split('.');
    if (parts.length >= 2) {
      try {
        const hDec = atob(parts[0].replace(/-/g, '+').replace(/_/g, '/'));
        const pDec = atob(parts[1].replace(/-/g, '+').replace(/_/g, '/'));
        const hObj = JSON.parse(hDec);
        const pObj = JSON.parse(pDec);

        const hEl = document.getElementById('jwt-decoded-header');
        if (hEl) hEl.textContent = JSON.stringify(hObj, null, 2);

        const pEl = document.getElementById('jwt-decoded-payload');
        if (pEl) pEl.textContent = JSON.stringify(pObj, null, 2);
      } catch (e) {
        // Partial or invalid base64
      }
    }
  }

  function loadSampleJwt() {
    // Sample vulnerable token with 'none' alg
    const h = btoa(JSON.stringify({ alg: 'none', typ: 'JWT' })).replace(/=/g, '');
    const p = btoa(JSON.stringify({ sub: '1234567890', name: 'admin', role: 'superuser', iat: 1516239022 })).replace(/=/g, '');
    const token = `${h}.${p}.`;
    const inputEl = document.getElementById('jwt-input-token');
    if (inputEl) {
      inputEl.value = token;
      handleJwtInputChange();
    }
  }

  async function runJwtAudit() {
    const token = (document.getElementById('jwt-input-token')?.value || '').trim();
    if (!token) {
      alert('Please enter or paste a JWT token first.');
      return;
    }

    try {
      const resp = await fetch('/api/standards/jwt/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token }),
      });
      if (!resp.ok) throw new Error('JWT audit API error');
      const data = await resp.json();

      const badgeEl = document.getElementById('jwt-findings-count-badge');
      if (badgeEl) badgeEl.textContent = `${data.findings_count} Issues Found`;

      const container = document.getElementById('jwt-findings-container');
      if (!container) return;

      if (!data.findings || !data.findings.length) {
        container.innerHTML = '<div class="glass-panel p-3 text-green">✔ No critical vulnerabilities identified in this token. Standard RFC baseline verified.</div>';
        return;
      }

      container.innerHTML = data.findings.map((f) => `
        <div class="finding-card mb-2 p-3 glass-panel">
          <div class="d-flex justify-between align-center mb-1">
            <strong class="text-light">${escapeHtml(f.title)}</strong>
            <span class="badge ${f.severity === 'CRITICAL' ? 'badge-danger' : f.severity === 'HIGH' ? 'badge-warning' : 'badge-info'}">${escapeHtml(f.severity)}</span>
          </div>
          <div class="text-muted text-sm mb-1">${escapeHtml(f.description)}</div>
          <div class="text-xs text-cyan mb-1"><strong>Evidence:</strong> ${escapeHtml(f.evidence)}</div>
          <div class="text-xs text-green"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>
        </div>
      `).join('');
    } catch (e) {
      alert(`Failed to audit JWT: ${e.message}`);
    }
  }

  async function testSsrfUrl() {
    const url = (document.getElementById('ssrf-test-url')?.value || '').trim();
    if (!url) {
      alert('Please enter a target URL to test.');
      return;
    }

    try {
      const resp = await fetch('/api/standards/ssrf/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });
      if (!resp.ok) throw new Error('SSRF validation request failed');
      const data = await resp.json();

      const card = document.getElementById('ssrf-result-card');
      const badge = document.getElementById('ssrf-verdict-badge');
      const body = document.getElementById('ssrf-verdict-body');
      if (card) card.style.display = 'block';

      if (data.is_safe) {
        if (badge) {
          badge.className = 'badge badge-clean';
          badge.textContent = 'PASS - SAFE DESTINATION';
        }
        if (body) {
          body.innerHTML = `
            <div class="text-green font-semibold mb-1">✔ Safe External Destination</div>
            <div class="text-sm text-light">${escapeHtml(data.reason)}</div>
          `;
        }
      } else {
        if (badge) {
          badge.className = 'badge badge-danger';
          badge.textContent = `BLOCKED - ${data.severity || 'RISK'}`;
        }
        if (body) {
          body.innerHTML = `
            <div class="text-red font-semibold mb-1">⚠️ Forbidden / High-Risk Destination Detected</div>
            <div class="text-sm text-light mb-2">${escapeHtml(data.reason)}</div>
            <div class="text-xs text-cyan"><strong>Remediation:</strong> Disallow access to RFC 1918 private ranges, loopback addresses, and cloud metadata (169.254.169.254). Pin resolved IPs before HTTP connection.</div>
          `;
        }
      }
    } catch (e) {
      alert(`Error validating SSRF URL: ${e.message}`);
    }
  }

  function setSsrfPreset(url) {
    const input = document.getElementById('ssrf-test-url');
    if (input) {
      input.value = url;
      testSsrfUrl();
    }
  }

  async function testRedirectUrl() {
    const url = (document.getElementById('redirect-test-url')?.value || '').trim();
    if (!url) {
      alert('Please enter a destination URL to test.');
      return;
    }

    try {
      const resp = await fetch('/api/standards/redirect/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });
      if (!resp.ok) throw new Error('Redirect validation request failed');
      const data = await resp.json();

      const box = document.getElementById('redirect-verdict-box');
      if (!box) return;
      box.style.display = 'block';

      if (data.is_safe) {
        box.innerHTML = `
          <div class="text-green font-semibold mb-1">✔ SAFE REDIRECT DESTINATION</div>
          <div class="text-sm text-light">${escapeHtml(data.reason)}</div>
        `;
      } else {
        box.innerHTML = `
          <div class="text-red font-semibold mb-1">⚠️ DANGEROUS / OPEN REDIRECT DETECTED</div>
          <div class="text-sm text-light mb-1">${escapeHtml(data.reason)}</div>
          <div class="text-xs text-cyan"><strong>Guidance:</strong> Only allow relative paths starting with single '/' or validate against a strict allowed-hosts whitelist.</div>
        `;
      }
    } catch (e) {
      alert(`Error validating redirect URL: ${e.message}`);
    }
  }

  function setRedirectPreset(url) {
    const input = document.getElementById('redirect-test-url');
    if (input) {
      input.value = url;
      testRedirectUrl();
    }
  }

  function loadSamplePollutionJson() {
    const sample = {
      user: "guest",
      role: "viewer",
      "__proto__": {
        isAdmin: true,
        canEditAll: true
      },
      nested: {
        constructor: {
          prototype: {
            polluted: true
          }
        }
      }
    };
    const el = document.getElementById('json-pollution-input');
    if (el) {
      el.value = JSON.stringify(sample, null, 2);
    }
  }

  async function runJsonPollutionAudit() {
    const val = (document.getElementById('json-pollution-input')?.value || '').trim();
    if (!val) {
      alert('Please enter a JSON payload to inspect.');
      return;
    }

    let parsed;
    try {
      parsed = JSON.parse(val);
    } catch (e) {
      alert('Invalid JSON syntax: ' + e.message);
      return;
    }

    try {
      const resp = await fetch('/api/standards/json/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ data: parsed, sanitize: true }),
      });
      if (!resp.ok) throw new Error('JSON audit request failed');
      const data = await resp.json();

      const resBox = document.getElementById('json-pollution-results');
      if (!resBox) return;
      resBox.style.display = 'block';

      if (data.issues_count > 0) {
        resBox.innerHTML = `
          <div class="text-red font-semibold mb-1">⚠️ ${data.issues_count} Prototype Pollution Issue(s) Found</div>
          <ul class="mb-2 pl-3">
            ${data.issues.map(i => `<li class="text-cyan">${escapeHtml(i.path)}: ${escapeHtml(i.reason)}</li>`).join('')}
          </ul>
          <div class="text-green font-semibold mb-1">✔ Sanitized JSON Payload:</div>
          <pre class="code-block-sm text-green">${escapeHtml(JSON.stringify(data.sanitized, null, 2))}</pre>
        `;
      } else {
        resBox.innerHTML = `
          <div class="text-green font-semibold mb-1">✔ Clean Payload - No Prototype Pollution Keys Detected</div>
          <pre class="code-block-sm text-light">${escapeHtml(JSON.stringify(parsed, null, 2))}</pre>
        `;
      }
    } catch (e) {
      alert(`Error auditing JSON: ${e.message}`);
    }
  }

  // ==========================================
  // Breach and Attack Simulation (BAS) & MITRE ATT&CK Engine
  // ==========================================
  const basState = {
    profiles: [],
    matrixData: null,
    currentCampaign: null,
    activeTab: 'matrix',
  };

  async function fetchBasProfiles() {
    try {
      const res = await fetch('/api/bas/profiles');
      if (!res.ok) return;
      const data = await res.json();
      basState.profiles = data.profiles || [];
      const select = document.getElementById('bas-profile-select');
      if (select && basState.profiles.length) {
        select.innerHTML = basState.profiles.map(p =>
          `<option value="${escapeHtml(p.actor_id)}">${escapeHtml(p.name)} (${p.sophistication.replace('_', ' ')})</option>`
        ).join('');
      }
    } catch (e) {
      console.warn('Failed to fetch BAS profiles:', e);
    }
  }

  function refreshBasScansList() {
    const select = document.getElementById('bas-scan-select');
    if (!select) return;
    const currentVal = select.value;
    let html = '<option value="">-- Manual Target Input --</option>';
    if (state.scans && state.scans.length) {
      state.scans.forEach(s => {
        html += `<option value="${escapeHtml(s.id)}">${escapeHtml(s.target)} [${escapeHtml(s.id)}]</option>`;
      });
    }
    select.innerHTML = html;
    if (currentVal) select.value = currentVal;
  }

  window.onBasScanSelectChanged = function() {
    const select = document.getElementById('bas-scan-select');
    const targetInput = document.getElementById('bas-target-input');
    if (!select || !targetInput) return;
    const scanId = select.value;
    if (scanId) {
      const matched = state.scans.find(s => s.id === scanId);
      if (matched && matched.target) {
        targetInput.value = matched.target;
      }
    }
  };

  async function fetchBasMatrix(campaignId = null) {
    try {
      const url = campaignId ? `/api/bas/matrix?campaign_id=${encodeURIComponent(campaignId)}` : '/api/bas/matrix';
      const res = await fetch(url);
      if (!res.ok) return;
      const data = await res.json();
      basState.matrixData = data;
      renderBasMatrixGrid(data);
    } catch (e) {
      console.warn('Failed to fetch BAS matrix:', e);
    }
  }

  function getVerdictBadgeStyle(verdict) {
    const v = (verdict || 'UNTESTED').toUpperCase();
    if (v === 'BLOCKED') return { bg: 'rgba(16, 185, 129, 0.2)', color: '#10b981', border: '#10b981', label: 'BLOCKED' };
    if (v === 'DETECTED') return { bg: 'rgba(245, 158, 11, 0.2)', color: '#f59e0b', border: '#f59e0b', label: 'DETECTED' };
    if (v === 'LOGGED_ONLY' || v === 'LOGGED') return { bg: 'rgba(59, 130, 246, 0.2)', color: '#3b82f6', border: '#3b82f6', label: 'LOGGED' };
    if (v === 'BLIND_SPOT') return { bg: 'rgba(239, 68, 68, 0.25)', color: '#ef4444', border: '#ef4444', label: 'BLIND SPOT' };
    return { bg: 'rgba(148, 163, 184, 0.08)', color: '#94a3b8', border: '#334155', label: 'UNTESTED' };
  }

  function renderBasMatrixGrid(matrixData) {
    const grid = document.getElementById('bas-matrix-grid');
    if (!grid || !matrixData || !matrixData.tactics) return;

    let html = '';
    let totalRendered = 0;

    matrixData.tactics.forEach(tac => {
      totalRendered += tac.techniques.length;
      html += `
        <div class="bas-tactic-column" style="flex: 1; min-width: 155px; background: rgba(15, 23, 42, 0.6); border: 1px solid #1e293b; border-radius: 6px; display: flex; flex-direction: column; overflow: hidden;">
          <div class="bas-tactic-header" style="background: rgba(30, 41, 59, 0.8); padding: 8px 10px; border-bottom: 1px solid #334155;">
            <div class="d-flex justify-between align-center">
              <span class="text-xs font-mono font-bold text-cyan">${escapeHtml(tac.tactic_id)}</span>
              <span class="badge badge-xs text-xs">${tac.techniques.length}</span>
            </div>
            <div class="text-xs font-semibold text-white mt-1 text-truncate" title="${escapeHtml(tac.tactic_name)}">${escapeHtml(tac.tactic_name)}</div>
          </div>
          <div class="bas-techniques-list" style="padding: 6px; display: flex; flex-direction: column; gap: 6px; overflow-y: auto; max-height: 520px;">
      `;

      tac.techniques.forEach(tech => {
        const style = getVerdictBadgeStyle(tech.verdict);
        const isBlindSpot = tech.verdict === 'BLIND_SPOT';
        const pulseClass = isBlindSpot ? 'style="border-left: 3px solid #ef4444; box-shadow: 0 0 8px rgba(239, 68, 68, 0.3);"' : '';

        html += `
          <div class="bas-tech-card" data-tech-id="${escapeHtml(tech.technique_id)}" data-tech-name="${escapeHtml(tech.name)}" onclick="inspectBasTechnique('${escapeHtml(tech.technique_id)}')" ${pulseClass}
               style="background: rgba(15, 23, 42, 0.85); border: 1px solid #334155; border-radius: 4px; padding: 6px 8px; cursor: pointer; transition: all 0.2s ease;">
            <div class="d-flex justify-between align-center mb-1">
              <span class="text-xs font-mono text-cyan font-bold">${escapeHtml(tech.technique_id)}</span>
              <span class="badge" style="font-size: 9px; padding: 1px 4px; background: ${style.bg}; color: ${style.color}; border: 1px solid ${style.border};">${style.label}</span>
            </div>
            <div class="text-xs text-light" style="font-size: 11px; line-height: 1.3;" title="${escapeHtml(tech.name)}">${escapeHtml(tech.name)}</div>
          </div>
        `;
      });

      html += `
          </div>
        </div>
      `;
    });

    grid.innerHTML = html;
    const countBadge = document.getElementById('bas-matrix-count-badge');
    if (countBadge) countBadge.textContent = `Showing ${totalRendered} techniques`;
  }

  window.filterBasMatrix = function() {
    const input = document.getElementById('bas-matrix-filter');
    if (!input) return;
    const query = input.value.trim().toLowerCase();
    const cards = document.querySelectorAll('.bas-tech-card');
    let visible = 0;
    cards.forEach(card => {
      const id = (card.getAttribute('data-tech-id') || '').toLowerCase();
      const name = (card.getAttribute('data-tech-name') || '').toLowerCase();
      if (!query || id.includes(query) || name.includes(query)) {
        card.style.display = 'block';
        visible++;
      } else {
        card.style.display = 'none';
      }
    });
    const countBadge = document.getElementById('bas-matrix-count-badge');
    if (countBadge) countBadge.textContent = `Showing ${visible} of ${cards.length} techniques`;
  };

  window.runBasEmulation = async function() {
    const profileSelect = document.getElementById('bas-profile-select');
    const targetInput = document.getElementById('bas-target-input');
    const scanSelect = document.getElementById('bas-scan-select');
    const dryRunToggle = document.getElementById('bas-dryrun-toggle');
    const runBtn = document.getElementById('bas-run-btn');

    const profileId = profileSelect ? profileSelect.value : 'apt29';
    let target = targetInput ? targetInput.value.trim() : '';
    const scanId = scanSelect ? scanSelect.value.trim() : null;
    const dryRun = dryRunToggle ? dryRunToggle.checked : true;

    if (!target) {
      if (state.currentScan && state.currentScan.target) {
        target = state.currentScan.target;
      } else {
        target = '127.0.0.1';
      }
      if (targetInput) targetInput.value = target;
    }

    if (runBtn) {
      runBtn.disabled = true;
      runBtn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> Simulating Kill Chain...';
    }

    try {
      const res = await fetch('/api/bas/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: target,
          profile_id: profileId,
          dry_run: dryRun,
          scan_id: scanId || null,
        }),
      });

      if (!res.ok) {
        const err = await res.json();
        alert(`Simulation error: ${err.detail || 'Execution failed'}`);
        return;
      }

      const report = await res.json();
      basState.currentCampaign = report;

      // Update KPIs
      const detEl = document.getElementById('bas-kpi-detection-score');
      if (detEl) detEl.textContent = `${report.detection_posture_score}%`;
      const prevEl = document.getElementById('bas-kpi-prevention-score');
      if (prevEl) prevEl.textContent = `${report.prevention_efficiency_score}%`;
      const ttpsEl = document.getElementById('bas-kpi-total-ttps');
      if (ttpsEl) ttpsEl.textContent = report.total_techniques;
      const blindEl = document.getElementById('bas-kpi-blindspots');
      if (blindEl) blindEl.textContent = report.blind_spot_count;
      const sigmaEl = document.getElementById('bas-kpi-sigma-rules');
      if (sigmaEl) sigmaEl.textContent = (report.recommended_sigma_pack || []).length;

      // Sidebar badge
      const sideBadge = document.getElementById('sidebar-bas-badge');
      if (sideBadge) {
        if (report.blind_spot_count > 0) {
          sideBadge.style.display = 'inline-block';
          sideBadge.textContent = report.blind_spot_count;
        } else {
          sideBadge.style.display = 'none';
        }
      }

      // Show export button
      const exportBtn = document.getElementById('bas-export-sigma-btn');
      if (exportBtn) exportBtn.style.display = 'inline-flex';

      // Executive Narrative Box
      const narrativeBox = document.getElementById('bas-narrative-box');
      const narrativeText = document.getElementById('bas-narrative-text');
      const narrativeMeta = document.getElementById('bas-narrative-meta');
      if (narrativeBox && narrativeText && narrativeMeta) {
        narrativeBox.style.display = 'block';
        narrativeMeta.textContent = `Campaign: ${report.campaign_id} • Target: ${report.target} • Actor: ${report.profile.name}`;
        narrativeText.textContent = report.executive_summary;
      }

      // Overlay verdicts onto Matrix Grid
      fetchBasMatrix(report.campaign_id);

      // Render timeline, sigma, and compliance tabs
      renderBasTimeline(report);
      renderBasSigma(report);
      renderBasCompliance(report);

    } catch (e) {
      alert(`Simulation failed: ${e.message}`);
    } finally {
      if (runBtn) {
        runBtn.disabled = false;
        runBtn.innerHTML = '<span>🚀 Launch Adversary Emulation</span>';
      }
    }
  };

  function renderBasTimeline(report) {
    const container = document.getElementById('bas-timeline-container');
    const countBadge = document.getElementById('bas-timeline-count');
    if (!container) return;

    if (!report || !report.results || !report.results.length) {
      container.innerHTML = '<p class="text-sm text-muted p-3">No steps to display.</p>';
      return;
    }

    if (countBadge) countBadge.textContent = `${report.results.length} Steps`;

    let html = '<div class="timeline" style="display: flex; flex-direction: column; gap: 12px;">';
    report.results.forEach((res, idx) => {
      const style = getVerdictBadgeStyle(res.verdict);
      html += `
        <div class="glass-panel p-3" style="border-left: 4px solid ${style.border};">
          <div class="d-flex justify-between align-center mb-1">
            <div class="d-flex align-center gap-2">
              <span class="badge badge-neutral font-mono font-bold">Step ${idx + 1}</span>
              <span class="text-sm font-bold text-white">${escapeHtml(res.technique_id)} - ${escapeHtml(res.technique_name)}</span>
              <span class="badge badge-primary text-xs">${escapeHtml(res.tactic)}</span>
            </div>
            <span class="badge font-bold" style="background: ${style.bg}; color: ${style.color}; border: 1px solid ${style.border};">${style.label}</span>
          </div>
          <div class="text-xs text-muted mb-2">
            <strong>Expected Telemetry:</strong> ${escapeHtml(res.telemetry_source)}
          </div>
          <div class="text-xs mb-2">
            <div class="text-light mb-1"><strong>Simulated Atomic Command:</strong></div>
            <pre class="code-block-sm text-cyan p-2 font-mono" style="background: #090d16; border-radius: 4px; border: 1px solid #1e293b;">${escapeHtml(res.simulated_command)}</pre>
          </div>
          <div class="text-xs text-light mb-1">
            <strong>Defense Evaluation:</strong> ${escapeHtml(res.defense_gap_notes)}
          </div>
          ${res.matched_vulnerability_finding ? `
            <div class="p-2 mb-1 text-xs" style="background: rgba(239, 68, 68, 0.15); border: 1px solid #ef4444; border-radius: 4px; color: #fca5a5;">
              ⚠️ <strong>Matched Target Finding:</strong> ${escapeHtml(res.matched_vulnerability_finding)}
            </div>
          ` : ''}
          <div class="text-xs text-green">
            <strong>Remediation:</strong> ${escapeHtml(res.remediation_advice)}
          </div>
        </div>
      `;
    });
    html += '</div>';
    container.innerHTML = html;
  }

  function renderBasSigma(report) {
    const viewer = document.getElementById('bas-sigma-yaml-viewer');
    if (!viewer) return;

    if (!report || !report.recommended_sigma_pack || !report.recommended_sigma_pack.length) {
      viewer.textContent = '# No defensive blind spots detected. System posture is fully covered by existing alert rules.';
      return;
    }

    let combined = `# NetSpecter BAS Generated Sigma Defense Pack\n# Campaign: ${report.campaign_id}\n# Actor Profile: ${report.profile.name}\n# Total Defense Rules: ${report.recommended_sigma_pack.length}\n\n`;
    report.recommended_sigma_pack.forEach(r => {
      combined += `---\n# Rule ID: ${r.rule_id} (${r.level.toUpperCase()})\n# Technique: ${r.title}\n${r.detection_yaml.trim()}\n\n`;
    });

    viewer.textContent = combined;
  }

  function renderBasCompliance(report) {
    const cardsGrid = document.getElementById('bas-compliance-cards-grid');
    const tbody = document.getElementById('bas-compliance-tbody');
    if (!cardsGrid || !tbody) return;

    if (!report || !report.compliance_summaries || !report.compliance_summaries.length) {
      cardsGrid.innerHTML = '';
      tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted p-3">No compliance failures recorded yet.</td></tr>';
      return;
    }

    // Render Cards
    cardsGrid.innerHTML = report.compliance_summaries.map(cs => {
      const color = cs.readiness_percentage >= 80 ? 'text-success' : (cs.readiness_percentage >= 50 ? 'text-warning' : 'text-critical');
      return `
        <div class="glass-panel p-3 border-glow">
          <div class="d-flex justify-between align-center mb-1">
            <span class="text-xs font-bold text-white">${escapeHtml(cs.framework)}</span>
            <span class="badge ${cs.controls_failed === 0 ? 'badge-clean' : 'badge-danger'}">${cs.controls_failed} Gaps</span>
          </div>
          <div class="kpi-value ${color} my-1" style="font-size: 24px;">${cs.readiness_percentage}%</div>
          <div class="progress-bar-container mb-2">
            <div class="progress-bar-fill" style="width: ${cs.readiness_percentage}%; background: ${cs.readiness_percentage >= 80 ? '#10b981' : '#f59e0b'};"></div>
          </div>
          <div class="d-flex justify-between text-xs text-muted">
            <span>Passed: ${cs.controls_passed}</span>
            <span>Tested: ${cs.total_controls_tested}</span>
          </div>
        </div>
      `;
    }).join('');

    // Render Failures Table
    let failHtml = '';
    report.compliance_summaries.forEach(cs => {
      cs.failed_controls.forEach(fc => {
        failHtml += `
          <tr>
            <td><code class="code-pill text-cyan">${escapeHtml(cs.framework)}</code></td>
            <td><strong>${escapeHtml(fc.control_id)}</strong></td>
            <td>${escapeHtml(fc.title)}</td>
            <td><code class="code-pill text-magenta">${escapeHtml(fc.technique_id)}</code> ${escapeHtml(fc.technique_name)}</td>
            <td><span class="badge badge-critical">${escapeHtml(fc.verdict)}</span></td>
            <td class="text-xs text-muted">${escapeHtml(fc.gap_description)}</td>
          </tr>
        `;
      });
    });

    if (!failHtml) {
      failHtml = '<tr><td colspan="6" class="text-center text-success p-3">✔ 100% of tested compliance controls passed detection criteria!</td></tr>';
    }
    tbody.innerHTML = failHtml;
  }

  window.switchBasTab = function(tabName) {
    basState.activeTab = tabName;
    ['matrix', 'timeline', 'sigma', 'compliance'].forEach(t => {
      const btn = document.getElementById(`bas-tab-btn-${t}`);
      const pane = document.getElementById(`subview-bas-${t}`);
      if (btn) {
        if (t === tabName) btn.classList.add('active');
        else btn.classList.remove('active');
      }
      if (pane) {
        pane.style.display = (t === tabName) ? 'block' : 'none';
      }
    });
  };

  window.inspectBasTechnique = async function(techniqueId) {
    try {
      const res = await fetch(`/api/bas/technique/${encodeURIComponent(techniqueId)}`);
      if (!res.ok) return;
      const tech = await res.json();

      const drawer = document.getElementById('details-drawer');
      const overlay = document.getElementById('drawer-overlay');
      const titleEl = document.getElementById('drawer-title');
      const bodyEl = document.getElementById('drawer-body');
      if (!drawer || !bodyEl || !titleEl) return;

      titleEl.textContent = `${tech.technique_id}: ${tech.name}`;

      const atomic = (tech.atomic_tests && tech.atomic_tests[0]) ? tech.atomic_tests[0] : null;
      const sigma = (tech.sigma_rules && tech.sigma_rules[0]) ? tech.sigma_rules[0] : null;

      let complianceHtml = '';
      if (tech.compliance_controls && tech.compliance_controls.length) {
        complianceHtml = tech.compliance_controls.map(c =>
          `<div class="p-2 mb-1 glass-panel text-xs"><strong class="text-cyan">${escapeHtml(c.framework)} ${escapeHtml(c.control_id)}:</strong> ${escapeHtml(c.title)} - <span class="text-muted">${escapeHtml(c.description)}</span></div>`
        ).join('');
      } else {
        complianceHtml = '<p class="text-xs text-muted">No explicit regulatory mapping defined.</p>';
      }

      bodyEl.innerHTML = `
        <div class="drawer-header-meta mb-3">
          <span class="badge badge-primary">${escapeHtml(tech.tactic)}</span>
          <span class="badge badge-info">Difficulty: ${escapeHtml(tech.detection_difficulty)}</span>
        </div>

        <div class="drawer-section mb-3">
          <h4 class="drawer-section-title">MITRE Technique Overview</h4>
          <p class="text-sm text-light">${escapeHtml(tech.description)}</p>
          <div class="text-xs text-muted"><strong>Primary Telemetry:</strong> ${escapeHtml(tech.telemetry_data_source)}</div>
        </div>

        ${atomic ? `
          <div class="drawer-section mb-3">
            <div class="d-flex justify-between align-center mb-1">
              <h4 class="drawer-section-title mb-0">Atomic Emulation Procedure</h4>
              <button class="btn btn-xs btn-secondary" onclick="navigator.clipboard.writeText('${escapeHtml(atomic.command).replace(/'/g, "\\'")}'); alert('Atomic command copied!');">📋 Copy</button>
            </div>
            <div class="text-xs text-muted mb-1">${escapeHtml(atomic.name)}: ${escapeHtml(atomic.description)}</div>
            <pre class="code-block text-xs font-mono p-2" style="background: #090d16; border-radius: 4px; border: 1px solid #1e293b; color: #a5f3fc;">${escapeHtml(atomic.command)}</pre>
            <div class="text-xs text-muted mt-1"><strong>Expected Telemetry:</strong> ${escapeHtml(atomic.expected_telemetry)}</div>
          </div>
        ` : ''}

        ${sigma ? `
          <div class="drawer-section mb-3">
            <div class="d-flex justify-between align-center mb-1">
              <h4 class="drawer-section-title mb-0">Sigma Detection Rule (${escapeHtml(sigma.level.toUpperCase())})</h4>
              <button class="btn btn-xs btn-secondary" onclick="navigator.clipboard.writeText(document.getElementById('drawer-sigma-code').textContent); alert('Sigma rule copied!');">📋 Copy Sigma</button>
            </div>
            <pre class="code-block text-xs font-mono p-2" id="drawer-sigma-code" style="max-height: 250px; overflow-y: auto; background: #090d16; border-radius: 4px; border: 1px solid #1e293b; color: #fde047;">${escapeHtml(sigma.detection_yaml)}</pre>
          </div>
        ` : ''}

        <div class="drawer-section mb-3">
          <h4 class="drawer-section-title">Regulatory Compliance Impact</h4>
          ${complianceHtml}
        </div>
      `;

      drawer.classList.add('open');
      if (overlay) overlay.classList.add('open');
    } catch (e) {
      console.warn('Failed to inspect technique:', e);
    }
  };

  window.downloadCampaignSigma = function() {
    if (!basState.currentCampaign || !basState.currentCampaign.campaign_id) {
      alert('Please launch an adversary emulation campaign first.');
      return;
    }
    window.open(`/api/bas/campaign/${encodeURIComponent(basState.currentCampaign.campaign_id)}/sigma`);
  };

  window.copyBasSigmaPack = function() {
    const el = document.getElementById('bas-sigma-yaml-viewer');
    if (!el || !el.textContent) return;
    navigator.clipboard.writeText(el.textContent).then(() => {
      alert('Sigma defense pack copied to clipboard!');
    });
  };

  // ==========================================
  // Autonomous Remediation & Patch Synthesizer
  // ==========================================
  const remediationState = {
    bundle: null,
    activeTab: 'workbench',
    activePatchId: null,
    activePatch: null,
    filterQuery: '',
  };

  async function refreshRemediationScansList() {
    const select = document.getElementById('remediation-scan-select');
    if (!select) return;

    try {
      const res = await fetch('/api/scans');
      if (!res.ok) return;
      const data = await res.json();
      const scans = data.scans || [];

      const currentVal = select.value || 'latest';
      select.innerHTML = '<option value="latest">Latest Completed Assessment</option>';

      scans.forEach((s) => {
        const opt = document.createElement('option');
        opt.value = s.id;
        const targetText = s.target || 'Unknown Target';
        const dateText = s.created_at ? new Date(s.created_at).toLocaleTimeString() : '';
        opt.textContent = `${targetText} (${s.id.substring(0, 8)}) - ${s.status} ${dateText}`;
        select.appendChild(opt);
      });

      select.value = currentVal;
    } catch (e) {
      console.warn('Failed to refresh remediation scans:', e);
    }
  }

  async function loadRemediationBundle(overrideScanId) {
    const select = document.getElementById('remediation-scan-select');
    const scanId = overrideScanId || (select ? select.value : 'latest') || 'latest';
    const listEl = document.getElementById('remediation-patches-list');
    if (listEl) {
      listEl.innerHTML = '<div class="text-xs text-muted p-3">Synthesizing & loading patches...</div>';
    }

    try {
      const res = await fetch(`/api/remediation/bundle/${encodeURIComponent(scanId)}`);
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const bundle = await res.json();
      remediationState.bundle = bundle;
      renderRemediationBundleUI(bundle);
    } catch (err) {
      if (listEl) {
        listEl.innerHTML = `<div class="text-xs text-danger p-3">Failed to load remediation bundle: ${escapeHtml(err.message)}</div>`;
      }
      console.error('Error loading remediation bundle:', err);
    }
  }

  function renderRemediationBundleUI(bundle) {
    if (!bundle) return;

    const patches = bundle.patches || [];

    // 1. KPI cards
    const totalEl = document.getElementById('remediation-kpi-total');
    const bashEl = document.getElementById('remediation-kpi-bash');
    const configsEl = document.getElementById('remediation-kpi-configs');
    const pbStatusEl = document.getElementById('remediation-kpi-playbook');
    const badgeEl = document.getElementById('sidebar-remediation-badge');
    const patchBadgeEl = document.getElementById('remediation-patch-badge');

    const bashCount = patches.filter(p => p.patch_type === 'bash_script' || (p.file_name && p.file_name.endsWith('.sh'))).length;
    const configCount = patches.filter(p => p.patch_type === 'config_snippet' || (p.file_name && (p.file_name.endsWith('.conf') || p.file_name.endsWith('.xml') || p.file_name.endsWith('.json')))).length;

    if (totalEl) totalEl.textContent = patches.length;
    if (bashEl) bashEl.textContent = bashCount;
    if (configsEl) configsEl.textContent = configCount;
    if (pbStatusEl) {
      pbStatusEl.textContent = bundle.ansible_playbook ? 'Ready' : 'Not Generated';
      pbStatusEl.className = bundle.ansible_playbook ? 'kpi-value text-purple' : 'kpi-value text-muted';
    }
    if (badgeEl) {
      badgeEl.textContent = patches.length;
      badgeEl.style.display = patches.length ? 'inline-block' : 'none';
    }
    if (patchBadgeEl) {
      patchBadgeEl.textContent = `${patches.length} Fixes`;
    }

    // 2. Render Ansible Playbook
    const pbViewer = document.getElementById('remediation-playbook-viewer');
    if (pbViewer) {
      pbViewer.textContent = bundle.ansible_playbook || '# No Ansible playbook generated for this bundle.';
    }

    // 3. Render Patch List
    filterRemediationList();

    // 4. Select first patch by default
    if (patches.length > 0) {
      selectRemediationPatch(patches[0].patch_id);
    } else {
      resetRemediationInspector();
    }
  }

  function filterRemediationList() {
    const listEl = document.getElementById('remediation-patches-list');
    if (!listEl) return;

    const patches = (remediationState.bundle && remediationState.bundle.patches) ? remediationState.bundle.patches : [];
    const query = (document.getElementById('remediation-search-input')?.value || '').toLowerCase().trim();

    const filtered = patches.filter(p => {
      if (!query) return true;
      return (
        (p.title && p.title.toLowerCase().includes(query)) ||
        (p.cve_id && p.cve_id.toLowerCase().includes(query)) ||
        (p.target_technology && p.target_technology.toLowerCase().includes(query)) ||
        (p.file_name && p.file_name.toLowerCase().includes(query)) ||
        (p.patch_id && p.patch_id.toLowerCase().includes(query))
      );
    });

    if (!filtered.length) {
      listEl.innerHTML = '<p class="text-xs text-muted p-3">No matching remediation patches found.</p>';
      return;
    }

    listEl.innerHTML = filtered.map(p => {
      const isSelected = p.patch_id === remediationState.activePatchId;
      const typeBadgeClass = p.patch_type === 'bash_script' ? 'badge-success' : 'badge-warning';
      const cveTag = p.cve_id ? `<span class="badge badge-danger text-xs">${escapeHtml(p.cve_id)}</span>` : '';

      return `
        <div class="patch-item p-2 mb-2 glass-panel ${isSelected ? 'border-glow' : ''}" 
             style="cursor: pointer; border-radius: 6px; transition: all 0.2s; ${isSelected ? 'background: rgba(0, 242, 254, 0.08);' : ''}"
             onclick="selectRemediationPatch('${escapeHtml(p.patch_id)}')">
          <div class="d-flex justify-between align-center mb-1">
            <span class="badge ${typeBadgeClass} text-xs font-mono">${escapeHtml(p.patch_type.toUpperCase())}</span>
            ${cveTag}
          </div>
          <div class="text-xs font-bold text-light mb-1">${escapeHtml(p.title)}</div>
          <div class="d-flex justify-between align-center text-xs text-muted font-mono">
            <span>💻 ${escapeHtml(p.target_technology)}</span>
            <span class="text-cyan">${escapeHtml(p.file_name)}</span>
          </div>
        </div>
      `;
    }).join('');
  }

  function selectRemediationPatch(patchId) {
    remediationState.activePatchId = patchId;
    const patches = (remediationState.bundle && remediationState.bundle.patches) ? remediationState.bundle.patches : [];
    const patch = patches.find(p => p.patch_id === patchId) || patches[0];
    if (!patch) return;

    remediationState.activePatch = patch;

    // Update list selection highlight
    filterRemediationList();

    // Update Inspector Elements
    const titleEl = document.getElementById('remediation-active-title');
    const metaEl = document.getElementById('remediation-active-meta');
    const filenameEl = document.getElementById('remediation-active-filename');
    const typeEl = document.getElementById('remediation-active-type');
    const codeEl = document.getElementById('remediation-code-viewer');
    const verifyEl = document.getElementById('remediation-verify-cmd');
    const rollbackEl = document.getElementById('remediation-rollback-cmd');
    const instrEl = document.getElementById('remediation-instructions-text');

    if (titleEl) titleEl.textContent = patch.title;
    if (metaEl) {
      metaEl.innerHTML = `Target: <strong class="text-cyan">${escapeHtml(patch.target_technology)}</strong> | Patch ID: <span class="font-mono text-muted">${escapeHtml(patch.patch_id)}</span> ${patch.cve_id ? `| CVE: <strong class="text-danger">${escapeHtml(patch.cve_id)}</strong>` : ''}`;
    }
    if (filenameEl) filenameEl.textContent = patch.file_name;
    if (typeEl) {
      typeEl.textContent = patch.patch_type.toUpperCase();
      typeEl.className = patch.patch_type === 'bash_script' ? 'badge badge-success text-xs' : 'badge badge-warning text-xs';
    }
    if (codeEl) codeEl.textContent = patch.content || '# No script content available.';
    if (verifyEl) verifyEl.textContent = patch.verification_command || '# No automatic verification command.';
    if (rollbackEl) rollbackEl.textContent = patch.safe_rollback || '# No rollback defined.';
    if (instrEl) instrEl.textContent = patch.instructions || 'Review code snippet and deploy to targeted server.';
  }

  function resetRemediationInspector() {
    const titleEl = document.getElementById('remediation-active-title');
    const codeEl = document.getElementById('remediation-code-viewer');
    if (titleEl) titleEl.textContent = 'No patch selected';
    if (codeEl) codeEl.textContent = '# No patches generated for current scope.';
  }

  function switchRemediationTab(tabName) {
    remediationState.activeTab = tabName;
    ['workbench', 'playbook', 'adhoc'].forEach(t => {
      const btn = document.getElementById(`rem-tab-btn-${t}`);
      const pane = document.getElementById(`subview-rem-${t}`);
      if (btn) {
        if (t === tabName) btn.classList.add('active');
        else btn.classList.remove('active');
      }
      if (pane) {
        pane.style.display = (t === tabName) ? 'block' : 'none';
      }
    });
  }

  function copyCurrentPatchCode() {
    const codeEl = document.getElementById('remediation-code-viewer');
    if (!codeEl || !codeEl.textContent) return;
    navigator.clipboard.writeText(codeEl.textContent).then(() => {
      alert('Remediation patch code copied to clipboard!');
    });
  }

  function downloadCurrentPatchFile() {
    const patch = remediationState.activePatch;
    if (!patch || !patch.content) {
      alert('No active patch selected to download.');
      return;
    }
    const blob = new Blob([patch.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = patch.file_name || 'patch.sh';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function copyVerificationCommand() {
    const el = document.getElementById('remediation-verify-cmd');
    if (!el || !el.textContent) return;
    navigator.clipboard.writeText(el.textContent).then(() => {
      alert('Verification command copied to clipboard!');
    });
  }

  function copyRollbackCommand() {
    const el = document.getElementById('remediation-rollback-cmd');
    if (!el || !el.textContent) return;
    navigator.clipboard.writeText(el.textContent).then(() => {
      alert('Rollback command copied to clipboard!');
    });
  }

  function copyAnsiblePlaybook() {
    const el = document.getElementById('remediation-playbook-viewer');
    if (!el || !el.textContent) return;
    navigator.clipboard.writeText(el.textContent).then(() => {
      alert('Ansible playbook copied to clipboard!');
    });
  }

  function downloadAnsiblePlaybook() {
    const pb = remediationState.bundle?.ansible_playbook;
    if (!pb) {
      alert('No Ansible playbook available for download.');
      return;
    }
    const blob = new Blob([pb], { type: 'text/yaml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'site_remediation.yml';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  async function exportRemediationToDisk() {
    const select = document.getElementById('remediation-scan-select');
    const scanId = (select ? select.value : 'latest') || 'latest';
    try {
      const res = await fetch('/api/remediation/export', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: scanId }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      alert(`✔ Remediation bundle exported to disk!\n\nTarget: ${data.target}\nDirectory: ${data.output_directory}\nTotal Patches: ${data.total_patches}\nFiles Written: ${data.written_files.length}`);
    } catch (e) {
      alert('Failed to export bundle to disk: ' + e.message);
    }
  }

  function setAdhocPreset(presetKey) {
    const cvesInput = document.getElementById('adhoc-rem-cves');
    if (!cvesInput) return;

    if (presetKey.startsWith('CVE-')) {
      const cur = cvesInput.value.trim();
      if (!cur) {
        cvesInput.value = presetKey;
      } else if (!cur.includes(presetKey)) {
        cvesInput.value = `${cur}, ${presetKey}`;
      }
    } else if (presetKey === 'docker') {
      cvesInput.value = 'CVE-2019-5736, Docker-API-Exposure';
    } else if (presetKey === 'elastic') {
      cvesInput.value = 'CVE-2015-1427, Elasticsearch-Cluster-Exposure';
    } else if (presetKey === 'perimeter') {
      cvesInput.value = 'Sensitive-Dotfiles-Leak, CORS-Wildcard-Hardening';
    }
  }

  async function generateAdhocRemediation() {
    const targetInput = document.getElementById('adhoc-rem-target');
    const cvesInput = document.getElementById('adhoc-rem-cves');
    const target = (targetInput?.value || '').trim() || 'corp-production.local';
    const cvesRaw = (cvesInput?.value || '').trim();

    const cvesList = cvesRaw ? cvesRaw.split(',').map(s => s.trim()).filter(Boolean) : [];

    try {
      const res = await fetch('/api/remediation/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: target,
          cves: cvesList,
          include_playbook: true,
        }),
      });

      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const bundle = await res.json();
      remediationState.bundle = bundle;
      renderRemediationBundleUI(bundle);
      switchRemediationTab('workbench');
      alert(`✔ Synthesized ${bundle.total_patches} remediation patch(es) for ${target}!`);
    } catch (e) {
      alert('Error generating ad-hoc remediation: ' + e.message);
    }
  }

  // Export to global scope
  window.fetchStandardsAndRules = fetchStandardsAndRules;
  window.switchStandardsTab = switchStandardsTab;
  window.filterStandardsRules = filterStandardsRules;
  window.evaluateTargetCompliance = evaluateTargetCompliance;
  window.loadSampleJwt = loadSampleJwt;
  window.handleJwtInputChange = handleJwtInputChange;
  window.runJwtAudit = runJwtAudit;
  window.testSsrfUrl = testSsrfUrl;
  window.setSsrfPreset = setSsrfPreset;
  window.testRedirectUrl = testRedirectUrl;
  window.setRedirectPreset = setRedirectPreset;
  window.loadSamplePollutionJson = loadSamplePollutionJson;
  window.runJsonPollutionAudit = runJsonPollutionAudit;
  window.fetchBasProfiles = fetchBasProfiles;
  window.refreshBasScansList = refreshBasScansList;
  window.fetchBasMatrix = fetchBasMatrix;

  // Remediation exports
  window.refreshRemediationScansList = refreshRemediationScansList;
  window.loadRemediationBundle = loadRemediationBundle;
  window.filterRemediationList = filterRemediationList;
  window.selectRemediationPatch = selectRemediationPatch;
  window.switchRemediationTab = switchRemediationTab;
  window.copyCurrentPatchCode = copyCurrentPatchCode;
  window.downloadCurrentPatchFile = downloadCurrentPatchFile;
  window.copyVerificationCommand = copyVerificationCommand;
  window.copyRollbackCommand = copyRollbackCommand;
  window.copyAnsiblePlaybook = copyAnsiblePlaybook;
  window.downloadAnsiblePlaybook = downloadAnsiblePlaybook;
  window.exportRemediationToDisk = exportRemediationToDisk;
  window.setAdhocPreset = setAdhocPreset;
  window.generateAdhocRemediation = generateAdhocRemediation;
})();


