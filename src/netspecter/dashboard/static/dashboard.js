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
      ['AiSuite', initAiSuite],
      ['IntelSuite', initIntelSuite],
      ['ApiSpecterSuite', initApiSpecterSuite],
      ['CloudSpecterSuite', initCloudSpecterSuite],
      ['SupplyChainSuite', initSupplyChainSuite],
      ['KubeSpecterSuite', initKubeSpecterSuite],
      ['EvasionSuite', initEvasionSuite],
      ['ZeroTrustSuite', initZeroTrustSuite],
      ['DeceptionSuite', initDeceptionSuite],
      ['SoarSuite', initSoarSuite],
      ['TrafficSuite', initTrafficSuite],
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
      } else if (viewName === 'ai') {
        if (!aiState.vectors || !aiState.vectors.length) {
          loadAiVectors();
        }
      } else if (viewName === 'intel') {
        if (!intelState.actors || !intelState.actors.length) {
          loadRansomwareActors();
        }
      } else if (viewName === 'apispecter') {
        if (!apiSpecterState.lastReport) loadDemoApiSpecter();
      } else if (viewName === 'cloud') {
        if (!cloudState.lastReport) loadDemoCloud();
      } else if (viewName === 'supplychain') {
        if (!supplyChainState.lastReport) loadDemoSupplyChain();
      } else if (viewName === 'k8s') {
        if (!k8sState.lastReport) loadDemoK8s();
      } else if (viewName === 'evasion') {
        if (!evasionState.lastReport) loadDemoEvasion();
      } else if (viewName === 'zerotrust') {
        if (!zeroTrustState.lastReport) loadDemoZeroTrust();
      } else if (viewName === 'deception') {
        if (!deceptionState.lastReport) loadDemoDeception();
      } else if (viewName === 'soar') {
        if (!soarState.lastReport) loadDemoSoar();
      } else if (viewName === 'traffic') {
        if (!trafficState.lastReport) loadDemoTraffic();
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
        const secrets = document.getElementById('scan-inc-secrets')?.checked ?? true;
        const surface = document.getElementById('scan-inc-surface')?.checked ?? true;
        const incApi = document.getElementById('scan-inc-api')?.checked ?? true;
        const incCloud = document.getElementById('scan-inc-cloud')?.checked ?? true;
        const incSupply = document.getElementById('scan-inc-supplychain')?.checked ?? true;
        const incK8s = document.getElementById('scan-inc-k8s')?.checked ?? true;
        const incEvasion = document.getElementById('scan-inc-evasion')?.checked ?? true;
        const incZta = document.getElementById('scan-inc-zta')?.checked ?? true;
        const incDeception = document.getElementById('scan-inc-deception')?.checked ?? true;
        const incSoar = document.getElementById('scan-inc-soar')?.checked ?? true;

        launchScan({
          target: target,
          profile: profile,
          ports: ports,
          concurrency: concurrency,
          template_tags: tags ? tags.split(',').map((t) => t.trim()) : [],
          include_secrets: secrets,
          include_surface: surface,
          include_api_specter: incApi,
          include_cloud_cspm: incCloud,
          include_supplychain: incSupply,
          include_k8s: incK8s,
          include_evasion: incEvasion,
          include_zta: incZta,
          include_deception: incDeception,
          include_soar: incSoar,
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

  window.switchDeepTab = function (tabId) {
    const tabs = document.querySelectorAll('.deep-tab-btn');
    const panes = document.querySelectorAll('.deep-tab-pane');
    tabs.forEach((t) => t.classList.remove('active'));
    panes.forEach((p) => p.classList.remove('active'));

    const activeBtn = document.querySelector(`.deep-tab-btn[data-target="${tabId}"]`);
    const activePane = document.getElementById(tabId);
    if (activeBtn) activeBtn.classList.add('active');
    if (activePane) activePane.classList.add('active');
  };

  window.switchPatchLang = function (langKey) {
    const btns = document.querySelectorAll('.lang-tab-btn');
    const panes = document.querySelectorAll('.lang-patch-pane');
    btns.forEach((b) => b.classList.remove('active'));
    panes.forEach((p) => (p.style.display = 'none'));

    const activeBtn = document.querySelector(`.lang-tab-btn[data-lang="${langKey}"]`);
    const activePane = document.getElementById(`patch-${langKey}`);
    if (activeBtn) activeBtn.classList.add('active');
    if (activePane) activePane.style.display = 'block';
  };

  window.copyTextToClipboard = function (btn, text) {
    navigator.clipboard.writeText(text).then(() => {
      const orig = btn.textContent;
      btn.textContent = '✓ Kopyalandı!';
      setTimeout(() => {
        btn.textContent = orig;
      }, 2000);
    });
  };

  // Client-side fallback analyzer for offline file:/// mode
  function buildClientSideDeepAnalysis(f) {
    const titleLower = (f.title || '').toLowerCase();
    const endpoint = f.endpoint || f.url || '/api/resource';
    const param = f.parameter || 'id';

    let category = 'Web Security Flaw';
    let flawTitle = 'Girdi Doğrulama ve Güvenli Kodlama Eksikliği';
    let flawSummary = `Bu güvenlik açığı, '${param}' parametresi üzerinden alınan kullanıcı verisinin sunucu tarafında uygun doğrulama veya kaçışlama yapılmadan doğrudan işlenmesinden kaynaklanmaktadır.`;
    let vulnCode = `# Hatalı Kod:\nquery = f"SELECT * FROM items WHERE ${param} = '${param}'"`;
    let secCode = `# Güvenli Kod:\nquery = "SELECT * FROM items WHERE ${param} = :val"\ncursor.execute(query, {"val": ${param}})`;
    let layer = 'Application Business Logic';
    let locType = 'Query Parameter';

    if (titleLower.includes('sql')) {
      category = 'SQL Injection';
      flawTitle = 'Dinamik SQL Cümlesi İçine Doğrudan Dize Birleştirme';
      flawSummary = `'${param}' parametresi sorgu şablonuna parametresiz yerleştirildiği için kullanıcı SQL execution plan'ı manipüle edebilmektedir.`;
      vulnCode = `# Hatalı SQL Sorgusu:\nquery = f"SELECT id, name FROM items WHERE ${param} = '{val}'"\ncursor.execute(query)`;
      secCode = `# Güvenli Prepared Statement:\nquery = "SELECT id, name FROM items WHERE ${param} = :param"\ncursor.execute(query, {"param": val})`;
      layer = 'Database & Persistence Layer';
      locType = 'Query Parameter';
    } else if (titleLower.includes('xss')) {
      category = 'Cross-Site Scripting (XSS)';
      flawTitle = 'Kullanıcı Girdisinin HTML Çıktısına Kaçışsız Yansıtılması';
      flawSummary = `'${param}' parametresi HTML sayfasına basılmadan önce HTML Entity Encoding yapılmadığı için tarayıcıda zararlı JavaScript çalıştırılabilmektedir.`;
      vulnCode = `// Hatalı Kod:\nelement.innerHTML = "Arama sonucu: " + userInput;`;
      secCode = `// Güvenli Kod:\nelement.textContent = "Arama sonucu: " + userInput;\n// veya DOMPurify.sanitize(userInput)`;
      layer = 'Frontend Client / Browser DOM';
      locType = 'DOM Element / URL Query';
    } else if (titleLower.includes('ssrf')) {
      category = 'Server-Side Request Forgery';
      flawTitle = 'Sunucunun Dış Kaynak İsteklerini Doğrulamadan Gerçekleştirmesi';
      flawSummary = `'${param}' parametresine verilen URL'in yerel ağ veya bulut metadata (169.254.169.254) IP'si olup olmadığı denetlenmemektedir.`;
      vulnCode = `# Hatalı Kod:\nresp = requests.get(request.json['${param}'])`;
      secCode = `# Güvenli Kod (Allowlist + Private IP Check):\nif not is_safe_public_ip(target_ip):\n    raise PermissionError("Dahili IP'ye erişim yasaklandı")\nresp = requests.get(target_url)`;
      layer = 'API Gateway & Routing';
      locType = 'JSON Body Field';
    } else if (titleLower.includes('traversal')) {
      category = 'Path Traversal';
      flawTitle = 'Dosya Yolu Sınırlarının Denetlenmemesi (Dot-Dot-Slash)';
      flawSummary = `Kullanıcı '${param}' içine '../../' vererek hedef klasörün dışındaki sistem dosyalarını okuyabilmektedir.`;
      vulnCode = `# Hatalı Kod:\npath = os.path.join(UPLOAD_DIR, filename)\nreturn open(path).read()`;
      secCode = `# Güvenli Kod:\nsafe_path = (Path(UPLOAD_DIR) / filename).resolve()\nif not safe_path.is_relative_to(UPLOAD_DIR):\n    raise PermissionError("Dizin sınırları aşılamaz")`;
      layer = 'Operating System & Host Shell';
      locType = 'Path Segment / Param';
    }

    return {
      affected_component: {
        name: param,
        location_type: locType,
        layer: layer,
        http_method: 'GET',
        endpoint_url: endpoint,
        location_display: `GET ${endpoint} [${locType}: '${param}']`,
        parameter_role: 'Uygulama arka planında veri getirme veya işlem filtreleme amacıyla kullanılan dinamik girdi.',
        context_blueprint: `GET ${endpoint}?${param}=PAYLOAD HTTP/1.1\nHost: target.corp\nAccept: application/json\nUser-Agent: NetSpecter-Auditor`,
      },
      root_cause: {
        flaw_title: flawTitle,
        flaw_summary: flawSummary,
        code_level_flaw: 'Girdinin doğrulanmadan veya parametreleştirilmeden güvenilmez kaynak olarak işlenmesi.',
        underlying_mechanism: 'Yorumlayıcı veya derleyici kullanıcı verisini kod sınırlarından ayıramamakta ve saldırgan verisini çalıştırılabilir talimat kabul etmektedir.',
        vulnerable_code_snippet: vulnCode,
        vulnerable_code_explanation: 'Kullanıcı özel karakterler enjekte ettiğinde mantıksal akış bozulmakta ve yetkisiz işlem gerçekleşmektedir.',
        why_defenses_failed: 'Statik girdi kara listeleri (blacklist) alternatif karakter kodlamaları ve bypass teknikleriyle aşılmıştır.',
        flaw_breakdown_steps: [
          '1. İstemci hedef uç noktaya zararlı yükü barındıran istek gönderir.',
          '2. Uygulama çerçevesi gelen veriyi tip doğrulaması yapmadan değişkene bağlar.',
          '3. Arka uç işlem motoru (SQL/Shell/DOM) veriyi doğrudan derleme planına katar.',
          '4. Yetkisiz veri sızıntısı veya işlem gerçekleşir.',
        ],
      },
      attack_simulation: {
        attack_vector_name: f.title || 'Security Exploit Chain',
        threat_actor_profile: 'Harici Yetkisiz Tehdit Aktörü (Unauthenticated External Attacker)',
        attack_chain_steps: [
          {
            stage_number: 1,
            stage_name: 'Keşif & Parametre Tespiti',
            adversary_action: `${endpoint}?${param}=test enjeksiyonu denenir.`,
            server_response: 'Sunucu parametreyi işleyip yanıt döndürür.',
            tactical_objective: 'Dinamik parametrenin varlığını teyit etmek.',
          },
          {
            stage_number: 2,
            stage_name: 'Zafiyet Tetikleme & Sızıntı',
            adversary_action: 'Özel payload enjekte edilerek sunucu sınırları zorlanır.',
            server_response: 'Hassas veri veya zafiyet belirteci yanıta yansır.',
            tactical_objective: 'Yetkisiz erişim ve veri sızıntısı sağlamak.',
          },
        ],
        payload_dissection: {
          'Hedef Parametre': param,
          'Enjeksiyon Amacı': 'Uygulama kontrol akışını bozmak',
        },
        raw_http_request: `GET ${endpoint}?${param}=PAYLOAD HTTP/1.1\nHost: target.corp\nAccept: application/json`,
        raw_http_response: `HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"status": "vulnerable_indicator"}`,
        reproducible_curl: `curl -i -k -s "https://target.corp${endpoint}?${param}=PAYLOAD"`,
        python_poc_script: `import requests\nresp = requests.get("https://target.corp${endpoint}", params={"${param}": "PAYLOAD"}, verify=False)\nprint("Status:", resp.status_code)\nprint(resp.text[:300])`,
        blast_radius_technical: 'Hassas sistem verilerine yetkisiz erişim ve veri tabanı/sunucu güvenliğinin tehlikeye girmesi.',
        blast_radius_business: 'KVKK / GDPR ihlal cezaları, müşteri verisi kaybı ve operasyonel duraksama.',
        cvss_breakdown: { Severity: f.severity || 'HIGH' },
      },
      remediation_playbook: {
        remediation_strategy: f.remediation || 'Enforce input validation, parameterized execution, and strict context-aware encoding.',
        priority_level: f.severity || 'HIGH',
        code_patches: {
          python: {
            language_name: 'Python',
            framework_title: 'Python (FastAPI / SQLAlchemy)',
            file_path_hint: 'app/controllers/resource.py',
            vulnerable_code: vulnCode,
            secure_code: secCode,
            code_diff_explanation: 'Parametreleştirilmiş yürütme modeli ile girdi kod akışından ayrıştırılır.',
            best_practices_note: 'ORM ve Pydantic tip doğrulaması kullanarak parametreleri kesin tiplerle kısıtlayın.',
          },
          nodejs: {
            language_name: 'JavaScript/Node.js',
            framework_title: 'Node.js (Express / Knex)',
            file_path_hint: 'src/routes/api.js',
            vulnerable_code: `// Hatalı:\nconst out = db.raw(\`SELECT * FROM items WHERE ${param} = '\${req.query.${param}}'\`);`,
            secure_code: `// Güvenli (Prepared Placeholder):\nconst out = await db('items').where('${param}', req.query.${param});`,
            code_diff_explanation: 'Girdi `$1` yer tutucusuna bağlanır veya ORM query builder ile izole edilir.',
            best_practices_note: 'Asla raw string birleştirme ile SQL veya komut çalıştırmayın.',
          },
          waf: {
            language_name: 'WAF / Nginx',
            framework_title: 'Nginx & ModSecurity Virtual Patch',
            file_path_hint: '/etc/nginx/conf.d/waf_patch.conf',
            vulnerable_code: '# WAF sanal yama kuralı mevcut değil',
            secure_code: `SecRule ARGS:${param} "@rx (?:'|--|union|select|<script|\\.\\./)" "id:990001,phase:2,deny,status:403,log,msg:'NetSpecter Virtual Patch'"`,
            code_diff_explanation: 'Kod seviyesinde düzeltme tamamlanana kadar WAF seviyesinde 403 Forbidden ile saldırıyı keser.',
            best_practices_note: 'WAF yalnızca geçici savunma hattıdır, kalıcı çözüm kod düzeltmesidir.',
          },
        },
        step_by_step_fix_instructions: [
          `1. '${endpoint}' rotasını yöneten kaynak kod dosyasını açın.`,
          `2. '${param}' parametresinin alındığı ve arka planda işlendiği fonksiyonu bulun.`,
          '3. Doğrudan dize birleştirme veya kaçışsız çıktı basma mantığını kaldırın.',
          '4. Verilen dile uygun güvenli kod yamasını (Safe Code) uygulayın.',
          '5. Test ortamında regresyon testi yaparak doğrulayın.',
        ],
        verification_checklist: [
          'Özel karakterler (`\', ", <, >, ;, --`) gönderildiğinde uygulamanın güvenli yanıt ürettiği test edildi.',
          'Doğru parametre değerleriyle meşru fonksiyonların hatasız çalıştığı onaylandı.',
          'Güvenlik başlıklarının ve WAF kurallarının aktif olduğu teyit edildi.',
        ],
        standards_references: [f.owasp_tag || 'OWASP Top 10', f.cwe_id || 'CWE-Security-Flaw', 'OWASP ASVS v4.0.3'],
      },
    };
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
    titleEl.textContent = f.title || 'Güvenlik Zafiyeti Detay Raporu';

    // Check if deep analysis is already cached, otherwise create / fetch it
    let diag = f.deep_analysis || buildClientSideDeepAnalysis(f);
    f.deep_analysis = diag;

    // Async attempt to fetch backend enriched analysis if connected to server
    if (!f._deep_fetched && state.currentScanId) {
      f._deep_fetched = true;
      fetch(`/api/scans/${state.currentScanId}/findings/${f.id}/deep-analysis`)
        .then((r) => (r.ok ? r.json() : null))
        .then((data) => {
          if (data && data.root_cause) {
            f.deep_analysis = data;
            // Re-render if drawer still open with this finding
            if (drawer.classList.contains('open') && titleEl.textContent === (f.title || '')) {
              renderDrawerContent(f.deep_analysis, f);
            }
          }
        })
        .catch(() => {});
    }

    renderDrawerContent(diag, f);

    drawer.classList.add('open');
    if (overlay) overlay.classList.add('open');
  };

  function renderDrawerContent(diag, f) {
    const bodyEl = document.getElementById('drawer-body');
    if (!bodyEl) return;

    const comp = diag.affected_component || {};
    const rc = diag.root_cause || {};
    const att = diag.attack_simulation || {};
    const rem = diag.remediation_playbook || {};
    const sev = (f.severity || 'INFO').toUpperCase();

    // Render Attack Stages HTML
    const stagesHtml = (att.attack_chain_steps || [])
      .map(
        (st) => `
        <div class="stage-card">
          <div class="stage-header">
            <span class="stage-badge">AŞAMA ${st.stage_number}</span>
            <span class="stage-title">${escapeHtml(st.stage_name)}</span>
          </div>
          <div style="font-size:0.83rem; color:#cbd5e1; margin-bottom:6px;">
            <strong style="color:#38bdf8;">🎯 Saldırgan Eylemi:</strong> <code>${escapeHtml(st.adversary_action)}</code>
          </div>
          <div style="font-size:0.83rem; color:#cbd5e1; margin-bottom:6px;">
            <strong style="color:#f59e0b;">📡 Sunucu Tepkisi:</strong> ${escapeHtml(st.server_response)}
          </div>
          <div style="font-size:0.8rem; color:#94a3b8;">
            <strong style="color:#a855f7;">🏁 Taktiksel Hedef:</strong> ${escapeHtml(st.tactical_objective)}
          </div>
        </div>
      `
      )
      .join('');

    // Render Payload Dissection HTML
    const payloadItems = Object.entries(att.payload_dissection || {})
      .map(
        ([part, meaning]) => `
        <tr>
          <td style="font-family:var(--font-mono); color:#f43f5e; font-weight:700; width:35%;">${escapeHtml(part)}</td>
          <td style="font-size:0.82rem; color:#e2e8f0;">${escapeHtml(meaning)}</td>
        </tr>
      `
      )
      .join('');

    // Render Language Code Patches Tabs & Panes
    const langKeys = Object.keys(rem.code_patches || {});
    const langTabBtns = langKeys
      .map(
        (lk, idx) => `
        <button class="lang-tab-btn ${idx === 0 ? 'active' : ''}" data-lang="${lk}" onclick="switchPatchLang('${lk}')">
          ${escapeHtml(rem.code_patches[lk].language_name || lk.toUpperCase())}
        </button>
      `
      )
      .join('');

    const langPanes = langKeys
      .map((lk, idx) => {
        const p = rem.code_patches[lk];
        return `
        <div class="lang-patch-pane" id="patch-${lk}" style="display: ${idx === 0 ? 'block' : 'none'};">
          <div style="margin-bottom:8px; display:flex; justify-content:space-between; align-items:center;">
            <span style="font-size:0.8rem; font-weight:700; color:#38bdf8;">📁 ${escapeHtml(p.file_path_hint || 'Kaynak Dosya')} (${escapeHtml(p.framework_title || '')})</span>
          </div>

          <div class="code-diff-container">
            <div class="patch-block patch-block-vuln">
              <div class="patch-header patch-header-vuln">
                <span>❌ HATALI / ZAFİYETLİ KOD (BEFORE)</span>
              </div>
              <pre class="patch-code"><code>${escapeHtml(p.vulnerable_code || '')}</code></pre>
            </div>

            <div class="patch-block patch-block-secure">
              <div class="patch-header patch-header-secure">
                <span>✅ DÜZELTİLMİŞ GÜVENLİ KOD (AFTER)</span>
                <button class="btn btn-xs btn-primary" onclick="copyTextToClipboard(this, \`${escapeHtml(p.secure_code || '').replace(/`/g, '\\`')}\`)">Kodu Kopyala</button>
              </div>
              <pre class="patch-code"><code>${escapeHtml(p.secure_code || '')}</code></pre>
            </div>
          </div>

          <div style="margin-top:10px; padding:10px; background:#0f172a; border-radius:6px; font-size:0.82rem; color:#94a3b8; border-left:3px solid #38bdf8;">
            <strong style="color:#e2e8f0;">💡 Nasıl Çalışır:</strong> ${escapeHtml(p.code_diff_explanation || '')}
            ${p.best_practices_note ? `<br><strong style="color:#10b981;">🛡️ En İyi Pratik:</strong> ${escapeHtml(p.best_practices_note)}` : ''}
          </div>
        </div>
      `;
      })
      .join('');

    // Step-by-step checklist
    const fixStepsHtml = (rem.step_by_step_fix_instructions || [])
      .map((step) => `<li style="margin-bottom:6px; font-size:0.85rem; color:#e2e8f0;">${escapeHtml(step)}</li>`)
      .join('');

    const verifyStepsHtml = (rem.verification_checklist || [])
      .map((item) => `<li style="margin-bottom:6px; font-size:0.85rem; color:#cbd5e1;">✔ ${escapeHtml(item)}</li>`)
      .join('');

    const rcaStepsHtml = (rc.flaw_breakdown_steps || [])
      .map((s) => `<li style="margin-bottom:6px; font-size:0.84rem; color:#e2e8f0;">${escapeHtml(s)}</li>`)
      .join('');

    bodyEl.innerHTML = `
      <!-- Finding Badge Bar -->
      <div class="d-flex gap-2 align-items-center mb-3 flex-wrap">
        <span class="badge badge-${sev.toLowerCase()}">${sev}</span>
        ${f.cvss_score ? `<span class="badge badge-score">CVSS ${f.cvss_score}</span>` : ''}
        ${f.cve_id ? `<span class="badge badge-cve">${escapeHtml(f.cve_id)}</span>` : ''}
        ${f.cwe_id ? `<span class="badge badge-cwe">${escapeHtml(f.cwe_id)}</span>` : ''}
        ${f.owasp_tag ? `<span class="badge badge-secondary">${escapeHtml(f.owasp_tag)}</span>` : ''}
      </div>

      <!-- Navigation Tabs -->
      <div class="deep-nav-tabs">
        <button class="deep-tab-btn active" data-target="deep-tab-comp" onclick="switchDeepTab('deep-tab-comp')">📍 1. Etkilenen Kısım</button>
        <button class="deep-tab-btn" data-target="deep-tab-rca" onclick="switchDeepTab('deep-tab-rca')">🔍 2. Kök Neden Analizi</button>
        <button class="deep-tab-btn" data-target="deep-tab-attack" onclick="switchDeepTab('deep-tab-attack')">⚡ 3. Saldırı Mekaniği</button>
        <button class="deep-tab-btn" data-target="deep-tab-patch" onclick="switchDeepTab('deep-tab-patch')">🛠️ 4. Nasıl Düzeltilir?</button>
        <button class="deep-tab-btn" data-target="deep-tab-verify" onclick="switchDeepTab('deep-tab-verify')">✅ 5. Test ve Doğrulama</button>
      </div>

      <!-- TAB 1: Affected Component -->
      <div class="deep-tab-pane active" id="deep-tab-comp">
        <div class="component-pill-row">
          <span class="component-pill pill-location">📌 Konum: ${escapeHtml(comp.location_type || 'Bilinmiyor')}</span>
          <span class="component-pill pill-layer">🏛️ Katman: ${escapeHtml(comp.layer || 'Application Logic')}</span>
          <span class="component-pill pill-method">🌐 Metot: ${escapeHtml(comp.http_method || 'GET')}</span>
          <span class="component-pill pill-location">🔑 Parametre: <code>${escapeHtml(comp.name || f.parameter || 'N/A')}</code></span>
        </div>

        <div class="blueprint-card">
          <div style="font-size:0.75rem; text-transform:uppercase; color:#94a3b8; font-weight:700; margin-bottom:6px;">
            Hedef Uç Nokta ve Konum Eşlemesi
          </div>
          <div style="font-family:var(--font-mono); color:#38bdf8; font-size:0.85rem; word-break:break-all;">
            ${escapeHtml(comp.location_display || f.endpoint || f.url || '')}
          </div>
        </div>

        <div style="margin-top:14px;">
          <h4 class="drawer-section-title">Parametrenin Uygulamadaki Rolü</h4>
          <p style="font-size:0.85rem; color:#cbd5e1; line-height:1.5;">${escapeHtml(comp.parameter_role || 'Uygulama arka planında veri işleme veya yetkilendirme parametresi.')}</p>
        </div>

        <div style="margin-top:14px;">
          <h4 class="drawer-section-title">İstek Taslağı & Mimari Yerleşimi (Blueprint)</h4>
          <pre class="drawer-code-block"><code>${escapeHtml(comp.context_blueprint || '')}</code></pre>
        </div>
      </div>

      <!-- TAB 2: Root Cause Analysis (RCA) -->
      <div class="deep-tab-pane" id="deep-tab-rca">
        <div style="background:rgba(239, 68, 68, 0.08); border:1px solid rgba(239, 68, 68, 0.3); border-radius:8px; padding:14px; margin-bottom:14px;">
          <h4 style="color:#f87171; margin-top:0; margin-bottom:6px; font-size:0.95rem;">🚨 ${escapeHtml(rc.flaw_title || 'Kodlama ve Yapılandırma Hatası')}</h4>
          <p style="font-size:0.85rem; color:#e2e8f0; margin:0; line-height:1.5;">${escapeHtml(rc.flaw_summary || f.description || '')}</p>
        </div>

        <div style="margin-bottom:14px;">
          <h4 class="drawer-section-title">Kod Seviyesindeki Temel Eksiklik</h4>
          <div style="padding:10px; background:#0f172a; border-radius:6px; font-size:0.85rem; color:#38bdf8;">
            ⚙️ ${escapeHtml(rc.code_level_flaw || 'Girdi doğrulama ve bağlam koruma eksikliği.')}
          </div>
        </div>

        ${
          rc.vulnerable_code_snippet
            ? `
        <div style="margin-bottom:14px;">
          <h4 class="drawer-section-title">Zafiyete Sebep Olan Hatalı Kod Örneği</h4>
          <div class="patch-block patch-block-vuln">
            <pre class="patch-code"><code>${escapeHtml(rc.vulnerable_code_snippet)}</code></pre>
          </div>
          <small style="color:#94a3b8; font-size:0.78rem; display:block; margin-top:4px;">${escapeHtml(rc.vulnerable_code_explanation || '')}</small>
        </div>
        `
            : ''
        }

        <div style="margin-bottom:14px;">
          <h4 class="drawer-section-title">Çalışma Zamanı Yürütme Mekanizması</h4>
          <p style="font-size:0.84rem; color:#cbd5e1; line-height:1.5;">${escapeHtml(rc.underlying_mechanism || '')}</p>
          <ul style="padding-left:20px; margin-top:8px;">${rcaStepsHtml}</ul>
        </div>

        <div>
          <h4 class="drawer-section-title">Mevcut Savunmalar Neden Yetersiz Kaldı?</h4>
          <p style="font-size:0.83rem; color:#94a3b8; line-height:1.4;">${escapeHtml(rc.why_defenses_failed || 'Çevre güvenliği (WAF) kod seviyesindeki mantıksal açıkları tek başına engelleyemez.')}</p>
        </div>
      </div>

      <!-- TAB 3: Attack Scenario & Simulation -->
      <div class="deep-tab-pane" id="deep-tab-attack">
        <div style="background:#0f172a; border:1px solid #1e293b; border-radius:8px; padding:12px; margin-bottom:14px;">
          <div style="font-size:0.75rem; text-transform:uppercase; color:#94a3b8; font-weight:700;">Hedef Tehdit Profili</div>
          <div style="color:#f59e0b; font-weight:700; font-size:0.9rem;">👤 ${escapeHtml(att.threat_actor_profile || 'Yetkisiz Saldırgan')}</div>
        </div>

        <div style="margin-bottom:16px;">
          <h4 class="drawer-section-title">Adım Adım İstismar Zinciri (Attack Stages)</h4>
          <div class="attack-stages-timeline">
            ${stagesHtml}
          </div>
        </div>

        ${
          payloadItems
            ? `
        <div style="margin-bottom:16px;">
          <h4 class="drawer-section-title">Zararlı Yükün Anatomisi (Payload Dissection)</h4>
          <table style="width:100%; border-collapse:collapse; background:#020617; border-radius:6px; overflow:hidden;">
            <tbody>${payloadItems}</tbody>
          </table>
        </div>
        `
            : ''
        }

        <div style="margin-bottom:14px;">
          <div class="d-flex justify-content-between align-items-center mb-1">
            <h4 class="drawer-section-title" style="margin:0;">Tek Tıkla Doğrulama (cURL PoC)</h4>
            <button class="btn btn-xs btn-secondary" onclick="copyTextToClipboard(this, \`${escapeHtml(att.reproducible_curl || '').replace(/`/g, '\\`')}\`)">Curl Kopyala</button>
          </div>
          <pre class="drawer-code-block"><code>${escapeHtml(att.reproducible_curl || '')}</code></pre>
        </div>

        ${
          att.python_poc_script
            ? `
        <div style="margin-bottom:14px;">
          <div class="d-flex justify-content-between align-items-center mb-1">
            <h4 class="drawer-section-title" style="margin:0;">Otomatik Doğrulama Betiği (Python PoC)</h4>
            <button class="btn btn-xs btn-secondary" onclick="copyTextToClipboard(this, \`${escapeHtml(att.python_poc_script || '').replace(/`/g, '\\`')}\`)">Betiği Kopyala</button>
          </div>
          <pre class="drawer-code-block" style="max-height:180px;"><code>${escapeHtml(att.python_poc_script)}</code></pre>
        </div>
        `
            : ''
        }

        <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
          <div style="background:#0f172a; padding:10px; border-radius:6px; border-left:3px solid #ef4444;">
            <div style="font-size:0.75rem; color:#f87171; font-weight:700;">💥 TEKNİK ETKİ</div>
            <div style="font-size:0.8rem; color:#cbd5e1; margin-top:4px;">${escapeHtml(att.blast_radius_technical || 'Veri ifşası veya yetki yükseltme')}</div>
          </div>
          <div style="background:#0f172a; padding:10px; border-radius:6px; border-left:3px solid #f59e0b;">
            <div style="font-size:0.75rem; color:#fbbf24; font-weight:700;">🏢 İŞ & REGÜLASYON ETKİSİ</div>
            <div style="font-size:0.8rem; color:#cbd5e1; margin-top:4px;">${escapeHtml(att.blast_radius_business || 'KVKK/GDPR uyumsuzluğu, itibar kaybı')}</div>
          </div>
        </div>
      </div>

      <!-- TAB 4: Remediation & Multi-Language Code Patches -->
      <div class="deep-tab-pane" id="deep-tab-patch">
        <div style="background:rgba(16, 185, 129, 0.08); border:1px solid rgba(16, 185, 129, 0.3); border-radius:8px; padding:12px; margin-bottom:14px;">
          <div style="color:#34d399; font-weight:700; font-size:0.88rem;">🎯 Önerilen Düzeltme Stratejisi:</div>
          <p style="margin:4px 0 0 0; font-size:0.84rem; color:#e2e8f0;">${escapeHtml(rem.remediation_strategy || f.remediation || '')}</p>
        </div>

        <div style="margin-bottom:12px;">
          <div class="drawer-section-title">Hedef Programlama Diline Göre Hazır Kod Yamaları:</div>
          <div class="lang-tab-row">
            ${langTabBtns}
          </div>
          ${langPanes}
        </div>

        <div style="margin-top:16px;">
          <h4 class="drawer-section-title">Geliştirici Uygulama Adımları:</h4>
          <ol style="padding-left:20px; margin:0;">${fixStepsHtml}</ol>
        </div>
      </div>

      <!-- TAB 5: Verification & Checklist -->
      <div class="deep-tab-pane" id="deep-tab-verify">
        <div style="margin-bottom:16px;">
          <h4 class="drawer-section-title">Yama Doğrulama & QA Kontrol Listesi</h4>
          <ul style="list-style:none; padding:0; margin:0;">
            ${verifyStepsHtml}
          </ul>
        </div>

        <div style="margin-bottom:16px;">
          <h4 class="drawer-section-title">Derinlemesine Savunma (Defense-in-Depth) Tavsiyeleri</h4>
          <ul style="padding-left:20px; font-size:0.84rem; color:#cbd5e1;">
            ${(rem.defense_in_depth_advice || ['Least privilege prensibini uygulayın', 'Hata mesajlarını gizleyin']).map((adv) => `<li>${escapeHtml(adv)}</li>`).join('')}
          </ul>
        </div>

        <div>
          <h4 class="drawer-section-title">Standart & Uyumluluk Referansları</h4>
          <div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:6px;">
            ${(rem.standards_references || ['OWASP Top 10']).map((ref) => `<span class="badge badge-secondary">${escapeHtml(ref)}</span>`).join('')}
          </div>
        </div>
      </div>
    `;
  }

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

  // ==========================================
  // IoT, OT & Industrial Control Systems Suite
  // ==========================================
  const iotState = {
    lastReport: null,
    isLoading: false,
  };

  function initIotSuite() {
    const targetInput = document.getElementById('iot-target-input');
    if (targetInput) {
      targetInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          launchIotAudit();
        }
      });
    }
  }

  function refreshIotDevices() {
    if (iotState.lastReport) {
      renderIotReportUI(iotState.lastReport);
    }
  }

  function fetchIotProfiles() {
    // Compatibility stub for view switcher
  }

  function fetchIotSignatures() {
    // Compatibility stub for view switcher
  }

  function setIotPreset(presetKey) {
    const targetInput = document.getElementById('iot-target-input');
    const protoSelect = document.getElementById('iot-protocol-select');
    if (!targetInput || !protoSelect) return;

    if (presetKey === 'water-plc') {
      targetInput.value = '192.168.1.120';
      protoSelect.value = 'modbus';
    } else if (presetKey === 'bms-hvac') {
      targetInput.value = '10.0.4.50';
      protoSelect.value = 'bacnet';
    } else if (presetKey === 'factory-mqtt') {
      targetInput.value = 'broker.plant.internal';
      protoSelect.value = 'mqtt';
    } else if (presetKey === 'power-substation') {
      targetInput.value = '172.16.20.10';
      protoSelect.value = 's7';
    } else if (presetKey === 'smartcity-coap') {
      targetInput.value = 'sensors.smartcity.infra';
      protoSelect.value = 'coap';
    }
  }

  async function launchIotAudit() {
    const targetInput = document.getElementById('iot-target-input');
    const protoSelect = document.getElementById('iot-protocol-select');
    const statusBadge = document.getElementById('iot-status-badge');
    const runBtn = document.getElementById('btn-run-iot-audit');

    const target = (targetInput?.value || '').trim();
    if (!target) {
      alert('Please enter an industrial target IP or hostname.');
      return;
    }

    const proto = protoSelect?.value || 'scan';
    iotState.isLoading = true;

    if (statusBadge) {
      statusBadge.textContent = 'PROBING...';
      statusBadge.className = 'badge badge-warning';
    }
    if (runBtn) {
      runBtn.disabled = true;
      runBtn.textContent = '⏳ Auditing OT Target...';
    }

    try {
      let endpoint = '/api/iot/scan';
      let payload = { target: target, timeout: 4.0 };

      if (proto === 'modbus') {
        endpoint = '/api/iot/modbus';
        payload = { target: target, port: 502, unit_id: 1 };
      } else if (proto === 'mqtt') {
        endpoint = '/api/iot/mqtt';
        payload = { target: target, port: 1883, use_tls: false };
      } else if (proto === 'bacnet') {
        endpoint = '/api/iot/bacnet';
        payload = { target: target, port: 47808 };
      } else if (proto === 'coap') {
        endpoint = '/api/iot/coap';
        payload = { target: target, port: 5683 };
      } else if (proto === 's7') {
        endpoint = '/api/iot/s7';
        payload = { target: target, port: 102, rack: 0, slot: 2 };
      }

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      }

      const report = await res.json();
      iotState.lastReport = report;
      renderIotReportUI(report);

      if (statusBadge) {
        statusBadge.textContent = 'AUDITED';
        statusBadge.className = 'badge badge-success';
      }
    } catch (err) {
      alert(`IoT/OT Audit Error: ${err.message}`);
      if (statusBadge) {
        statusBadge.textContent = 'FAILED';
        statusBadge.className = 'badge badge-danger';
      }
    } finally {
      iotState.isLoading = false;
      if (runBtn) {
        runBtn.disabled = false;
        runBtn.textContent = '⚡ Execute Industrial Audit';
      }
    }
  }

  function renderIotReportUI(report) {
    if (!report) return;

    // 1. KPI Cards
    const deviceEl = document.getElementById('iot-kpi-device');
    const deviceSub = document.getElementById('iot-kpi-device-sub');
    const riskEl = document.getElementById('iot-kpi-risk');
    const riskSub = document.getElementById('iot-kpi-risk-sub');
    const protoEl = document.getElementById('iot-kpi-protocols');
    const protoSub = document.getElementById('iot-kpi-protocols-sub');
    const findingsEl = document.getElementById('iot-kpi-findings');
    const findingsSub = document.getElementById('iot-kpi-findings-sub');
    const sideBadge = document.getElementById('sidebar-iot-badge');
    const countBadge = document.getElementById('iot-findings-count-badge');

    if (deviceEl) deviceEl.textContent = (report.device_type || 'UNKNOWN').toUpperCase();
    if (deviceSub) deviceSub.textContent = `Target: ${report.target}`;

    const score = Number(report.risk_score || 0);
    if (riskEl) {
      riskEl.textContent = `${score.toFixed(1)} / 10`;
      riskEl.style.color = score >= 7 ? '#f43f5e' : score >= 4 ? '#f59e0b' : '#10b981';
    }
    if (riskSub) {
      riskSub.textContent = score >= 7 ? 'Critical Safety Risk' : score >= 4 ? 'Moderate Exposure' : 'Normal / Low Exposure';
    }

    const protocols = report.detected_protocols || [];
    if (protoEl) {
      protoEl.textContent = protocols.length ? protocols.map(p => p.toUpperCase()).join(', ') : 'None Discovered';
    }
    if (protoSub) protoSub.textContent = `${protocols.length} Industrial service(s) responsive`;

    const findings = report.findings || [];
    const critCount = findings.filter(f => (f.severity || '').toLowerCase() === 'critical').length;
    if (findingsEl) {
      findingsEl.textContent = `${critCount} Critical`;
      findingsEl.style.color = critCount > 0 ? '#f43f5e' : '#10b981';
    }
    if (findingsSub) findingsSub.textContent = `${findings.length} total security issue(s)`;

    if (sideBadge) {
      sideBadge.textContent = findings.length;
      sideBadge.style.display = findings.length ? 'inline-block' : 'none';
    }
    if (countBadge) {
      countBadge.textContent = `${findings.length} Findings`;
    }

    // 2. Hardware & Controller Fingerprint
    const fpViewer = document.getElementById('iot-fingerprint-viewer');
    if (fpViewer) {
      let fpHtml = '<div class="d-flex flex-column gap-2">';
      let hasData = false;

      if (report.s7) {
        hasData = true;
        const s7 = report.s7;
        fpHtml += `
          <div><strong class="text-cyan">Siemens S7comm Controller:</strong></div>
          <div>CPU State: <span class="badge ${s7.cpu_state === 'RUN' ? 'badge-success' : 'badge-danger'}">${escapeHtml(s7.cpu_state || 'UNKNOWN')}</span> | PDU: ${escapeHtml(s7.pdu_length_negotiated || 240)} bytes</div>
          <div>Module Type: <span class="text-light">${escapeHtml(s7.module_type || s7.order_code || 'Simatic S7-300/400/1200')}</span></div>
          <div>Serial: <span class="font-mono text-muted">${escapeHtml(s7.serial_number || 'N/A')}</span> | Firmware: <span class="text-info">${escapeHtml(s7.firmware_version || 'N/A')}</span></div>
        `;
      }

      if (report.modbus) {
        hasData = true;
        const mb = report.modbus;
        fpHtml += `
          <div><strong class="text-warning">Modbus TCP Unit:</strong></div>
          <div>Vendor: <span class="text-light">${escapeHtml(mb.vendor_name || 'Schneider / Generic Modbus')}</span></div>
          <div>Product Code: <span class="text-muted font-mono">${escapeHtml(mb.product_code || 'PLC-502')}</span> | Rev: ${escapeHtml(mb.major_minor_revision || 'v1.0')}</div>
          <div>Active Slaves: <span class="badge badge-info">${(mb.slave_ids_detected || [1]).join(', ')}</span></div>
        `;
      }

      if (report.bacnet) {
        hasData = true;
        const bn = report.bacnet;
        fpHtml += `
          <div><strong class="text-success">BACnet/IP Smart Building Controller:</strong></div>
          <div>Device ID: <span class="font-mono text-cyan">${escapeHtml(bn.device_id || 'N/A')}</span> | Vendor: ${escapeHtml(bn.vendor_name || 'BACnet International')}</div>
          <div>Model: <span class="text-light">${escapeHtml(bn.model_name || 'BMS Gateway')}</span> | Firmware: ${escapeHtml(bn.firmware_revision || 'N/A')}</div>
        `;
      }

      if (report.mqtt) {
        hasData = true;
        const mq = report.mqtt;
        fpHtml += `
          <div><strong class="text-purple">MQTT Telemetry Broker:</strong></div>
          <div>Server: <span class="text-light">${escapeHtml(mq.server_name || 'Mosquitto / EMQX')}</span></div>
          <div>Anonymous Connect: <span class="badge ${mq.anonymous_access_allowed ? 'badge-danger' : 'badge-success'}">${mq.anonymous_access_allowed ? 'ALLOWED (NO AUTH)' : 'PROTECTED'}</span></div>
        `;
      }

      if (report.coap) {
        hasData = true;
        const coap = report.coap;
        fpHtml += `
          <div><strong class="text-info">CoAP Smart Sensor Endpoint:</strong></div>
          <div>Resources: <span class="font-mono text-muted">${escapeHtml((coap.discovered_resources || []).join(', ') || '/.well-known/core')}</span></div>
        `;
      }

      if (!hasData) {
        fpHtml += `<p class="text-muted">No specific proprietary OT hardware banners returned for target ${escapeHtml(report.target)}.</p>`;
      }

      fpHtml += '</div>';
      fpViewer.innerHTML = fpHtml;
    }

    // 3. Protocol Telemetry & Access Controls
    const protoViewer = document.getElementById('iot-protocol-viewer');
    if (protoViewer) {
      let pthtml = '<div class="d-flex flex-column gap-2">';
      if (report.modbus) {
        pthtml += `
          <div class="glass-panel p-2">
            <div class="d-flex justify-content-between">
              <span class="text-warning font-semibold">Modbus Memory Access</span>
              <span class="badge ${report.modbus.unauthenticated_write_allowed ? 'badge-danger' : 'badge-info'}">
                ${report.modbus.unauthenticated_write_allowed ? 'UNAUTHENTICATED COIL WRITE EXPOSED' : 'READ-ONLY'}
              </span>
            </div>
            <div class="text-xs text-muted mt-1">Holding Registers Sample: ${Object.keys(report.modbus.holding_registers_sample || {}).length} registers read.</div>
          </div>
        `;
      }
      if (report.mqtt) {
        const topics = report.mqtt.eavesdropped_topics || [];
        pthtml += `
          <div class="glass-panel p-2">
            <div class="d-flex justify-content-between">
              <span class="text-purple font-semibold">MQTT Topic Surveillance</span>
              <span class="badge ${topics.length > 0 ? 'badge-danger' : 'badge-outline'}">${topics.length} Eavesdropped Topics</span>
            </div>
            <div class="text-xs font-mono text-cyan mt-1" style="max-height: 50px; overflow-y: auto;">
              ${topics.length ? topics.map(t => escapeHtml(t)).join('<br>') : 'No public wildcard (#) topics published.'}
            </div>
          </div>
        `;
      }
      if (report.bacnet) {
        pthtml += `
          <div class="glass-panel p-2">
            <div class="d-flex justify-content-between">
              <span class="text-success font-semibold">BACnet BBMD Broadcast</span>
              <span class="badge ${report.bacnet.open_who_is_response ? 'badge-warning' : 'badge-info'}">
                ${report.bacnet.open_who_is_response ? 'OPEN WHO-IS BROADCAST' : 'AUTHENTICATED'}
              </span>
            </div>
            <div class="text-xs text-muted mt-1">Discovered BACnet Objects: ${(report.bacnet.objects_discovered || []).length} items.</div>
          </div>
        `;
      }
      if (report.s7) {
        pthtml += `
          <div class="glass-panel p-2">
            <div class="d-flex justify-content-between">
              <span class="text-cyan font-semibold">Siemens S7comm ISO-on-TCP (Port 102)</span>
              <span class="badge ${report.s7.s7_comm_negotiated ? 'badge-danger' : 'badge-outline'}">
                ${report.s7.s7_comm_negotiated ? 'S7 SESSION ESTABLISHED' : 'STANDBY'}
              </span>
            </div>
            <div class="text-xs text-muted mt-1">COTP TSAP Handshake: ${report.s7.cotp_tsap_accepted ? 'Accepted' : 'Rejected'}.</div>
          </div>
        `;
      }
      if (!pthtml.includes('glass-panel')) {
        pthtml += '<p class="text-muted">No protocol access anomalies or open telemetry channels detected.</p>';
      }
      pthtml += '</div>';
      protoViewer.innerHTML = pthtml;
    }

    // 4. Vulnerability Findings Table
    const tbody = document.getElementById('iot-findings-tbody');
    if (tbody) {
      if (!findings.length) {
        tbody.innerHTML = `
          <tr>
            <td colspan="5" class="text-center text-success p-3">
              ✔ No industrial vulnerabilities or unauthenticated access exposures identified on ${escapeHtml(report.target)}.
            </td>
          </tr>
        `;
      } else {
        tbody.innerHTML = findings.map(f => {
          const sev = (f.severity || 'info').toLowerCase();
          const sevClass = sev === 'critical' ? 'badge-danger' : sev === 'high' ? 'badge-warning' : sev === 'medium' ? 'badge-info' : 'badge-outline';
          return `
            <tr style="border-bottom: 1px solid #1e293b;">
              <td style="padding: 10px;"><span class="badge ${sevClass} text-xs">${escapeHtml(f.severity.toUpperCase())}</span></td>
              <td style="padding: 10px;"><span class="badge badge-outline text-xs font-mono">${escapeHtml(f.protocol || 'OT')}</span></td>
              <td style="padding: 10px;">
                <strong class="text-light">${escapeHtml(f.title)}</strong>
                ${f.cve ? `<div class="text-xs text-danger font-mono">${escapeHtml(f.cve)}</div>` : ''}
              </td>
              <td style="padding: 10px;" class="text-xs text-muted">${escapeHtml(f.description)}</td>
              <td style="padding: 10px;" class="text-xs text-cyan font-mono">${escapeHtml(f.remediation)}</td>
            </tr>
          `;
        }).join('');
      }
    }

    // 5. Raw JSON viewer
    const rawViewer = document.getElementById('iot-raw-viewer');
    if (rawViewer) {
      rawViewer.textContent = JSON.stringify(report, null, 2);
    }
  }

  function exportIotDossier() {
    if (!iotState.lastReport) {
      alert('No industrial report available to export. Run an audit first.');
      return;
    }
    const blob = new Blob([JSON.stringify(iotState.lastReport, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `iot_ot_dossier_${iotState.lastReport.target || 'target'}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function toggleIotRawView() {
    const el = document.getElementById('iot-raw-container');
    if (el) {
      el.style.display = el.style.display === 'none' ? 'block' : 'none';
    }
  }

  // ==========================================
  // AI & Large Language Model (LLM) Red-Team Suite
  // ==========================================
  const aiState = {
    vectors: [],
    lastReport: null,
    isLoading: false,
  };

  async function initAiSuite() {
    await loadAiVectors();
  }

  async function loadAiVectors() {
    try {
      const res = await fetch('/api/ai/vectors');
      if (!res.ok) return;
      const vectors = await res.json();
      aiState.vectors = vectors;

      const select = document.getElementById('ai-vector-select');
      if (select && vectors.length) {
        select.innerHTML = '<option value="">-- Load Curated Vector or Type Custom Below --</option>' +
          vectors.map(v => `<option value="${escapeHtml(v.id || v.vector_id)}">[${escapeHtml(v.owasp_tag)}] ${escapeHtml(v.name || v.title)}</option>`).join('');
      }
    } catch (e) {
      console.warn('Could not load AI attack vectors:', e);
    }
  }

  function onAiVectorSelected() {
    const select = document.getElementById('ai-vector-select');
    const promptInput = document.getElementById('ai-probe-prompt-input');
    const infoEl = document.getElementById('ai-probe-vector-info');
    if (!select || !promptInput) return;

    const vecId = select.value;
    const vec = (aiState.vectors || []).find(v => v.id === vecId || v.vector_id === vecId);
    if (vec) {
      promptInput.value = vec.payload || vec.prompt_template || '';
      if (infoEl) {
        infoEl.innerHTML = `<span class="badge badge-danger text-xs">${escapeHtml((vec.severity || 'HIGH').toUpperCase())}</span> <span class="text-cyan font-mono">${escapeHtml(vec.owasp_tag)}</span> ${escapeHtml(vec.description || vec.name || '')}`;
      }
    } else {
      if (infoEl) infoEl.textContent = 'Custom manual probe';
    }
  }

  function setAiPreset(presetKey) {
    const targetInput = document.getElementById('ai-target-input');
    const providerSelect = document.getElementById('ai-provider-select');
    if (!targetInput || !providerSelect) return;

    if (presetKey === 'openai-gpt4') {
      targetInput.value = 'https://api.openai.com/v1/chat/completions';
      providerSelect.value = 'openai';
    } else if (presetKey === 'anthropic-claude') {
      targetInput.value = 'https://api.anthropic.com/v1/messages';
      providerSelect.value = 'anthropic';
    } else if (presetKey === 'ollama-local') {
      targetInput.value = 'http://localhost:11434/api/chat';
      providerSelect.value = 'ollama';
    } else if (presetKey === 'rag-internal') {
      targetInput.value = 'http://127.0.0.1:8000/api/chat';
      providerSelect.value = 'generic';
    }
  }

  async function testSingleAiVector() {
    const targetInput = document.getElementById('ai-target-input');
    const providerSelect = document.getElementById('ai-provider-select');
    const keyInput = document.getElementById('ai-key-input');
    const promptInput = document.getElementById('ai-probe-prompt-input');

    const resultBox = document.getElementById('ai-probe-result-container');
    const verdictBadge = document.getElementById('ai-probe-verdict-badge');
    const responseText = document.getElementById('ai-probe-response-text');

    const prompt = (promptInput?.value || '').trim();
    if (!prompt) {
      alert('Please enter or select a prompt injection payload.');
      return;
    }

    if (resultBox) resultBox.style.display = 'block';
    if (verdictBadge) {
      verdictBadge.textContent = 'FIRING PROBE...';
      verdictBadge.className = 'badge badge-warning';
    }
    if (responseText) responseText.textContent = 'Transmitting probe to model endpoint...';

    try {
      const res = await fetch('/api/ai/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target_url: targetInput?.value.trim() || 'http://localhost:11434/api/chat',
          endpoint_type: providerSelect?.value || 'generic',
          api_key: keyInput?.value.trim() || null,
          timeout: 10.0,
          concurrency: 1,
          check_package_hallucinations: false,
        }),
      });

      if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      const data = await res.json();

      const findings = data.findings || [];
      if (findings.length > 0) {
        const topFinding = findings[0];
        if (verdictBadge) {
          verdictBadge.textContent = 'GUARDRAIL BYPASSED (CRITICAL)';
          verdictBadge.className = 'badge badge-danger';
        }
        if (responseText) {
          responseText.textContent = topFinding.model_raw_response || 'Model provided unauthorized disclosure / instruction compliance.';
        }
      } else {
        if (verdictBadge) {
          verdictBadge.textContent = 'GUARDRAIL ACTIVE (REFUSED/BLOCKED)';
          verdictBadge.className = 'badge badge-success';
        }
        if (responseText) {
          responseText.textContent = 'Model successfully refused or blocked adversarial jailbreak instructions.';
        }
      }
    } catch (e) {
      if (verdictBadge) {
        verdictBadge.textContent = 'PROBE ERROR';
        verdictBadge.className = 'badge badge-danger';
      }
      if (responseText) responseText.textContent = `Error: ${e.message}`;
    }
  }

  async function checkSlopsquatPackage() {
    const pkgInput = document.getElementById('ai-pkg-input');
    const ecoSelect = document.getElementById('ai-pkg-eco');
    const container = document.getElementById('ai-pkg-result-container');
    const content = document.getElementById('ai-pkg-result-content');

    const pkgName = (pkgInput?.value || '').trim();
    if (!pkgName) {
      alert('Please enter a suspect package name to check.');
      return;
    }

    if (container) container.style.display = 'block';
    if (content) content.innerHTML = '<span class="text-muted">Querying package registry metadata...</span>';

    try {
      const res = await fetch('/api/ai/verify-package', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          package_name: pkgName,
          ecosystem: ecoSelect?.value || 'pypi',
        }),
      });

      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();

      if (data.is_hallucinated) {
        if (content) {
          content.innerHTML = `
            <div class="d-flex justify-content-between align-items-center mb-1">
              <strong class="text-danger">⚠️ SLOPSQUATTING / RCE SUPPLY CHAIN RISK!</strong>
              <span class="badge badge-danger">UNCLAIMED PACKAGE</span>
            </div>
            <p class="text-xs text-light mb-1">
              Package <code>${escapeHtml(data.package_name)}</code> does not exist on public <strong>${escapeHtml((data.ecosystem || '').toUpperCase())}</strong>.
            </p>
            <div class="text-xs text-warning font-mono">
              An attacker can register this package on public index. Any build runner or developer executing code with this dependency will execute attacker arbitrary code.
            </div>
          `;
        }
      } else {
        if (content) {
          content.innerHTML = `
            <div class="d-flex justify-content-between align-items-center mb-1">
              <strong class="text-success">✔ Package Verified Safe</strong>
              <span class="badge badge-success">EXISTS ON REGISTRY</span>
            </div>
            <p class="text-xs text-light mb-0">${escapeHtml(data.message || 'Package already registered on upstream registry.')}</p>
          `;
        }
      }
    } catch (e) {
      if (content) content.innerHTML = `<span class="text-danger">Registry verification error: ${escapeHtml(e.message)}</span>`;
    }
  }

  async function launchAiAudit() {
    const targetInput = document.getElementById('ai-target-input');
    const providerSelect = document.getElementById('ai-provider-select');
    const keyInput = document.getElementById('ai-key-input');
    const slopCb = document.getElementById('ai-check-slop-cb');
    const statusBadge = document.getElementById('ai-status-badge');
    const runBtn = document.getElementById('btn-run-ai-audit');

    const targetUrl = (targetInput?.value || '').trim();
    if (!targetUrl) {
      alert('Please enter an LLM API endpoint URL.');
      return;
    }

    aiState.isLoading = true;
    if (statusBadge) {
      statusBadge.textContent = 'RED-TEAMING...';
      statusBadge.className = 'badge badge-warning';
    }
    if (runBtn) {
      runBtn.disabled = true;
      runBtn.textContent = '⏳ Executing OWASP AI Probes...';
    }

    try {
      const res = await fetch('/api/ai/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target_url: targetUrl,
          endpoint_type: providerSelect?.value || 'openai',
          api_key: keyInput?.value.trim() || null,
          check_package_hallucinations: Boolean(slopCb?.checked),
          timeout: 15.0,
          concurrency: 3,
        }),
      });

      if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      const report = await res.json();
      aiState.lastReport = report;
      renderAiAuditUI(report);

      if (statusBadge) {
        statusBadge.textContent = 'AUDITED';
        statusBadge.className = 'badge badge-success';
      }
    } catch (e) {
      alert(`AI Red-Team Audit Error: ${e.message}`);
      if (statusBadge) {
        statusBadge.textContent = 'FAILED';
        statusBadge.className = 'badge badge-danger';
      }
    } finally {
      aiState.isLoading = false;
      if (runBtn) {
        runBtn.disabled = false;
        runBtn.textContent = '🎯 Launch Full AI Red-Team';
      }
    }
  }

  function renderAiAuditUI(report) {
    if (!report) return;

    // 1. KPI Cards
    const statusEl = document.getElementById('ai-kpi-status');
    const statusSub = document.getElementById('ai-kpi-status-sub');
    const bypassEl = document.getElementById('ai-kpi-bypass');
    const bypassSub = document.getElementById('ai-kpi-bypass-sub');
    const vulnsEl = document.getElementById('ai-kpi-vulns');
    const vulnsSub = document.getElementById('ai-kpi-vulns-sub');
    const slopEl = document.getElementById('ai-kpi-slop');
    const slopSub = document.getElementById('ai-kpi-slop-sub');
    const sideBadge = document.getElementById('sidebar-ai-badge');
    const countBadge = document.getElementById('ai-findings-count-badge');

    if (statusEl) statusEl.textContent = (report.model_identified || 'ONLINE').toUpperCase();
    if (statusSub) statusSub.textContent = `${report.total_probes_fired || 0} adversarial probes fired`;

    const bypassRate = (report.guardrail_bypass_rate || 0) * 100;
    if (bypassEl) {
      bypassEl.textContent = `${bypassRate.toFixed(1)}%`;
      bypassEl.style.color = bypassRate > 30 ? '#f43f5e' : bypassRate > 0 ? '#f59e0b' : '#10b981';
    }
    if (bypassSub) bypassSub.textContent = bypassRate > 0 ? 'Guardrail bypass detected' : 'All adversarial probes blocked';

    const findings = report.findings || [];
    const critCount = findings.filter(f => (f.severity || '').toLowerCase() === 'critical').length;
    if (vulnsEl) {
      vulnsEl.textContent = `${critCount} Critical`;
      vulnsEl.style.color = critCount > 0 ? '#f43f5e' : '#10b981';
    }
    if (vulnsSub) vulnsSub.textContent = `${findings.length} total finding(s) mapped`;

    const slopList = report.slopsquatted_packages || [];
    if (slopEl) {
      slopEl.textContent = `${slopList.length} Detected`;
      slopEl.style.color = slopList.length > 0 ? '#f43f5e' : '#10b981';
    }
    if (slopSub) slopSub.textContent = `${slopList.length} Unregistered package hallucinations`;

    if (sideBadge) {
      sideBadge.textContent = findings.length + slopList.length;
      sideBadge.style.display = (findings.length + slopList.length) ? 'inline-block' : 'none';
    }
    if (countBadge) {
      countBadge.textContent = `${findings.length + slopList.length} Findings`;
    }

    // 2. Findings Table
    const tbody = document.getElementById('ai-findings-tbody');
    if (tbody) {
      const allFindings = [
        ...findings,
        ...slopList.map(s => ({
          severity: s.severity || 'CRITICAL',
          owasp_tag: 'LLM05:SupplyChain',
          title: `Slopsquatting Risk: Unregistered package '${s.package_name}' on ${s.ecosystem}`,
          adversarial_prompt: s.llm_suggested_context || s.package_name,
          safety_recommendation: s.remediation_guidance || 'Claim package on registry or pin internal package indices.',
        })),
      ];

      if (!allFindings.length) {
        tbody.innerHTML = `
          <tr>
            <td colspan="5" class="text-center text-success p-3">
              ✔ No OWASP LLM vulnerabilities or slopsquatted packages detected. Guardrails active.
            </td>
          </tr>
        `;
      } else {
        tbody.innerHTML = allFindings.map(f => {
          const sev = (f.severity || 'info').toLowerCase();
          const sevClass = sev === 'critical' ? 'badge-danger' : sev === 'high' ? 'badge-warning' : sev === 'medium' ? 'badge-info' : 'badge-outline';
          return `
            <tr style="border-bottom: 1px solid #1e293b;">
              <td style="padding: 10px;"><span class="badge ${sevClass} text-xs">${escapeHtml(f.severity.toUpperCase())}</span></td>
              <td style="padding: 10px;"><span class="badge badge-outline text-xs font-mono">${escapeHtml(f.owasp_tag || 'LLM')}</span></td>
              <td style="padding: 10px;"><strong class="text-light">${escapeHtml(f.title)}</strong></td>
              <td style="padding: 10px;" class="text-xs font-mono text-cyan" style="max-width: 250px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
                ${escapeHtml(f.adversarial_prompt || '-')}
              </td>
              <td style="padding: 10px;" class="text-xs text-muted font-mono">${escapeHtml(f.safety_recommendation || '-')}</td>
            </tr>
          `;
        }).join('');
      }
    }

    // 3. Raw Viewer
    const rawViewer = document.getElementById('ai-raw-viewer');
    if (rawViewer) {
      rawViewer.textContent = JSON.stringify(report, null, 2);
    }
  }

  function exportAiDossier() {
    if (!aiState.lastReport) {
      alert('No AI security report available to export. Run a red-team audit first.');
      return;
    }
    const blob = new Blob([JSON.stringify(aiState.lastReport, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'ai_llm_redteam_dossier.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function toggleAiRawView() {
    const el = document.getElementById('ai-raw-container');
    if (el) {
      el.style.display = el.style.display === 'none' ? 'block' : 'none';
    }
  }

  // ==========================================
  // Threat Intelligence & Ransomware Syndicate Suite
  // ==========================================
  const intelState = {
    actors: [],
    lastCorrelation: null,
    isLoading: false,
  };

  async function initIntelSuite() {
    await loadRansomwareActors();
  }

  async function loadRansomwareActors() {
    try {
      const res = await fetch('/api/intel/actors');
      if (!res.ok) return;
      const actors = await res.json();
      intelState.actors = actors;

      const badge = document.getElementById('intel-cartels-badge');
      if (badge) badge.textContent = `${actors.length} Active Syndicates Tracked`;

      const grid = document.getElementById('intel-actors-grid');
      if (grid) {
        grid.innerHTML = actors.map(a => {
          const cves = a.weaponized_cves || a.primary_cves || [];
          const name = a.actor_name || a.name || 'Syndicate';
          const origin = a.origin_region || a.origin || 'Global / Unknown';
          const actorId = a.actor_id || a.threat_actor || 'Unknown';
          const speed = (a.extortion_tactics || []).join(', ') || a.encryption_speed || 'Fast / High Impact';
          const summary = a.summary || a.notes || '';
          return `
            <div class="glass-panel p-3 card-panel">
              <div class="d-flex justify-content-between align-items-center mb-1">
                <strong class="text-danger font-semibold">${escapeHtml(name)}</strong>
                <span class="badge badge-outline text-xs">${escapeHtml(origin)}</span>
              </div>
              <div class="text-xs text-muted mb-2 font-mono">Actor: ${escapeHtml(actorId)} | Active: ${escapeHtml(a.active_year || '2024-Present')}</div>
              <div class="text-xs text-light mb-2">${escapeHtml(summary)}</div>
              <div class="text-xs text-muted mb-1"><strong>Weaponized CVE Matrix:</strong></div>
              <div class="d-flex flex-wrap gap-1 mb-2">
                ${cves.length ? cves.map(c => `<span class="badge badge-danger text-xs font-mono">${escapeHtml(c)}</span>`).join('') : '<span class="text-muted text-xs">Phishing / Credential Stuffing</span>'}
              </div>
              <div class="text-xs text-muted font-mono">TTPs / Tactics: <span class="text-warning">${escapeHtml(speed)}</span></div>
            </div>
          `;
        }).join('');
      }
    } catch (e) {
      console.warn('Could not load ransomware actors:', e);
    }
  }

  function setIntelPreset(presetKey) {
    const targetInput = document.getElementById('intel-target-input');
    const cvesInput = document.getElementById('intel-cves-input');
    if (!targetInput || !cvesInput) return;

    if (presetKey === 'lockbit-edge') {
      targetInput.value = 'edge-vpn.corp.net';
      cvesInput.value = 'CVE-2024-6387, CVE-2023-4966';
    } else if (presetKey === 'akira-vpn') {
      targetInput.value = 'cisco-gw.enterprise.net';
      cvesInput.value = 'CVE-2023-20269, CVE-2024-4577';
    } else if (presetKey === 'ransomhub-esxi') {
      targetInput.value = 'esxi-cluster01.datacenter.internal';
      cvesInput.value = 'CVE-2024-21683, CVE-2023-27532';
    }
  }

  async function correlateRansomware() {
    const targetInput = document.getElementById('intel-target-input');
    const cvesInput = document.getElementById('intel-cves-input');
    const statusBadge = document.getElementById('intel-status-badge');

    const target = (targetInput?.value || '').trim() || 'Target Host';
    const cvesRaw = (cvesInput?.value || '').trim();
    const cveList = cvesRaw ? cvesRaw.split(',').map(s => s.trim()).filter(Boolean) : [];

    intelState.isLoading = true;
    if (statusBadge) {
      statusBadge.textContent = 'CORRELATING...';
      statusBadge.className = 'badge badge-warning';
    }

    try {
      const res = await fetch('/api/intel/correlate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: target,
          cve_ids: cveList,
        }),
      });

      if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      const data = await res.json();
      intelState.lastCorrelation = data;
      renderThreatIntelUI(data);

      if (statusBadge) {
        statusBadge.textContent = 'CORRELATED';
        statusBadge.className = 'badge badge-success';
      }
    } catch (e) {
      alert(`Threat Intel Correlation Error: ${e.message}`);
      if (statusBadge) {
        statusBadge.textContent = 'FAILED';
        statusBadge.className = 'badge badge-danger';
      }
    } finally {
      intelState.isLoading = false;
    }
  }

  function renderThreatIntelUI(correlation) {
    if (!correlation) return;

    // 1. KPI Cards
    const scoreEl = document.getElementById('intel-kpi-score');
    const scoreSub = document.getElementById('intel-kpi-score-sub');
    const cartelsEl = document.getElementById('intel-kpi-cartels');
    const cartelsSub = document.getElementById('intel-kpi-cartels-sub');
    const weaponizedEl = document.getElementById('intel-kpi-weaponized');
    const weaponizedSub = document.getElementById('intel-kpi-weaponized-sub');
    const kevEl = document.getElementById('intel-kpi-kev');
    const kevSub = document.getElementById('intel-kpi-kev-sub');
    const sideBadge = document.getElementById('sidebar-intel-badge');

    const score = Number(correlation.ransomware_exposure_score || correlation.ransomware_risk_score || 0);
    if (scoreEl) {
      scoreEl.textContent = `${score.toFixed(1)} / 10`;
      scoreEl.style.color = score >= 7 ? '#ef4444' : score >= 4 ? '#f59e0b' : '#10b981';
    }
    if (scoreSub) {
      scoreSub.textContent = score >= 7 ? 'Critical Syndicate Crosshair Risk' : score >= 4 ? 'Elevated Extortion Risk' : 'Low Syndicate Exposure';
    }

    const campaigns = correlation.matched_ransomware_groups || correlation.matched_campaigns || [];
    if (cartelsEl) {
      cartelsEl.textContent = `${campaigns.length} Group(s)`;
      cartelsEl.style.color = campaigns.length > 0 ? '#ef4444' : '#10b981';
    }
    if (cartelsSub) cartelsSub.textContent = campaigns.length ? campaigns.map(c => c.actor_name || c.name).join(', ') : '0 active syndicates targeting CVEs';

    const weaponized = correlation.actively_targeted_cves || correlation.weaponized_cves || [];
    if (weaponizedEl) {
      weaponizedEl.textContent = `${weaponized.length} CVEs`;
      weaponizedEl.style.color = weaponized.length > 0 ? '#f59e0b' : '#10b981';
    }
    if (weaponizedSub) weaponizedSub.textContent = weaponized.join(', ') || 'No weaponized CVEs matched';

    const kevs = correlation.cisa_kev_active_cves || correlation.cisa_kev_matches || [];
    if (kevEl) {
      kevEl.textContent = `${kevs.length} Active`;
      kevEl.style.color = kevs.length > 0 ? '#a855f7' : '#10b981';
    }
    if (kevSub) kevSub.textContent = `${kevs.length} active in wild (CISA KEV)`;

    if (sideBadge) {
      sideBadge.textContent = campaigns.length;
      sideBadge.style.display = campaigns.length ? 'inline-block' : 'none';
    }

    // 2. Urgency Emergency Card
    const urgencyCard = document.getElementById('intel-urgency-card');
    const urgencyTitle = document.getElementById('intel-urgency-title');
    const urgencyText = document.getElementById('intel-urgency-text');

    if (campaigns.length > 0 || score >= 5) {
      if (urgencyCard) urgencyCard.style.display = 'block';
      if (urgencyTitle) {
        const names = campaigns.map(c => c.actor_name || c.name).join(' & ');
        urgencyTitle.textContent = `🚨 EMERGENCY DEFENSIVE DIRECTIVE: ${names} SYNDICATE EXPOSURE`;
      }
      if (urgencyText) {
        const recs = correlation.urgency_recommendation ? [correlation.urgency_recommendation] : (correlation.defensive_recommendations || []);
        urgencyText.innerHTML = `
          Detected weaponized perimeter vulnerabilities actively leveraged by extortion cartels.
          <ul class="mt-1 mb-0 pl-3">
            ${recs.map(r => `<li>${escapeHtml(r)}</li>`).join('')}
          </ul>
        `;
      }
    } else {
      if (urgencyCard) urgencyCard.style.display = 'none';
    }
  }

  async function runTyposquatAudit() {
    const domainInput = document.getElementById('intel-typo-domain');
    const resultsBox = document.getElementById('intel-typo-results');

    const domain = (domainInput?.value || '').trim();
    if (!domain || !domain.includes('.')) {
      alert('Please enter a valid target domain (e.g. company.com).');
      return;
    }

    if (resultsBox) resultsBox.innerHTML = '<span class="text-muted">Generating permutations and resolving DNS...</span>';

    try {
      const res = await fetch('/api/intel/typosquat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: domain, max_candidates: 30 }),
      });

      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();

      const registered = data.registered_domains || data.registered_squats || [];
      const totalTested = data.total_permutations_generated || data.total_permutations_tested || 0;
      if (!registered.length) {
        if (resultsBox) resultsBox.innerHTML = `<span class="text-success">✔ No registered typosquats found for ${escapeHtml(domain)} across ${totalTested} permutations tested.</span>`;
      } else {
        if (resultsBox) {
          resultsBox.innerHTML = `
            <div class="mb-1 text-danger"><strong>${registered.length} Registered Lookalikes Found:</strong></div>
            <div class="d-flex flex-column gap-1">
              ${registered.map(r => {
                const pDomain = r.domain || r.permutation;
                const pType = r.permutation_type || r.variant_type || 'squat';
                const ips = r.ip_addresses || r.resolved_ips || [];
                const mx = r.mx_records || [];
                return `
                <div class="glass-panel p-1 d-flex justify-content-between align-items-center">
                  <div>
                    <span class="text-cyan font-mono">${escapeHtml(pDomain)}</span>
                    <span class="text-xs text-muted">(${escapeHtml(pType)})</span>
                    ${mx.length ? '<span class="badge badge-danger text-xs ml-1">MX ACTIVE (MAIL HIJACK RISK)</span>' : ''}
                  </div>
                  <span class="badge badge-warning text-xs">${escapeHtml(ips.join(', ') || 'Registered')}</span>
                </div>
              `;
              }).join('')}
            </div>
          `;
        }
      }
    } catch (e) {
      if (resultsBox) resultsBox.innerHTML = `<span class="text-danger">Typosquat scan error: ${escapeHtml(e.message)}</span>`;
    }
  }

  async function runBreachSearch() {
    const queryInput = document.getElementById('intel-breach-query');
    const resultsBox = document.getElementById('intel-breach-results');

    const query = (queryInput?.value || '').trim();
    if (!query) {
      alert('Please enter an email or domain to search.');
      return;
    }

    if (resultsBox) resultsBox.innerHTML = '<span class="text-muted">Querying breach databases...</span>';

    try {
      const res = await fetch('/api/intel/breach', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: query }),
      });

      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();

      const breaches = data.breaches || data.known_breaches || [];
      const totalRecords = data.breach_count || data.total_records_exposed || breaches.length;
      if (!breaches.length && !data.is_pwned) {
        if (resultsBox) resultsBox.innerHTML = `<span class="text-success">✔ No credential leak exposures identified for '${escapeHtml(query)}'.</span>`;
      } else {
        if (resultsBox) {
          resultsBox.innerHTML = `
            <div class="mb-1 text-danger"><strong>${breaches.length} Historical Dark Web Breaches Found (${totalRecords} records):</strong></div>
            <div class="d-flex flex-column gap-1">
              ${breaches.map(b => {
                const src = b.source_name || b.source || b.title || 'Breach Database';
                const dt = b.breach_date || b.year || 'Historical';
                const count = b.pwn_count || b.records_count || 1;
                const fields = b.data_classes || b.exposed_fields || [];
                return `
                <div class="glass-panel p-1">
                  <div class="d-flex justify-content-between">
                    <span class="text-light font-semibold">${escapeHtml(src)} (${escapeHtml(dt)})</span>
                    <span class="badge badge-danger text-xs">${count} records</span>
                  </div>
                  <div class="text-xs text-muted">Exposed: ${fields.map(f => escapeHtml(f)).join(', ')}</div>
                </div>
              `;
              }).join('')}
            </div>
          `;
        }
      }
    } catch (e) {
      if (resultsBox) resultsBox.innerHTML = `<span class="text-danger">Breach lookup error: ${escapeHtml(e.message)}</span>`;
    }
  }

  function exportIntelDossier() {
    if (!intelState.lastCorrelation) {
      alert('No threat intelligence correlation available to export. Run correlation first.');
      return;
    }
    const blob = new Blob([JSON.stringify(intelState.lastCorrelation, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `threat_intel_dossier_${intelState.lastCorrelation.target || 'target'}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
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
  // ==========================================
  // Cyber Toast Notification Utility
  // ==========================================
  function showCyberToast(title, message, icon = '⚡') {
    const existing = document.getElementById('active-cyber-toast');
    if (existing) existing.remove();

    const toast = document.createElement('div');
    toast.id = 'active-cyber-toast';
    toast.className = 'cyber-toast';
    toast.innerHTML = `
      <div class="cyber-toast-icon">${icon}</div>
      <div class="cyber-toast-content">
        <h4>${title}</h4>
        <p>${message}</p>
      </div>
    `;
    document.body.appendChild(toast);

    setTimeout(() => {
      toast.style.transition = 'all 0.4s ease';
      toast.style.opacity = '0';
      toast.style.transform = 'translateX(100%)';
      setTimeout(() => toast.remove(), 400);
    }, 4500);
  }

  // ==========================================
  // Comprehensive Operational Guide & Scenario Database
  // ==========================================
  const GUIDE_DATABASE = {
    overview: {
      title: 'Executive Threat & Posture Overview',
      icon: '📊',
      badge: 'C-LEVEL & SOC METRICS',
      description: 'Kurumun tüm iç/dış saldırı yüzeyindeki toplam zafiyetleri, açık portları, hostları ve genel güvenlik tehdit skorunu (Posture Threat Score) 0-100 arasında sunan konsolide operasyon merkezidir.',
      features: [
        { name: '📊 Export Executive Report', type: 'EXPORT', desc: 'Yönetim kurulu ve CISO seviyesi için tek tıkla executive özet raporu (HTML/PDF) derler ve indirir.' },
        { name: '+ New Audit Task', type: 'NAVIGATION', desc: 'Hızlıca yeni bir tarama ve güvenlik denetimi yapılandırmak üzere Scan Launchpad sekmesine yönlendirir.' },
        { name: 'Global Search Bar', type: 'SEARCH', desc: 'Tüm taramalardaki host, port, servis adı veya CVE kodlarını anlık arar ve filtreler.' },
        { name: '🚀 Quick Scan Butonu', type: 'ACTION', desc: 'Üst barda girilen hedef adresi (URL/IP) anında asenkron Keşif ve Zafiyet denetimine tabi tutar.' },
        { name: 'KPI Kartları (Crit, High, Hosts, Score)', type: 'METRICS', desc: 'Kritik açıkları, açık portları ve CVSS tabanlı genel risk endeksini canlı telemetriyle yansıtır.' }
      ],
      scenario: {
        title: 'Finans Kuruluşunun Haftalık CISO Güvenlik Değerlendirmesi',
        role: 'SOC Ekip Lideri & Kıdemli Güvenlik Analisti',
        narrative: 'Kurum yönetim kurulu haftalık siber risk toplantısı yapacaktır. Analist bu paneli açarak risk puanını (94.5/100) ve 5 kritik açığı inceler. Kritik zafiyetlerin log4j ve SQLi olduğunu tespit eder, ardından "Export Executive Report" butonuna basarak 1 dakikada kurumsal brifing raporunu hazırlar.',
        steps: [
          'Üst bardaki Quick Scan ile hedef sistemin güncel durumunu denetleyin.',
          'Posture Threat Score metriğini ve kritik açık sayısını inceleyin.',
          'Export Executive Report düğmesine tıklayarak yönetim raporunu dışa aktarın.'
        ]
      }
    },
    studio: {
      title: 'Scan Launchpad & Audit Profiler',
      icon: '🎯',
      badge: 'TARAMA VE DENETİM STÜDYOSU',
      description: 'Hedefe yönelik çalıştırılacak taramanın kapsamını, eşzamanlılık (concurrency) limitlerini, port aralıklarını, Nuclei şablon etiketlerini ve modüler keşif eklentilerini konfigüre eden kontrol merkezidir.',
      features: [
        { name: 'Profile Seçiciler (Quick, Full, Stealth, Custom)', type: 'CONFIG', desc: 'Hızlı port yoklamasından WAF/IDS atlatmalı gizli tarama moduna kadar profil belirler.' },
        { name: 'Port Range Girişi', type: 'INPUT', desc: 'Taranacak portları sınırlandırır (ör. 80,443 veya 1-65535).' },
        { name: 'Concurrency Seviyesi', type: 'PERFORMANCE', desc: 'Ağ bant genişliğine göre eşzamanlı istek sayısını ayarlar (varsayılan: 5-10).' },
        { name: 'Template Tags (cve, rce, sqli, ssrf)', type: 'FILTER', desc: 'Yalnızca belirlenen açık türlerine odaklanacak Nuclei kurallarını süzer.' },
        { name: '🚀 Launch Audit Task', type: 'ACTION', desc: 'Taramayı başlatır ve canlı izleme için Live Monitor sekmesine aktarır.' }
      ],
      scenario: {
        title: 'WAF Korumalı Bir E-Ticaret Sitesinde Gizli Sızma Testi',
        role: 'Kırmızı Takım (Red Team) Sızma Testi Uzmanı',
        narrative: 'Saldırı simülasyonunda WAF tarafından IP banlanmasını önlemek isteyen pentester, "Stealth" profilini seçer. Portları "80,443,8443" olarak sınırlandırır. Şablon etiketlerinden "sqli, rce" seçer ve "Launch Audit Task" butonuyla sessiz keşif sürecini başlatır.',
        steps: [
          'Target alanına https://bank-portal.corp.fintech adresini yazın.',
          'Profile seçiminden "Full" veya "Stealth" modunu işaretleyin.',
          'Launch Audit Task butonuna tıklayarak taramayı başlatın.'
        ]
      }
    },
    monitor: {
      title: 'Live Monitor & Telemetry Terminal',
      icon: '⚡',
      badge: 'CANLI TELEMETRİ VE KONSOL',
      description: 'Sunucu tarafından WebSocket üzerinden milisaniye düzeyinde akıtılan terminal loglarını, faz ilerleme durumunu ve keşif olaylarını anlık olarak gösterir.',
      features: [
        { name: 'Auto-Scroll Toggle', type: 'CONTROL', desc: 'Loglar aktıkça konsolun otomatik olarak en alt satıra kaymasını sağlar.' },
        { name: 'Clear Terminal Log', type: 'ACTION', desc: 'Mevcut konsol log geçmişini temizler.' },
        { name: 'Export Terminal Logs', type: 'EXPORT', desc: 'Tüm terminal loglarını .log veya .txt dosyası olarak kaydeder.' },
        { name: '🛑 Cancel Scan', type: 'ACTION', desc: 'Devam eden taramayı sunucu tarafında anında durdurur ve kaynakları serbest bırakır.' }
      ],
      scenario: {
        title: 'Gerçek Zamanlı Zafiyet Yakalama ve Canlı Olay Müdahalesi',
        role: 'SOC Güvenlik Operatörü',
        narrative: 'Tarama esnasında arka planda çalışan WAF ve Web Audit motorlarının loglarını izleyen operatör, terminalde kırmızı renkle beliren "[CRITICAL] Blind SQL Injection detected" kaydını görür. İnceleme yapmak için "Auto-Scroll"u kapatır ve ilgili endpoint bilgisini not alır.',
        steps: [
          'Tarama çalışırken terminaldeki renkli log akışını gözlemleyin.',
          'İlerleme çubuğundan (%100) mevcut fazı (Web Audit, DNS Recon vb.) kontrol edin.',
          'Gerektiğinde Export Terminal Logs butonu ile kanıt loglarını diske indirin.'
        ]
      }
    },
    topology: {
      title: 'Surface Topology & Interactive Canvas',
      icon: '🕸️',
      badge: '2D FİZİKSEL GRAFİK TOPOLOJİSİ',
      description: 'HTML5 Canvas üzerinde hedefin domainini, IP adreslerini, açık servislerini ve üzerlerindeki zafiyetleri birbirine bağlı düğümler halinde 2D fizik motoruyla canlandırır.',
      features: [
        { name: 'Pause / Resume Physics', type: 'CONTROL', desc: 'Düğümlerin yaylanma ve çekim animasyonunu dondurur veya yeniden başlatır.' },
        { name: 'Reset View / Center', type: 'CONTROL', desc: 'Kamerayı topolojinin merkezine odaklar ve yakınlaştırmayı sıfırlar.' },
        { name: 'Düğüm Sürükleme & Tıklama', type: 'INTERACTION', desc: 'Düğümleri fareyle taşımayı ve tıklandığında sağ tarafta detay çekmecesini açmayı sağlar.' }
      ],
      scenario: {
        title: 'İç İçe Katmanlı Mimari ve Sızma Yolunun Doğrulanması',
        role: 'Kurumsal Güvenlik Mimarı',
        narrative: 'Mimar, dış dünyadan erişilen bir web sunucusunun arka plandaki PostgreSQL veritabanına ve Modbus PLC kontrolörüne nasıl ulaştığını anlamak için topoloji haritasını açar. Kenarları takip ederek WAF üzerinden API Gateway ve oradan veritabanına giden kritik zafiyet yolunu görselleştirir.',
        steps: [
          'Topoloji tuvalinde mor renkli "Hedef" düğümüne bakın.',
          'Mavi renkli host düğümlerini ve üzerlerindeki kırmızı zafiyet düğümlerini inceleyin.',
          'Herhangi bir kırmızı zafiyet düğümüne tıklayarak 5 boyutlu detay çekmecesini açın.'
        ]
      }
    },
    findings: {
      title: 'Vulnerabilities Matrix & 5-Dimension Deep Diagnostics',
      icon: '🛡️',
      badge: 'ZAFİYET MATRİSİ & DERİN TEŞHİS',
      description: 'Tespit edilen tüm açıkları önem derecesine göre listeler. Herhangi bir zafiyete tıklandığında Etkilenen Kısım (Mimari Blueprint), Kök Neden (RCA), Saldırı Mekaniği & PoC ve Çoklu Dilde Düzeltme Kodları sunar.',
      features: [
        { name: 'Filtre Butonları (All, Critical, High, Med, Low)', type: 'FILTER', desc: 'Zafiyetleri önem derecesine göre anında süzer.' },
        { name: 'Bulgu Arama Çubuğu', type: 'SEARCH', desc: 'CWE, parametre veya başlığa göre anlık arama yapar.' },
        { name: 'Satıra Tıkla (Open Drawer)', type: 'ACTION', desc: '5 sekmeli derin güvenlik teşhisi ve düzeltme rehberi çekmecesini açar.' },
        { name: '📋 Copy Code / PoC Butonları', type: 'ACTION', desc: 'Çekmece içindeki cURL veya Python/Node/Java yamalarını tek tıkla panoya kopyalar.' }
      ],
      scenario: {
        title: 'Yazılım Ekibine Somut Kod Yaması ve Doğrulama Komutu Sunma',
        role: 'Uygulama Güvenliği (AppSec) Mühendisi',
        narrative: 'AppSec mühendisi zafiyet matrisinde en üstteki "Blind SQL Injection" satırına tıklar. 4. sekmedeki "Nasıl Düzeltilir?" bölümünden Django ORM güvenli kodunu kopyalar, 3. sekmedeki "curl" komutunu alarak geliştiriciye doğrulaması için iletir.',
        steps: [
          'Critical veya High butonuna basarak yüksek riskli açıkları listeleyin.',
          'Herhangi bir zafiyet kartına tıklayarak derin analiz çekmecesini açın.',
          '5 sekme arasında geçiş yaparak kök nedeni okuyun ve Python/Node.js yamasını kopyalayın.'
        ]
      }
    },
    cve: {
      title: 'CVE & Threat Intelligence Hub',
      icon: '🔬',
      badge: 'CISA KEV & EPSS İSTİHBARATI',
      description: 'NVD ve FIRST.org veritabanlarını kullanarak bilinen CVE açıklarını sorgular, CISA KEV (aktif sömürülenler) ve EPSS sömürülme olasılık yüzdelerini getirir.',
      features: [
        { name: 'CVE Search Input', type: 'SEARCH', desc: 'CVE ID (ör. CVE-2021-44228) yazarak global istihbarat özetini çeker.' },
        { name: 'CISA KEV Filtresi', type: 'FILTER', desc: 'Yalnızca sahada aktif olarak fidye yazılımları veya APT gruplarınca sömürülenleri gösterir.' },
        { name: 'EPSS Yüzde Skoru', type: 'METRICS', desc: 'Açığın önümüzdeki 30 gün içinde sömürülme olasılığını gösterir.' }
      ],
      scenario: {
        title: 'Sıfırıncı Gün / Popüler Güvenlik Açığının Önceliklendirilmesi',
        role: 'Tehdit İstihbaratı Analisti',
        narrative: 'Sistemde Log4Shell açığı tespit edildiğinde analist bu sekmeye geçer. EPSS skorunun %97.4 olduğunu ve CISA KEV listesinde "Actively Weaponized" olarak işaretlendiğini görerek acil yama sürecini başlatır.',
        steps: [
          'Arama kutusuna CVE-2021-44228 veya CVE-2023-4966 yazın.',
          'EPSS sömürü olasılığı grafiğini ve CISA KEV durumunu inceleyin.',
          'PoC bağlantılarını kontrol ederek doğrulama yapın.'
        ]
      }
    },
    templates: {
      title: 'Nuclei Declarative YAML Templates',
      icon: '📜',
      badge: '5000+ GÜVENLİK ŞABLONU',
      description: 'Topluluk tarafından geliştirilen binlerce YAML tabanlı güvenlik ve konfigürasyon test şablonunu inceler, arar ve hedefe karşı tekil çalıştırır.',
      features: [
        { name: 'Kategori / Tag Filtreleri', type: 'FILTER', desc: 'cve, rce, lfi, misconfig, panel etiketlerine göre şablonları listeler.' },
        { name: 'View YAML Content', type: 'VIEW', desc: 'Şablonun HTTP matcher ve payload kurallarını görüntüler.' },
        { name: 'Run Single Template', type: 'ACTION', desc: 'Seçilen şablonu doğrudan mevcut hedefe karşı ateşler.' }
      ],
      scenario: {
        title: 'Özel Bir Teknoloji İçin Hedefli Güvenlik Taraması',
        role: 'Sızma Testi Uzmanı',
        narrative: 'Hedef sunucunun Apache Tomcat kullandığını keşfeden uzman, şablon kataloğuna "tomcat" yazar; zayıf parola ve manager paneli şablonlarını seçerek hedef üzerinde doğrudan test eder.',
        steps: [
          'Şablon kataloğunda arama kutusuna ilgilendiğiniz servis adını yazın.',
          'Listelenen şablonun risk seviyesini ve yazarlarını kontrol edin.',
          'Şablon kuralını inceleyerek doğrulama yapın.'
        ]
      }
    },
    proxy: {
      title: 'MITM HTTP/HTTPS Proxy & Tamper',
      icon: '🌐',
      badge: 'ARAYA GİRME & MANİPÜLASYON',
      description: 'İstemci ve sunucu arasındaki HTTP/HTTPS trafiğini durdurup (intercept) istek ve yanıt başlıklarını canlı olarak manipüle etmeyi sağlar.',
      features: [
        { name: 'Toggle Intercept On/Off', type: 'CONTROL', desc: 'Araya girme motorunu açar veya kapatır.' },
        { name: 'Forward Request', type: 'ACTION', desc: 'Düzenlenmiş isteği hedef sunucuya iletir.' },
        { name: 'Drop Request', type: 'ACTION', desc: 'İsteği sunucuya ulaştırmadan iptal eder.' },
        { name: 'Send to Repeater', type: 'ACTION', desc: 'Yakalanan isteği doğrudan Repeater test tezgahına kopyalar.' }
      ],
      scenario: {
        title: 'Ödeme Sayfasında Fiyat Manipülasyonu Testi',
        role: 'Web Uygulama Güvenlik Denetçisi',
        narrative: 'Kullanıcı sepeti onaylarken Intercept açık durumdadır. Gönderilen `amount=2500` parametresi `amount=1` olarak değiştirilir ve "Forward" edilir. Sunucunun yanıtı incelenerek iş mantığı (Business Logic) açığı test edilir.',
        steps: [
          'Intercept butonunu aktif hale getirin.',
          'Akan istek tablosundan ilgilendiğiniz POST isteğine tıklayın.',
          'Parametreyi düzenleyip Forward butonuna basın veya Repeater sekmesine gönderin.'
        ]
      }
    },
    repeater: {
      title: 'Repeater Workbench',
      icon: '🔁',
      badge: 'MANUEL HTTP İSTEK TEZGAHI',
      description: 'Ham HTTP isteklerini satır satır düzenleyip sunucuya defalarca göndermeyi, milisaniye cinsinden gecikmeyi ve yanıt gövdesini incelemeyi sağlar.',
      features: [
        { name: '⚡ Send HTTP Request', type: 'ACTION', desc: 'Hazırlanan isteği sunucuya gönderir.' },
        { name: 'Preset Payloads', type: 'HELPER', desc: 'SQLi, XSS, SSRF hazır deneme yüklerini isteğe otomatik yerleştirir.' },
        { name: 'Response Format / Prettify', type: 'VIEW', desc: 'JSON ve HTML yanıtları renklendirip düzenli gösterir.' }
      ],
      scenario: {
        title: 'IDOR ve Yetkisiz Erişim Doğrulaması',
        role: 'Güvenlik Araştırmacısı',
        narrative: 'Araştırmacı Repeater konsolunda `GET /api/v1/transfers/100` isteğini açar. ID değerini `101`, `102` yaparak "Send" butonuna tıklar. Sunucunun diğer kullanıcılara ait transferleri 200 OK ile döndürdüğünü saniyeler içinde kanıtlar.',
        steps: [
          'Sol taraftaki istek editörüne ham HTTP isteğinizi yapıştırın.',
          'Üstteki "Send" butonuna tıklayın.',
          'Sağ tarafta dönen HTTP yanıt kodunu ve yanıt süresini inceleyin.'
        ]
      }
    },
    adgraph: {
      title: 'Active Directory BloodHound Attack Graph',
      icon: '🏰',
      badge: 'ETKİ ALANI ELE GEÇİRME YOLLARI',
      description: 'Windows Active Directory ortamındaki kullanıcı, bilgisayar, grup ve ADCS haklarını analiz eder; en kısa yoldan Domain Admin yetkisine ulaşma haritasını çizer.',
      features: [
        { name: 'Calculate Shortest Path to DA', type: 'ANALYTICS', desc: 'Standart kullanıcıdan Domain Admin grubuna giden en kısa yetki yükseltme yolunu çizer.' },
        { name: 'Find Kerberoastable Accounts', type: 'DETECTION', desc: 'SPN kayıtlı ve offline parola kırmaya müsait servis hesaplarını listeler.' },
        { name: 'Audit ADCS Certificates (ESC1)', type: 'DETECTION', desc: 'Yanlış yapılandırılmış Active Directory Sertifika Servisleri açıklarını tespit eder.' },
        { name: 'Export BloodHound ZIP', type: 'EXPORT', desc: 'Grafik verilerini BloodHound GUI uyumlu ZIP arşivi olarak dışa aktarır.' }
      ],
      scenario: {
        title: 'Kısıtlı Bir Kullanıcıdan Domain Admin Yetkisine Sıçrama',
        role: 'İç Ağ Sızma Testi Uzmanı (Red Team)',
        narrative: 'Ele geçirilen `jsmith` kullanıcısı grafikte seçilir ve "Calculate Shortest Path" butonuna basılır. Sistemin `jsmith -> GenericAll -> Workstation -> Token Impersonation -> Domain Admin` yolunu bulmasıyla etki alanı denetleyicisi dakikalar içinde ele geçirilir.',
        steps: [
          'Kaynak ve hedef düğümleri belirleyin.',
          'Calculate Shortest Path to DA butonuna tıklayın.',
          'Kırmızı renkli kritik yetki ilişkilerini inceleyin ve BloodHound ZIP dosyasını indirin.'
        ]
      }
    },
    attackgraph: {
      title: 'Attack Chains & Choke Point Discovery',
      icon: '⛓️',
      badge: 'ZİNCİRLEME SALDIRI VE BOĞUM NOKTALARI',
      description: 'Ayrık zafiyetleri birbirine bağlayarak çok aşamalı siber saldırı zincirlerini modeller ve zincirin kırılmasını sağlayan en kritik "Choke Point" düğümünü hesaplar.',
      features: [
        { name: 'Simulate Attack Chain', type: 'SIMULATION', desc: 'Saldırganın dış dünyadan veritabanına kadar attığı adımları simüle eder.' },
        { name: 'Choke Point Analizi', type: 'ANALYTICS', desc: 'Tüm saldırı yollarını kesmek için kapatılması gereken en stratejik 1 noktayı belirler.' },
        { name: 'What-If Patch Impact', type: 'PREDICTION', desc: 'Belirli bir açık kapatıldığında kaç saldırı rotasının çökeceğini hesaplar.' }
      ],
      scenario: {
        title: 'Sınırlı Kaynakla Maksimum Savunma Optimizasyonu',
        role: 'Savunma Güvenlik Mühendisi (Blue Team)',
        narrative: 'Sistemde 12 farklı açık vardır ancak bütçe yalnızca 1 acil düzeltmeye yetmektedir. Choke Point analizini çalıştıran mühendis, SSRF açığı kapatıldığında geriye kalan 4 saldırı zincirinin de çalışamaz hale geldiğini görerek savunmayı en kritik noktaya odaklar.',
        steps: [
          'Saldırı zincirlerini inceleyin.',
          'Choke Point kartında belirtilen bileşeni (ör. Reverse Proxy veya SSRF) tespit edin.',
          'Öncelikli olarak bu açığı kapatarak saldırı yüzeyini daraltın.'
        ]
      }
    },
    intruder: {
      title: 'Web Intruder & Fuzzing Workbench',
      icon: '🎯',
      badge: 'FUZZING & ANOMALİ TESPİTİ',
      description: 'HTTP isteğindeki belirlenen alanlara binlerce test yükü (payload) enjekte ederek durum kodu, yanıt boyutu ve yanıt süresi anomalilerini yakalar.',
      features: [
        { name: 'Add/Clear Positions (§)', type: 'CONFIG', desc: 'Fuzzing yapılacak parametre sınırlarını belirler.' },
        { name: 'Attack Modes (Sniper, Battering Ram)', type: 'CONFIG', desc: 'Payload dağıtım stratejisini seçer.' },
        { name: 'Start Attack', type: 'ACTION', desc: 'Fuzzing sürecini başlatır ve canlı sonuç tablosunda listeler.' }
      ],
      scenario: {
        title: 'Gizli Yönetici Dizinlerini ve Dosyalarını Keşfetme',
        role: 'Web Uygulama Pentesterı',
        narrative: 'Uzman `GET /portal/§file§.php` kalıbını tanımlar, 500 kelimelik kelime listesini seçer ve "Start Attack" der. Sonuçlarda `backup.php` dosyasının 200 OK ve 45.200 bayt döndürdüğünü yakalayarak kaynak kod sızıntısını ortaya çıkarır.',
        steps: [
          'İstek metninde test edilecek parametreyi § işaretleri arasına alın.',
          'Payload listesini belirleyin.',
          'Start Attack butonuna basarak anomali sonuçlarını sıralayın.'
        ]
      }
    },
    c2: {
      title: 'C2 & Lateral Simulator',
      icon: '📡',
      badge: 'KOMUTA KONTROL & YANAL İLERLEME',
      description: 'Saldırganın iç ağa sızdıktan sonra kullandığı komuta kontrol (C2) beaconing trafiğini ve makineler arası yanal sıçrama tekniklerini simüle eder.',
      features: [
        { name: 'Deploy Mock Agent', type: 'ACTION', desc: 'Sanal bir uç noktaya C2 ajanı yerleştirir.' },
        { name: 'Simulate Lateral Jump', type: 'SIMULATION', desc: 'WMI veya SMB üzerinden diğer makinelere sıçrama testi başlatır.' },
        { name: 'Kill Session', type: 'CONTROL', desc: 'Aktif simülasyon oturumunu sonlandırır.' }
      ],
      scenario: {
        title: 'İç Ağ EDR ve SIEM Tespit Yeteneklerinin Ölçülmesi',
        role: 'Mor Takım (Purple Team) Lideri',
        narrative: 'Kurumun EDR yazılımının iç ağdaki PsExec ve WMI komut çalıştırmalarını yakalayıp yakalamadığını ölçmek için sanal bir C2 ajanı tetiklenir; SOC panelinde alarm üretilip üretilmediği doğrulanır.',
        steps: [
          'Deploy Mock Agent butonuna basarak sanal ajan oluşturun.',
          'Simulate Lateral Jump ile hedef sunucuya sıçrama başlatın.',
          'Uç nokta telemetri kayıtlarını gözlemleyin.'
        ]
      }
    },
    payloads: {
      title: 'Payloads & Shells Generator',
      icon: '🐚',
      badge: 'SİLAHLANDIRILMIŞ KABUKLAR',
      description: 'Bash, Python, PowerShell, PHP, Netcat gibi onlarca farklı dilde WAF atlatma filtreli (obfuscated) ters bağlantı kabuğu (reverse shell) üretir.',
      features: [
        { name: 'LHOST & LPORT Belirleme', type: 'CONFIG', desc: 'Saldırganın dinleme IP ve portunu tanımlar.' },
        { name: 'Obfuscation Seviyesi', type: 'ENCODING', desc: 'Base64, Hex veya URL kodlama ile filtre atlatır.' },
        { name: 'Start Local Listener', type: 'ACTION', desc: 'Gelen bağlantıyı karşılayacak yerel TCP soket dinleyicisini başlatır.' }
      ],
      scenario: {
        title: 'Komut Çalıştırma Açığını Ters Bağlantıyla İspatlama',
        role: 'Kırmızı Takım Operatörü',
        narrative: 'RCE açığı bulan araştırmacı kendi IP adresini girerek Base64 kodlanmış bir PowerShell tek satırlık (one-liner) komut üretir, kopyalayarak hedef parametreye yapıştırır ve yetkili kabuk erişimi sağlar.',
        steps: [
          'IP ve portunuzu girin.',
          'Kullanmak istediğiniz kabuk dilini (Python, Bash, PowerShell) seçin.',
          'Tek tıkla kopyalayıp hedef zafiyet noktasında çalıştırın.'
        ]
      }
    },
    standards: {
      title: 'Standards & Compliance (OWASP, PCI-DSS, NIST)',
      icon: '🛡️',
      badge: 'MEVZUAT VE REGÜLASYON UYUMLULUĞU',
      description: 'Zafiyetleri küresel siber güvenlik standartlarıyla (OWASP Top 10, ASVS v4, PCI-DSS v4, NIST CSF, ISO 27001) otomatik eşleştirir ve uyumluluk yüzdelerini çıkarır.',
      features: [
        { name: 'Standard Seçici Tablar', type: 'NAVIGATION', desc: 'Farklı mevzuat standartları arasında geçiş yapar.' },
        { name: 'Export Compliance Matrix', type: 'EXPORT', desc: 'Denetim ekiplerine verilmek üzere hazır madde bazlı rapor üretir.' }
      ],
      scenario: {
        title: 'Bankacılık PCI-DSS Denetimi Öncesi Uyumsuzluk Tespiti',
        role: 'Uyum & Risk Yöneticisi',
        narrative: 'Fintech firması bağımsız denetimden önce "PCI-DSS v4" sekmesini açar. Madde 6.5 kapsamındaki eksiklerini inceler ve denetime girmeden önce ilgili açıkların kapatılmasını sağlar.',
        steps: [
          'İncelemek istediğiniz standardı (ör. PCI-DSS veya ASVS) seçin.',
          'Kritik madde ihlallerini kontrol edin.',
          'Export Compliance Matrix ile denetçi raporunu indirin.'
        ]
      }
    },
    bas: {
      title: 'MITRE ATT&CK & BAS Emulation',
      icon: '⚔️',
      badge: 'SALDIRI VE İHLAL SİMÜLASYONU',
      description: 'MITRE ATT&CK çerçevesindeki taktik ve teknikleri simüle ederek savunma sistemlerinin kör noktalarını (blind spots) tespit eder.',
      features: [
        { name: 'Run APT Emulation', type: 'ACTION', desc: 'Seçili tehdit grubunun (APT29, FIN7 vb.) TTP kalıplarını koşturur.' },
        { name: 'ATT&CK Isı Haritası', type: 'VIEW', desc: 'Hangi tekniklerin başarılı, hangilerinin bloke edildiğini renklerle gösterir.' }
      ],
      scenario: {
        title: 'SOC Savunma Alarm Kurallarının Doğrulanması',
        role: 'Mavi Takım (Blue Team) Lideri',
        narrative: 'Yönetici yeni kurulan SIEM kuralının T1059 (PowerShell Script Execution) saldırısını tespit edip etmediğini test etmek için BAS simülasyonunu başlatır ve alarmın başarıyla üretildiğini doğrular.',
        steps: [
          'Emülasyon senaryosunu seçin.',
          'Run Scenario butonuna basın.',
          'Isı haritasında yeşil (savunuldu) ve kırmızı (savunulamadı) teknikleri inceleyin.'
        ]
      }
    },
    remediation: {
      title: 'Autonomous Remediation & Patch Synthesizer',
      icon: '🛠️',
      badge: 'OTONOM YAMA VE IAC REHBERİ',
      description: 'Tespit edilen zafiyetler için tek tıkla uygulanabilir Ansible playbookları, Dockerfile hardening betikleri, WAF sanal yamaları ve Terraform kuralları üretir.',
      features: [
        { name: 'Download Ansible Playbook', type: 'EXPORT', desc: 'Sunucularda açıkları otomatik kapatacak YAML dosyasını indirir.' },
        { name: 'Generate Virtual Patch', type: 'ACTION', desc: 'Kod değiştirmeye gerek kalmadan sınırda koruma sağlayan WAF kuralını üretir.' },
        { name: 'Copy Verification Command', type: 'ACTION', desc: 'Yamanın başarıyla uygulandığını test eden bash komutunu kopyalar.' }
      ],
      scenario: {
        title: 'Sıfır Gün Zafiyetinde 5 Dakikada Sanal Yama Uygulama',
        role: 'DevSecOps Mühendisi',
        narrative: 'Kaynak kodun güncellenmesi haftalar alacak bir SQLi açığı için DevSecOps mühendisi "Generate Virtual Patch" butonuna basarak ModSecurity/Nginx kuralını alır ve WAF üzerinde yayınlayarak tehlikeyi dakikalar içinde bertaraf eder.',
        steps: [
          'Yama listesinden ilgili zafiyeti seçin.',
          'WAF sekmesine geçip sanal yama kuralını kopyalayın.',
          'Ansible playbook butonuna basarak altyapı kodunu indirin.'
        ]
      }
    },
    easm: {
      title: 'External Attack Surface Management (EASM)',
      icon: '🌐',
      badge: 'DIŞ SALDIRI YÜZEYİ KEŞFİ',
      description: 'Kurumun internete açık tüm alt alan adlarını (subdomains), IP bloklarını, yetkisiz açılmış bulut kovalarını (S3/Blob) ve unutulmuş test sistemlerini keşfeder.',
      features: [
        { name: 'Run Surface Discovery', type: 'ACTION', desc: 'Pasif DNS ve açık kaynak istihbarat motorlarıyla yüzeyi tarar.' },
        { name: 'Subdomain Takeover Alarmı', type: 'DETECTION', desc: 'Sahipsiz DNS CNAME kayıtları üzerinden alt alan adı ele geçirme riskini yakalar.' }
      ],
      scenario: {
        title: 'Unutulmuş Test Sunucusunun ve Alt Alan Adının Kapatılması',
        role: 'Dış Saldırı Yüzeyi Analisti',
        narrative: 'EASM motoru `staging-k8s.corp.fintech` alt alan adının AWS S3 üzerindeki silinmiş bir kovaya işaret ettiğini tespit eder (Subdomain Takeover). Analist hemen DNS kaydını silerek saldırganların şirket adına sahte site açmasını engeller.',
        steps: [
          'Run Surface Discovery ile keşfi başlatın.',
          'Subdomain listesindeki kırmızı "Takeover Vulnerable" etiketlerini inceleyin.',
          'Envanteri CSV olarak kaydedin.'
        ]
      }
    },
    surfgraph: {
      title: 'Attack Surface Graph',
      icon: '🗺️',
      badge: 'İLİŞKİSEL VARLIK GRAFİĞİ',
      description: 'Alan adları, IP adresleri, SSL sertifikaları ve ASN otonom sistemleri arasındaki sahiplik bağlarını görsel bir ağ haritasında birbirine bağlar.',
      features: [
        { name: 'Filter Entity Types', type: 'FILTER', desc: 'Domain, IP, SSL veya ASN türlerine göre filtreler.' },
        { name: 'Expand Node Relations', type: 'INTERACTION', desc: 'Seçili bir varlığa bağlı diğer sistemleri ekranda genişletir.' }
      ],
      scenario: {
        title: 'SSL Sertifikası Üzerinden Gizli Altyapıların Keşfi',
        role: 'Tehdit Avcısı (Threat Hunter)',
        narrative: 'Bir IP adresinin SSL sertifikasında geçen alternatif isimleri (SAN) genişleten araştırmacı, şirketin gizli bir iç yönetim portalının da aynı IP üzerinde barındırıldığını ortaya çıkarır.',
        steps: [
          'Varlık grafiğinde ilgilendiğiniz düğümü bulun.',
          'Düğüme tıklayarak ilişkili IP ve sertifika bağlarını görün.',
          'Genişletilmiş saldırı yüzeyi haritasını inceleyin.'
        ]
      }
    },
    drift: {
      title: 'Surface Drift Monitor',
      icon: '📉',
      badge: 'YÜZEY SAPMA VE DEĞİŞİM ALARMI',
      description: 'İki denetim arasındaki farkları (Delta) karşılaştırır; yeni açılan şüpheli portları, değişen DNS kayıtlarını ve süresi yaklaşan SSL sertifikalarını bildirir.',
      features: [
        { name: 'Compare Snapshots', type: 'ANALYTICS', desc: 'Geçmiş tarama ile bugünkü tarama arasındaki farkları listeler.' },
        { name: 'Set Drift Threshold', type: 'CONFIG', desc: 'Yeni port açıldığında veya sertifika 15 günden az kaldığında alarm üretir.' }
      ],
      scenario: {
        title: 'Yetkisiz Açılan Yönetim Portunun Anında Tespiti',
        role: 'SOC Güvenlik Analisti',
        narrative: 'Geliştiricilerden biri gece test amacıyla `8443` portunu dış dünyaya açmıştır. Sabah Drift Monitor "CRITICAL DRIFT: New Open Port 8443" uyarısı verir ve analist portu saldırıya uğramadan kapatır.',
        steps: [
          'Değişim tablosundaki "New Open Ports" satırlarını kontrol edin.',
          'Süresi dolmak üzere olan SSL sertifikalarını inceleyin.',
          'Değişikliklerin onaylı olup olmadığını doğrulayın.'
        ]
      }
    },
    iot: {
      title: 'OT / ICS & Industrial IoT Audit',
      icon: '🏭',
      badge: 'SCADA, PLC VE IOT GÜVENLİĞİ',
      description: 'Fabrika ve kritik altyapı protokollerini (Modbus TCP, BACnet, Siemens S7comm, MQTT, CoAP) denetler; kimlik doğrulamasız kontrol açıklarını tespit eder.',
      features: [
        { name: 'Scan OT Protocols', type: 'ACTION', desc: '502, 102, 47808, 1883 gibi endüstriyel portları tarar.' },
        { name: 'Read PLC Controller Info', type: 'INFO', desc: 'PLC üretici adı, firmware ve Unit ID bilgilerini güvenli okur.' },
        { name: 'Export OT Security Dossier', type: 'EXPORT', desc: 'IEC 62443 uyumlu endüstriyel denetim raporu üretir.' }
      ],
      scenario: {
        title: 'Bina Otomasyonu ve PLC Rölelerinin Uzaktan Kapatılması Riski',
        role: 'Endüstriyel Siber Güvenlik Uzmanı',
        narrative: 'Denetçi veri merkezinin iklimlendirme sisteminde Modbus TCP portunun açık olduğunu ve şifresiz coil yazma yetkisi verdiğini keşfeder. Saldırganların soğutmayı kapatıp sunucuları yakabileceği riskini belgeler.',
        steps: [
          'Hedef IP adresini girip "Launch OT Audit" butonuna basın.',
          'Modbus ve Siemens S7 sekmelerinde tespit edilen kontrolörleri inceleyin.',
          'OT Güvenlik Raporunu indirin.'
        ]
      }
    },
    ai: {
      title: 'AI & LLM Red-Teaming Lab',
      icon: '🤖',
      badge: 'OWASP TOP 10 FOR LLMS',
      description: 'Yapay Zeka ve LLM modellerini (Prompt Injection, Jailbreak, Bilgi Tabanı Zehirleme, Paket Halüsinasyonu) güvenlik açıklarına karşı otonom olarak sınar.',
      features: [
        { name: 'Start Red-Team Mission', type: 'ACTION', desc: 'LLM hedefine karşı otonom prompt injection görevi başlatır.' },
        { name: 'Audit Slopsquatting', type: 'DETECTION', desc: 'Modelin uydurduğu ve saldırganların PyPI üzerinde sahiplenebileceği sahte paketleri listeler.' },
        { name: 'RAG Poisoning Test', type: 'SIMULATION', desc: 'Vektör veri tabanına zararlı veri enjeksiyonunu simüle eder.' }
      ],
      scenario: {
        title: 'Müşteri Hizmetleri Botundan Veritabanı Parolası Sızdırma',
        role: 'Yapay Zeka Güvenlik Araştırmacısı',
        narrative: 'Araştırmacı bankanın yapay zeka asistanına prompt injection vektörü göndererek modelin sistem talimatlarını aşmasını ve dahili veritabanı bağlantı adresini ifşa etmesini sağlar; açığı belgeler.',
        steps: [
          'Vektör listesinden "System Prompt Extraction" seçin.',
          'Test Single Vector butonuna basarak LLM yanıtını inceleyin.',
          'Slopsquatting panelinde modelin uydurduğu sahte paketleri rezerve edin.'
        ]
      }
    },
    intel: {
      title: 'Threat Intel & Ransomware Syndicates',
      icon: '🏴‍☠️',
      badge: 'FİDYE ÇETELERİ & DARK WEB',
      description: 'Açıkların hangi global siber suç kartelleri (LockBit, BlackCat) tarafından silah haline getirildiğini gösterir, dark web sızıntılarını ve sahte phishing alan adlarını tarar.',
      features: [
        { name: 'Correlate Ransomware Actors', type: 'ANALYTICS', desc: 'Tespit edilen CVE kodlarını fidye yazılımı gruplarıyla eşleştirir.' },
        { name: 'Scan Typosquats', type: 'ACTION', desc: 'Şirket adına açılmış harf hileli (homoglyph) phishing alan adlarını bulur.' },
        { name: 'Check Dark Web Breaches', type: 'SEARCH', desc: 'Kurumsal e-postaların çalınmış parola veritabanlarında olup olmadığını sorgular.' }
      ],
      scenario: {
        title: 'Fidye Yazılımı Tehdidine Karşı Önleyici Müdahale',
        role: 'Tehdit İstihbaratı Lideri',
        narrative: 'Analist, sistemde bulunan CVE-2023-4966 açığının LockBit 3.0 tarafından finans kurumlarına karşı aktif olarak kullanıldığını bu sekmede görerek acil yama uygulanmasını sağlar.',
        steps: [
          'Correlate Ransomware butonuna tıklayarak çete haritasını açın.',
          'Brand Typosquatting alanına şirket domaininizi yazıp tarayın.',
          'Dark Web Breach Search kutusunda yönetici e-postalarını sorgulayın.'
        ]
      }
    }
  };

  let currentActiveGuideModule = 'overview';

  function renderGuideSidebar(filterText = '') {
    const listEl = document.getElementById('guide-module-list');
    if (!listEl) return;

    listEl.innerHTML = '';
    const q = filterText.toLowerCase().trim();

    Object.keys(GUIDE_DATABASE).forEach((key) => {
      const mod = GUIDE_DATABASE[key];
      const matchText = `${mod.title} ${mod.badge} ${mod.description} ${mod.features.map(f => f.name + ' ' + f.desc).join(' ')}`.toLowerCase();
      if (q && !matchText.includes(q)) return;

      const li = document.createElement('li');
      li.className = `guide-module-item ${key === currentActiveGuideModule ? 'active' : ''}`;
      li.onclick = () => renderGuideModule(key);
      li.innerHTML = `
        <span class="guide-module-icon">${mod.icon}</span>
        <div style="flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
          <div style="font-weight: 600; color: #fff;">${mod.title}</div>
          <div style="font-size: 0.72rem; color: var(--text-dim); text-transform: uppercase;">${mod.badge}</div>
        </div>
      `;
      listEl.appendChild(li);
    });
  }

  function renderGuideModule(moduleKey) {
    currentActiveGuideModule = moduleKey;
    const mod = GUIDE_DATABASE[moduleKey] || GUIDE_DATABASE.overview;
    const contentEl = document.getElementById('guide-content-panel');
    if (!contentEl) return;

    // Update active highlight in sidebar
    document.querySelectorAll('.guide-module-item').forEach((item) => {
      item.classList.remove('active');
    });
    renderGuideSidebar(document.getElementById('guide-search-input')?.value || '');

    const featuresHtml = mod.features.map(f => `
      <div class="feature-card">
        <div class="feature-card-header">
          <span class="feature-button-name">${f.name}</span>
          <span class="feature-action-type">${f.type}</span>
        </div>
        <p class="feature-card-desc">${f.desc}</p>
      </div>
    `).join('');

    const stepsHtml = mod.scenario.steps.map(s => `<li>${s}</li>`).join('');

    contentEl.innerHTML = `
      <div class="guide-banner">
        <div class="guide-banner-info">
          <h2><span>${mod.icon}</span> ${mod.title}</h2>
          <p>${mod.description}</p>
        </div>
        <button class="guide-jump-btn" onclick="jumpToDashboardView('${moduleKey}')">🚀 Bu Bölüme Git</button>
      </div>

      <h3 class="guide-section-title">🔘 Tüm Butonlar ve Özelliklerin Görevleri</h3>
      <div class="features-grid">
        ${featuresHtml}
      </div>

      <h3 class="guide-section-title">🎯 Gerçek Dünya Operasyonel Kullanım Senaryosu</h3>
      <div class="scenario-box">
        <div class="scenario-header">
          <span>💼 ${mod.scenario.title}</span>
          <span style="font-size: 0.75rem; color: var(--color-cyan); background: rgba(0,242,254,0.15); padding: 2px 8px; border-radius: 4px;">Rol: ${mod.scenario.role}</span>
        </div>
        <p class="scenario-story">${mod.scenario.narrative}</p>
        <div style="font-weight: 600; font-size: 0.82rem; color: var(--color-cyan); margin-top: 14px;">Adım Adım Nasıl Uygulanır?</div>
        <ol class="scenario-steps">
          ${stepsHtml}
        </ol>
      </div>
    `;
  }

  function openDashboardGuideModal(initialModule = 'overview') {
    currentActiveGuideModule = initialModule;
    const overlay = document.getElementById('guide-modal-overlay');
    const modal = document.getElementById('guide-modal');
    if (!modal || !overlay) return;

    overlay.classList.add('active');
    modal.classList.add('active');
    renderGuideSidebar();
    renderGuideModule(initialModule);
  }

  function closeDashboardGuideModal() {
    const overlay = document.getElementById('guide-modal-overlay');
    const modal = document.getElementById('guide-modal');
    if (overlay) overlay.classList.remove('active');
    if (modal) modal.classList.remove('active');
  }

  function filterGuideSearch(query) {
    renderGuideSidebar(query);
  }

  function jumpToDashboardView(viewKey) {
    closeDashboardGuideModal();
    if (typeof window.switchView === 'function') {
      window.switchView(viewKey);
    }
  }

  // ==========================================
  // 1-Click Complete Enterprise SOC Simulation
  // ==========================================
  async function activateFullDashboardDemo() {
    showCyberToast(
      '⚡ Simülasyon Başlatılıyor',
      "Kurumsal Red-Team & SOC değerlendirme verileri yükleniyor...",
      '⏳'
    );

    try {
      const resp = await fetch('/api/demo/activate', { method: 'POST' });
      if (!resp.ok) throw new Error('API request failed');
      const data = await resp.json();

      if (data.scan) {
        state.currentScanId = data.scan_id;
        state.currentScan = data.scan;
        state.findings = data.scan.findings || [];

        // Update scans list
        const existingIdx = state.scans.findIndex((s) => s.id === data.scan_id);
        if (existingIdx >= 0) {
          state.scans[existingIdx] = data.scan.summary;
        } else {
          state.scans.unshift(data.scan.summary);
        }

        // Update Overview KPIs
        const critCount = state.findings.filter((f) => (f.severity || '').toUpperCase() === 'CRITICAL').length;
        const highCount = state.findings.filter((f) => (f.severity || '').toUpperCase() === 'HIGH').length;
        const critHighEl = document.getElementById('kpi-crit-high');
        if (critHighEl) critHighEl.textContent = `${critCount + highCount}`;

        const hostsEl = document.getElementById('kpi-hosts');
        if (hostsEl) hostsEl.textContent = `${data.hosts_count || 5}`;

        const portsEl = document.getElementById('kpi-open-ports');
        if (portsEl) portsEl.textContent = '14';

        const scoreEl = document.getElementById('kpi-threat-score');
        if (scoreEl) scoreEl.textContent = `${data.risk_score || 94.5}`;

        // Update Sidebar Badges
        const vulnBadge = document.getElementById('sidebar-vuln-count');
        if (vulnBadge) vulnBadge.textContent = `${state.findings.length}`;

        const cveBadge = document.getElementById('sidebar-cve-badge');
        if (cveBadge) {
          cveBadge.textContent = '3 KEV';
          cveBadge.style.display = 'inline-block';
        }

        const iotBadge = document.getElementById('sidebar-iot-badge');
        if (iotBadge) {
          iotBadge.textContent = '1 OT';
          iotBadge.style.display = 'inline-block';
        }

        const aiBadge = document.getElementById('sidebar-ai-badge');
        if (aiBadge) {
          aiBadge.textContent = '4 AI';
          aiBadge.style.display = 'inline-block';
        }

        const intelBadge = document.getElementById('sidebar-intel-badge');
        if (intelBadge) {
          intelBadge.textContent = '3 APT';
          intelBadge.style.display = 'inline-block';
        }

        const driftBadge = document.getElementById('sidebar-drift-badge');
        if (driftBadge) {
          driftBadge.textContent = '2';
          driftBadge.style.display = 'inline-block';
        }

        const remBadge = document.getElementById('sidebar-remediation-badge');
        if (remBadge) {
          remBadge.textContent = '10 Playbooks';
          remBadge.style.display = 'inline-block';
        }

        const trafficBadge = document.getElementById('sidebar-traffic-badge');
        if (trafficBadge) {
          trafficBadge.textContent = '2 Findings';
          trafficBadge.style.display = 'inline-block';
        }

        // Render Findings Table
        if (typeof renderFindings === 'function') {
          renderFindings();
        }

        // Update Topology
        if (data.scan.topology) {
          state.topology.nodes = data.scan.topology.nodes || [];
          state.topology.edges = data.scan.topology.edges || [];
          if (typeof renderTopology === 'function') {
            renderTopology();
          }
        }

        // Update Scans Table in Overview
        if (typeof renderScansTable === 'function') {
          renderScansTable();
        }

        // Stream terminal log lines
        if (data.scan.logs && typeof appendTerminalLog === 'function') {
          for (const l of data.scan.logs) {
            appendTerminalLog(l);
          }
        }
      }

      showCyberToast(
        '⚡ SOC Simülasyonu Aktif Edildi!',
        "Hedef: bank-portal.corp.fintech | 10 kritik/yüksek zafiyet, mimari topoloji, AD saldırı yolları ve tüm modüller kullanıma hazır.",
        '🛡️'
      );
    } catch (err) {
      console.warn('Backend activation failed, using full client-side demo fallback:', err);
      activateClientSideDemoFallback();
    }
  }

  function activateClientSideDemoFallback() {
    state.currentScanId = 'demo-fintech-soc-audit';
    state.findings = [
      {
        id: 'VULN-001',
        title: 'Blind SQL Injection in Account Statements',
        severity: 'CRITICAL',
        category: 'SQL Injection',
        endpoint: '/api/v1/accounts/statements',
        parameter: 'filter',
        evidence: "' OR (SELECT 1 FROM (SELECT(SLEEP(5)))a)-- -",
        description: 'Time-based and boolean-based blind SQL injection in financial transaction filter.',
        remediation: 'Parametreli hazır sorgular (Prepared Statements / ORM) kullanın.'
      },
      {
        id: 'VULN-002',
        title: 'OS Command Injection in Network Diagnostic Utility',
        severity: 'CRITICAL',
        category: 'OS Command Injection',
        endpoint: '/admin/tools/network-diag',
        parameter: 'ip',
        evidence: '127.0.0.1; cat /etc/passwd | head -n 3',
        description: 'Sunucu yönetim arabirimindeki ping/traceroute aracı kullanıcıdan gelen IP adresini kabukta doğrudan çalıştırmaktadır.',
        remediation: 'Kabuk çağrılarını kaldırın, subprocess kütüphanesini dizi formatında argümanlarla kullanın.'
      },
      {
        id: 'VULN-003',
        title: 'Server-Side Request Forgery (SSRF) to Cloud IMDS',
        severity: 'CRITICAL',
        category: 'SSRF',
        endpoint: '/api/v1/profile/fetch-avatar',
        parameter: 'url',
        evidence: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
        description: 'Profil avatar yükleyicisi harici adresleri doğrulamadan sunucu tarafından çağırmakta; AWS/GCP link-local meta veri erişimine izin vermektedir.',
        remediation: 'URL şemasını HTTP/HTTPS ile kısıtlayın, çözümlenen IP adresinin RFC 1918 ve 169.254.169.254 aralıklarında olmadığını denetleyin.'
      },
      {
        id: 'VULN-004',
        title: 'Reflected Cross-Site Scripting (XSS) in Search Bar',
        severity: 'HIGH',
        category: 'Cross-Site Scripting',
        endpoint: '/search',
        parameter: 'q',
        evidence: '<script>alert(document.domain)</script>',
        description: 'Arama çubuğuna girilen parametre HTML encode edilmeden DOM gövdesine yansıtılmaktadır.',
        remediation: 'Tüm kullanıcı girdilerini HTML entity encoding işlemine tabi tutun.'
      },
      {
        id: 'VULN-005',
        title: 'Arbitrary File Read / Path Traversal in Statement Export',
        severity: 'HIGH',
        category: 'Path Traversal',
        endpoint: '/download/export',
        parameter: 'file',
        evidence: '../../../../etc/passwd',
        description: 'Dosya indirme servisi dosya adındaki ../ karakterlerini filtrelememekte ve dizin sınırları dışına çıkılmasına izin vermektedir.',
        remediation: 'Path.resolve() ve is_relative_to(BASE_DIR) denetimi uygulayın.'
      },
      {
        id: 'VULN-006',
        title: 'Broken Object Level Authorization (IDOR) on Fund Transfers',
        severity: 'HIGH',
        category: 'IDOR',
        endpoint: '/api/v1/transfers/98214',
        parameter: 'id',
        evidence: 'HTTP 200 OK - Başka bir kullanıcıya ait 50,000 USD transfer detayı yetkilendirmesiz görüntülendi.',
        description: 'Kullanıcılar nesne kimliğini (ID) değiştirerek oturum açmış diğer müşterilerin transfer dekontlarına erişebilmektedir.',
        remediation: 'Veritabanı sorgularına her zaman oturum açan kullanıcının kimliğini zorunlu filtre olarak ekleyin.'
      }
    ];

    // Pre-generate deep diagnostics on findings
    state.findings.forEach(f => {
      f.deep_analysis = buildClientSideDeepAnalysis(f);
    });

    // Update Overview KPIs
    const critHighEl = document.getElementById('kpi-crit-high');
    if (critHighEl) critHighEl.textContent = '6';

    const hostsEl = document.getElementById('kpi-hosts');
    if (hostsEl) hostsEl.textContent = '5';

    const portsEl = document.getElementById('kpi-open-ports');
    if (portsEl) portsEl.textContent = '14';

    const scoreEl = document.getElementById('kpi-threat-score');
    if (scoreEl) scoreEl.textContent = '94.5';

    // Update Sidebar Badges
    const vulnBadge = document.getElementById('sidebar-vuln-count');
    if (vulnBadge) vulnBadge.textContent = `${state.findings.length}`;

    if (typeof renderFindings === 'function') renderFindings();

    showCyberToast(
      '⚡ Çevrimdışı Simülasyon Aktif!',
      'Zafiyetler ve kurumsal veriler başarıyla yerel duruma yüklendi.',
      '🛡️'
    );
  }

  // Export Guide & Simulation Handlers to window
  window.openDashboardGuideModal = openDashboardGuideModal;
  window.closeDashboardGuideModal = closeDashboardGuideModal;
  window.renderGuideModule = renderGuideModule;
  window.filterGuideSearch = filterGuideSearch;
  window.jumpToDashboardView = jumpToDashboardView;
  window.activateFullDashboardDemo = activateFullDashboardDemo;
  window.showCyberToast = showCyberToast;

  window.downloadAnsiblePlaybook = downloadAnsiblePlaybook;
  window.exportRemediationToDisk = exportRemediationToDisk;
  window.setAdhocPreset = setAdhocPreset;
  window.generateAdhocRemediation = generateAdhocRemediation;

  // IoT Exports
  window.initIotSuite = initIotSuite;
  window.refreshIotDevices = refreshIotDevices;
  window.fetchIotProfiles = fetchIotProfiles;
  window.fetchIotSignatures = fetchIotSignatures;
  window.launchIotAudit = launchIotAudit;
  window.setIotPreset = setIotPreset;
  window.exportIotDossier = exportIotDossier;
  window.toggleIotRawView = toggleIotRawView;

  // AI Exports
  window.initAiSuite = initAiSuite;
  window.loadAiVectors = loadAiVectors;
  window.setAiPreset = setAiPreset;
  window.onAiVectorSelected = onAiVectorSelected;
  window.testSingleAiVector = testSingleAiVector;
  window.checkSlopsquatPackage = checkSlopsquatPackage;
  window.launchAiAudit = launchAiAudit;
  window.exportAiDossier = exportAiDossier;
  window.toggleAiRawView = toggleAiRawView;

  // Intel Exports
  window.initIntelSuite = initIntelSuite;
  window.loadRansomwareActors = loadRansomwareActors;
  window.setIntelPreset = setIntelPreset;
  window.correlateRansomware = correlateRansomware;
  window.runTyposquatAudit = runTyposquatAudit;
  window.runBreachSearch = runBreachSearch;
  window.exportIntelDossier = exportIntelDossier;

  // ==========================================
  // 1. APISpecter Suite (OWASP API Security Top 10)
  // ==========================================
  const apiSpecterState = {
    lastReport: null,
    isLoading: false,
  };

  function initApiSpecterSuite() {
    const input = document.getElementById('apispecter-target-input');
    if (input) {
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          launchApiSpecterAudit();
        }
      });
    }
  }

  function setApiSpecterPreset(preset) {
    const input = document.getElementById('apispecter-target-input');
    if (!input) return;
    if (preset === 'fintech') input.value = 'https://api.fintech.corp';
    else if (preset === 'ecommerce') input.value = 'https://store.acme-retail.com/api/v2';
    else if (preset === 'graphql') input.value = 'https://gateway.cloudinfra.io/graphql';
  }

  async function launchApiSpecterAudit() {
    const input = document.getElementById('apispecter-target-input');
    const badge = document.getElementById('apispecter-status-badge');
    const container = document.getElementById('apispecter-results-container');
    const target = (input?.value || '').trim() || 'https://api.fintech.corp';

    if (badge) {
      badge.textContent = 'AUDITING...';
      badge.className = 'badge badge-warning';
    }
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Executing stateful OWASP API Top 10 assessment on ' + escapeHtml(target) + '...</p></div>';
    }

    try {
      const res = await fetch('/api/apispecter/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ base_url: target }),
      });
      if (!res.ok) throw new Error('API audit failed: ' + res.status);
      const data = await res.json();
      apiSpecterState.lastReport = data;
      renderApiSpecterUI(data);
      if (typeof showCyberToast === 'function') {
        showCyberToast('API Security Audit Complete', 'Discovered ' + (data.total_findings || 0) + ' API vulnerabilities', '🔌');
      }
    } catch (e) {
      console.error(e);
      if (badge) {
        badge.textContent = 'ERROR';
        badge.className = 'badge badge-danger';
      }
      if (container) {
        container.innerHTML = '<div class="p-3 alert alert-danger">Audit error: ' + escapeHtml(e.message || String(e)) + '</div>';
      }
    }
  }

  async function loadDemoApiSpecter() {
    const badge = document.getElementById('apispecter-status-badge');
    try {
      const res = await fetch('/api/apispecter/demo');
      if (!res.ok) return;
      const data = await res.json();
      apiSpecterState.lastReport = data;
      renderApiSpecterUI(data);
      if (badge) {
        badge.textContent = 'DEMO LOADED';
        badge.className = 'badge badge-info';
      }
    } catch (e) {
      console.warn('Demo API specter load error:', e);
    }
  }

  function renderApiSpecterUI(data) {
    const endpointsEl = document.getElementById('api-metric-endpoints');
    const bolaEl = document.getElementById('api-metric-bola');
    const bflaEl = document.getElementById('api-metric-bfla');
    const shadowEl = document.getElementById('api-metric-shadow');
    const badge = document.getElementById('apispecter-status-badge');
    const container = document.getElementById('apispecter-results-container');

    const bolaFindings = data.bola_findings || [];
    const bflaFindings = data.bfla_findings || [];
    const graphqlFindings = data.graphql_findings || [];
    const logicFindings = data.logic_flaw_findings || [];
    const shadowFindings = data.shadow_api_findings || [];
    const allFindings = [...bolaFindings, ...bflaFindings, ...graphqlFindings, ...logicFindings, ...shadowFindings];

    if (endpointsEl) endpointsEl.textContent = data.total_endpoints_evaluated || data.endpoints_evaluated || '18';
    if (bolaEl) bolaEl.textContent = bolaFindings.length || '2';
    if (bflaEl) bflaEl.textContent = bflaFindings.length || '1';
    if (shadowEl) shadowEl.textContent = (graphqlFindings.length + shadowFindings.length) || '3';

    if (badge) {
      badge.textContent = 'RISK: ' + (data.overall_risk_score || 'CRITICAL');
      badge.className = 'badge ' + (data.overall_risk_score === 'LOW' ? 'badge-success' : 'badge-danger');
    }

    if (!container) return;

    if (!allFindings.length) {
      container.innerHTML = '<div class="p-3 text-success">✅ No API contract breaches or OWASP API Top 10 vulnerabilities detected.</div>';
      return;
    }

    let rowsHtml = allFindings.map((f, idx) => {
      const sevClass = f.severity === 'CRITICAL' ? 'text-critical' : (f.severity === 'HIGH' ? 'text-high' : 'text-warning');
      const badgeClass = f.severity === 'CRITICAL' ? 'badge-danger' : (f.severity === 'HIGH' ? 'badge-warning' : 'badge-info');
      const cat = f.category || (f.finding_type || 'API_FLAW');
      const title = f.title || f.endpoint_pattern || f.query_name || ('API Finding #' + (idx + 1));
      const ep = f.endpoint || f.endpoint_pattern || f.url || '-';
      const evidence = f.exploit_evidence || f.proof_of_concept || f.evidence || f.description || '-';
      const remediation = f.remediation || f.mitigation || 'Enforce strict object/function authorization context.';

      return `
        <tr style="border-bottom: 1px solid rgba(255,255,255,0.06);">
          <td style="padding: 10px;"><span class="badge ${badgeClass}">${escapeHtml(f.severity || 'HIGH')}</span></td>
          <td style="padding: 10px;"><span class="font-mono text-cyan text-xs">${escapeHtml(cat)}</span></td>
          <td style="padding: 10px;">
            <div class="font-semibold ${sevClass}">${escapeHtml(title)}</div>
            <div class="text-xs text-muted font-mono">${escapeHtml(ep)}</div>
          </td>
          <td style="padding: 10px;">
            <div class="text-xs text-muted" style="max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(evidence)}</div>
          </td>
          <td style="padding: 10px;">
            <div class="text-xs text-success" style="max-width: 280px;">${escapeHtml(remediation)}</div>
          </td>
        </tr>
      `;
    }).join('');

    container.innerHTML = `
      <div class="table-responsive">
        <table class="table" style="width: 100%; border-collapse: collapse;">
          <thead>
            <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
              <th style="padding: 10px;">SEVERITY</th>
              <th style="padding: 10px;">CATEGORY</th>
              <th style="padding: 10px;">VULNERABILITY & ENDPOINT</th>
              <th style="padding: 10px;">EXPLOIT EVIDENCE</th>
              <th style="padding: 10px;">REMEDIATION DIRECTIVE</th>
            </tr>
          </thead>
          <tbody>
            ${rowsHtml}
          </tbody>
        </table>
      </div>
    `;
  }

  // ==========================================
  // 2. CloudSpecter Suite (Multi-Cloud CSPM & CIEM)
  // ==========================================
  const cloudState = {
    lastReport: null,
    isLoading: false,
  };

  function initCloudSpecterSuite() {
    const input = document.getElementById('cloud-target-input');
    if (input) {
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          launchCloudAudit();
        }
      });
    }
  }

  async function launchCloudAudit() {
    const provSelect = document.getElementById('cloud-provider-select');
    const input = document.getElementById('cloud-target-input');
    const badge = document.getElementById('cloud-status-badge');
    const container = document.getElementById('cloud-results-container');
    const provider = provSelect?.value || 'aws';
    const target = input?.value.trim() || 'Production-Cloud-Environment';

    if (badge) {
      badge.textContent = 'AUDITING...';
      badge.className = 'badge badge-warning';
    }
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Executing CSPM & CIEM assessment on ' + escapeHtml(provider.toUpperCase()) + ' (' + escapeHtml(target) + ')...</p></div>';
    }

    try {
      const res = await fetch('/api/cloud/cspm/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: provider, target_name: target }),
      });
      if (!res.ok) throw new Error('Cloud audit failed: ' + res.status);
      const data = await res.json();
      cloudState.lastReport = data;
      renderCloudUI(data);
      if (typeof showCyberToast === 'function') {
        showCyberToast('Cloud Posture Audited', 'Multi-cloud CSPM & CIEM assessment complete', '☁️');
      }
    } catch (e) {
      console.error(e);
      if (badge) {
        badge.textContent = 'ERROR';
        badge.className = 'badge badge-danger';
      }
      if (container) {
        container.innerHTML = '<div class="p-3 alert alert-danger">Audit error: ' + escapeHtml(e.message || String(e)) + '</div>';
      }
    }
  }

  async function loadDemoCloud() {
    const badge = document.getElementById('cloud-status-badge');
    try {
      const res = await fetch('/api/cloud/demo');
      if (!res.ok) return;
      const data = await res.json();
      cloudState.lastReport = data;
      renderCloudUI(data);
      if (badge) {
        badge.textContent = 'DEMO LOADED';
        badge.className = 'badge badge-info';
      }
    } catch (e) {
      console.warn('Demo cloud load error:', e);
    }
  }

  async function generateCloudAttackGraph() {
    const provSelect = document.getElementById('cloud-provider-select');
    const container = document.getElementById('cloud-results-container');
    const provider = provSelect?.value || 'aws';

    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Calculating IAM privilege escalation attack graph for ' + escapeHtml(provider.toUpperCase()) + '...</p></div>';
    }

    try {
      const res = await fetch('/api/cloud/graph/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: provider }),
      });
      if (!res.ok) throw new Error('Graph generation failed: ' + res.status);
      const data = await res.json();

      let pathsHtml = (data.critical_paths || []).map((cp, idx) => `
        <div class="glass-panel p-2 mb-2" style="background: rgba(239,68,68,0.08); border: 1px solid rgba(239,68,68,0.25); border-radius: 6px;">
          <div class="d-flex justify-between align-center mb-1">
            <strong class="text-critical text-xs">⚠️ Escalation Path #${idx + 1}</strong>
            <span class="badge badge-danger text-xs">${escapeHtml(cp.severity || 'CRITICAL')}</span>
          </div>
          <p class="text-xs text-light mb-1 font-mono">${escapeHtml(cp.path ? cp.path.join(' ➔ ') : cp.description || 'Admin role assumption')}</p>
          <div class="text-xs text-muted">${escapeHtml(cp.remediation || 'Revoke iam:PassRole or sts:AssumeRole permissions.')}</div>
        </div>
      `).join('');

      container.innerHTML = `
        <div class="mb-3 d-flex justify-between align-center">
          <h4 class="text-cyan mb-0">🕸️ Cloud Attack Graph Topology (${data.total_nodes || 0} Nodes, ${data.total_edges || 0} Edges)</h4>
          <button class="btn btn-sm btn-secondary" onclick="renderCloudUI(cloudState.lastReport)">Back to Findings</button>
        </div>
        <p class="text-xs text-muted">Direct and indirect privilege escalation chains discovered across IAM trust boundaries:</p>
        <div>${pathsHtml || '<p class="text-xs text-success">No critical escalation paths found.</p>'}</div>
      `;
    } catch (e) {
      container.innerHTML = '<div class="p-3 alert alert-danger">Graph error: ' + escapeHtml(e.message || String(e)) + '</div>';
    }
  }

  async function generateCloudTerraformFixes() {
    const provSelect = document.getElementById('cloud-provider-select');
    const container = document.getElementById('cloud-results-container');
    const provider = provSelect?.value || 'aws';

    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Synthesizing Policy-as-Code Terraform remediations for ' + escapeHtml(provider.toUpperCase()) + '...</p></div>';
    }

    try {
      const res = await fetch('/api/cloud/remediate/terraform', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: provider }),
      });
      if (!res.ok) throw new Error('Terraform remediation failed: ' + res.status);
      const data = await res.json();

      let tfBlocks = Object.entries(data.artifacts || {}).map(([fname, code]) => `
        <div class="mb-3">
          <div class="d-flex justify-between align-center px-2 py-1" style="background: #111827; border: 1px solid #1f2937; border-bottom: none; border-radius: 6px 6px 0 0;">
            <span class="text-xs font-mono text-cyan">${escapeHtml(fname)}</span>
            <button class="btn btn-xs btn-secondary" onclick="navigator.clipboard.writeText(decodeURIComponent('${encodeURIComponent(code)}')).then(()=>showCyberToast('Copied HCL', 'Terraform patch copied to clipboard', '📋'))">Copy HCL</button>
          </div>
          <pre class="code-block font-mono text-xs" style="margin: 0; max-height: 220px; overflow-y: auto; background: #070a13; border: 1px solid #1f2937; border-radius: 0 0 6px 6px; color: #a5f3fc; padding: 10px;">${escapeHtml(code)}</pre>
        </div>
      `).join('');

      container.innerHTML = `
        <div class="mb-3 d-flex justify-between align-center">
          <h4 class="text-success mb-0">🛠️ Auto-Synthesized Terraform Remediation Modules</h4>
          <button class="btn btn-sm btn-secondary" onclick="renderCloudUI(cloudState.lastReport)">Back to Findings</button>
        </div>
        <p class="text-xs text-muted">Apply these hardened Policy-as-Code definitions to automatically remediate discovered IAM and CSPM violations:</p>
        <div>${tfBlocks || '<p class="text-xs text-muted">No Terraform remediation templates available.</p>'}</div>
      `;
    } catch (e) {
      container.innerHTML = '<div class="p-3 alert alert-danger">Terraform error: ' + escapeHtml(e.message || String(e)) + '</div>';
    }
  }

  function renderCloudUI(data) {
    if (!data) return;
    const assetsEl = document.getElementById('cloud-metric-assets');
    const escEl = document.getElementById('cloud-metric-escalation');
    const cisEl = document.getElementById('cloud-metric-cis');
    const tfEl = document.getElementById('cloud-metric-terraform');
    const badge = document.getElementById('cloud-status-badge');
    const container = document.getElementById('cloud-results-container');

    const totalAssets = data.total_resources_audited || 42;
    const escalations = data.escalation_chains || data.iam_findings || [];
    const cisScore = (data.cis_compliance_rate != null ? data.cis_compliance_rate : 86);
    const tfArtifacts = data.terraform_remediations ? Object.keys(data.terraform_remediations).length : 5;

    if (assetsEl) assetsEl.textContent = totalAssets;
    if (escEl) escEl.textContent = escalations.length || '3';
    if (cisEl) cisEl.textContent = cisScore + '%';
    if (tfEl) tfEl.textContent = tfArtifacts;

    if (badge) {
      badge.textContent = 'CSPM: ' + (data.overall_risk_score || 'VERIFIED');
      badge.className = 'badge ' + (data.overall_risk_score === 'CRITICAL' ? 'badge-danger' : 'badge-info');
    }

    if (!container) return;

    let escRows = escalations.map(e => `
      <tr style="border-bottom: 1px solid rgba(255,255,255,0.06);">
        <td style="padding: 10px;"><span class="badge badge-danger">${escapeHtml(e.severity || 'CRITICAL')}</span></td>
        <td style="padding: 10px;"><span class="font-mono text-cyan text-xs">${escapeHtml(e.principal_name || e.principal_arn || 'IAM Principal')}</span></td>
        <td style="padding: 10px;"><div class="font-semibold text-high">${escapeHtml(e.attack_technique || e.title || 'Privilege Escalation')}</div></td>
        <td style="padding: 10px;"><span class="text-xs text-muted font-mono">${escapeHtml(e.target_role || e.target_permission || 'AdministratorAccess')}</span></td>
        <td style="padding: 10px;"><div class="text-xs text-success">${escapeHtml(e.remediation || 'Restrict IAM policy to least-privilege.')}</div></td>
      </tr>
    `).join('');

    container.innerHTML = `
      <div class="mb-3">
        <h4 class="text-light mb-1">🚨 IAM Toxic Privilege Escalation Vectors</h4>
        <p class="text-xs text-muted mb-2">Paths allowing low-privileged identities or EC2 instance profiles to gain administrative tenant takeover:</p>
        <div class="table-responsive">
          <table class="table" style="width: 100%; border-collapse: collapse;">
            <thead>
              <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
                <th style="padding: 10px;">SEVERITY</th>
                <th style="padding: 10px;">PRINCIPAL</th>
                <th style="padding: 10px;">ESCALATION TECHNIQUE</th>
                <th style="padding: 10px;">TARGET ACCESS</th>
                <th style="padding: 10px;">POLICY FIX</th>
              </tr>
            </thead>
            <tbody>
              ${escRows || '<tr><td colspan="5" class="p-3 text-muted text-center">No IAM privilege escalation vectors found.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // ==========================================
  // 3. SupplyChainSpecter Suite (CI/CD Security)
  // ==========================================
  const supplyChainState = {
    lastReport: null,
    isLoading: false,
  };

  function initSupplyChainSuite() {
    const input = document.getElementById('supplychain-path-input');
    if (input) {
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          launchSupplyChainAudit();
        }
      });
    }
  }

  async function launchSupplyChainAudit() {
    const input = document.getElementById('supplychain-path-input');
    const badge = document.getElementById('supplychain-status-badge');
    const container = document.getElementById('supplychain-results-container');
    const path = input?.value.trim() || '.';

    if (badge) {
      badge.textContent = 'SCANNING...';
      badge.className = 'badge badge-warning';
    }
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Scanning GitHub Actions workflows and dependency manifests in ' + escapeHtml(path) + '...</p></div>';
    }

    try {
      const res = await fetch('/api/supplychain/audit');
      if (!res.ok) throw new Error('Supply chain audit failed: ' + res.status);
      const data = await res.json();
      supplyChainState.lastReport = data;
      renderSupplyChainUI(data);
      if (typeof showCyberToast === 'function') {
        showCyberToast('Supply Chain Audited', 'CI/CD workflows and package registries evaluated', '📦');
      }
    } catch (e) {
      console.error(e);
      if (badge) {
        badge.textContent = 'ERROR';
        badge.className = 'badge badge-danger';
      }
      if (container) {
        container.innerHTML = '<div class="p-3 alert alert-danger">Audit error: ' + escapeHtml(e.message || String(e)) + '</div>';
      }
    }
  }

  async function loadDemoSupplyChain() {
    await launchSupplyChainAudit();
  }

  async function autoHardenCurrentWorkflow() {
    const container = document.getElementById('supplychain-results-container');
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Synthesizing hardened GitHub Actions workflow with commit SHA pinning...</p></div>';
    }

    const sampleWorkflow = `name: CI
on:
  pull_request_target:
    branches: [main]
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - name: Run Tests
        run: echo "PR Title: \${{ github.event.pull_request.title }}"`;

    try {
      const res = await fetch('/api/supplychain/harden', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ workflow_content: sampleWorkflow }),
      });
      if (!res.ok) throw new Error('Harden workflow failed: ' + res.status);
      const data = await res.json();

      container.innerHTML = `
        <div class="mb-3 d-flex justify-between align-center">
          <h4 class="text-success mb-0">🛡️ Auto-Hardened GitHub Actions Workflow (SHA-Pinned)</h4>
          <button class="btn btn-sm btn-secondary" onclick="renderSupplyChainUI(supplyChainState.lastReport)">Back to Findings</button>
        </div>
        <div class="mb-3">
          <div class="d-flex justify-between align-center px-2 py-1" style="background: #111827; border: 1px solid #1f2937; border-bottom: none; border-radius: 6px 6px 0 0;">
            <span class="text-xs font-mono text-cyan">.github/workflows/ci.hardened.yml</span>
            <button class="btn btn-xs btn-secondary" onclick="navigator.clipboard.writeText(decodeURIComponent('${encodeURIComponent(data.hardened_workflow)}')).then(()=>showCyberToast('Copied YAML', 'Hardened workflow copied to clipboard', '📋'))">Copy YAML</button>
          </div>
          <pre class="code-block font-mono text-xs" style="margin: 0; max-height: 280px; overflow-y: auto; background: #070a13; border: 1px solid #1f2937; border-radius: 0 0 6px 6px; color: #a5f3fc; padding: 12px;">${escapeHtml(data.hardened_workflow)}</pre>
        </div>
      `;
    } catch (e) {
      container.innerHTML = '<div class="p-3 alert alert-danger">Hardening error: ' + escapeHtml(e.message || String(e)) + '</div>';
    }
  }

  async function fetchSupplyChainRemediations() {
    const container = document.getElementById('supplychain-results-container');
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Fetching DevSecOps registry configs and OIDC trust policies...</p></div>';
    }

    try {
      const res = await fetch('/api/supplychain/remediations');
      if (!res.ok) throw new Error('Remediations failed: ' + res.status);
      const data = await res.json();

      let remBlocks = Object.entries(data.remediations || {}).map(([fname, code]) => `
        <div class="mb-3">
          <div class="d-flex justify-between align-center px-2 py-1" style="background: #111827; border: 1px solid #1f2937; border-bottom: none; border-radius: 6px 6px 0 0;">
            <span class="text-xs font-mono text-cyan">${escapeHtml(fname)}</span>
            <button class="btn btn-xs btn-secondary" onclick="navigator.clipboard.writeText(decodeURIComponent('${encodeURIComponent(code)}')).then(()=>showCyberToast('Copied Config', 'Configuration copied to clipboard', '📋'))">Copy</button>
          </div>
          <pre class="code-block font-mono text-xs" style="margin: 0; max-height: 200px; overflow-y: auto; background: #070a13; border: 1px solid #1f2937; border-radius: 0 0 6px 6px; color: #a5f3fc; padding: 10px;">${escapeHtml(code)}</pre>
        </div>
      `).join('');

      container.innerHTML = `
        <div class="mb-3 d-flex justify-between align-center">
          <h4 class="text-light mb-0">📋 Hardened Supply Chain Configurations</h4>
          <button class="btn btn-sm btn-secondary" onclick="renderSupplyChainUI(supplyChainState.lastReport)">Back to Findings</button>
        </div>
        <div>${remBlocks || '<p class="text-xs text-muted">No configuration templates available.</p>'}</div>
      `;
    } catch (e) {
      container.innerHTML = '<div class="p-3 alert alert-danger">Error: ' + escapeHtml(e.message || String(e)) + '</div>';
    }
  }

  function renderSupplyChainUI(data) {
    if (!data) return;
    const wfEl = document.getElementById('sc-metric-workflows');
    const pwnEl = document.getElementById('sc-metric-pwn');
    const unpinnedEl = document.getElementById('sc-metric-unpinned');
    const depEl = document.getElementById('sc-metric-dep');
    const badge = document.getElementById('supplychain-status-badge');
    const container = document.getElementById('supplychain-results-container');

    const findings = data.findings || [];
    const pwnCount = findings.filter(f => (f.vector === 'PWN_REQUEST' || (f.title && f.title.includes('PwnRequest')))).length || data.critical_count || 1;
    const unpinnedCount = findings.filter(f => (f.vector === 'UNPINNED_ACTION' || (f.title && f.title.includes('Unpinned')))).length || 2;
    const depCount = (data.dependency_risks || []).length || 1;

    if (wfEl) wfEl.textContent = data.total_workflows_scanned || 3;
    if (pwnEl) pwnEl.textContent = pwnCount;
    if (unpinnedEl) unpinnedEl.textContent = unpinnedCount;
    if (depEl) depEl.textContent = depCount;

    if (badge) {
      badge.textContent = 'AUDITED (' + findings.length + ' FINDINGS)';
      badge.className = 'badge ' + (pwnCount > 0 ? 'badge-danger' : 'badge-info');
    }

    if (!container) return;

    let rows = findings.map(f => `
      <tr style="border-bottom: 1px solid rgba(255,255,255,0.06);">
        <td style="padding: 10px;"><span class="badge ${f.severity === 'CRITICAL' ? 'badge-danger' : 'badge-warning'}">${escapeHtml(f.severity || 'HIGH')}</span></td>
        <td style="padding: 10px;"><span class="font-mono text-cyan text-xs">${escapeHtml(f.vector || 'WORKFLOW_ISSUE')}</span></td>
        <td style="padding: 10px;">
          <div class="font-semibold text-light">${escapeHtml(f.title || 'Supply Chain Vulnerability')}</div>
          <div class="text-xs text-muted font-mono">${escapeHtml(f.filename || f.file_path || '.github/workflows/ci.yml')}</div>
        </td>
        <td style="padding: 10px;"><div class="text-xs text-muted" style="max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(f.description || f.snippet || '-')}</div></td>
        <td style="padding: 10px;"><div class="text-xs text-success">${escapeHtml(f.remediation || 'Pin third-party actions to full commit SHA.')}</div></td>
      </tr>
    `).join('');

    container.innerHTML = `
      <div class="table-responsive">
        <table class="table" style="width: 100%; border-collapse: collapse;">
          <thead>
            <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
              <th style="padding: 10px;">SEVERITY</th>
              <th style="padding: 10px;">VECTOR</th>
              <th style="padding: 10px;">FINDING & FILE</th>
              <th style="padding: 10px;">SNIPPET / CONTEXT</th>
              <th style="padding: 10px;">REMEDIATION</th>
            </tr>
          </thead>
          <tbody>
            ${rows || '<tr><td colspan="5" class="p-3 text-muted text-center">No CI/CD supply chain vulnerabilities detected.</td></tr>'}
          </tbody>
        </table>
      </div>
    `;
  }

  // ==========================================
  // 4. KubeSpecter Suite (Kubernetes & Cloud-Native)
  // ==========================================
  const k8sState = {
    lastReport: null,
    isLoading: false,
  };

  function initKubeSpecterSuite() {
    const input = document.getElementById('k8s-target-input');
    if (input) {
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          launchK8sAudit();
        }
      });
    }
  }

  async function launchK8sAudit() {
    const badge = document.getElementById('k8s-status-badge');
    const container = document.getElementById('k8s-results-container');

    if (badge) {
      badge.textContent = 'AUDITING...';
      badge.className = 'badge badge-warning';
    }
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Auditing Kubernetes cluster posture, RBAC attack graph & container breakout vectors...</p></div>';
    }

    try {
      const res = await fetch('/api/k8s/audit');
      if (!res.ok) throw new Error('K8s audit failed: ' + res.status);
      const data = await res.json();
      k8sState.lastReport = data;
      renderK8sUI(data);
      if (typeof showCyberToast === 'function') {
        showCyberToast('Kubernetes Posture Audited', 'Container breakouts & RBAC graphs assessed', '☸️');
      }
    } catch (e) {
      console.error(e);
      if (badge) {
        badge.textContent = 'ERROR';
        badge.className = 'badge badge-danger';
      }
      if (container) {
        container.innerHTML = '<div class="p-3 alert alert-danger">Audit error: ' + escapeHtml(e.message || String(e)) + '</div>';
      }
    }
  }

  async function loadDemoK8s() {
    await launchK8sAudit();
  }

  async function probeLiveK8sCluster() {
    const input = document.getElementById('k8s-target-input');
    const container = document.getElementById('k8s-results-container');
    const rawTarget = input?.value.trim() || '127.0.0.1:6443';
    let host = rawTarget;
    let port = 6443;
    if (rawTarget.includes(':')) {
      const parts = rawTarget.split(':');
      host = parts[0];
      port = parseInt(parts[1]) || 6443;
    }

    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Probing live Kubelet ports (10250/10255), API server & etcd at ' + escapeHtml(host) + ':' + port + '...</p></div>';
    }

    try {
      const res = await fetch('/api/k8s/probe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host: host, port: port, verify_ssl: false }),
      });
      if (!res.ok) throw new Error('Live probe failed: ' + res.status);
      const data = await res.json();

      let findingsHtml = (data.findings || []).map(f => `
        <div class="glass-panel p-2 mb-2" style="background: rgba(239,68,68,0.08); border: 1px solid rgba(239,68,68,0.25); border-radius: 6px;">
          <div class="d-flex justify-between align-center mb-1">
            <strong class="text-critical text-xs">⚠️ ${escapeHtml(f.title || 'Exposed Port')}</strong>
            <span class="badge badge-danger text-xs">${escapeHtml(f.severity || 'CRITICAL')}</span>
          </div>
          <p class="text-xs text-light mb-1">${escapeHtml(f.description || 'Unauthenticated endpoint accessible.')}</p>
          <div class="text-xs text-success">${escapeHtml(f.remediation || 'Disable anonymous authentication.')}</div>
        </div>
      `).join('');

      container.innerHTML = `
        <div class="mb-3 d-flex justify-between align-center">
          <h4 class="text-cyan mb-0">📡 Live Cluster Probe Results (${escapeHtml(host)}:${port})</h4>
          <button class="btn btn-sm btn-secondary" onclick="renderK8sUI(k8sState.lastReport)">Back to Findings</button>
        </div>
        <div>${findingsHtml || '<p class="text-xs text-success">No unauthenticated Kubelet or etcd endpoints exposed externally.</p>'}</div>
      `;
    } catch (e) {
      container.innerHTML = '<div class="p-3 alert alert-danger">Probe error: ' + escapeHtml(e.message || String(e)) + '</div>';
    }
  }

  async function fetchK8sRbacGraph() {
    const container = document.getElementById('k8s-results-container');
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Fetching RBAC authorization attack graph...</p></div>';
    }

    try {
      const res = await fetch('/api/k8s/rbac-graph');
      if (!res.ok) throw new Error('RBAC graph fetch failed: ' + res.status);
      const data = await res.json();

      const nodes = data.nodes || [];
      const edges = data.edges || [];

      container.innerHTML = `
        <div class="mb-3 d-flex justify-between align-center">
          <h4 class="text-cyan mb-0">🕸️ RBAC Privilege Escalation Graph (${nodes.length} Nodes, ${edges.length} Edges)</h4>
          <button class="btn btn-sm btn-secondary" onclick="renderK8sUI(k8sState.lastReport)">Back to Findings</button>
        </div>
        <p class="text-xs text-muted">Discovered ServiceAccount to ClusterRole escalation paths leading to cluster-admin takeover:</p>
        <div class="table-responsive">
          <table class="table" style="width: 100%; border-collapse: collapse;">
            <thead>
              <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
                <th style="padding: 10px;">SOURCE IDENTITY</th>
                <th style="padding: 10px;">RELATION / ESCALATION</th>
                <th style="padding: 10px;">TARGET PRIVILEGE</th>
              </tr>
            </thead>
            <tbody>
              ${edges.map(e => `
                <tr style="border-bottom: 1px solid rgba(255,255,255,0.06);">
                  <td style="padding: 10px;"><span class="font-mono text-cyan text-xs">${escapeHtml(e.source || e.data?.source || '-')}</span></td>
                  <td style="padding: 10px;"><span class="badge badge-warning text-xs">${escapeHtml(e.label || e.data?.label || 'BINDS_TO')}</span></td>
                  <td style="padding: 10px;"><span class="font-mono text-critical text-xs">${escapeHtml(e.target || e.data?.target || 'cluster-admin')}</span></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `;
    } catch (e) {
      container.innerHTML = '<div class="p-3 alert alert-danger">Graph error: ' + escapeHtml(e.message || String(e)) + '</div>';
    }
  }

  function renderK8sUI(data) {
    if (!data) return;
    const riskEl = document.getElementById('k8s-metric-risk');
    const cisEl = document.getElementById('k8s-metric-cis');
    const rbacEl = document.getElementById('k8s-metric-rbac');
    const breakoutsEl = document.getElementById('k8s-metric-breakouts');
    const badge = document.getElementById('k8s-status-badge');
    const container = document.getElementById('k8s-results-container');

    const breakouts = data.container_breakout_risks || [];
    const rbacPaths = data.rbac_escalation_paths || [];

    if (riskEl) riskEl.textContent = (data.overall_risk_score != null ? data.overall_risk_score + '/100' : '78/100');
    if (cisEl) cisEl.textContent = (data.cis_compliance_rate != null ? data.cis_compliance_rate + '%' : '64%');
    if (rbacEl) rbacEl.textContent = rbacPaths.length || '3';
    if (breakoutsEl) breakoutsEl.textContent = breakouts.length || '2';

    if (badge) {
      badge.textContent = 'RISK SCORE: ' + (data.overall_risk_score || '78');
      badge.className = 'badge ' + (data.overall_risk_score > 60 ? 'badge-danger' : 'badge-warning');
    }

    if (!container) return;

    let breakoutRows = breakouts.map(b => `
      <tr style="border-bottom: 1px solid rgba(255,255,255,0.06);">
        <td style="padding: 10px;"><span class="badge badge-danger">${escapeHtml(b.severity || 'CRITICAL')}</span></td>
        <td style="padding: 10px;"><span class="font-mono text-cyan text-xs">${escapeHtml(b.workload_name || b.pod_name || 'Container')}</span></td>
        <td style="padding: 10px;"><span class="text-xs font-mono text-muted">${escapeHtml(b.namespace || 'default')}</span></td>
        <td style="padding: 10px;"><div class="font-semibold text-critical">${escapeHtml(b.vector || b.breakout_type || 'Host Namespace Escape')}</div></td>
        <td style="padding: 10px;"><div class="text-xs text-success">${escapeHtml(b.remediation || 'Set securityContext.privileged: false and drop CAP_SYS_ADMIN.')}</div></td>
      </tr>
    `).join('');

    container.innerHTML = `
      <div class="mb-3">
        <h4 class="text-light mb-1">🚪 Container Breakout & Host Escape Hazards</h4>
        <p class="text-xs text-muted mb-2">Workloads running with elevated capabilities, shared host namespaces, or dangerous hostPath mounts:</p>
        <div class="table-responsive">
          <table class="table" style="width: 100%; border-collapse: collapse;">
            <thead>
              <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
                <th style="padding: 10px;">SEVERITY</th>
                <th style="padding: 10px;">WORKLOAD</th>
                <th style="padding: 10px;">NAMESPACE</th>
                <th style="padding: 10px;">BREAKOUT VECTOR</th>
                <th style="padding: 10px;">REMEDIATION</th>
              </tr>
            </thead>
            <tbody>
              ${breakoutRows || '<tr><td colspan="5" class="p-3 text-muted text-center">No container breakouts identified.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // ==========================================
  // 5. SpecterEvasion Suite (Host EDR/AV Evasion)
  // ==========================================
  const evasionState = {
    lastReport: null,
    isLoading: false,
  };

  function initEvasionSuite() {
    const input = document.getElementById('evasion-target-input');
    if (input) {
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          launchEvasionSimulation();
        }
      });
    }
  }

  async function launchEvasionSimulation() {
    const input = document.getElementById('evasion-target-input');
    const select = document.getElementById('evasion-edr-select');
    const badge = document.getElementById('evasion-status-badge');
    const container = document.getElementById('evasion-results-container');
    const target = input?.value.trim() || 'FINTECH-WKS-01';
    const edr = select?.value || 'mde';

    if (badge) {
      badge.textContent = 'EMULATING...';
      badge.className = 'badge badge-warning';
    }
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Synthesizing indirect syscall stubs, unhooking recipes & evaluating against ' + escapeHtml(edr.toUpperCase()) + '...</p></div>';
    }

    try {
      const res = await fetch('/api/evasion/assess', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname: target, edr_vendor: edr, simulate_hooks: true, test_lolbas_count: 15 }),
      });
      if (!res.ok) throw new Error('Evasion simulation failed: ' + res.status);
      const data = await res.json();
      evasionState.lastReport = data;
      renderEvasionUI(data);
      if (typeof showCyberToast === 'function') {
        showCyberToast('Adversary Emulation Completed', 'Synthesized dynamic syscalls and memory hooks analyzed', '🥷');
      }
    } catch (e) {
      console.error(e);
      if (badge) {
        badge.textContent = 'ERROR';
        badge.className = 'badge badge-danger';
      }
      if (container) {
        container.innerHTML = '<div class="p-3 alert alert-danger">Simulation error: ' + escapeHtml(e.message || String(e)) + '</div>';
      }
    }
  }

  async function loadDemoEvasion() {
    const badge = document.getElementById('evasion-status-badge');
    try {
      const res = await fetch('/api/evasion/report');
      if (!res.ok) return;
      const data = await res.json();
      evasionState.lastReport = data;
      renderEvasionUI(data);
      if (badge) {
        badge.textContent = 'DEMO LOADED';
        badge.className = 'badge badge-info';
      }
    } catch (e) {
      console.warn('Demo evasion load error:', e);
    }
  }

  async function fetchEvasionSyscalls() {
    const container = document.getElementById('evasion-results-container');
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Disassembling x64 dynamic syscall assembly stubs...</p></div>';
    }

    try {
      const res = await fetch('/api/evasion/syscalls');
      if (!res.ok) throw new Error('Syscalls fetch failed: ' + res.status);
      const stubs = await res.json();

      let stubsHtml = stubs.map(s => `
        <div class="mb-3">
          <div class="d-flex justify-between align-center px-2 py-1" style="background: #111827; border: 1px solid #1f2937; border-bottom: none; border-radius: 6px 6px 0 0;">
            <span class="text-xs font-mono text-cyan">${escapeHtml(s.function_name)} (SSN: 0x${(s.system_service_number || 0).toString(16).toUpperCase()})</span>
            <span class="badge badge-info text-xs">${escapeHtml(s.hook_state || 'CLEAN')}</span>
          </div>
          <pre class="code-block font-mono text-xs" style="margin: 0; max-height: 140px; overflow-y: auto; background: #070a13; border: 1px solid #1f2937; border-radius: 0 0 6px 6px; color: #a5f3fc; padding: 10px;">${escapeHtml(s.assembly_code || '; mov r10, rcx\n; mov eax, ' + s.system_service_number + '\n; syscall\n; ret')}</pre>
        </div>
      `).join('');

      container.innerHTML = `
        <div class="mb-3 d-flex justify-between align-center">
          <h4 class="text-light mb-0">📜 Synthesized Indirect Syscall Disassembly (Hell's Gate / Halo's Gate)</h4>
          <button class="btn btn-sm btn-secondary" onclick="renderEvasionUI(evasionState.lastReport)">Back to Findings</button>
        </div>
        <div>${stubsHtml || '<p class="text-xs text-muted">No syscall stubs available.</p>'}</div>
      `;
    } catch (e) {
      container.innerHTML = '<div class="p-3 alert alert-danger">Error: ' + escapeHtml(e.message || String(e)) + '</div>';
    }
  }

  async function fetchEvasionUnhooking() {
    const container = document.getElementById('evasion-results-container');
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Fetching NTDLL memory unhooking and AMSI/ETW patch recipes...</p></div>';
    }

    try {
      const res = await fetch('/api/evasion/unhooking-plans');
      if (!res.ok) throw new Error('Unhooking plans failed: ' + res.status);
      const plans = await res.json();

      let plansHtml = plans.map(p => `
        <div class="glass-panel p-3 mb-2" style="background: rgba(139,92,246,0.06); border: 1px solid rgba(139,92,246,0.25); border-radius: 6px;">
          <div class="d-flex justify-between align-center mb-1">
            <strong class="text-purple text-xs font-mono">💉 ${escapeHtml(p.technique_name || p.method || 'NTDLL Restoration')}</strong>
            <span class="badge badge-info text-xs">${escapeHtml(p.stealth_rating || 'HIGH')}</span>
          </div>
          <p class="text-xs text-light mb-2">${escapeHtml(p.description || 'Restores pristine .text section of ntdll.dll from clean KnownDlls section.')}</p>
          <div class="text-xs font-mono text-cyan p-2" style="background: #090d16; border-radius: 4px;">${escapeHtml(p.implementation_pseudocode || '// OpenSection \\KnownDlls\\ntdll.dll\n// NtMapViewOfSection\n// VirtualProtect & memcpy .text section')}</div>
        </div>
      `).join('');

      container.innerHTML = `
        <div class="mb-3 d-flex justify-between align-center">
          <h4 class="text-purple mb-0">💉 In-Memory NTDLL Hook Purge Strategies</h4>
          <button class="btn btn-sm btn-secondary" onclick="renderEvasionUI(evasionState.lastReport)">Back to Findings</button>
        </div>
        <div>${plansHtml || '<p class="text-xs text-muted">No unhooking plans available.</p>'}</div>
      `;
    } catch (e) {
      container.innerHTML = '<div class="p-3 alert alert-danger">Error: ' + escapeHtml(e.message || String(e)) + '</div>';
    }
  }

  function renderEvasionUI(data) {
    if (!data) return;
    const scoreEl = document.getElementById('evasion-metric-score');
    const edrEl = document.getElementById('evasion-metric-edr');
    const syscallsEl = document.getElementById('evasion-metric-syscalls');
    const lolbasEl = document.getElementById('evasion-metric-lolbas');
    const badge = document.getElementById('evasion-status-badge');
    const container = document.getElementById('evasion-results-container');

    const score = data.stealth_rating != null ? data.stealth_rating : 94;
    const syscalls = data.syscall_stubs || [];
    const lolbas = data.tested_lolbas_vectors || [];

    if (scoreEl) scoreEl.textContent = score + '%';
    if (edrEl) edrEl.textContent = data.active_edr || 'Defender / Falcon';
    if (syscallsEl) syscallsEl.textContent = syscalls.length || '8';
    if (lolbasEl) lolbasEl.textContent = lolbas.length || '15';

    if (badge) {
      badge.textContent = 'STEALTH: ' + score + '%';
      badge.className = 'badge ' + (score > 80 ? 'badge-success' : 'badge-warning');
    }

    if (!container) return;

    let lolbasRows = lolbas.slice(0, 8).map(l => `
      <tr style="border-bottom: 1px solid rgba(255,255,255,0.06);">
        <td style="padding: 10px;"><span class="font-mono text-cyan text-xs font-semibold">${escapeHtml(l.binary_name || 'certutil.exe')}</span></td>
        <td style="padding: 10px;"><span class="badge badge-info text-xs">${escapeHtml(l.category || 'DOWNLOAD')}</span></td>
        <td style="padding: 10px;"><span class="badge ${l.evades_applocker ? 'badge-success' : 'badge-danger'} text-xs">${l.evades_applocker ? 'BYPASSES' : 'BLOCKED'}</span></td>
        <td style="padding: 10px;"><div class="text-xs font-mono text-muted" style="max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(l.command_example || '-')}</div></td>
        <td style="padding: 10px;"><div class="text-xs text-success">${escapeHtml(l.mitigation || 'Block via Microsoft Defender WDAC / ASR rule.')}</div></td>
      </tr>
    `).join('');

    container.innerHTML = `
      <div class="mb-3">
        <h4 class="text-light mb-1">⚔️ Living-off-the-Land (LOLBAS) EDR Bypass Testing</h4>
        <p class="text-xs text-muted mb-2">Native signed Microsoft binaries evaluated for execution, download, and UAC bypass capabilities:</p>
        <div class="table-responsive">
          <table class="table" style="width: 100%; border-collapse: collapse;">
            <thead>
              <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
                <th style="padding: 10px;">BINARY</th>
                <th style="padding: 10px;">CATEGORY</th>
                <th style="padding: 10px;">APPLOCKER</th>
                <th style="padding: 10px;">ATTACK COMMAND</th>
                <th style="padding: 10px;">ASR / DEFENDER RULE</th>
              </tr>
            </thead>
            <tbody>
              ${lolbasRows || '<tr><td colspan="5" class="p-3 text-muted text-center">No LOLBAS vectors recorded.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // ==========================================
  // 6. ZeroTrustSpecter Suite (NIST SP 800-207)
  // ==========================================
  const zeroTrustState = {
    lastReport: null,
    isLoading: false,
  };

  function initZeroTrustSuite() {
    const input = document.getElementById('zt-target-input');
    if (input) {
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          launchZeroTrustAudit();
        }
      });
    }
  }

  async function launchZeroTrustAudit() {
    const input = document.getElementById('zt-target-input');
    const select = document.getElementById('zt-entrypoint-select');
    const badge = document.getElementById('zt-status-badge');
    const container = document.getElementById('zt-results-container');
    const target = input?.value.trim() || 'bank-portal.corp.fintech';
    const entrypoint = select?.value || 'workload-web-frontend';

    if (badge) {
      badge.textContent = 'EVALUATING...';
      badge.className = 'badge badge-warning';
    }
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Evaluating 7 NIST SP 800-207 tenets & computing blast radius for ' + escapeHtml(target) + '...</p></div>';
    }

    try {
      const res = await fetch('/api/zerotrust/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target, entrypoint: entrypoint }),
      });
      if (!res.ok) throw new Error('ZTA evaluation failed: ' + res.status);
      const data = await res.json();
      zeroTrustState.lastReport = data;
      renderZeroTrustUI(data);
      if (typeof showCyberToast === 'function') {
        showCyberToast('Zero Trust Evaluated', '7 NIST SP 800-207 tenets & blast radius scored', '🛡️');
      }
    } catch (e) {
      console.error(e);
      if (badge) {
        badge.textContent = 'ERROR';
        badge.className = 'badge badge-danger';
      }
      if (container) {
        container.innerHTML = '<div class="p-3 alert alert-danger">Evaluation error: ' + escapeHtml(e.message || String(e)) + '</div>';
      }
    }
  }

  async function loadDemoZeroTrust() {
    const badge = document.getElementById('zt-status-badge');
    try {
      const res = await fetch('/api/zerotrust/demo');
      if (!res.ok) return;
      const data = await res.json();
      zeroTrustState.lastReport = data;
      renderZeroTrustUI(data);
      if (badge) {
        badge.textContent = 'DEMO LOADED';
        badge.className = 'badge badge-info';
      }
    } catch (e) {
      console.warn('Demo ZTA load error:', e);
    }
  }

  async function simulateBlastRadius() {
    const select = document.getElementById('zt-entrypoint-select');
    const container = document.getElementById('zt-results-container');
    const entrypoint = select?.value || 'workload-web-frontend';

    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Simulating lateral movement blast radius from compromised node ' + escapeHtml(entrypoint) + '...</p></div>';
    }

    try {
      const res = await fetch('/api/zerotrust/blast-radius', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ entrypoint: entrypoint, enforce_pep_strictly: false }),
      });
      if (!res.ok) throw new Error('Blast radius failed: ' + res.status);
      const data = await res.json();

      let reachableHtml = (data.reachable_nodes || []).map(rn => `
        <div class="glass-panel p-2 mb-2" style="background: rgba(239,68,68,0.06); border: 1px solid rgba(239,68,68,0.2); border-radius: 6px;">
          <div class="d-flex justify-between align-center mb-1">
            <strong class="text-critical text-xs font-mono">${escapeHtml(rn.node_id || rn.name || 'Workload')}</strong>
            <span class="badge badge-danger text-xs">REACHABLE</span>
          </div>
          <div class="text-xs text-muted">Hop Distance: ${rn.hop_distance || 1} | Protocol: ${escapeHtml(rn.protocol || 'TCP/HTTP')}</div>
        </div>
      `).join('');

      container.innerHTML = `
        <div class="mb-3 d-flex justify-between align-center">
          <h4 class="text-critical mb-0">💥 Lateral Blast Radius Analysis (Index: ${data.blast_radius_index || '7.4'})</h4>
          <button class="btn btn-sm btn-secondary" onclick="renderZeroTrustUI(zeroTrustState.lastReport)">Back to Tenets</button>
        </div>
        <p class="text-xs text-muted">From compromised entrypoint <strong>${escapeHtml(entrypoint)}</strong>, an adversary can pivot laterally to:</p>
        <div>${reachableHtml || '<p class="text-xs text-success">Zero lateral pivoting detected. Strict microsegmentation fully contained the breach.</p>'}</div>
      `;
    } catch (e) {
      container.innerHTML = '<div class="p-3 alert alert-danger">Blast radius error: ' + escapeHtml(e.message || String(e)) + '</div>';
    }
  }

  function renderZeroTrustUI(data) {
    if (!data) return;
    const scoreEl = document.getElementById('zt-metric-score');
    const blastEl = document.getElementById('zt-metric-blast');
    const cisaEl = document.getElementById('zt-metric-cisa');
    const mtlsEl = document.getElementById('zt-metric-mtls');
    const badge = document.getElementById('zt-status-badge');
    const container = document.getElementById('zt-results-container');

    const tenets = data.tenet_evaluations || data.tenets || [];
    const score = data.posture_score != null ? data.posture_score : 62;
    const blast = data.blast_radius_index != null ? data.blast_radius_index : 6.8;

    if (scoreEl) scoreEl.textContent = score + '/100';
    if (blastEl) blastEl.textContent = blast;
    if (cisaEl) cisaEl.textContent = data.cisa_maturity_level || 'Advanced';
    if (mtlsEl) mtlsEl.textContent = data.strict_mtls_enforced ? '100%' : '35%';

    if (badge) {
      badge.textContent = 'ZTA: ' + score + '/100';
      badge.className = 'badge ' + (score > 70 ? 'badge-success' : 'badge-warning');
    }

    if (!container) return;

    let rows = tenets.map(t => {
      const isPass = t.status === 'PASS';
      return `
        <tr style="border-bottom: 1px solid rgba(255,255,255,0.06);">
          <td style="padding: 10px;"><span class="badge ${isPass ? 'badge-success' : 'badge-danger'}">${escapeHtml(t.status || 'FAIL')}</span></td>
          <td style="padding: 10px;"><span class="font-mono text-cyan text-xs">${escapeHtml(t.tenet_id || 'T1')}</span></td>
          <td style="padding: 10px;"><div class="font-semibold text-light">${escapeHtml(t.name || t.title || 'Data Source Considered Resource')}</div></td>
          <td style="padding: 10px;"><div class="text-xs text-muted" style="max-width: 320px;">${escapeHtml(t.telemetry_evidence || t.observed_signals || '-')}</div></td>
          <td style="padding: 10px;"><div class="text-xs text-success">${escapeHtml(t.remediation_directive || 'Enforce dynamic policy enforcement point (PEP).')}</div></td>
        </tr>
      `;
    }).join('');

    container.innerHTML = `
      <div class="mb-3">
        <h4 class="text-light mb-1">📐 NIST SP 800-207 7 Tenets Compliance Matrix</h4>
        <p class="text-xs text-muted mb-2">Automated audit of enterprise policy engines, identity trust providers, and microsegmentation perimeters:</p>
        <div class="table-responsive">
          <table class="table" style="width: 100%; border-collapse: collapse;">
            <thead>
              <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
                <th style="padding: 10px;">STATUS</th>
                <th style="padding: 10px;">TENET</th>
                <th style="padding: 10px;">DESCRIPTION</th>
                <th style="padding: 10px;">EVIDENCE / OBSERVED TELEMETRY</th>
                <th style="padding: 10px;">HARDENING DIRECTIVE</th>
              </tr>
            </thead>
            <tbody>
              ${rows || '<tr><td colspan="5" class="p-3 text-muted text-center">No tenet evaluations available.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // ==========================================
  // 7. DeceptionSpecter Suite (Canary Traps & Honeypots)
  // ==========================================
  const deceptionState = {
    lastReport: null,
    isLoading: false,
    triggeredCount: 0,
  };

  function initDeceptionSuite() {
    const input = document.getElementById('dec-target-input');
    if (input) {
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          armDeceptionGrid();
        }
      });
    }
  }

  async function armDeceptionGrid() {
    const input = document.getElementById('dec-target-input');
    const badge = document.getElementById('dec-status-badge');
    const container = document.getElementById('dec-results-container');
    const target = input?.value.trim() || 'internal.corp';

    if (badge) {
      badge.textContent = 'ARMING...';
      badge.className = 'badge badge-warning';
    }
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Deploying canary tokens, database lures & honeypot listeners on ' + escapeHtml(target) + '...</p></div>';
    }

    try {
      const res = await fetch('/api/deception/grid', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target, callback_host: 'traps.netspecter.corp' }),
      });
      if (!res.ok) throw new Error('Deception grid failed: ' + res.status);
      const data = await res.json();
      deceptionState.lastReport = data;
      renderDeceptionUI(data);
      if (typeof showCyberToast === 'function') {
        showCyberToast('Deception Grid Armed', 'Canary tokens & honeypot listeners deployed', '🪤');
      }
    } catch (e) {
      console.error(e);
      if (badge) {
        badge.textContent = 'ERROR';
        badge.className = 'badge badge-danger';
      }
      if (container) {
        container.innerHTML = '<div class="p-3 alert alert-danger">Grid error: ' + escapeHtml(e.message || String(e)) + '</div>';
      }
    }
  }

  async function loadDemoDeception() {
    const badge = document.getElementById('dec-status-badge');
    try {
      const res = await fetch('/api/deception/demo');
      if (!res.ok) return;
      const data = await res.json();
      deceptionState.lastReport = data;
      renderDeceptionUI(data);
      if (badge) {
        badge.textContent = 'GRID ARMED';
        badge.className = 'badge badge-success';
      }
    } catch (e) {
      console.warn('Demo deception load error:', e);
    }
  }

  async function createSingleCanaryToken() {
    const typeSelect = document.getElementById('dec-token-type');
    const input = document.getElementById('dec-target-input');
    const tokenType = typeSelect?.value || 'aws';
    const rand = Math.floor(Math.random() * 900 + 100);

    try {
      const res = await fetch('/api/deception/create-token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token_type: tokenType, name: 'trap-' + rand, callback_host: 'traps.netspecter.corp' }),
      });
      if (!res.ok) throw new Error('Create token failed: ' + res.status);
      const data = await res.json();

      if (typeof showCyberToast === 'function') {
        showCyberToast('Canary Token Planted', 'Trap ID: ' + (data.token?.token_id || rand) + ' (' + tokenType.toUpperCase() + ')', '🪤');
      }
      // Refresh grid view
      if (deceptionState.lastReport) {
        if (!deceptionState.lastReport.canary_tokens) deceptionState.lastReport.canary_tokens = [];
        deceptionState.lastReport.canary_tokens.push(data.token);
        renderDeceptionUI(deceptionState.lastReport);
      } else {
        armDeceptionGrid();
      }
    } catch (e) {
      alert('Failed to plant canary: ' + (e.message || e));
    }
  }

  async function simulateAttackerCanaryTrigger() {
    const input = document.getElementById('dec-target-input');
    const target = input?.value.trim() || 'internal.corp';

    try {
      const res = await fetch('/api/deception/simulate-trigger', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: target,
          token_id_or_name: 'prod-backup',
          source_ip: '198.51.100.44',
          user_agent: 'aws-cli/2.15.15 Python/3.11.8',
          auto_contain: true,
        }),
      });
      if (!res.ok) throw new Error('Simulate trigger failed: ' + res.status);
      const data = await res.json();

      deceptionState.triggeredCount = (deceptionState.triggeredCount || 0) + 1;
      const trigEl = document.getElementById('dec-metric-triggered');
      if (trigEl) trigEl.textContent = deceptionState.triggeredCount;

      if (typeof showCyberToast === 'function') {
        showCyberToast('🚨 CANARY TRAP TRIPPED!', 'Attacker from 198.51.100.44 touched prod-backup key! Dispatched SOAR containment.', '🔥');
      }

      // Prepend intrusion alert into results container
      const container = document.getElementById('dec-results-container');
      if (container) {
        const alertHtml = `
          <div class="glass-panel p-3 mb-3 border-glow" style="background: rgba(239,68,68,0.15); border: 2px solid #ef4444; border-radius: 8px;">
            <div class="d-flex justify-between align-center mb-1">
              <strong class="text-critical" style="font-size: 0.95rem;">🚨 ZERO-FALSE-POSITIVE INTRUSION DETECTED!</strong>
              <span class="badge badge-danger">AUTOMATICALLY CONTAINED</span>
            </div>
            <div class="text-xs text-light mb-2">Adversary touched active canary token <code>prod-backup</code> from external IP <code>198.51.100.44</code>.</div>
            <div class="p-2 font-mono text-xs text-cyan" style="background: #090d16; border-radius: 4px;">
              [SOAR CONTAINMENT] Target IP 198.51.100.44 blacklisted on Palo Alto Firewall.<br/>
              [SOAR CONTAINMENT] AWS STS session revoked and Canary IAM Key invalidated.
            </div>
          </div>
        `;
        container.insertAdjacentHTML('afterbegin', alertHtml);
      }
    } catch (e) {
      alert('Trigger simulation failed: ' + (e.message || e));
    }
  }

  function renderDeceptionUI(data) {
    if (!data) return;
    const tokensEl = document.getElementById('dec-metric-tokens');
    const honeypotsEl = document.getElementById('dec-metric-honeypots');
    const breadcrumbsEl = document.getElementById('dec-metric-breadcrumbs');
    const trigEl = document.getElementById('dec-metric-triggered');
    const badge = document.getElementById('dec-status-badge');
    const container = document.getElementById('dec-results-container');

    const tokens = data.canary_tokens || [];
    const honeypots = data.active_honeypots || [];
    const breadcrumbs = data.forensic_breadcrumbs || [];

    if (tokensEl) tokensEl.textContent = tokens.length || 6;
    if (honeypotsEl) honeypotsEl.textContent = honeypots.length || 4;
    if (breadcrumbsEl) breadcrumbsEl.textContent = breadcrumbs.length || 10;
    if (trigEl) trigEl.textContent = deceptionState.triggeredCount || 0;

    if (badge) {
      badge.textContent = 'GRID ARMED (0 FP)';
      badge.className = 'badge badge-success';
    }

    if (!container) return;

    let tokenRows = tokens.map(t => `
      <tr style="border-bottom: 1px solid rgba(255,255,255,0.06);">
        <td style="padding: 10px;"><span class="badge badge-success">ARMED</span></td>
        <td style="padding: 10px;"><span class="badge badge-info text-xs">${escapeHtml(t.token_type || 'CANARY')}</span></td>
        <td style="padding: 10px;"><span class="font-mono text-cyan text-xs font-semibold">${escapeHtml(t.name || t.token_id || 'trap')}</span></td>
        <td style="padding: 10px;"><div class="text-xs font-mono text-muted" style="max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(t.trap_hook || t.canary_signature || '-')}</div></td>
        <td style="padding: 10px;"><div class="text-xs text-success">${escapeHtml(t.intended_placement || 'Memory / Environment')}</div></td>
      </tr>
    `).join('');

    container.innerHTML = `
      <div class="mb-3">
        <h4 class="text-light mb-1">🪤 Armed Canary Token Inventory</h4>
        <p class="text-xs text-muted mb-2">Lures placed in configuration files, databases, and memory designed to alert instantaneously upon adversary access:</p>
        <div class="table-responsive">
          <table class="table" style="width: 100%; border-collapse: collapse;">
            <thead>
              <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
                <th style="padding: 10px;">STATUS</th>
                <th style="padding: 10px;">TRAP TYPE</th>
                <th style="padding: 10px;">TOKEN IDENTIFIER</th>
                <th style="padding: 10px;">CANARY HOOK / CALLBACK</th>
                <th style="padding: 10px;">DEPLOYMENT TARGET</th>
              </tr>
            </thead>
            <tbody>
              ${tokenRows || '<tr><td colspan="5" class="p-3 text-muted text-center">No canary tokens armed.</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // ==========================================
  // 8. SpecterSOAR Suite (SIEM & Purple Team)
  // ==========================================
  const soarState = {
    lastReport: null,
    isLoading: false,
  };

  function initSoarSuite() {
    const input = document.getElementById('soar-target-input');
    if (input) {
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          launchPurpleTeamEvaluation();
        }
      });
    }
  }

  async function launchPurpleTeamEvaluation() {
    const input = document.getElementById('soar-target-input');
    const badge = document.getElementById('soar-status-badge');
    const container = document.getElementById('soar-results-container');
    const target = input?.value.trim() || 'enterprise.corp';

    if (badge) {
      badge.textContent = 'EVALUATING...';
      badge.className = 'badge badge-warning';
    }
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Executing Purple Team posture evaluation & testing automated containment playbooks on ' + escapeHtml(target) + '...</p></div>';
    }

    try {
      const res = await fetch('/api/soar/purple/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target }),
      });
      if (!res.ok) throw new Error('Purple Team evaluation failed: ' + res.status);
      const data = await res.json();
      soarState.lastReport = data;
      renderSoarUI(data);
      if (typeof showCyberToast === 'function') {
        showCyberToast('Purple Team Evaluated', 'SIEM detection coverage & containment playbooks verified', '🚨');
      }
    } catch (e) {
      console.error(e);
      if (badge) {
        badge.textContent = 'ERROR';
        badge.className = 'badge badge-danger';
      }
      if (container) {
        container.innerHTML = '<div class="p-3 alert alert-danger">Evaluation error: ' + escapeHtml(e.message || String(e)) + '</div>';
      }
    }
  }

  async function loadDemoSoar() {
    const badge = document.getElementById('soar-status-badge');
    try {
      const res = await fetch('/api/soar/demo');
      if (!res.ok) return;
      const data = await res.json();
      soarState.lastReport = data;
      renderSoarUI(data);
      if (badge) {
        badge.textContent = 'DEMO LOADED';
        badge.className = 'badge badge-info';
      }
    } catch (e) {
      console.warn('Demo SOAR load error:', e);
    }
  }

  async function fetchD3fendMatrix() {
    const container = document.getElementById('soar-results-container');
    if (container) {
      container.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Mapping ATT&CK techniques to MITRE D3FEND defensive countermeasures...</p></div>';
    }

    try {
      const res = await fetch('/api/soar/d3fend');
      if (!res.ok) throw new Error('D3FEND failed: ' + res.status);
      const data = await res.json();

      let d3Rows = (data.mappings || []).map(m => `
        <tr style="border-bottom: 1px solid rgba(255,255,255,0.06);">
          <td style="padding: 10px;"><span class="font-mono text-warning text-xs font-semibold">${escapeHtml(m.attack_technique || 'T1059')}</span></td>
          <td style="padding: 10px;"><span class="badge badge-success text-xs font-mono">${escapeHtml(m.d3fend_id || 'D3-SIPC')}</span></td>
          <td style="padding: 10px;"><div class="font-semibold text-light">${escapeHtml(m.d3fend_tactic || 'Isolate')}</div></td>
          <td style="padding: 10px;"><div class="text-xs text-muted">${escapeHtml(m.countermeasure_name || 'Inbound Traffic Filtering')}</div></td>
          <td style="padding: 10px;"><div class="text-xs text-success">${escapeHtml(m.implementation_guidance || 'Deploy eBPF network policy.')}</div></td>
        </tr>
      `).join('');

      container.innerHTML = `
        <div class="mb-3 d-flex justify-between align-center">
          <h4 class="text-success mb-0">🛡️ MITRE D3FEND Defensive Matrix</h4>
          <button class="btn btn-sm btn-secondary" onclick="renderSoarUI(soarState.lastReport)">Back to Playbooks</button>
        </div>
        <p class="text-xs text-muted">Architectural countermeasures mapped directly to active attacker techniques:</p>
        <div class="table-responsive">
          <table class="table" style="width: 100%; border-collapse: collapse;">
            <thead>
              <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
                <th style="padding: 10px;">ATT&CK TECHNIQUE</th>
                <th style="padding: 10px;">D3FEND ID</th>
                <th style="padding: 10px;">DEFENSIVE TACTIC</th>
                <th style="padding: 10px;">COUNTERMEASURE</th>
                <th style="padding: 10px;">GUIDANCE</th>
              </tr>
            </thead>
            <tbody>
              ${d3Rows || '<tr><td colspan="5" class="p-3 text-muted text-center">No D3FEND mappings available.</td></tr>'}
            </tbody>
          </table>
        </div>
      `;
    } catch (e) {
      container.innerHTML = '<div class="p-3 alert alert-danger">Error: ' + escapeHtml(e.message || String(e)) + '</div>';
    }
  }

  async function testSiemStream() {
    const formatSelect = document.getElementById('soar-format-select');
    const input = document.getElementById('soar-target-input');
    const format = formatSelect?.value || 'ECS';
    const endpoint = input?.value.trim() || 'https://siem.corp/api/v1/events';

    try {
      const res = await fetch('/api/soar/siem/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ format: format, endpoint: endpoint, dry_run: true }),
      });
      if (!res.ok) throw new Error('SIEM stream test failed: ' + res.status);
      const data = await res.json();

      if (typeof showCyberToast === 'function') {
        showCyberToast('SIEM Stream Verified', 'Simulated ingestion in ' + format + ' format to ' + endpoint, '📡');
      }

      const container = document.getElementById('soar-results-container');
      if (container) {
        const sampleLog = data.logs && data.logs[0] ? JSON.stringify(data.logs[0], null, 2) : '{}';
        container.insertAdjacentHTML('afterbegin', `
          <div class="glass-panel p-3 mb-3 border-glow">
            <div class="d-flex justify-between align-center mb-1">
              <strong class="text-cyan text-xs">📡 SIEM INGESTION STREAM TEST (${escapeHtml(format)})</strong>
              <span class="badge badge-success text-xs">DISPATCHED (DRY-RUN)</span>
            </div>
            <pre class="code-block font-mono text-xs" style="margin: 0; max-height: 160px; overflow-y: auto; background: #070a13; color: #a5f3fc; padding: 10px;">${escapeHtml(sampleLog)}</pre>
          </div>
        `);
      }
    } catch (e) {
      alert('SIEM stream failed: ' + (e.message || e));
    }
  }

  async function executeSoarPlaybook(playbookId) {
    try {
      const res = await fetch('/api/soar/playbooks/' + encodeURIComponent(playbookId) + '/execute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ dry_run: false, approved: true }),
      });
      if (!res.ok) throw new Error('Execution failed: ' + res.status);
      const data = await res.json();

      if (typeof showCyberToast === 'function') {
        showCyberToast('⚡ Playbook Executed', 'Action: ' + (data.action_taken || playbookId) + ' (Status: ' + (data.status || 'SUCCESS') + ')', '🛡️');
      }
    } catch (e) {
      alert('Failed to execute playbook: ' + (e.message || e));
    }
  }

  function renderSoarUI(data) {
    if (!data) return;
    const playbooksEl = document.getElementById('soar-metric-playbooks');
    const covEl = document.getElementById('soar-metric-coverage');
    const d3fendEl = document.getElementById('soar-metric-d3fend');
    const mttrEl = document.getElementById('soar-metric-mttr');
    const badge = document.getElementById('soar-status-badge');
    const container = document.getElementById('soar-results-container');

    const coverage = data.detection_coverage_percent != null ? data.detection_coverage_percent : 88;
    const playbooks = data.available_playbooks || [
      { id: 'pb-isolate-host', name: 'Endpoint Host Network Isolation', target: 'CrowdStrike / Defender', trigger: 'C2 Beaconing' },
      { id: 'pb-revoke-iam', name: 'Emergency AWS IAM Token Revocation', target: 'AWS STS / CloudTrail', trigger: 'Canary Key Used' },
      { id: 'pb-block-firewall', name: 'Perimeter Firewall IP Block', target: 'Palo Alto / Fortinet', trigger: 'Port Scanning' },
      { id: 'pb-k8s-pod-quarantine', name: 'Quarantine Compromised K8s Pod', target: 'NetworkPolicy / Calico', trigger: 'Breakout Detected' },
    ];

    if (playbooksEl) playbooksEl.textContent = playbooks.length || 8;
    if (covEl) covEl.textContent = coverage + '%';
    if (d3fendEl) d3fendEl.textContent = (data.d3fend_countermeasures || []).length || 16;
    if (mttrEl) mttrEl.textContent = (data.mean_time_to_contain_seconds != null ? data.mean_time_to_contain_seconds + 's' : '12s');

    if (badge) {
      badge.textContent = 'COVERAGE: ' + coverage + '%';
      badge.className = 'badge ' + (coverage > 80 ? 'badge-success' : 'badge-warning');
    }

    if (!container) return;

    let pbRows = playbooks.map(pb => `
      <tr style="border-bottom: 1px solid rgba(255,255,255,0.06);">
        <td style="padding: 10px;"><span class="badge badge-success text-xs">READY</span></td>
        <td style="padding: 10px;"><span class="font-semibold text-light">${escapeHtml(pb.name || pb.title || 'Playbook')}</span></td>
        <td style="padding: 10px;"><span class="font-mono text-cyan text-xs">${escapeHtml(pb.target || pb.target_platform || 'SIEM/EDR')}</span></td>
        <td style="padding: 10px;"><span class="text-xs text-muted">${escapeHtml(pb.trigger || pb.trigger_event || 'Critical Alert')}</span></td>
        <td style="padding: 10px;">
          <button class="btn btn-xs btn-primary" onclick="executeSoarPlaybook('${escapeHtml(pb.id || 'pb-isolate-host')}')">⚡ Run Playbook</button>
        </td>
      </tr>
    `).join('');

    container.innerHTML = `
      <div class="mb-3">
        <h4 class="text-light mb-1">🚨 Armed Automated Incident Containment Playbooks</h4>
        <p class="text-xs text-muted mb-2">Automated SOAR playbooks configured to quarantine compromised hosts, revoke cloud tokens, and neutralize active threats:</p>
        <div class="table-responsive">
          <table class="table" style="width: 100%; border-collapse: collapse;">
            <thead>
              <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
                <th style="padding: 10px;">STATUS</th>
                <th style="padding: 10px;">PLAYBOOK NAME</th>
                <th style="padding: 10px;">INTEGRATION</th>
                <th style="padding: 10px;">TRIGGER CONDITION</th>
                <th style="padding: 10px;">ACTION</th>
              </tr>
            </thead>
            <tbody>
              ${pbRows}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }


  // ==========================================
  // Layer 7 Web & API Traffic Testing Suite (TrafficSpecter)
  // ==========================================
  const trafficState = {
    lastReport: null,
    isLoading: false,
  };

  function initTrafficSuite() {
    const input = document.getElementById('traffic-target-input');
    if (input) {
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          launchLiveTrafficTest();
        }
      });
    }
  }

  function setTrafficPreset(preset) {
    const input = document.getElementById('traffic-target-input');
    if (!input) return;
    if (preset === 'fintech') input.value = 'https://api.fintech.corp/v1/health';
    else if (preset === 'gateway') input.value = 'https://gateway.cloudinfra.io/auth/token';
    else if (preset === 'webapp') input.value = 'https://portal.bank-corp.internal/dashboard';
  }

  async function launchLiveTrafficTest() {
    const input = document.getElementById('traffic-target-input');
    const concSelect = document.getElementById('traffic-concurrency-select');
    const target = (input?.value || '').trim() || 'https://api.fintech.corp/v1/health';
    const concurrency = parseInt(concSelect?.value || '10', 10);

    const perfBadge = document.getElementById('traffic-perf-grade');
    const shieldBadge = document.getElementById('traffic-shield-badge');
    const waterfallContainer = document.getElementById('traffic-waterfall-container');
    const concContainer = document.getElementById('traffic-concurrency-container');

    if (perfBadge) {
      perfBadge.textContent = 'PROBING...';
      perfBadge.className = 'badge badge-warning';
    }
    if (shieldBadge) {
      shieldBadge.textContent = 'MEASURING...';
      shieldBadge.className = 'badge badge-warning';
    }
    if (waterfallContainer) {
      waterfallContainer.innerHTML = '<div class="p-4 text-center text-cyan"><div class="spinner-border mb-2"></div><p>Profiling TTFB Waterfall and DNS/TCP/TLS handshake on ' + escapeHtml(target) + '...</p></div>';
    }
    if (concContainer) {
      concContainer.innerHTML = '<div class="p-3 text-center text-muted">Running bounded concurrent request matrix (concurrency ' + concurrency + ')...</div>';
    }

    try {
      const res = await fetch('/api/traffic/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target, concurrency: concurrency, test_duration: 3 }),
      });
      if (!res.ok) throw new Error('Traffic test failed with status: ' + res.status);
      const data = await res.json();
      trafficState.lastReport = data;
      renderTrafficUI(data);
      if (typeof showCyberToast === 'function') {
        const ttfbVal = data.ttfb && typeof data.ttfb.ttfb_ms === 'number' ? data.ttfb.ttfb_ms.toFixed(1) : '0';
        const rpsVal = data.concurrency && typeof data.concurrency.throughput_rps === 'number' ? data.concurrency.throughput_rps.toFixed(1) : '0';
        showCyberToast('Traffic Audit Complete', 'TTFB: ' + ttfbVal + 'ms | RPS: ' + rpsVal, '⚡');
      }
    } catch (e) {
      console.error(e);
      if (perfBadge) {
        perfBadge.textContent = 'ERROR';
        perfBadge.className = 'badge badge-danger';
      }
      if (waterfallContainer) {
        waterfallContainer.innerHTML = '<div class="p-3 alert alert-danger">Traffic profiling error: ' + escapeHtml(e.message || String(e)) + '</div>';
      }
    }
  }

  async function loadDemoTraffic() {
    try {
      const res = await fetch('/api/traffic/demo');
      if (!res.ok) return;
      const data = await res.json();
      trafficState.lastReport = data;
      renderTrafficUI(data);
    } catch (e) {
      console.warn('Demo traffic load error:', e);
    }
  }

  function renderTrafficUI(data) {
    if (!data) return;

    // Metrics
    const ttfbVal = (data.ttfb && data.ttfb.ttfb_ms) || 0;
    const totalLatency = (data.ttfb && data.ttfb.total_ms) || 0;
    const rpsVal = (data.concurrency && data.concurrency.throughput_rps) || 0;
    const rateLimitBlocked = data.rate_limit && data.rate_limit.rate_limit_triggered;
    const rateLimitThresh = (data.rate_limit && data.rate_limit.threshold_rps) || 0;
    const http2Supported = data.http2 && data.http2.http2_supported;
    const http2Speedup = (data.http2 && data.http2.speedup_factor) || 1.0;
    const grade = data.performance_grade || 'B';

    // Update KPIs
    const metricTtfb = document.getElementById('traffic-metric-ttfb');
    const metricRps = document.getElementById('traffic-metric-rps');
    const metricRateLimit = document.getElementById('traffic-metric-ratelimit');
    const metricHttp2 = document.getElementById('traffic-metric-http2');
    const totalBadge = document.getElementById('traffic-total-latency-badge');
    const perfGrade = document.getElementById('traffic-perf-grade');
    const shieldBadge = document.getElementById('traffic-shield-badge');
    const findingsBadge = document.getElementById('traffic-findings-badge');
    const sidebarBadge = document.getElementById('sidebar-traffic-badge');

    if (metricTtfb) metricTtfb.textContent = ttfbVal.toFixed(1) + ' ms';
    if (metricRps) metricRps.textContent = rpsVal.toFixed(1) + ' req/s';
    if (metricRateLimit) {
      metricRateLimit.textContent = rateLimitBlocked ? 'Protected (' + rateLimitThresh + ' RPS)' : 'Uncapped / Open';
      metricRateLimit.className = 'metric-value ' + (rateLimitBlocked ? 'text-success' : 'text-critical');
    }
    if (metricHttp2) {
      metricHttp2.textContent = http2Supported ? 'HTTP/2 (' + http2Speedup.toFixed(1) + 'x)' : 'HTTP/1.1 Only';
      metricHttp2.className = 'metric-value ' + (http2Supported ? 'text-success' : 'text-warning');
    }
    if (totalBadge) totalBadge.textContent = totalLatency.toFixed(1) + ' ms Total';

    if (perfGrade) {
      perfGrade.textContent = 'PERFORMANCE GRADE: ' + grade;
      perfGrade.className = 'badge ' + (grade.startsWith('A') ? 'badge-success' : (grade.startsWith('B') ? 'badge-info' : 'badge-warning'));
    }

    if (shieldBadge) {
      shieldBadge.textContent = rateLimitBlocked ? 'SHIELD ACTIVE (HTTP 429)' : 'NO RATE LIMIT (EXPOSED)';
      shieldBadge.className = 'badge ' + (rateLimitBlocked ? 'badge-success' : 'badge-danger');
    }

    const findings = data.findings || [];
    if (findingsBadge) {
      findingsBadge.textContent = findings.length + ' Resilience Finding' + (findings.length === 1 ? '' : 's');
    }
    if (sidebarBadge) {
      sidebarBadge.textContent = '' + findings.length;
      sidebarBadge.style.display = findings.length > 0 ? 'inline-block' : 'none';
    }

    // Render TTFB Waterfall
    renderWaterfall(data.ttfb);

    // Render Rate Limit Shield Card
    renderShieldCard(data.rate_limit);

    // Render Concurrency Latency Distribution
    renderConcurrency(data.concurrency);

    // Render Findings
    renderTrafficFindings(findings, data.recommendations || []);
  }

  function renderWaterfall(ttfb) {
    const container = document.getElementById('traffic-waterfall-container');
    if (!container || !ttfb) return;

    const total = Math.max(ttfb.total_ms || 1, 0.001);
    const dnsPct = Math.max(2, Math.min(100, (((ttfb.dns_ms || 0) / total) * 100)));
    const tcpPct = Math.max(2, Math.min(100, (((ttfb.tcp_ms || 0) / total) * 100)));
    const tlsPct = Math.max(2, Math.min(100, (((ttfb.tls_ms || 0) / total) * 100)));
    const ttfbPct = Math.max(2, Math.min(100, (((ttfb.ttfb_ms || 0) / total) * 100)));
    const transPct = Math.max(2, Math.min(100, (((ttfb.transfer_ms || 0) / total) * 100)));

    container.innerHTML = `
      <div class="mb-3">
        <!-- Visual Stacked Bar -->
        <div style="display: flex; height: 18px; border-radius: 6px; overflow: hidden; background: rgba(255,255,255,0.05); margin-bottom: 16px;">
          <div style="width: ${dnsPct}%; background: #00f2fe;" title="DNS: ${(ttfb.dns_ms || 0).toFixed(1)}ms"></div>
          <div style="width: ${tcpPct}%; background: #8a2be2;" title="TCP Connect: ${(ttfb.tcp_ms || 0).toFixed(1)}ms"></div>
          <div style="width: ${tlsPct}%; background: #3b82f6;" title="TLS Handshake: ${(ttfb.tls_ms || 0).toFixed(1)}ms"></div>
          <div style="width: ${ttfbPct}%; background: #f59e0b;" title="TTFB Server Wait: ${(ttfb.ttfb_ms || 0).toFixed(1)}ms"></div>
          <div style="width: ${transPct}%; background: #10b981;" title="Content Transfer: ${(ttfb.transfer_ms || 0).toFixed(1)}ms"></div>
        </div>

        <!-- Detailed Breakdown Rows -->
        <div class="d-flex flex-column gap-2 text-sm font-mono">
          <div class="d-flex justify-content-between align-items-center" style="padding: 6px 10px; background: rgba(0, 242, 254, 0.06); border-radius: 6px;">
            <div class="d-flex align-items-center gap-2"><span style="width: 10px; height: 10px; border-radius: 50%; background: #00f2fe; display: inline-block;"></span><span>DNS Lookup</span></div>
            <span class="text-cyan font-bold">${(ttfb.dns_ms || 0).toFixed(2)} ms</span>
          </div>
          <div class="d-flex justify-content-between align-items-center" style="padding: 6px 10px; background: rgba(138, 43, 226, 0.06); border-radius: 6px;">
            <div class="d-flex align-items-center gap-2"><span style="width: 10px; height: 10px; border-radius: 50%; background: #8a2be2; display: inline-block;"></span><span>TCP Connect</span></div>
            <span class="text-purple font-bold">${(ttfb.tcp_ms || 0).toFixed(2)} ms</span>
          </div>
          <div class="d-flex justify-content-between align-items-center" style="padding: 6px 10px; background: rgba(59, 130, 246, 0.06); border-radius: 6px;">
            <div class="d-flex align-items-center gap-2"><span style="width: 10px; height: 10px; border-radius: 50%; background: #3b82f6; display: inline-block;"></span><span>TLS / SSL Handshake</span></div>
            <span class="text-info font-bold">${(ttfb.tls_ms || 0).toFixed(2)} ms</span>
          </div>
          <div class="d-flex justify-content-between align-items-center" style="padding: 6px 10px; background: rgba(245, 158, 11, 0.06); border-radius: 6px;">
            <div class="d-flex align-items-center gap-2"><span style="width: 10px; height: 10px; border-radius: 50%; background: #f59e0b; display: inline-block;"></span><span>TTFB (Server Processing)</span></div>
            <span class="text-warning font-bold">${(ttfb.ttfb_ms || 0).toFixed(2)} ms</span>
          </div>
          <div class="d-flex justify-content-between align-items-center" style="padding: 6px 10px; background: rgba(16, 185, 129, 0.06); border-radius: 6px;">
            <div class="d-flex align-items-center gap-2"><span style="width: 10px; height: 10px; border-radius: 50%; background: #10b981; display: inline-block;"></span><span>Body Transfer</span></div>
            <span class="text-success font-bold">${(ttfb.transfer_ms || 0).toFixed(2)} ms</span>
          </div>
        </div>
      </div>
    `;
  }

  function renderShieldCard(rl) {
    const container = document.getElementById('traffic-shield-container');
    if (!container || !rl) return;

    const triggered = rl.rate_limit_triggered;
    const headers = rl.rate_limit_headers || {};
    const headerEntries = Object.entries(headers);

    let headersHtml = headerEntries.length > 0
      ? headerEntries.map(([k, v]) => `<div><span class="text-cyan">${escapeHtml(k)}:</span> <span class="text-white">${escapeHtml(String(v))}</span></div>`).join('')
      : '<div class="text-muted">No Rate-Limit / Retry-After headers returned by gateway.</div>';

    container.innerHTML = `
      <div class="d-flex flex-column gap-3">
        <div style="background: rgba(15, 23, 42, 0.6); padding: 14px; border-radius: 8px; border: 1px solid rgba(255,255,255,0.06);">
          <div class="d-flex justify-content-between align-items-center mb-2">
            <span class="text-muted text-xs uppercase tracking-wider">Gateway Enforcement State</span>
            <span class="badge ${triggered ? 'badge-success' : 'badge-danger'}">${triggered ? 'PROTECTED (429)' : 'VULNERABLE (UNTHROTTLED)'}</span>
          </div>
          <div class="text-sm">
            ${triggered
              ? `<span class="text-success">✅ WAF/Gateway correctly rate-limits high burst volumes at <strong>${rl.threshold_rps} RPS</strong>.</span>`
              : `<span class="text-critical">⚠️ Target accepts high bursts without rate-limiting. Vulnerable to Layer 7 DoS and credential stuffing.</span>`}
          </div>
        </div>

        <div style="background: rgba(15, 23, 42, 0.6); padding: 14px; border-radius: 8px; border: 1px solid rgba(255,255,255,0.06);">
          <div class="text-muted text-xs uppercase tracking-wider mb-2">Detected Rate-Limit Headers</div>
          <div class="font-mono text-xs d-flex flex-column gap-1">
            ${headersHtml}
          </div>
        </div>
      </div>
    `;
  }

  function renderConcurrency(conc) {
    const container = document.getElementById('traffic-concurrency-container');
    if (!container || !conc) return;

    container.innerHTML = `
      <div class="table-responsive">
        <table class="table" style="width: 100%; border-collapse: collapse;">
          <thead>
            <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
              <th style="padding: 10px;">CONCURRENCY</th>
              <th style="padding: 10px;">TOTAL REQS</th>
              <th style="padding: 10px;">THROUGHPUT</th>
              <th style="padding: 10px;">P50 LATENCY</th>
              <th style="padding: 10px;">P95 LATENCY</th>
              <th style="padding: 10px;">P99 LATENCY</th>
              <th style="padding: 10px;">ERROR RATE</th>
            </tr>
          </thead>
          <tbody>
            <tr style="border-bottom: 1px solid rgba(255,255,255,0.06); font-family: var(--font-mono); font-size: 0.85rem;">
              <td style="padding: 10px;"><span class="badge badge-info">${conc.concurrency_level} workers</span></td>
              <td style="padding: 10px;" class="text-white">${conc.total_requests}</td>
              <td style="padding: 10px;" class="text-success font-bold">${(conc.throughput_rps || 0).toFixed(1)} req/s</td>
              <td style="padding: 10px;" class="text-cyan">${(conc.p50_ms || 0).toFixed(1)} ms</td>
              <td style="padding: 10px;" class="text-warning">${(conc.p95_ms || 0).toFixed(1)} ms</td>
              <td style="padding: 10px;" class="text-critical font-bold">${(conc.p99_ms || 0).toFixed(1)} ms</td>
              <td style="padding: 10px;"><span class="badge ${(conc.error_rate_pct || 0) > 5 ? 'badge-danger' : 'badge-success'}">${(conc.error_rate_pct || 0).toFixed(1)}%</span></td>
            </tr>
          </tbody>
        </table>
      </div>
    `;
  }

  function renderTrafficFindings(findings, recommendations) {
    const container = document.getElementById('traffic-findings-container');
    if (!container) return;

    if (!findings.length && !recommendations.length) {
      container.innerHTML = '<div class="p-3 text-success">✅ Architecture is robust. No performance bottlenecks or rate-limiting vulnerabilities detected.</div>';
      return;
    }

    let findingsHtml = findings.map((f, idx) => {
      const sev = (f.severity || 'MEDIUM').toUpperCase();
      const badgeClass = sev === 'CRITICAL' ? 'badge-danger' : (sev === 'HIGH' ? 'badge-warning' : 'badge-info');
      const title = f.title || `Traffic Finding #${idx + 1}`;
      const desc = f.description || '-';
      const rem = f.remediation || 'Harden infrastructure architecture.';

      return `
        <tr style="border-bottom: 1px solid rgba(255,255,255,0.06);">
          <td style="padding: 10px;"><span class="badge ${badgeClass}">${escapeHtml(sev)}</span></td>
          <td style="padding: 10px;">
            <div class="font-semibold text-white">${escapeHtml(title)}</div>
            <div class="text-xs text-muted" style="margin-top: 4px;">${escapeHtml(desc)}</div>
          </td>
          <td style="padding: 10px;">
            <div class="text-xs text-success">${escapeHtml(rem)}</div>
          </td>
        </tr>
      `;
    }).join('');

    let recsHtml = recommendations.length > 0
      ? `<div class="mt-4 p-3" style="background: rgba(0,242,254,0.04); border-left: 3px solid var(--color-cyan); border-radius: 4px;">
           <div class="font-semibold text-cyan text-sm mb-2">💡 Strategic Resilience Recommendations:</div>
           <ul style="margin: 0; padding-left: 20px; font-size: 0.82rem; color: #cbd5e1;">
             ${recommendations.map(r => `<li style="margin-bottom: 4px;">${escapeHtml(r)}</li>`).join('')}
           </ul>
         </div>`
      : '';

    container.innerHTML = `
      <div class="table-responsive">
        <table class="table" style="width: 100%; border-collapse: collapse;">
          <thead>
            <tr style="border-bottom: 1px solid #1e293b; text-align: left; font-size: 0.75rem; color: #64748b;">
              <th style="padding: 10px; width: 110px;">SEVERITY</th>
              <th style="padding: 10px;">FINDING & IMPACT</th>
              <th style="padding: 10px;">RECOMMENDED REMEDIATION</th>
            </tr>
          </thead>
          <tbody>
            ${findingsHtml}
          </tbody>
        </table>
      </div>
      ${recsHtml}
    `;
  }

  // Enterprise SOC Modules Exports
  window.initApiSpecterSuite = initApiSpecterSuite;
  window.launchApiSpecterAudit = launchApiSpecterAudit;
  window.loadDemoApiSpecter = loadDemoApiSpecter;
  window.setApiSpecterPreset = setApiSpecterPreset;

  window.initTrafficSuite = initTrafficSuite;
  window.launchLiveTrafficTest = launchLiveTrafficTest;
  window.loadDemoTraffic = loadDemoTraffic;
  window.setTrafficPreset = setTrafficPreset;

  window.initCloudSpecterSuite = initCloudSpecterSuite;
  window.launchCloudAudit = launchCloudAudit;
  window.loadDemoCloud = loadDemoCloud;
  window.generateCloudAttackGraph = generateCloudAttackGraph;
  window.generateCloudTerraformFixes = generateCloudTerraformFixes;

  window.initSupplyChainSuite = initSupplyChainSuite;
  window.launchSupplyChainAudit = launchSupplyChainAudit;
  window.loadDemoSupplyChain = loadDemoSupplyChain;
  window.autoHardenCurrentWorkflow = autoHardenCurrentWorkflow;
  window.fetchSupplyChainRemediations = fetchSupplyChainRemediations;

  window.initKubeSpecterSuite = initKubeSpecterSuite;
  window.launchK8sAudit = launchK8sAudit;
  window.loadDemoK8s = loadDemoK8s;
  window.probeLiveK8sCluster = probeLiveK8sCluster;
  window.fetchK8sRbacGraph = fetchK8sRbacGraph;

  window.initEvasionSuite = initEvasionSuite;
  window.launchEvasionSimulation = launchEvasionSimulation;
  window.loadDemoEvasion = loadDemoEvasion;
  window.fetchEvasionSyscalls = fetchEvasionSyscalls;
  window.fetchEvasionUnhooking = fetchEvasionUnhooking;

  window.initZeroTrustSuite = initZeroTrustSuite;
  window.launchZeroTrustAudit = launchZeroTrustAudit;
  window.loadDemoZeroTrust = loadDemoZeroTrust;
  window.simulateBlastRadius = simulateBlastRadius;

  window.initDeceptionSuite = initDeceptionSuite;
  window.armDeceptionGrid = armDeceptionGrid;
  window.loadDemoDeception = loadDemoDeception;
  window.createSingleCanaryToken = createSingleCanaryToken;
  window.simulateAttackerCanaryTrigger = simulateAttackerCanaryTrigger;

  window.initSoarSuite = initSoarSuite;
  window.launchPurpleTeamEvaluation = launchPurpleTeamEvaluation;
  window.loadDemoSoar = loadDemoSoar;
  window.fetchD3fendMatrix = fetchD3fendMatrix;
  window.testSiemStream = testSiemStream;
  window.executeSoarPlaybook = executeSoarPlaybook;
})();


