/**
 * NetSpecter Cyber Security Operations Center (SOC)
 * High-Performance Single-Page Interface Logic & Telemetry Engine
 */

(function () {
  'use strict';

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
  document.addEventListener('DOMContentLoaded', () => {
    initNavigation();
    initGlobalSearch();
    initQuickScan();
    initScanStudio();
    initTerminalControls();
    initExportDropdown();
    initSeverityFilter();
    initTemplateSearch();
    initTopologyCanvas();
    initThemeToggle();

    // Connect WebSocket and fetch initial data
    connectDashboardWebSocket();
    fetchSystemHealth();
    fetchScans();
    fetchTemplates();

    // Background health heartbeat
    setInterval(fetchSystemHealth, 8000);
    setInterval(fetchScans, 15000);
  });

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

    // Trigger view-specific refreshes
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
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws/dashboard`;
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
          statusEl.textContent = 'Reconnecting...';
          statusEl.style.color = '#fb923c';
        }
        setTimeout(connectDashboardWebSocket, 3000);
      };

      ws.onerror = () => {
        if (statusEl) {
          statusEl.textContent = 'Connection Error';
          statusEl.style.color = '#f43f5e';
        }
      };
    } catch (err) {
      console.warn('Dashboard WS init failed:', err);
      setTimeout(connectDashboardWebSocket, 5000);
    }
  }

  function connectScanWebSocket(scanId) {
    if (state.wsScan) {
      try {
        state.wsScan.close();
      } catch (e) {}
    }

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws/scans/${scanId}`;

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
      .catch((err) => console.warn('Fetch scans failed:', err));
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
        const statusBadge = getStatusBadgeHtml(s.status);
        const dur = s.duration_seconds ? `${s.duration_seconds.toFixed(1)}s` : 'Active';
        const totalFindings = (s.critical_count || 0) + (s.high_count || 0) + (s.medium_count || 0) + (s.low_count || 0);

        return `
        <tr>
          <td><code class="code-pill">${s.scan_id.substring(0, 8)}</code></td>
          <td><strong>${escapeHtml(s.target)}</strong></td>
          <td><span class="badge badge-profile">${escapeHtml(s.profile)}</span></td>
          <td>${statusBadge}</td>
          <td>
            <div class="table-progress">
              <div class="table-progress-bar" style="width: ${Math.round(s.progress)}%"></div>
              <span>${Math.round(s.progress)}%</span>
            </div>
          </td>
          <td>
            <span class="finding-pill ${s.critical_count > 0 ? 'pill-crit' : ''}">${totalFindings} findings</span>
          </td>
          <td><strong class="text-purple">${(s.risk_score || 0).toFixed(1)}</strong></td>
          <td>${dur}</td>
          <td>
            <div class="table-actions">
              <button class="btn btn-xs btn-secondary" onclick="inspectScan('${s.scan_id}')">Inspect</button>
              <button class="btn btn-xs btn-primary" onclick="inspectScanLive('${s.scan_id}')">Monitor</button>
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
    const scan = state.scans.find((s) => s.scan_id === scanId);
    if (scan) {
      const sub = document.getElementById('monitor-target-subtitle');
      if (sub) sub.textContent = `Target: ${scan.target} | Scan ID: ${scanId} (${scan.profile})`;
      updateMonitorProgress(scan.progress, `Inspecting ${scan.target}`, scan.status);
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
        const targetUrl = f.url || f.host || 'N/A';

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

    let curlCmd = `curl -i -k -X GET "${f.url || 'https://target'}"`;
    if (f.cve_id) {
      curlCmd = `# Proof of Concept for ${f.cve_id}\ncurl -i -k "${f.url || 'https://target'}"`;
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
  // Utilities
  // ==========================================
  function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
  }
})();
