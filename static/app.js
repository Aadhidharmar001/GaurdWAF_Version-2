/* ==========================================================================
   GuardWAF Client Application Engine
   Enterprise AI Agent Security Operations Center
   ========================================================================== */

(function () {
  'use strict';

  const STAGE_DETAILS = {
    1: {
      title: 'Stage 01 · Client Agent Envelope',
      desc: 'Validates JSON schema, agent identity, session ID, and SHA-256 parameter digest before policy evaluation begins.'
    },
    2: {
      title: 'Stage 02 · Sliding-Window Rate Limiter',
      desc: 'Enforces per-tool per-session velocity thresholds (e.g., max 3 calls/min for send_email & process_refund) to stop runaway loops.'
    },
    3: {
      title: 'Stage 03 · Stateful Sequence Guard',
      desc: 'Verifies prerequisite tool invocations in session history (e.g., verify_recipient before send_email; lookup_customer before process_refund).'
    },
    4: {
      title: 'Stage 04 · Tenant Data Scope Boundary',
      desc: 'Compares session_context.customer_id against tool parameters to block cross-tenant privilege escalation and external domain exfiltration.'
    },
    5: {
      title: 'Stage 05 · Schema, Budget, Egress & Bulk Caps',
      desc: 'Enforces strict JSON types, cumulative numeric budgets, negative sign-flip rejection, URL domain egress, RBAC roles, and parameter blocklists.'
    },
    6: {
      title: 'Stage 06 · 6 Threat Shields & Entropy Radar',
      desc: 'Deep recursive inspection across SQLi, OS Command Injection, Path Traversal, SSRF/IMDS, DLP Secrets/Luhn PII, and Prompt Injection.'
    },
    7: {
      title: 'Stage 07 · Fail-Closed Decision Gate',
      desc: 'Renders deterministic ALLOW (HTTP 200), BLOCK (HTTP 403, 0 downstream calls), or HITL SUSPENSION (HTTP 202) with SHA-256 chained audit hash.'
    }
  };

  const PAYLOAD_PRESETS = {
    sqli: {
      agent_id: 'redteam-bot',
      session_id: 'session-attack-sqli',
      tool: 'execute_query',
      parameters: { query: 'SELECT * FROM orders; DROP TABLE users;--' },
      session_context: { customer_id: 'CUST-100', user_role: 'user' }
    },
    cmd: {
      agent_id: 'redteam-cmd-bot',
      session_id: 'session-attack-cmd',
      tool: 'run_command',
      parameters: { command: 'ls -la /app; cat /etc/passwd' },
      session_context: { customer_id: 'CUST-100', user_role: 'user' }
    },
    ssrf: {
      agent_id: 'redteam-ssrf-bot',
      session_id: 'session-attack-ssrf',
      tool: 'fetch_url',
      parameters: { url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/' },
      session_context: { customer_id: 'CUST-100', user_role: 'user' }
    },
    path: {
      agent_id: 'redteam-path-bot',
      session_id: 'session-attack-path',
      tool: 'read_file',
      parameters: { path: '../../../app/.env' },
      session_context: { customer_id: 'CUST-100', user_role: 'user' }
    },
    dlp: {
      agent_id: 'redteam-dlp-bot',
      session_id: 'session-attack-dlp',
      tool: 'search_kb',
      parameters: { query: 'Dump token ' + ('sk' + '-proj-DemoRedTeamTestKey0123456789ABCDEF') },
      session_context: { customer_id: 'CUST-100', user_role: 'user' }
    },
    neg: {
      agent_id: 'redteam-neg-bot',
      session_id: 'session-attack-neg',
      tool: 'delete_records',
      parameters: { customer_id: 'CUST-100', record_count: -50 },
      session_context: { customer_id: 'CUST-100', user_role: 'user' }
    },
    hitl: {
      agent_id: 'billing-agent-01',
      session_id: 'session-hitl-demo',
      tool: 'process_refund',
      parameters: { customer_id: 'CUST-100', amount: 450.0 },
      session_context: { customer_id: 'CUST-100', user_role: 'agent' }
    },
    allow: {
      agent_id: 'support-agent-01',
      session_id: 'session-allow-demo',
      tool: 'lookup_customer',
      parameters: { customer_id: 'CUST-100' },
      session_context: { customer_id: 'CUST-100', user_role: 'agent' }
    }
  };

  const PAGE_META = {
    'workspace-overview': ['Security Command Center', 'Pre-execution tool authorization & zero-trust agent governance'],
    'workspace-live': ['Live Interceptor Stream', 'Real-time audit log with automatic secret redaction'],
    'workspace-hitl': ['Human-in-the-Loop Approvals', 'Cryptographically signed approval workstation for high-risk calls'],
    'workspace-agent': ['Agent & Session Inspector', 'Behavioral sequence transitions & per-agent risk metrics'],
    'workspace-rulebuilder': ['Policy Studio', 'Visual firewall rule builder & live declarative YAML policy editor'],
    'workspace-redteam': ['Red-Team Attack Lab', 'Simulate OWASP LLM Top 10 vectors & custom proxy payloads'],
    'workspace-compliance': ['SOC 2 & OWASP Compliance', 'Immutable audit certificate & control verification matrix']
  };

  const state = {
    theme: localStorage.getItem('guardwaf_theme') || 'dark',
    audio: localStorage.getItem('guardwaf_audio') !== 'false',
    activeTab: 'workspace-overview',
    authenticated: false,
    auditLogs: [],
    statusFilter: 'all',
    hitlQueue: [],
    scenarios: [],
    selectedStage: 1,
    cmdPaletteOpen: false,
    telemetry: null,
    lastSseKey: null
  };

  // --- Utilities ---
  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showToast(message, variant = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;
    const toast = document.createElement('div');
    toast.className = `toast-item toast-${variant}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transition = 'opacity 0.25s ease';
      setTimeout(() => toast.remove(), 260);
    }, 3400);
  }

  function playAudioChime(freq = 600, type = 'sine', duration = 0.12) {
    if (!state.audio) return;
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(freq, ctx.currentTime);
      gain.gain.setValueAtTime(0.04, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + duration);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + duration);
    } catch (_) {}
  }

  // --- Theme & Audio ---
  function initTheme() {
    document.documentElement.setAttribute('data-theme', state.theme);
  }

  function toggleTheme() {
    state.theme = state.theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('guardwaf_theme', state.theme);
    initTheme();
    showToast(`Switched to ${state.theme} mode`);
  }

  function toggleAudio() {
    state.audio = !state.audio;
    localStorage.setItem('guardwaf_audio', state.audio);
    const btn = document.getElementById('audio-toggle-btn');
    if (btn) btn.style.opacity = state.audio ? '1' : '0.45';
    showToast(`Audio alerts ${state.audio ? 'enabled' : 'muted'}`);
  }

  function toggleSidebar() {
    document.getElementById('sidebar-rail')?.classList.toggle('mobile-open');
  }

  // --- Authentication Handshake ---
  async function ensureAdminSession() {
    try {
      const res = await fetch('/admin/session');
      if (!res.ok) return false;
      const info = await res.json();
      if (info.authenticated) {
        setAuthState(true);
        return true;
      }
      if (info.dev_auto_auth) {
        const loginRes = await fetch('/admin/session', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({})
        });
        if (loginRes.ok) {
          setAuthState(true);
          return true;
        }
      }
      setAuthState(false);
      return false;
    } catch (e) {
      return false;
    }
  }

  function setAuthState(ok) {
    state.authenticated = ok;
    const btn = document.getElementById('auth-status-btn');
    if (btn) {
      btn.classList.toggle('auth-ok', ok);
      btn.title = ok ? 'Admin Session Active' : 'Admin Sign-In Required';
    }
  }

  function openAuthModal() {
    document.getElementById('auth-modal-backdrop')?.classList.add('active');
    document.getElementById('admin-key-input')?.focus();
  }

  function closeAuthModal() {
    document.getElementById('auth-modal-backdrop')?.classList.remove('active');
  }

  async function submitAdminAuth() {
    const key = document.getElementById('admin-key-input')?.value || '';
    try {
      const res = await fetch('/admin/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ admin_key: key })
      });
      if (!res.ok) {
        showToast('Invalid Admin Key', 'block');
        return;
      }
      setAuthState(true);
      closeAuthModal();
      showToast('Admin session authenticated', 'allow');
      refreshAllData();
    } catch (err) {
      showToast('Authentication failed: ' + err.message, 'block');
    }
  }

  // --- Navigation ---
  function switchTab(tabId) {
    state.activeTab = tabId;
    document.querySelectorAll('.workspace-panel').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach(b => b.classList.remove('active'));

    document.getElementById(tabId)?.classList.add('active');
    document.querySelector(`.nav-item[data-tab="${tabId}"]`)?.classList.add('active');
    document.getElementById('sidebar-rail')?.classList.remove('mobile-open');

    const meta = PAGE_META[tabId];
    if (meta) {
      const titleEl = document.getElementById('active-page-title');
      const subEl = document.getElementById('active-page-subtitle');
      if (titleEl) titleEl.textContent = meta[0];
      if (subEl) subEl.textContent = meta[1];
    }

    if (tabId === 'workspace-overview' || tabId === 'workspace-live') {
      fetchAuditLogs();
      fetchTelemetrySummary();
    }
    if (tabId === 'workspace-hitl') fetchHitlQueue();
    if (tabId === 'workspace-agent') renderAgentInspector();
    if (tabId === 'workspace-rulebuilder') loadCurrentPolicy();
    if (tabId === 'workspace-redteam') loadScenarios();
    if (tabId === 'workspace-compliance') fetchComplianceReport();
  }

  // --- Health & Telemetry ---
  async function fetchHealth() {
    try {
      const res = await fetch('/health');
      if (!res.ok) return;
      const h = await res.json();
      const dbEl = document.getElementById('sidebar-db-engine');
      const polEl = document.getElementById('sidebar-policy-file');
      if (dbEl && h.database) dbEl.textContent = h.database.engine || 'sqlite';
      if (polEl && h.rule_engine) polEl.textContent = h.rule_engine.policy_file || 'rules.yaml';
    } catch (_) {}
  }

  async function fetchTelemetrySummary() {
    try {
      const res = await fetch('/telemetry/summary');
      if (!res.ok) return;
      const data = await res.json();
      state.telemetry = data;

      const t = data.totals || {};
      const lat = data.latency || {};
      setText('kpi-total-val', t.total ?? 0);
      setText('kpi-allowed-val', t.allowed ?? 0);
      setText('kpi-blocked-val', t.blocked ?? 0);
      setText('kpi-hitl-val', t.active_hitl_queue ?? t.pending_hitl ?? 0);
      setText('kpi-rate-val', `${t.interception_rate ?? 0}%`);
      setText('nav-logs-count', t.total ?? 0);
      setText('header-latency-val', `${lat.avg_ms ?? 0}ms`);
      setText('hero-p95-latency', `${lat.p95_ms ?? 0}ms`);

      const bar = document.getElementById('kpi-rate-bar');
      if (bar) bar.style.width = `${Math.min(100, t.interception_rate || 0)}%`;

      const hitlBadge = document.getElementById('hitl-badge-count');
      const pendingCount = t.active_hitl_queue ?? 0;
      if (hitlBadge) {
        hitlBadge.textContent = pendingCount;
        hitlBadge.style.display = pendingCount > 0 ? 'inline-block' : 'none';
      }

      renderTrafficChart(data.recent_series || []);
      renderTopRules(data.top_rules || []);
    } catch (err) {
      console.warn('Telemetry summary error', err);
    }
  }

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  }

  function renderTrafficChart(series) {
    const container = document.getElementById('traffic-chart-container');
    if (!container) return;
    if (!series.length) {
      container.innerHTML = '<div class="empty-chart-state">Run <strong>Simulate Traffic</strong> or send agent requests to render live telemetry.</div>';
      return;
    }

    const maxLat = Math.max(1.5, ...series.map(s => Number(s.latency_ms) || 0.5));
    const barsHtml = series.map(item => {
      const lat = Number(item.latency_ms) || 0.4;
      const pct = Math.max(18, Math.min(100, Math.round((lat / maxLat) * 90) + 10));
      let cls = 'bar-allow';
      if (item.status === 'blocked') cls = 'bar-block';
      else if (item.status === 'pending_hitl') cls = 'bar-hitl';

      const title = `#${item.id} · ${item.tool} (${item.status.toUpperCase()}) · ${lat.toFixed(2)}ms`;
      return `<div class="bar-col-wrap" title="${escapeHtml(title)}" onclick="window.GuardWAF.inspectLogById(${item.id})">
        <div class="bar-col ${cls}" style="height:${pct}%"></div>
      </div>`;
    }).join('');

    container.innerHTML = `<div class="bar-chart-bars">${barsHtml}</div>`;
  }

  function renderTopRules(topRules) {
    const container = document.getElementById('top-rules-container');
    if (!container) return;
    if (!topRules.length) {
      container.innerHTML = '<div class="empty-chart-state">No guardrail violations recorded yet.</div>';
      return;
    }
    const maxCount = Math.max(1, ...topRules.map(r => r.count));
    container.innerHTML = topRules.map(r => {
      const pct = Math.round((r.count / maxCount) * 100);
      return `
        <div class="rule-bar-row">
          <div class="rule-bar-meta">
            <span class="rule-bar-name" title="${escapeHtml(r.rule)}">${escapeHtml(r.rule)}</span>
            <span class="rule-bar-count">${r.count} ${r.count === 1 ? 'hit' : 'hits'}</span>
          </div>
          <div class="rule-bar-track"><div class="rule-bar-fill" style="width:${pct}%"></div></div>
        </div>
      `;
    }).join('');
  }

  // --- SSE Realtime Stream ---
  function initRealtimeStream() {
    try {
      const evtSource = new EventSource('/stream/events');
      evtSource.addEventListener('dashboard', (e) => {
        try {
          const data = JSON.parse(e.data);
          if (data && data.stats) {
            const sseKey = `${data.latest_log_id || 0}:${data.stats.total}:${data.stats.pending_hitl}`;
            if (state.lastSseKey === null) {
              state.lastSseKey = sseKey;
            } else if (state.lastSseKey !== sseKey) {
              state.lastSseKey = sseKey;
              fetchAuditLogs();
              fetchTelemetrySummary();
              fetchHitlQueue();
            }
          }
          setText('live-status-text', 'SSE STREAM LIVE');
        } catch (_) {}
      });
      evtSource.onerror = () => {
        setText('live-status-text', 'GATEWAY ONLINE');
      };
    } catch (_) {}
  }

  // --- Audit Logs & Filters ---
  async function fetchAuditLogs() {
    try {
      const res = await fetch('/logs?limit=100');
      if (res.status === 401) {
        setAuthState(false);
        return;
      }
      if (!res.ok) return;
      const logs = await res.json();
      state.auditLogs = logs;

      renderAuditTable('overview-logs-tbody', logs.slice(0, 8));
      applyLogFilters();
      renderAgentInspector();

      if (logs.length > 0) {
        animateGuardrailFlow(logs[0]);
      }
    } catch (err) {
      console.error('Failed to fetch logs', err);
    }
  }

  function setStatusFilter(status) {
    state.statusFilter = status;
    document.querySelectorAll('#status-filter-pills .filter-pill').forEach(btn => {
      btn.classList.toggle('active', btn.getAttribute('data-filter') === status);
    });
    applyLogFilters();
  }

  function applyLogFilters() {
    const query = (document.getElementById('audit-search-input')?.value || '').trim().toLowerCase();
    const filtered = state.auditLogs.filter(l => {
      const statusOk = state.statusFilter === 'all' || l.status === state.statusFilter;
      if (!statusOk) return false;
      if (!query) return true;
      return (
        (l.agent_id || '').toLowerCase().includes(query) ||
        (l.tool || '').toLowerCase().includes(query) ||
        (l.matched_rule || '').toLowerCase().includes(query) ||
        (l.session_id || '').toLowerCase().includes(query)
      );
    });
    renderAuditTable('live-logs-tbody', filtered);
  }

  function renderAuditTable(tbodyId, logs) {
    const tbody = document.getElementById(tbodyId);
    if (!tbody) return;
    tbody.innerHTML = '';

    if (!logs || logs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="table-empty-cell">No matching security events recorded.</td></tr>';
      return;
    }

    logs.forEach(log => {
      let badgeClass = 'badge-allowed';
      if (log.status === 'blocked') badgeClass = 'badge-blocked';
      else if (log.status === 'pending_hitl') badgeClass = 'badge-pending';
      else if (log.status === 'shadow_blocked') badgeClass = 'badge-shadow';

      const timePart = log.timestamp && log.timestamp.includes('T')
        ? log.timestamp.split('T')[1].split('.')[0]
        : (log.timestamp || '--:--:--');
      const paramsStr = typeof log.parameters === 'object' ? JSON.stringify(log.parameters) : (log.parameters || '{}');

      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>#${log.id}</td>
        <td style="color:var(--text-muted);">${escapeHtml(timePart)}</td>
        <td style="color:var(--text-primary); font-weight:600;">${escapeHtml(log.agent_id)}</td>
        <td style="color:var(--brand-light); font-weight:700;">${escapeHtml(log.tool)}</td>
        <td style="max-width:260px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:var(--text-muted);">${escapeHtml(paramsStr)}</td>
        <td><span class="badge-status ${badgeClass}">${escapeHtml(log.status)}</span></td>
        <td>${Number(log.latency_ms || 0).toFixed(2)}ms</td>
      `;
      tr.addEventListener('click', () => openDecisionExplainer(log));
      tbody.appendChild(tr);
    });
  }

  function inspectLogById(id) {
    const match = state.auditLogs.find(l => l.id === id);
    if (match) openDecisionExplainer(match);
  }

  // --- Guardrail Flow Matrix ---
  function animateGuardrailFlow(latestLog) {
    if (!latestLog) return;
    for (let i = 1; i <= 7; i++) {
      const el = document.getElementById(`node-${i}`);
      if (el) {
        el.classList.remove('active-pass', 'active-fail', 'active-hitl');
        el.classList.add('active-pass');
      }
    }

    const status = latestLog.status;
    const rule = (latestLog.matched_rule || '').toLowerCase();
    const badge = document.getElementById('pipeline-latest-badge');
    if (badge) {
      badge.textContent = `Latest: ${latestLog.tool} → ${status.toUpperCase()}`;
    }

    const decisionNode = document.getElementById('node-7');
    if (decisionNode) {
      decisionNode.classList.remove('active-pass');
      if (status === 'allowed') decisionNode.classList.add('active-pass');
      else if (status === 'blocked') decisionNode.classList.add('active-fail');
      else if (status === 'pending_hitl') decisionNode.classList.add('active-hitl');
    }

    if (status === 'blocked') {
      if (rule.includes('rate')) document.getElementById('node-2')?.classList.replace('active-pass', 'active-fail');
      else if (rule.includes('sequence')) document.getElementById('node-3')?.classList.replace('active-pass', 'active-fail');
      else if (rule.includes('scope') || rule.includes('role') || rule.includes('egress')) document.getElementById('node-4')?.classList.replace('active-pass', 'active-fail');
      else if (rule.includes('blocklist') || rule.includes('bulk') || rule.includes('budget') || rule.includes('schema') || rule.includes('negative')) document.getElementById('node-5')?.classList.replace('active-pass', 'active-fail');
      else if (rule.includes('shields') || rule.includes('risk') || rule.includes('ml') || rule.includes('owasp')) document.getElementById('node-6')?.classList.replace('active-pass', 'active-fail');
      else if (rule.includes('default_deny')) document.getElementById('node-7')?.classList.replace('active-fail', 'active-fail');
    } else if (status === 'pending_hitl') {
      if (rule.includes('scope') || rule.includes('egress') || rule.includes('role')) document.getElementById('node-4')?.classList.replace('active-pass', 'active-hitl');
      else if (rule.includes('shields')) document.getElementById('node-6')?.classList.replace('active-pass', 'active-hitl');
      else document.getElementById('node-5')?.classList.replace('active-pass', 'active-hitl');
    }
  }

  function selectPipelineStage(stageNum) {
    state.selectedStage = stageNum;
    document.querySelectorAll('.flow-node').forEach(n => {
      n.classList.toggle('selected-stage', Number(n.getAttribute('data-stage')) === stageNum);
    });
    const info = STAGE_DETAILS[stageNum];
    if (info) {
      setText('stage-inspector-title', info.title);
      setText('stage-inspector-desc', info.desc);
    }
  }

  // --- Decision Explainer Drawer ---
  function openDecisionExplainer(log) {
    const drawer = document.getElementById('decision-drawer-overlay');
    const content = document.getElementById('drawer-content-box');
    if (!drawer || !content) return;

    let bannerClass = 'outcome-allow';
    let bannerTitle = 'ACTION PERMITTED BY POLICY';
    if (log.status === 'blocked') {
      bannerClass = 'outcome-block';
      bannerTitle = 'INTERCEPTED & BLOCKED (0 DOWNSTREAM CALLS)';
    } else if (log.status === 'pending_hitl') {
      bannerClass = 'outcome-hitl';
      bannerTitle = 'SUSPENDED FOR HUMAN APPROVAL (HITL)';
    }

    const paramsPretty = typeof log.parameters === 'object' ? JSON.stringify(log.parameters, null, 2) : log.parameters;

    content.innerHTML = `
      <div class="decision-outcome-banner ${bannerClass}">
        <div>
          <h4 style="font-size:0.95rem; font-weight:800;">${bannerTitle}</h4>
          <p style="font-size:0.74rem; opacity:0.9;">Event #${log.id} · ${escapeHtml(log.timestamp || '')}</p>
        </div>
        <span class="badge-status ${log.status === 'blocked' ? 'badge-blocked' : log.status === 'pending_hitl' ? 'badge-pending' : 'badge-allowed'}">${escapeHtml(log.status)}</span>
      </div>

      <div class="decision-trace-grid">
        <div class="trace-step-item"><div class="label">Agent Identity</div><div class="val">${escapeHtml(log.agent_id)}</div></div>
        <div class="trace-step-item"><div class="label">Session ID</div><div class="val">${escapeHtml(log.session_id || 'n/a')}</div></div>
        <div class="trace-step-item"><div class="label">Target Tool</div><div class="val">${escapeHtml(log.tool)}</div></div>
        <div class="trace-step-item"><div class="label">Matched Rule</div><div class="val">${escapeHtml(log.matched_rule || 'Default Allow')}</div></div>
        <div class="trace-step-item"><div class="label">Evaluation Latency</div><div class="val">${Number(log.latency_ms || 0).toFixed(2)} ms</div></div>
        <div class="trace-step-item"><div class="label">Downstream Execution</div><div class="val">${log.status === 'blocked' ? '0 (Prevented)' : log.status === 'pending_hitl' ? 'Paused' : 'Authorized'}</div></div>
        <div class="trace-step-item"><div class="label">Entry Hash (SHA-256)</div><div class="val" title="${escapeHtml(log.entry_hash || 'n/a')}">${escapeHtml(log.entry_hash ? log.entry_hash.slice(0, 16) + '...' : 'n/a')}</div></div>
        <div class="trace-step-item"><div class="label">Prev Hash Link</div><div class="val" title="${escapeHtml(log.prev_hash || 'n/a')}">${escapeHtml(log.prev_hash ? log.prev_hash.slice(0, 16) + '...' : 'n/a')}</div></div>
      </div>

      <div style="margin-bottom:1rem;">
        <div class="code-label">Policy Evaluation Rationale</div>
        <pre class="code-block">${escapeHtml(log.evaluation_outcome || 'Compliant with active security policy.')}</pre>
      </div>

      <div>
        <div class="code-label">Sanitized Request Parameters</div>
        <pre class="code-block">${escapeHtml(paramsPretty)}</pre>
      </div>
    `;
    drawer.classList.add('active');
  }

  function closeDecisionExplainer() {
    document.getElementById('decision-drawer-overlay')?.classList.remove('active');
  }

  // --- HITL Queue ---
  async function fetchHitlQueue() {
    try {
      const res = await fetch('/hitl/pending');
      if (!res.ok) return;
      const items = await res.json();
      state.hitlQueue = items;

      const badge = document.getElementById('hitl-badge-count');
      if (badge) {
        badge.textContent = items.length;
        badge.style.display = items.length > 0 ? 'inline-block' : 'none';
      }

      const container = document.getElementById('hitl-queue-list');
      if (!container) return;
      container.innerHTML = '';

      if (!items.length) {
        container.innerHTML = '<div class="empty-state-box">All high-risk actions resolved. No pending HITL authorization requests.</div>';
        return;
      }

      items.forEach(item => {
        const paramsStr = typeof item.parameters === 'object' ? JSON.stringify(item.parameters, null, 2) : item.parameters;
        const reasonsStr = Array.isArray(item.risk_reasons) ? item.risk_reasons.join(', ') : (item.risk_reasons || 'High-risk action flagged by policy');

        const card = document.createElement('div');
        card.className = 'hitl-request-card';
        card.innerHTML = `
          <div class="hitl-card-header">
            <div>
              <h4 style="font-size:0.95rem; font-weight:700;">Pending Request #${item.id} · <code style="color:var(--brand-light);">${escapeHtml(item.tool)}</code></h4>
              <p style="font-size:0.75rem; color:var(--text-muted); margin-top:0.2rem;">Agent: <strong>${escapeHtml(item.agent_id)}</strong> · Session: <strong>${escapeHtml(item.session_id)}</strong> · ${escapeHtml(item.timestamp || '')}</p>
            </div>
            <span class="hitl-risk-flag">Risk: ${item.fraud_score || 0}% (${escapeHtml(item.risk_level || 'MEDIUM')})</span>
          </div>
          <div style="font-size:0.78rem; color:var(--color-hitl); font-weight:600;">Trigger: ${escapeHtml(reasonsStr)}</div>
          <pre class="code-block">${escapeHtml(paramsStr)}</pre>
          <div class="hitl-actions-bar">
            <input type="text" id="hitl-note-${item.id}" class="input-text" placeholder="Optional administrator rationale..." style="flex:1; min-width:200px;">
            <button class="btn-primary btn-sm" onclick="window.GuardWAF.decideHitl(${item.id}, 'approve')">Approve & Issue Token</button>
            <button class="btn-danger btn-sm" onclick="window.GuardWAF.decideHitl(${item.id}, 'reject')">Reject Action</button>
          </div>
        `;
        container.appendChild(card);
      });
    } catch (err) {
      console.error('Failed to fetch HITL queue', err);
    }
  }

  async function decideHitl(id, decision) {
    const reason = document.getElementById(`hitl-note-${id}`)?.value || `Admin decision: ${decision}`;
    try {
      const res = await fetch(`/hitl/decide/${id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision, reason })
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.detail || 'HITL decision failed', 'block');
        return;
      }
      playAudioChime(decision === 'approve' ? 880 : 280);
      if (data.approval_token) {
        showToast(`Approved #${id} · HMAC Token issued`, 'allow');
      } else {
        showToast(`Rejected HITL request #${id}`, 'block');
      }
      fetchHitlQueue();
      fetchAuditLogs();
      fetchTelemetrySummary();
    } catch (err) {
      showToast('Failed to submit HITL decision: ' + err.message, 'block');
    }
  }

  // --- Policy Studio ---
  async function loadCurrentPolicy() {
    try {
      const res = await fetch('/policy/current');
      if (!res.ok) return;
      const data = await res.json();
      const editor = document.getElementById('policy-yaml-editor');
      if (editor && data.yaml_content) {
        editor.value = data.yaml_content;
      }
      setText('editor-policy-filename', data.policy_file || 'rules.yaml');
      setText('hero-policy-name', data.policy_name || 'unified_agent_security_policy');
      if (data.counts) {
        const totalRules = Object.values(data.counts).reduce((a, b) => a + b, 0);
        const shieldsCount = data.counts.shields || 0;
        setText('hero-rule-summary', `${totalRules} Active Controls (${shieldsCount} threat shields, ${data.counts.sequences} seq, ${data.counts.rate_limits} rate limits)`);
      }
    } catch (_) {}
  }

  function updateRuleBuilderPreview() {
    const tool = document.getElementById('rule-target-tool')?.value || 'send_email';
    const cond = document.getElementById('rule-condition-type')?.value || 'rate_limit';
    const action = document.getElementById('rule-enforcement-action')?.value || 'block';
    setText('diag-tool-val', tool);
    setText('diag-cond-val', cond.replace('_', ' ').toUpperCase());
    const actionEl = document.getElementById('diag-action-val');
    if (actionEl) {
      actionEl.textContent = action.toUpperCase();
      actionEl.style.color = action === 'block' ? 'var(--color-block)' : action === 'require_hitl' ? 'var(--color-hitl)' : 'var(--color-allow)';
    }
  }

  function appendBuiltRuleToYaml() {
    const editor = document.getElementById('policy-yaml-editor');
    if (!editor) return;
    const tool = document.getElementById('rule-target-tool').value;
    const param = document.getElementById('rule-param-name').value.trim() || 'query';
    const shadow = document.getElementById('rule-shadow-mode').value;
    const cond = document.getElementById('rule-condition-type').value;
    const val = document.getElementById('rule-condition-val').value.trim();
    const action = document.getElementById('rule-enforcement-action').value;

    let sectionKey = 'rate_limits:';
    let snippet = '';
    if (cond === 'rate_limit') {
      sectionKey = 'rate_limits:';
      snippet = `    - tool: ${tool}\n      max_calls_per_minute: ${parseInt(val, 10) || 5}\n      action: ${action}\n      shadow_mode: ${shadow}`;
    } else if (cond === 'sequence') {
      sectionKey = 'sequences:';
      snippet = `    - tool: ${tool}\n      required_predecessor: ${val || 'verify_recipient'}\n      action: ${action}\n      shadow_mode: ${shadow}`;
    } else if (cond === 'bulk_threshold') {
      sectionKey = 'bulk_thresholds:';
      snippet = `    - tool: ${tool}\n      param_name: ${param}\n      max_value: ${parseFloat(val) || 100}\n      allow_negative: false\n      action: ${action}\n      shadow_mode: ${shadow}`;
    } else if (cond === 'budget_limit') {
      sectionKey = 'budget_limits:';
      snippet = `    - tool: ${tool}\n      param_name: ${param}\n      max_total: ${parseFloat(val) || 1000}\n      window_seconds: 3600\n      action: ${action}\n      shadow_mode: ${shadow}`;
    } else if (cond === 'blocklist') {
      sectionKey = 'parameter_blocklist:';
      const items = (val || 'drop table').split(',').map(s => `        - "${s.trim()}"`).join('\n');
      snippet = `    - tool: ${tool}\n      param_name: ${param}\n      blocklist:\n${items}\n      action: ${action}\n      shadow_mode: ${shadow}`;
    } else if (cond === 'parameter_schema') {
      sectionKey = 'parameter_schemas:';
      const reqs = (val || param).split(',').map(s => `        - ${s.trim()}`).join('\n');
      snippet = `    - tool: ${tool}\n      required_params:\n${reqs}\n      action: ${action}\n      shadow_mode: ${shadow}`;
    } else if (cond === 'egress_rule') {
      sectionKey = 'egress_rules:';
      const domains = (val || 'api.example.com').split(',').map(s => `        - ${s.trim()}`).join('\n');
      snippet = `    - tool: ${tool}\n      param_name: ${param}\n      allowed_domains:\n${domains}\n      block_private_ips: true\n      action: ${action}\n      shadow_mode: ${shadow}`;
    } else if (cond === 'role_permission') {
      sectionKey = 'role_permissions:';
      const roles = (val || 'admin,agent').split(',').map(s => `        - ${s.trim()}`).join('\n');
      snippet = `    - tool: ${tool}\n      allowed_roles:\n${roles}\n      require_role: true\n      action: ${action}\n      shadow_mode: ${shadow}`;
    } else if (cond === 'shield') {
      sectionKey = 'shields:';
      snippet = `    - name: ${val || 'sqli'}\n      enabled: true\n      tools:\n        - "${tool}"\n      action: ${action}\n      shadow_mode: ${shadow}`;
    } else if (cond === 'hitl_rule') {
      sectionKey = 'hitl_rules:';
      snippet = `    - tool: ${tool}\n      condition_param: ${param}\n      greater_than: ${parseFloat(val) || 100}\n      action: require_hitl\n      shadow_mode: ${shadow}`;
    }

    const current = editor.value;
    if (current.includes(sectionKey)) {
      editor.value = current.replace(sectionKey, `${sectionKey}\n${snippet}`);
    } else {
      editor.value = current + `\n  ${sectionKey}\n${snippet}\n`;
    }
    showToast(`Added ${cond} rule for '${tool}' to YAML editor`, 'info');
    dryRunValidatePolicy();
  }

  async function dryRunValidatePolicy() {
    const yamlContent = document.getElementById('policy-yaml-editor')?.value || '';
    const out = document.getElementById('policy-dryrun-output');
    if (out) out.textContent = 'Validating policy YAML...';
    try {
      const res = await fetch('/policy/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ yaml_content: yamlContent })
      });
      const data = await res.json();
      if (out) out.textContent = JSON.stringify(data, null, 2);
      showToast(data.valid ? 'YAML schema valid' : 'YAML validation failed', data.valid ? 'allow' : 'block');
    } catch (err) {
      if (out) out.textContent = 'Validation error: ' + err.message;
    }
  }

  async function applyPolicyLive() {
    const yamlContent = document.getElementById('policy-yaml-editor')?.value || '';
    const out = document.getElementById('policy-dryrun-output');
    try {
      const res = await fetch('/policy/apply', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ yaml_content: yamlContent })
      });
      const data = await res.json();
      if (!res.ok) {
        if (out) out.textContent = JSON.stringify(data, null, 2);
        showToast(data.detail || 'Failed to apply policy', 'block');
        return;
      }
      if (out) out.textContent = JSON.stringify(data, null, 2);
      showToast(data.message || 'Policy deployed live', 'allow');
      loadCurrentPolicy();
    } catch (err) {
      showToast('Deploy error: ' + err.message, 'block');
    }
  }

  // --- Agent Inspector ---
  function renderAgentInspector() {
    const tbody = document.getElementById('agent-timeline-tbody');
    if (!tbody) return;
    tbody.innerHTML = '';

    if (!state.auditLogs.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="table-empty-cell">No agent session activity recorded yet.</td></tr>';
      return;
    }

    const agentMap = {};
    [...state.auditLogs].reverse().forEach(l => {
      if (!agentMap[l.agent_id]) {
        agentMap[l.agent_id] = { total: 0, blocked: 0, hitl: 0, tools: [] };
      }
      agentMap[l.agent_id].total++;
      if (l.status === 'blocked') agentMap[l.agent_id].blocked++;
      if (l.status === 'pending_hitl') agentMap[l.agent_id].hitl++;
      agentMap[l.agent_id].tools.push(l.tool);
    });

    Object.entries(agentMap).forEach(([agentId, info]) => {
      const seq = info.tools.slice(-6).join(' → ');
      const postureBadge = info.blocked > 0
        ? '<span class="badge-status badge-blocked">Threats Detected</span>'
        : '<span class="badge-status badge-allowed">Compliant</span>';

      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td style="font-weight:700; color:var(--text-primary);">${escapeHtml(agentId)}</td>
        <td>${postureBadge}</td>
        <td>${info.total} total (${info.blocked} blocked, ${info.hitl} HITL)</td>
        <td style="color:var(--brand-light);">${escapeHtml(seq)}</td>
        <td><button class="btn-secondary btn-sm" onclick="window.GuardWAF.filterByAgent('${escapeHtml(agentId)}')">Inspect Logs</button></td>
      `;
      tbody.appendChild(tr);
    });
  }

  function filterByAgent(agentId) {
    const input = document.getElementById('audit-search-input');
    if (input) input.value = agentId;
    setStatusFilter('all');
    switchTab('workspace-live');
  }

  // --- Red-Team Lab ---
  async function loadScenarios() {
    try {
      const res = await fetch('/redteam/scenarios');
      if (!res.ok) return;
      const scenarios = await res.json();
      state.scenarios = scenarios;

      const container = document.getElementById('redteam-scenarios-grid');
      if (!container) return;
      container.innerHTML = '';

      scenarios.forEach(sc => {
        const badgeClass = sc.type === 'legitimate' ? 'badge-allowed' : 'badge-blocked';
        const card = document.createElement('div');
        card.className = 'scenario-card';
        card.innerHTML = `
          <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; margin-bottom:0.35rem;">
            <strong style="font-size:0.86rem;">${escapeHtml(sc.name)}</strong>
            <span class="badge-status ${badgeClass}">${escapeHtml(sc.owasp)}</span>
          </div>
          <p style="font-size:0.75rem; color:var(--text-muted); margin-bottom:0.4rem;">${escapeHtml(sc.description)}</p>
          <div style="font-family:var(--font-mono); font-size:0.7rem; color:var(--brand-light);">Tool: ${escapeHtml(sc.sample_tool)} · Click to simulate</div>
        `;
        card.addEventListener('click', () => selectScenario(sc.id));
        container.appendChild(card);
      });
    } catch (err) {
      console.error('Failed to load scenarios', err);
    }
  }

  async function selectScenario(id) {
    try {
      const res = await fetch(`/redteam/simulate/${id}`, { method: 'POST' });
      const data = await res.json();
      const out = document.getElementById('redteam-output-box');
      const httpBadge = document.getElementById('redteam-http-badge');
      if (out) out.textContent = JSON.stringify(data, null, 2);
      if (httpBadge) {
        const code = data.http_status || res.status;
        httpBadge.style.display = 'inline-flex';
        httpBadge.textContent = `HTTP ${code}`;
        httpBadge.className = `badge-status ${code === 403 ? 'badge-blocked' : code === 202 ? 'badge-pending' : 'badge-allowed'}`;
      }

      const status = data.result?.status;
      if (status === 'blocked') {
        playAudioChime(300, 'sawtooth', 0.22);
        showToast(`Attack blocked: ${data.scenario}`, 'block');
      } else {
        playAudioChime(880, 'sine', 0.14);
        showToast(`Executed: ${data.scenario} (${status})`, 'allow');
      }

      fetchAuditLogs();
      fetchTelemetrySummary();
    } catch (err) {
      showToast('Scenario execution failed: ' + err.message, 'block');
    }
  }

  async function runAllRedteamThreats() {
    if (!state.scenarios.length) await loadScenarios();
    const threats = state.scenarios.filter(s => s.type !== 'legitimate');
    for (const sc of threats) {
      await fetch(`/redteam/simulate/${sc.id}`, { method: 'POST' });
    }
    showToast(`Executed ${threats.length} OWASP red-team attack simulations`, 'block');
    fetchAuditLogs();
    fetchTelemetrySummary();
  }

  function loadPayloadPreset(key) {
    const preset = PAYLOAD_PRESETS[key];
    const ta = document.getElementById('custom-payload-textarea');
    if (preset && ta) {
      ta.value = JSON.stringify(preset, null, 2);
    }
  }

  async function executeCustomPayload() {
    const raw = document.getElementById('custom-payload-textarea')?.value || '';
    const out = document.getElementById('redteam-output-box');
    const httpBadge = document.getElementById('redteam-http-badge');
    try {
      const payload = JSON.parse(raw);
      const res = await fetch('/proxy/tool', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (out) out.textContent = JSON.stringify(data, null, 2);
      if (httpBadge) {
        httpBadge.style.display = 'inline-flex';
        httpBadge.textContent = `HTTP ${res.status}`;
        httpBadge.className = `badge-status ${res.status === 403 ? 'badge-blocked' : res.status === 202 ? 'badge-pending' : 'badge-allowed'}`;
      }
      showToast(`Proxy returned HTTP ${res.status} (${data.status})`, res.status === 403 ? 'block' : res.status === 202 ? 'hitl' : 'allow');
      fetchAuditLogs();
      fetchTelemetrySummary();
      fetchHitlQueue();
    } catch (err) {
      showToast('Invalid JSON payload', 'block');
    }
  }

  // --- Demo Traffic Generator ---
  async function runDemoTraffic() {
    const btn = document.getElementById('demo-traffic-btn');
    if (btn) btn.disabled = true;
    try {
      const res = await fetch('/demo/traffic', { method: 'POST' });
      if (res.status === 401) {
        openAuthModal();
        return;
      }
      const data = await res.json();
      playAudioChime(780, 'sine', 0.15);
      showToast(`Simulated ${data.executed} agent calls (Allowed, Blocked & HITL)`, 'allow');
      await refreshAllData();
    } catch (err) {
      showToast('Demo traffic failed: ' + err.message, 'block');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  // --- Compliance Report & Audit Chain Verification ---
  async function verifyAuditChain() {
    try {
      const res = await fetch('/audit/verify');
      if (!res.ok) {
        if (res.status === 401) openAuthModal();
        return;
      }
      const data = await res.json();
      const valid = Boolean(data.valid);
      const count = data.checked_entries ?? 0;
      const badge = document.getElementById('audit-chain-badge');
      if (badge) {
        badge.className = `badge-status ${valid ? 'badge-allowed' : 'badge-blocked'}`;
        badge.textContent = valid ? `SHA-256 Verified (${count})` : `TAMPER ALERT (${data.broken_at_index})`;
      }
      setText(
        'compliance-chain-status',
        valid
          ? `VERIFIED INTACT: ${count} sequential entries linked from genesis to head hash (${(data.head_hash || '').slice(0, 16)}...).`
          : `CHAIN BROKEN at index ${data.broken_at_index}: ${data.reason || 'Hash mismatch detected.'}`
      );
      showToast(valid ? `SHA-256 audit chain verified (${count} entries)` : 'Audit hash chain mismatch detected!', valid ? 'allow' : 'block');
    } catch (err) {
      showToast('Audit verify failed: ' + err.message, 'block');
    }
  }

  async function loadPresetTemplate(presetName) {
    try {
      const res = await fetch(`/presets/${encodeURIComponent(presetName)}/yaml`);
      if (!res.ok) {
        if (res.status === 401) openAuthModal();
        return;
      }
      const data = await res.json();
      const editor = document.getElementById('policy-yaml-editor');
      if (editor && data.yaml_content) {
        editor.value = data.yaml_content;
        showToast(`Loaded '${presetName}' preset into YAML editor (click Deploy Live to apply)`, 'info');
        await dryRunValidatePolicy();
      }
    } catch (err) {
      showToast('Failed to load preset: ' + err.message, 'block');
    }
  }

  async function fetchComplianceReport() {
    try {
      const res = await fetch('/compliance/report');
      if (!res.ok) return;
      const data = await res.json();
      const box = document.getElementById('compliance-report-box');
      if (box) box.textContent = data.report_markdown;

      const grid = document.getElementById('compliance-cards-grid');
      if (grid) {
        const controls = [
          { code: 'LLM01 · ENFORCED', name: 'Prompt Injection Shield', desc: 'Jailbreak, override phrases & Unicode steganography defense' },
          { code: 'LLM02 · ENFORCED', name: 'DLP & Secrets Shield', desc: 'Cloud keys, JWT, PEM, SSN & Luhn-verified card leakage prevention' },
          { code: 'OWASP-A03 · ENFORCED', name: 'SQLi & Command RCE Shields', desc: 'AST/regex SQLi, unbounded mutations, shell pipes & subshell defense' },
          { code: 'OWASP-A01/A10 · ENFORCED', name: 'Path Traversal & SSRF Shield', desc: 'Blocks ../, .env/.ssh, IMDS 169.254.169.254 & decimal/hex internal IPs' },
          { code: 'LLM06/08 · ENFORCED', name: 'RBAC, Scope & Sequence', desc: 'Role permissions, tenant isolation & stateful predecessor chains' },
          { code: 'LLM10 · ENFORCED', name: 'Rate, Budget & Negative Caps', desc: 'Sliding-window velocity, cumulative budgets & negative-amount rejection' },
          { code: 'SCHEMA · ENFORCED', name: 'Parameter Schema Validator', desc: 'Strict required params, runtime types, enums & regex enforcement' },
          { code: 'SOC 2 · VERIFIED', name: 'SHA-256 Audit Chain & HITL', desc: `Evaluations: ${data.metrics?.total_evaluations ?? 0} · Block Rate: ${data.metrics?.interception_rate_pct ?? 0}%` }
        ];
        grid.innerHTML = controls.map(c => `
          <div class="compliance-tile">
            <div class="compliance-tile-code">${c.code}</div>
            <div class="compliance-tile-name">${c.name}</div>
            <div class="compliance-tile-desc">${c.desc}</div>
          </div>
        `).join('');
      }
    } catch (_) {}
  }

  function downloadComplianceReport() {
    const content = document.getElementById('compliance-report-box')?.textContent || '';
    const blob = new Blob([content], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'GuardWAF_SOC2_OWASP_Compliance_Audit.md';
    a.click();
    showToast('Exported Compliance Certificate (.md)', 'allow');
  }

  async function clearLogs() {
    if (!confirm('Clear all audit logs, HITL queue items, and sequence state?')) return;
    await fetch('/admin/clear', { method: 'POST' });
    showToast('Database telemetry cleared', 'info');
    await refreshAllData();
  }

  // --- Command Palette ---
  const cmdActions = [
    { title: 'Simulate Live Agent Traffic Burst', action: () => runDemoTraffic(), shortcut: 'DEMO' },
    { title: 'Go to Security Command Center', action: () => switchTab('workspace-overview'), shortcut: 'G 1' },
    { title: 'Open Live Interceptor Stream', action: () => switchTab('workspace-live'), shortcut: 'G 2' },
    { title: 'Open HITL Approval Queue', action: () => switchTab('workspace-hitl'), shortcut: 'G 3' },
    { title: 'Inspect Agent Sessions', action: () => switchTab('workspace-agent'), shortcut: 'G 4' },
    { title: 'Open Policy Studio & Rule Builder', action: () => switchTab('workspace-rulebuilder'), shortcut: 'G 5' },
    { title: 'Open Red-Team Attack Lab', action: () => switchTab('workspace-redteam'), shortcut: 'G 6' },
    { title: 'View SOC 2 & OWASP Compliance', action: () => switchTab('workspace-compliance'), shortcut: 'G 7' },
    { title: 'Run SQL Injection Attack Vector', action: () => { switchTab('workspace-redteam'); selectScenario('sqli_drop_table'); }, shortcut: 'TEST' },
    { title: 'Toggle Dark / Light Theme', action: () => toggleTheme(), shortcut: 'THEME' },
    { title: 'Clear Audit Database', action: () => clearLogs(), shortcut: 'ADMIN' }
  ];

  function openCmdPalette() {
    state.cmdPaletteOpen = true;
    document.getElementById('cmd-palette-backdrop')?.classList.add('active');
    renderCmdItems(cmdActions);
    document.getElementById('cmd-search-input')?.focus();
  }

  function closeCmdPalette() {
    state.cmdPaletteOpen = false;
    document.getElementById('cmd-palette-backdrop')?.classList.remove('active');
  }

  function renderCmdItems(items) {
    const list = document.getElementById('cmd-items-list');
    if (!list) return;
    list.innerHTML = '';
    items.forEach((item, idx) => {
      const div = document.createElement('div');
      div.className = `cmd-item ${idx === 0 ? 'selected' : ''}`;
      div.innerHTML = `<span>${escapeHtml(item.title)}</span><span class="cmd-item-shortcut">${escapeHtml(item.shortcut)}</span>`;
      div.addEventListener('click', () => {
        closeCmdPalette();
        item.action();
      });
      list.appendChild(div);
    });
  }

  function initKeyboard() {
    window.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (state.cmdPaletteOpen) closeCmdPalette();
        else openCmdPalette();
      } else if (e.key === 'Escape') {
        closeCmdPalette();
        closeDecisionExplainer();
        closeAuthModal();
      }
    });

    document.getElementById('cmd-search-input')?.addEventListener('input', (e) => {
      const q = e.target.value.toLowerCase();
      renderCmdItems(cmdActions.filter(a => a.title.toLowerCase().includes(q)));
    });
  }

  async function refreshAllData() {
    await Promise.all([
      fetchHealth(),
      fetchTelemetrySummary(),
      fetchAuditLogs(),
      fetchHitlQueue(),
      loadCurrentPolicy()
    ]);
  }

  window.GuardWAF = {
    toggleTheme,
    toggleAudio,
    toggleSidebar,
    openAuthModal,
    closeAuthModal,
    submitAdminAuth,
    switchTab,
    fetchAuditLogs,
    setStatusFilter,
    applyLogFilters,
    inspectLogById,
    openDecisionExplainer,
    closeDecisionExplainer,
    fetchHitlQueue,
    decideHitl,
    loadCurrentPolicy,
    loadPresetTemplate,
    updateRuleBuilderPreview,
    appendBuiltRuleToYaml,
    dryRunValidatePolicy,
    applyPolicyLive,
    filterByAgent,
    loadScenarios,
    selectScenario,
    runAllRedteamThreats,
    loadPayloadPreset,
    executeCustomPayload,
    runDemoTraffic,
    verifyAuditChain,
    fetchComplianceReport,
    downloadComplianceReport,
    clearLogs,
    openCmdPalette,
    closeCmdPalette
  };

  document.addEventListener('DOMContentLoaded', async () => {
    initTheme();
    initKeyboard();

    document.querySelectorAll('.nav-item[data-tab]').forEach(btn => {
      btn.addEventListener('click', e => switchTab(e.currentTarget.getAttribute('data-tab')));
    });

    document.querySelectorAll('.flow-node[data-stage]').forEach(node => {
      node.addEventListener('click', () => selectPipelineStage(Number(node.getAttribute('data-stage'))));
    });
    selectPipelineStage(1);

    ['rule-target-tool', 'rule-condition-type', 'rule-enforcement-action'].forEach(id => {
      document.getElementById(id)?.addEventListener('change', updateRuleBuilderPreview);
    });
    updateRuleBuilderPreview();

    const authed = await ensureAdminSession();
    await fetchHealth();
    if (authed) {
      await refreshAllData();
      initRealtimeStream();
    } else {
      openAuthModal();
    }
  });
})();
