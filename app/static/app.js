/* ============================================================================
   SENTINEL — Frontend Application Logic
   Preserves 100% of FastAPI backend integration & adds modern SOC interactivity
   ============================================================================ */
(() => {
  'use strict';

  /* ---------------- Constants & State ---------------- */
  const ORDER = ['mlp', 'random_forest', 'logistic', 'mlp_defended'];
  const MAX_INDEX = 22543;
  const MALICIOUS_TOTAL = 12833;
  const bootTime = Date.now();

  const VIEWS = {
    overview: { title: 'Overview', breadcrumb: 'Overview' },
    attack: { title: 'Attack Lab', breadcrumb: 'Attack Lab' },
    defense: { title: 'Defense Lab', breadcrumb: 'Defense Lab' },
    analytics: { title: 'Model Analytics', breadcrumb: 'Model Analytics' },
    transfer: { title: 'Adversarial Transfer', breadcrumb: 'Adversarial Transfer' },
    classifier: { title: 'Flow Classifier', breadcrumb: 'Flow Classifier' },
    monitor: { title: 'Live Monitor', breadcrumb: 'Live Monitor' },
    docs: { title: 'Documentation & API', breadcrumb: 'Docs & API' }
  };

  const METRIC_META = {
    accuracy: { label: 'Accuracy', color: '#2563EB' },
    precision: { label: 'Precision', color: '#0F766E' },
    recall: { label: 'Recall', color: '#D97706' },
    f1: { label: 'F1 Score', color: '#16A34A' }
  };

  const ROLE_INFO = {
    mlp: { label: 'Attack Source', badge: 'primary', desc: 'White-box gradient source (ReLU MLP)' },
    random_forest: { label: 'Transfer Target', badge: '', desc: 'Black-box ensemble victim (100 trees)' },
    logistic: { label: 'Transfer Target', badge: '', desc: 'Black-box linear classifier victim' },
    mlp_defended: { label: 'Hardened · Direct', badge: 'teal', desc: 'Adversarially trained MLP (saved to disk)' }
  };

  // Simulated fallback metrics ONLY used when backend is unreachable (always tagged PREVIEW)
  const BASE_PREVIEW_METRICS = {
    mlp: { accuracy: 0.81, precision: 0.96, recall: 0.69, f1: 0.81 },
    random_forest: { accuracy: 0.77, precision: 0.97, recall: 0.61, f1: 0.75 },
    logistic: { accuracy: 0.75, precision: 0.92, recall: 0.62, f1: 0.74 }
  };

  const state = {
    activeView: 'overview',
    mode: 'connecting',       // connecting | live | preview
    metrics: null,
    metricsSource: null,      // 'live' | 'preview'
    defended: false,
    eps: 0.1,
    metricFilter: 'all',
    lastAttack: null,
    attackSource: null,
    lastPredict: null,
    predictSource: null,
    lastCapture: null,
    captureSource: null,
    captureState: 'idle',     // idle | capturing | completed | failed
    lastLabStatus: 'Idle',
    lastLabMeta: 'No attack or defense run in this session',
    busy: { attack: false, defend: false, capture: false, predict: false, metrics: false },
    simMetricsExtra: {}
  };

  /* ---------------- Utilities ---------------- */
  const $ = (id) => document.getElementById(id);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const fmt = (v, d = 2) => (v !== null && v !== undefined && Number.isFinite(Number(v)) ? Number(v).toFixed(d) : '—');
  const fmtPct = (v, d = 1) => (v !== null && v !== undefined && Number.isFinite(Number(v)) ? (Number(v) * 100).toFixed(d) + '%' : '—');
  const fmtInt = (v) => (Number.isFinite(Number(v)) ? Math.round(Number(v)).toLocaleString('en-US') : '—');
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  function orderedKeys(obj) {
    if (!obj) return [];
    const keys = Object.keys(obj);
    const first = ORDER.filter((k) => keys.includes(k));
    const rest = keys.filter((k) => !ORDER.includes(k));
    return [...first, ...rest];
  }

  /* ---------------- Motion & Animation Helpers ---------------- */
  const prefersReducedMotion = () =>
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const counterTokens = new Map();
  function animateNumber(id, target, { formatter = (v) => String(Math.round(v)), duration = 480 } = {}) {
    const el = $(id);
    if (!el) return;
    if (!Number.isFinite(Number(target))) {
      el.textContent = '—';
      return;
    }
    const end = Number(target);
    if (prefersReducedMotion()) {
      el.textContent = formatter(end);
      return;
    }
    const prevRaf = counterTokens.get(id);
    if (prevRaf) cancelAnimationFrame(prevRaf);

    const parsedStart = parseFloat(String(el.dataset.numVal ?? el.textContent).replace(/[^0-9.-]/g, ''));
    const start = Number.isFinite(parsedStart) ? parsedStart : 0;
    el.dataset.numVal = String(end);

    if (Math.abs(end - start) < 1e-6) {
      el.textContent = formatter(end);
      return;
    }
    const t0 = performance.now();
    const tick = (now) => {
      const progress = Math.min(1, (now - t0) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      const current = start + (end - start) * eased;
      el.textContent = formatter(progress < 1 ? current : end);
      if (progress < 1) {
        counterTokens.set(id, requestAnimationFrame(tick));
      } else {
        counterTokens.delete(id);
      }
    };
    counterTokens.set(id, requestAnimationFrame(tick));
  }

  function pulseClass(el, className) {
    if (!el || prefersReducedMotion()) return;
    el.classList.remove(className);
    void el.offsetWidth;
    el.classList.add(className);
  }

  function staggerCardsInView(viewId) {
    const panel = document.querySelector(`.view-panel[data-view="${viewId}"]`);
    if (!panel) return;
    panel.querySelectorAll('.kpi-card, .ev-card, .model-pill-card').forEach((card, i) => {
      card.style.setProperty('--stagger', String(Math.min(i, 8)));
    });
  }

  /* ---------------- Toast Notifications ---------------- */
  function showToast(message, kind = 'info', duration = 4200) {
    const stack = $('toast-stack');
    if (!stack) return;
    const toast = document.createElement('div');
    toast.className = `toast ${kind}`;
    toast.innerHTML = `<span>${esc(message)}</span><button type="button" class="toast-close" aria-label="Dismiss notification">&times;</button>`;
    let closing = false;
    let timer = null;
    const remove = () => {
      if (closing) return;
      closing = true;
      if (timer) clearTimeout(timer);
      if (prefersReducedMotion()) {
        if (toast.parentNode) toast.parentNode.removeChild(toast);
        return;
      }
      toast.classList.add('is-leaving');
      setTimeout(() => {
        if (toast.parentNode) toast.parentNode.removeChild(toast);
      }, 210);
    };
    toast.querySelector('.toast-close').addEventListener('click', remove);
    stack.appendChild(toast);
    if (duration > 0) timer = setTimeout(remove, duration);
  }

  /* ---------------- Floating Tooltip ---------------- */
  const tooltipEl = $('d3-tooltip');
  function showTooltip(event, html) {
    if (!tooltipEl) return;
    tooltipEl.innerHTML = html;
    tooltipEl.classList.add('visible');
    tooltipEl.setAttribute('aria-hidden', 'false');
    moveTooltip(event);
  }
  function moveTooltip(event) {
    if (!tooltipEl) return;
    const pad = 14;
    const rect = tooltipEl.getBoundingClientRect();
    let x = event.clientX + pad;
    let y = event.clientY + pad;
    if (x + rect.width > window.innerWidth - 12) x = event.clientX - rect.width - pad;
    if (y + rect.height > window.innerHeight - 12) y = event.clientY - rect.height - pad;
    tooltipEl.style.left = Math.max(8, x) + 'px';
    tooltipEl.style.top = Math.max(8, y) + 'px';
  }
  function hideTooltip() {
    if (!tooltipEl) return;
    tooltipEl.classList.remove('visible');
    tooltipEl.setAttribute('aria-hidden', 'true');
  }

  /* ---------------- Confirmation Modal ---------------- */
  let confirmResolver = null;
  function askConfirm({ title, body, proceedLabel = 'Proceed' }) {
    const modal = $('confirm-modal');
    if (!modal) return Promise.resolve(true);
    $('confirm-title').textContent = title;
    $('confirm-body').innerHTML = body;
    $('confirm-proceed').textContent = proceedLabel;
    modal.hidden = false;
    $('confirm-proceed').focus();
    return new Promise((resolve) => {
      confirmResolver = resolve;
    });
  }
  function closeConfirm(result) {
    const modal = $('confirm-modal');
    if (!modal || modal.hidden) return;
    const fn = confirmResolver;
    confirmResolver = null;
    const finish = () => {
      modal.hidden = true;
      modal.classList.remove('is-closing');
      if (fn) fn(result);
    };
    if (prefersReducedMotion()) {
      finish();
      return;
    }
    if (modal.classList.contains('is-closing')) return;
    modal.classList.add('is-closing');
    setTimeout(finish, 160);
  }
  $('confirm-cancel')?.addEventListener('click', () => closeConfirm(false));
  $('confirm-proceed')?.addEventListener('click', () => closeConfirm(true));
  $('confirm-modal')?.addEventListener('click', (e) => {
    if (e.target === $('confirm-modal')) closeConfirm(false);
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && $('confirm-modal') && !$('confirm-modal').hidden) {
      closeConfirm(false);
    } else if (e.key === 'Escape' && document.body.classList.contains('mobile-nav-open')) {
      setMobileNav(false);
    }
  });

  /* ---------------- Navigation & Hash Routing ---------------- */
  function setMobileNav(open) {
    document.body.classList.toggle('mobile-nav-open', Boolean(open));
    const btn = $('btn-mobile-menu');
    if (btn) btn.setAttribute('aria-expanded', String(Boolean(open)));
  }

  function navigateTo(viewId, updateHash = true) {
    const target = VIEWS[viewId] ? viewId : 'overview';
    state.activeView = target;

    $$('.view-panel').forEach((panel) => {
      panel.classList.toggle('active', panel.dataset.view === target);
    });

    $$('.nav-item[data-nav]').forEach((btn) => {
      const isActive = btn.dataset.nav === target;
      btn.classList.toggle('active', isActive);
      if (isActive) btn.setAttribute('aria-current', 'page');
      else btn.removeAttribute('aria-current');
    });

    const meta = VIEWS[target];
    $('topbar-title').textContent = meta.title;
    $('topbar-breadcrumb').textContent = meta.breadcrumb;
    pulseClass($('topbar-title'), 'title-swap');
    pulseClass($('topbar-breadcrumb'), 'title-swap');
    staggerCardsInView(target);

    setMobileNav(false);
    hideTooltip();

    if (updateHash && window.location.hash !== '#' + target) {
      try {
        window.history.replaceState(null, '', '#' + target);
      } catch (_) {
        window.location.hash = target;
      }
    }

    // Re-render responsive D3 charts when their container becomes visible
    requestAnimationFrame(() => {
      if (target === 'overview') renderOverviewMetricsChart();
      else if (target === 'attack') renderAttackD3Chart();
      else if (target === 'defense') renderDefenseComparison();
      else if (target === 'analytics') {
        renderAnalyticsChart();
        renderAnalyticsEvasionChart();
      } else if (target === 'transfer') {
        renderTransferSummary();
      }
    });

    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  document.addEventListener('click', (e) => {
    const navTrigger = e.target.closest('[data-nav]');
    if (!navTrigger) return;
    const view = navTrigger.dataset.nav;
    if (view && VIEWS[view]) {
      e.preventDefault();
      navigateTo(view, true);
    }
  });

  window.addEventListener('hashchange', () => {
    const h = window.location.hash.replace(/^#/, '').trim();
    if (VIEWS[h]) navigateTo(h, false);
  });

  $('btn-mobile-menu')?.addEventListener('click', () => {
    setMobileNav(!document.body.classList.contains('mobile-nav-open'));
  });
  $('sidebar-backdrop')?.addEventListener('click', () => setMobileNav(false));

  $('btn-sidebar-collapse')?.addEventListener('click', () => {
    const collapsed = document.body.classList.toggle('sidebar-collapsed');
    const btn = $('btn-sidebar-collapse');
    btn.setAttribute('aria-label', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
    btn.title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
    setTimeout(() => rerenderVisibleCharts(), 240);
  });

  /* ---------------- Log Terminal ---------------- */
  function logLine(kind, text) {
    const list = $('log-list');
    if (!list) return;
    const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 90;
    const secs = (Date.now() - bootTime) / 1000;
    const t = String(Math.floor(secs / 60)).padStart(2, '0') + ':' + secs.toFixed(2).padStart(5, '0');
    const badge = kind === 'ok' ? '<span class="log-badge ok">OK</span>'
      : kind === 'err' ? '<span class="log-badge err">ERR</span>'
      : '<span class="log-badge info">INFO</span>';
    const row = document.createElement('div');
    row.className = 'log-row';
    row.innerHTML = `<span class="log-t">[${t}]</span>${badge}<span class="log-body"></span>`;
    row.querySelector('.log-body').textContent = text;
    list.appendChild(row);
    while (list.children.length > 240) list.removeChild(list.firstChild);
    if (nearBottom) list.scrollTop = list.scrollHeight;
  }

  $('btn-clear-log')?.addEventListener('click', () => {
    $('log-list').innerHTML = '';
    logLine('info', 'Log cleared by user.');
  });

  /* ---------------- API Client (same-origin relative paths) ---------------- */
  class ApiError extends Error {
    constructor(status, message, rawData, path, network = false) {
      super(message);
      this.status = status;
      this.rawData = rawData;
      this.path = path;
      this.network = network;
    }
  }

  function extractDetail(data, rawText, status, statusText) {
    if (data && typeof data === 'object' && data.detail !== undefined) {
      const d = data.detail;
      if (typeof d === 'string') return d;
      if (Array.isArray(d)) {
        return d.map((item) => {
          if (typeof item === 'string') return item;
          if (item && typeof item === 'object') {
            const loc = Array.isArray(item.loc) ? item.loc.filter((x) => x !== 'body').join('.') : '';
            return (loc ? loc + ': ' : '') + (item.msg || JSON.stringify(item));
          }
          return String(item);
        }).join(' | ');
      }
      return typeof d === 'object' ? JSON.stringify(d) : String(d);
    }
    if (typeof data === 'string' && data.trim()) {
      const clean = data.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
      if (clean) return clean.slice(0, 320);
    }
    if (data && typeof data === 'object') return JSON.stringify(data).slice(0, 320);
    return statusText || ('HTTP ' + status);
  }

  async function apiCall(path, { method = 'GET', body = undefined } = {}) {
    const opts = { method, headers: {} };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const start = performance.now();
    const shortBody = body !== undefined ? ' ' + JSON.stringify(body) : '';
    logLine('info', `${method} /${path} ->${shortBody || ' (no body)'}`);
    let res;
    try {
      res = await fetch(path, opts);
    } catch (e) {
      const msg = e && e.name === 'AbortError' ? 'Request aborted.' : `Network unreachable (${(e && e.message) || 'fetch failed'})`;
      logLine('err', `${method} /${path} — ${msg}`);
      throw new ApiError(0, msg, null, path, true);
    }
    const raw = await res.text();
    const ms = Math.round(performance.now() - start);
    let data = null;
    if (raw && raw.trim()) {
      try { data = JSON.parse(raw); } catch (_) { data = raw; }
    }
    if (!res.ok) {
      const detail = extractDetail(data, raw, res.status, res.statusText);
      logLine('err', `${method} /${path} -> ${res.status} — ${detail} (${ms} ms)`);
      throw new ApiError(res.status, detail, data, path, false);
    }
    logLine('ok', `${method} /${path} -> ${res.status} (${ms} ms)`);
    return data;
  }

  function showError(boxId, err, context) {
    const box = $(boxId);
    if (!box) return;
    let title = 'Request failed';
    let help = '';
    if (err instanceof ApiError) {
      switch (err.status) {
        case 400:
          title = context === 'capture/pcap' ? '400 · Failed to parse PCAP' : '400 · Request failed';
          help = context === 'capture'
            ? 'The capture could not run. Double-check the interface name or leave it blank to send null.'
            : (context === 'capture/pcap'
              ? 'Ensure the uploaded file is a valid .pcap or .pcapng capture.'
              : 'Bad request.');
          break;
        case 403:
          title = '403 · Administrator / root rights required';
          help = 'Live packet capture is privileged. Restart uvicorn with admin/root privileges (and Npcap on Windows).';
          break;
        case 404:
          title = '404 · Unknown model';
          help = 'The backend does not recognize that model. Ensure mlp_defended exists by running POST /defend.';
          break;
        case 422:
          title = '422 · Validation error';
          help = 'Check ranges: index integer 0–22,543 · method "pgd" or "fgsm" · 0 < eps ≤ 1 · seconds integer 1–60.';
          break;
        case 500:
          title = '500 · Server error';
          help = context === 'capture'
            ? 'Packet capture failed on the server (missing Npcap or inaccessible interface).'
            : 'Unexpected backend error. Check uvicorn logs for details.';
          break;
        default:
          title = err.status === 0 ? 'Backend unreachable' : ('HTTP ' + err.status + ' error');
          help = err.status === 0
            ? 'No response from the API on this origin. The server may still be starting up or offline.'
            : 'See the backend detail below.';
      }
    } else {
      help = 'Unexpected client error.';
    }
    let switchBtn = '';
    if (err && err.status === 0 && state.mode !== 'preview') {
      switchBtn = '<div style="margin-top:8px"><button type="button" class="btn btn-sm" data-switch-preview="1">Switch to preview data</button></div>';
    }
    box.innerHTML = `<div class="err-head">${esc(title)}</div><div>${esc(help)}</div><div class="err-detail">detail: ${esc(err && err.message ? err.message : String(err))}</div>${switchBtn}`;
    box.hidden = false;
    box.querySelectorAll('[data-switch-preview]').forEach((b) => {
      b.addEventListener('click', () => enterPreview('Switched manually after unreachable API.'));
    });
  }

  function clearError(boxId) {
    const box = $(boxId);
    if (!box) return;
    box.hidden = true;
    box.innerHTML = '';
  }

  /* ---------------- Progress & Global Action Lock ---------------- */
  const activeProgress = new Map();

  function isGlobalBusy() {
    return state.busy.attack || state.busy.defend || state.busy.capture;
  }

  function srAnnounce(msg) {
    const el = $('sr-status');
    if (el) el.textContent = msg;
  }

  function syncButtons() {
    const gb = isGlobalBusy();
    $$('[data-api-action]').forEach((el) => { el.disabled = gb; });
    if (state.busy.predict) {
      $$('[data-predict-btn]').forEach((el) => { el.disabled = true; });
    }
    ['btn-metrics', 'btn-analytics-refresh', 'btn-topbar-refresh'].forEach((id) => {
      const btn = $(id);
      if (btn) btn.disabled = gb || Boolean(state.busy.metrics);
    });
  }

  const LOADING_BTN_MAP = {
    attack: ['btn-attack'],
    defend: ['btn-defend'],
    predict: ['btn-predict'],
    capture: ['btn-capture', 'btn-capture-test'],
    metrics: ['btn-topbar-refresh']
  };

  function beginProgress(key, title, detail) {
    state.busy[key] = true;
    activeProgress.set(key, { title, detail, start: performance.now() });
    (LOADING_BTN_MAP[key] || []).forEach((id) => $(id)?.classList.add('is-loading'));
    syncButtons();
    syncProgressVisibility();
    renderProgressTicks();
    if (key !== 'metrics') {
      srAnnounce(title + '.');
    }
  }

  function updateProgressDetail(key, detail) {
    const p = activeProgress.get(key);
    if (p) {
      p.detail = detail;
      renderProgressTicks();
    }
  }

  function endProgress(key) {
    const wasGlobal = isGlobalBusy();
    state.busy[key] = false;
    activeProgress.delete(key);
    (LOADING_BTN_MAP[key] || []).forEach((id) => $(id)?.classList.remove('is-loading'));
    syncButtons();
    syncProgressVisibility();
    if (wasGlobal && !isGlobalBusy()) {
      srAnnounce('Operation complete.');
    }
  }

  function syncProgressVisibility() {
    $('bench-progress').hidden = !activeProgress.get('attack');
    $('defense-progress').hidden = !activeProgress.get('defend');
    $('live-progress').hidden = !activeProgress.get('capture');
    $('predict-progress').hidden = !activeProgress.get('predict');
    $('busy-dock').hidden = !isGlobalBusy();
  }

  function updateProgBox(boxId, p, now) {
    const box = $(boxId);
    if (!box || !p) return;
    box.querySelector('.prog-title').textContent = p.title;
    box.querySelector('.prog-detail').textContent = p.detail;
    box.querySelector('.prog-elapsed').textContent = ((now - p.start) / 1000).toFixed(1) + 's';
  }

  function renderProgressTicks() {
    const now = performance.now();
    if (activeProgress.has('attack')) updateProgBox('bench-progress', activeProgress.get('attack'), now);
    if (activeProgress.has('defend')) updateProgBox('defense-progress', activeProgress.get('defend'), now);
    if (activeProgress.has('predict')) updateProgBox('predict-progress', activeProgress.get('predict'), now);
    if (activeProgress.has('capture')) updateProgBox('live-progress', activeProgress.get('capture'), now);
    if (isGlobalBusy()) {
      const k = ['attack', 'defend', 'capture'].find((x) => activeProgress.has(x));
      const p = k ? activeProgress.get(k) : null;
      if (p) {
        $('dock-title').textContent = p.title;
        $('dock-text').textContent = p.detail + ' (Elapsed time only — API does not emit % progress.)';
        $('dock-elapsed').textContent = ((now - p.start) / 1000).toFixed(1) + 's';
      }
    }
  }
  setInterval(renderProgressTicks, 120);

  /* ---------------- Mode, Pills & Overview KPIs ---------------- */
  function setPillUI(m, statusKind, labelText) {
    const pill = document.querySelector(`.js-pill[data-m="${m}"]`);
    const mini = document.querySelector(`.js-mini-pill[data-m="${m}"]`);
    const isDef = m === 'mlp_defended';

    if (pill) {
      pill.classList.remove('pending', 'up');
      const st = pill.querySelector('.mp-state');
      if (statusKind === 'up') {
        pill.classList.add('up');
        if (st) st.textContent = labelText || 'Online';
      } else if (statusKind === 'pending') {
        pill.classList.add('pending');
        if (st) st.textContent = labelText || 'Loading';
      } else {
        if (st) st.textContent = labelText || (isDef ? 'Not trained' : 'Offline');
      }
    }

    if (mini) {
      mini.classList.remove('pending', 'up');
      if (statusKind === 'up') mini.classList.add('up');
      else if (statusKind === 'pending') mini.classList.add('pending');
    }
  }

  function setModeBadge(mode) {
    const b = $('api-mode-badge');
    const changed = !b.classList.contains(mode);
    b.className = 'mode-badge ' + mode;
    if (mode === 'live') b.textContent = 'LIVE API';
    else if (mode === 'preview') b.textContent = 'PREVIEW DATA';
    else b.textContent = 'CONNECTING';
    if (changed) pulseClass(b, 'status-swap');
  }

  function setCaptureState(kind, label) {
    state.captureState = kind;
    const scanCard = $('monitor-scan-card');
    if (scanCard) scanCard.classList.toggle('is-scanning', kind === 'capturing');
    const badge = $('capture-state-badge');
    if (!badge) return;
    badge.className = 'badge mono';
    if (kind === 'capturing') {
      badge.classList.add('primary');
      badge.textContent = label || 'STATE: CAPTURING';
    } else if (kind === 'completed') {
      badge.classList.add('success');
      badge.textContent = label || 'STATE: COMPLETED';
    } else if (kind === 'failed') {
      badge.classList.add('danger');
      badge.textContent = label || 'STATE: FAILED';
    } else {
      badge.textContent = label || 'STATE: IDLE';
    }
    pulseClass(badge, 'status-swap');
  }

  function updateOverviewKPIs() {
    const m = state.metrics || {};
    const keys = orderedKeys(m);
    const loadedCount = keys.length;

    $('ov-models-count').textContent = state.metrics ? `${loadedCount} / 4` : '—';
    $('sms-count').textContent = `${loadedCount}/4`;
    $('ov-models-meta').textContent = state.metrics
      ? (state.metricsSource === 'preview' ? 'Simulated models (PREVIEW)' : keys.join(', '))
      : 'Waiting for GET /health';

    animateNumber('ov-eps', state.eps, { formatter: (v) => v.toFixed(2), duration: 240 });

    // Best model by F1
    let bestName = null;
    let bestF1 = -1;
    keys.forEach((k) => {
      const f1 = Number(m[k] && m[k].f1);
      if (Number.isFinite(f1) && f1 > bestF1) {
        bestF1 = f1;
        bestName = k;
      }
    });
    if (bestName) animateNumber('ov-best-f1', bestF1, { formatter: (v) => fmt(v, 2), duration: 520 });
    else $('ov-best-f1').textContent = '—';
    $('ov-best-model').textContent = bestName
      ? `${bestName}${state.metricsSource === 'preview' ? ' (PREVIEW)' : ''}`
      : 'Waiting for GET /metrics';

    // Backend health
    if (state.mode === 'live') {
      $('ov-health-val').textContent = 'Healthy';
      $('ov-health-val').style.color = 'var(--success)';
      $('ov-health-meta').textContent = 'GET /health returned status: ok';
      $('ov-source-tag').className = 'badge mono success';
      $('ov-source-tag').textContent = 'LIVE API';
    } else if (state.mode === 'preview') {
      $('ov-health-val').textContent = 'Preview';
      $('ov-health-val').style.color = 'var(--warning)';
      $('ov-health-meta').textContent = 'Backend unreachable · simulated data';
      $('ov-source-tag').className = 'badge mono warning';
      $('ov-source-tag').textContent = 'PREVIEW DATA';
    } else {
      $('ov-health-val').textContent = 'Connecting';
      $('ov-health-val').style.color = 'var(--primary)';
      $('ov-health-meta').textContent = 'Waiting for GET /health';
      $('ov-source-tag').className = 'badge mono';
      $('ov-source-tag').textContent = 'CONNECTING';
    }

    // Evasion KPI
    if (state.lastAttack && state.lastAttack.models) {
      const aKeys = Object.keys(state.lastAttack.models);
      const evs = aKeys.map((k) => Number(state.lastAttack.models[k].evasion_rate)).filter(Number.isFinite);
      const peak = evs.length ? Math.max(...evs) : 0;
      animateNumber('ov-evasion', peak * 100, { formatter: (v) => v.toFixed(1) + '%', duration: 580 });
      $('ov-evasion-meta').textContent = `${String(state.lastAttack.method || '').toUpperCase()} · ε=${fmt(state.lastAttack.eps)}${state.attackSource === 'preview' ? ' (PREVIEW)' : ''}`;
      $('ov-evasion-card').classList.toggle('alert-on', peak >= 0.2);
    } else {
      $('ov-evasion').textContent = '—';
      $('ov-evasion-meta').textContent = 'Run an attack in Attack Lab to measure';
      $('ov-evasion-card').classList.remove('alert-on');
    }

    // Latest lab status
    $('ov-last-status').textContent = state.lastLabStatus;
    $('ov-last-meta').textContent = state.lastLabMeta;

    // Model fleet F1 captions
    ORDER.forEach((name) => {
      const el = $('ov-m-' + name);
      if (!el) return;
      const role = ROLE_INFO[name] ? ROLE_INFO[name].label : 'Model';
      const f1 = m[name] ? fmt(m[name].f1) : '—';
      el.textContent = `${role} · F1: ${f1}`;
    });

    // Defense sidebar badge
    const defBadge = $('nav-def-badge');
    if (defBadge) {
      if (state.defended) {
        defBadge.textContent = 'ON';
        defBadge.className = 'nav-badge ready';
      } else {
        defBadge.textContent = '—';
        defBadge.className = 'nav-badge';
      }
    }
  }

  function enterPreview(reason) {
    state.mode = 'preview';
    document.body.classList.add('is-preview');
    setModeBadge('preview');
    $('preview-banner').hidden = false;
    $('warmup-banner').hidden = true;
    $('preview-reason').textContent = reason + ' Simulated responses are clearly labelled PREVIEW — nothing here is a live model run.';
    state.metrics = Object.assign({}, BASE_PREVIEW_METRICS, state.simMetricsExtra);
    state.metricsSource = 'preview';
    state.defended = Boolean(state.metrics.mlp_defended);
    ORDER.slice(0, 3).forEach((m) => setPillUI(m, 'up', 'Simulated'));
    setPillUI('mlp_defended', state.defended ? 'up' : 'idle', state.defended ? 'Simulated' : 'After /defend');
    $('hero-models-status').textContent = 'PREVIEW MODE — backend unreachable. Showing simulated model metrics.';
    applyMetrics(state.metrics, 'preview');
    logLine('err', 'PREVIEW MODE ACTIVE — live backend unreachable; simulated responses enabled.');
    showToast('Backend unreachable — switched to PREVIEW mode', 'warning', 5000);
    if (!state.lastPredict) runPredict(true);
  }

  async function refreshMetrics(silent = false) {
    clearError('bench-error');
    if (state.mode === 'preview') {
      await sleep(220);
      const m = Object.assign({}, BASE_PREVIEW_METRICS, state.simMetricsExtra);
      applyMetrics(m, 'preview');
      if (!silent) {
        logLine('ok', 'GET /metrics (simulated preview) refreshed.');
        showToast('Preview metrics refreshed', 'info', 2500);
      }
      return m;
    }
    beginProgress('metrics', 'Loading /metrics', '');
    try {
      const m = await apiCall('metrics');
      applyMetrics(m, 'live');
      if (!silent) showToast('Live metrics reloaded', 'success', 2500);
      return m;
    } catch (err) {
      showError('bench-error', err, 'metrics');
      throw err;
    } finally {
      endProgress('metrics');
    }
  }

  function applyMetrics(m, source) {
    const clean = (m && typeof m === 'object') ? m : {};
    const prevDef = state.defended;
    state.metrics = clean;
    state.metricsSource = source;
    state.defended = Object.prototype.hasOwnProperty.call(clean, 'mlp_defended');

    ORDER.slice(0, 3).forEach((name) => {
      const present = Object.prototype.hasOwnProperty.call(clean, name);
      if (source === 'live') setPillUI(name, present ? 'up' : 'idle', present ? 'Online' : 'Missing');
    });
    setPillUI('mlp_defended', state.defended ? 'up' : 'idle', state.defended ? (source === 'preview' ? 'Simulated' : 'Online') : 'After /defend');

    // Update Defense Lab badges
    const defAvail = $('defense-availability-badge');
    const defStatus = $('def-status-badge');
    if (state.defended) {
      defAvail.className = 'badge mono teal';
      defAvail.textContent = source === 'preview' ? 'mlp_defended: READY (PREVIEW)' : 'mlp_defended: AVAILABLE';
      defStatus.className = 'badge mono success';
      defStatus.textContent = source === 'preview' ? 'SIMULATED' : 'TRAINED';
    } else {
      defAvail.className = 'badge mono';
      defAvail.textContent = 'mlp_defended: NOT TRAINED';
      defStatus.className = 'badge mono';
      defStatus.textContent = 'AWAITING /defend';
    }

    // Update Flow Classifier radio
    const defRadio = document.querySelector('input[name="pmodel"][value="mlp_defended"]');
    if (defRadio) {
      defRadio.disabled = !state.defended;
      if (!state.defended && defRadio.checked) {
        document.querySelector('input[name="pmodel"][value="mlp"]').checked = true;
      }
    }
    const sub = $('pm-def-sub');
    if (sub) sub.textContent = state.defended ? 'Hardened MLP' : 'after /defend';
    $('pmodel-note').innerHTML = state.defended
      ? '<code>mlp_defended</code> is available and selectable for flow scoring.'
      : '<code>mlp_defended</code> becomes selectable once available from <code>/metrics</code>.';

    if (prevDef && !state.defended) {
      logLine('err', 'mlp_defended is no longer present in /metrics.');
    }
    transferField.setDefended(state.defended);

    // Update source badges
    const msb = $('metrics-source-badge');
    msb.className = 'badge mono ' + (source === 'preview' ? 'warning' : 'success');
    msb.textContent = source === 'preview' ? 'PREVIEW · /metrics' : 'LIVE · GET /metrics';
    $('ba-source-tag').textContent = source === 'preview' ? 'Preview baseline' : 'Live /metrics';

    renderMetricsTable(clean, source);
    renderAnalyticsModelCards(clean, source);
    updateOverviewKPIs();
    renderDefenseComparison();
    renderTransferSummary();

    if (!state.lastAttack) {
      renderBaselineBars();
      renderIdleEvasionCards();
    }
    rerenderVisibleCharts();
  }

  /* ---------------- Tables & Cards ---------------- */
  function renderMetricsTable(clean, source) {
    const keys = orderedKeys(clean);
    const tbody = $('metrics-tbody');
    if (!keys.length) {
      tbody.innerHTML = '<tr><td colspan="6" style="color:var(--text-secondary)">/metrics returned no model entries.</td></tr>';
      return;
    }
    tbody.innerHTML = keys.map((name) => {
      const r = clean[name] || {};
      const isDef = name === 'mlp_defended';
      const role = ROLE_INFO[name] || { label: 'Model', badge: '' };
      const cell = (v) => {
        const n = Number(v);
        const w = Number.isFinite(n) ? clamp(n * 100, 0, 100) : 0;
        return `<td>
          <div class="metric-val">${fmt(v)}</div>
          <div class="mini-track" aria-hidden="true"><div class="mini-fill" style="width:${w}%"></div><div class="mini-floor"></div></div>
        </td>`;
      };
      return `<tr class="${isDef ? 'def-row' : ''}">
        <td>
          <span class="model-cell-name">${esc(name)}</span>
          ${source === 'preview' ? '<span class="mono" style="font-size:10px;color:var(--warning)">preview</span>' : ''}
        </td>
        ${cell(r.accuracy)}${cell(r.precision)}${cell(r.recall)}${cell(r.f1)}
        <td><span class="badge ${role.badge}">${esc(role.label)}</span></td>
      </tr>`;
    }).join('');
  }

  function renderAnalyticsModelCards(clean, source) {
    const wrap = $('analytics-model-cards');
    if (!wrap) return;
    const keys = orderedKeys(clean);
    if (!keys.length) {
      wrap.innerHTML = '';
      return;
    }
    wrap.innerHTML = keys.map((name) => {
      const r = clean[name] || {};
      const role = ROLE_INFO[name] || { label: 'Model', badge: '' };
      const isDef = name === 'mlp_defended';
      return `<div class="kpi-card" style="${isDef ? 'border-color:var(--teal-border);background:var(--teal-soft)' : ''}">
        <div class="kpi-top">
          <span class="mono" style="font-weight:700;font-size:13px">${esc(name)}</span>
          <span class="badge ${role.badge}">${esc(role.label)}</span>
        </div>
        <div class="kpi-value" style="font-size:28px">${fmt(r.f1)}</div>
        <div class="kpi-meta" style="font-size:11.5px;justify-content:space-between;width:100%">
          <span>F1 Score</span>
          <span class="mono">Acc ${fmt(r.accuracy)} · Rec ${fmt(r.recall)}</span>
        </div>
        ${source === 'preview' ? '<div class="mono" style="font-size:10px;color:#B45309">PREVIEW</div>' : ''}
      </div>`;
    }).join('');
  }

  /* ---------------- Before / After Bars & Attack View ---------------- */
  function barTrack(label, value, cls) {
    const w = Number.isFinite(Number(value)) ? clamp(Number(value) * 100, 0, 100) : 0;
    return `<div class="bar-line">
      <span class="bl-label">${esc(label)}</span>
      <div class="bar-well">
        <span class="bar-grid" style="left:25%"></span>
        <span class="bar-grid" style="left:50%"></span>
        <span class="bar-grid" style="left:75%"></span>
        <div class="bar-fill ${cls}" data-w="${w}" style="width:0%"></div>
      </div>
      <span class="bar-val">${fmt(value)}</span>
    </div>`;
  }

  function animateBars(container) {
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        container.querySelectorAll('.bar-fill').forEach((el) => { el.style.width = el.dataset.w + '%'; });
      });
    });
  }

  function renderBaselineBars() {
    const m = state.metrics || {};
    const keys = orderedKeys(m);
    $('ba-title').textContent = 'Clean Recall Baseline';
    $('ba-meta').innerHTML = '<span>MODE: <strong>CLEAN RECALL (PRE-ATTACK)</strong></span><span>RUN AN ATTACK FOR BEFORE / AFTER</span>';
    const srcTag = state.metricsSource === 'preview'
      ? '<span class="badge warning">Preview</span>'
      : '<span class="badge success">Live Recall</span>';
    $('bars-wrap').innerHTML = (keys.length ? keys : ORDER.slice(0, 3)).map((name) => {
      const rec = m[name] ? m[name].recall : null;
      return `<div class="model-bar-block">
        <div class="mbb-head">
          <span class="mbb-name">${esc(name)} ${name === 'mlp_defended' ? '<span class="badge teal">Hardened</span>' : ''}</span>
          ${srcTag}
        </div>
        ${barTrack('RECALL', rec, name === 'mlp_defended' ? 'base' : '')}
      </div>`;
    }).join('');
    $('ba-footnote').innerHTML = 'Showing clean <strong>recall</strong> from <code>GET /metrics</code>. Run an attack to compare <strong>detection_before</strong> vs <strong>detection_after</strong> and measure evasion rates.';
    animateBars($('bars-wrap'));
    renderAttackD3Chart();
  }

  function renderIdleEvasionCards() {
    const m = state.metrics || {};
    const keys = orderedKeys(m).length ? orderedKeys(m) : ORDER.slice(0, 3);
    $('evasion-grid').innerHTML = keys.map((name) => {
      const rec = m[name] ? m[name].recall : null;
      const isDef = name === 'mlp_defended';
      return `<div class="ev-card ${isDef ? 'hardened' : ''}">
        <div class="ev-label"><span>${esc(name)}</span><span class="badge ${isDef ? 'teal' : ''}">${isDef ? 'DIRECT' : (name === 'mlp' ? 'SOURCE' : 'TRANSFER')}</span></div>
        <div class="ev-big">${fmt(rec)}</div>
        <div class="ev-sub">${rec !== null ? 'Clean recall baseline — run an attack to measure evasion.' : 'No metric yet.'}</div>
        <div class="ev-foot"><span>EVASION: —</span><span>awaiting /attack</span></div>
      </div>`;
    }).join('');
  }

  function renderAttackResults(res) {
    const models = (res && res.models) || {};
    const keys = orderedKeys(models);
    state.lastAttack = res;
    const src = state.attackSource === 'preview';
    $('ba-title').textContent = 'Detection Before & After';
    $('ba-source-tag').className = 'badge mono ' + (src ? 'warning' : 'success');
    $('ba-source-tag').textContent = src ? 'PREVIEW ATTACK' : `LIVE · ${String(res.method || stateMethod()).toUpperCase()} · ε=${fmt(res.eps)}`;
    const mal = res.malicious_samples != null ? fmtInt(res.malicious_samples) : '—';
    $('ba-meta').innerHTML = `
      <span>METHOD: <strong>${esc(String(res.method || '').toUpperCase())}</strong> · ε = <strong>${fmt(res.eps)}</strong></span>
      <span>MALICIOUS FLOWS: <strong>${mal}</strong></span>
      ${src ? '<span class="badge warning">PREVIEW</span>' : ''}
    `;

    $('bars-wrap').innerHTML = keys.map((name) => {
      const r = models[name] || {};
      const ev = Number(r.evasion_rate);
      const good = Number.isFinite(ev) && ev < 0.15;
      const tag = name === 'mlp_defended' ? '<span class="badge teal">Direct · Hardened</span>'
        : name === 'mlp' ? '<span class="badge primary">Direct</span>' : '<span class="badge">Transferred</span>';
      const delta = (Number.isFinite(Number(r.detection_before)) && Number.isFinite(Number(r.detection_after)))
        ? (Number(r.detection_after) - Number(r.detection_before)) : null;
      return `<div class="model-bar-block">
        <div class="mbb-head">
          <span class="mbb-name">${esc(name)} ${tag}</span>
          <span class="badge mono ${good ? 'success' : 'danger'}">Evasion ${fmtPct(ev, 1)}</span>
        </div>
        ${barTrack('BEFORE', r.detection_before, '')}
        ${barTrack('AFTER', r.detection_after, 'after')}
        <div class="mbb-foot">
          <span>Δ detection: <strong>${delta !== null ? (delta > 0 ? '+' : '') + fmt(delta) : '—'}</strong></span>
          <span>Caught flows evading: <strong>${fmt(ev)}</strong></span>
        </div>
      </div>`;
    }).join('');
    animateBars($('bars-wrap'));

    $('ba-footnote').innerHTML = `Evasion rate = share of previously caught malicious flows that now pass. <code>random_forest</code> and <code>logistic</code> receive transferred examples from <code>mlp</code>; <code>mlp_defended</code> is attacked directly. ${src ? '<strong style="color:#B45309">PREVIEW simulation.</strong>' : ''}`;

    const mlpEv = models.mlp ? Number(models.mlp.evasion_rate) : null;
    $('evasion-grid').innerHTML = keys.map((name) => {
      const r = models[name] || {};
      const ev = Number(r.evasion_rate);
      const isDef = name === 'mlp_defended';
      const hot = !isDef && Number.isFinite(ev) && ev >= 0.2;
      let deltaHtml = '<span>vs mlp: —</span>';
      if (isDef && Number.isFinite(mlpEv) && Number.isFinite(ev)) {
        const diff = ev - mlpEv;
        deltaHtml = `<span class="badge teal">vs mlp: ${diff <= 0 ? '' : '+'}${fmt(diff)}</span>`;
      }
      return `<div class="ev-card ${isDef ? 'hardened' : (hot ? 'hot' : '')}" style="--stagger:${keys.indexOf(name)}">
        <div class="ev-label"><span>${esc(name)}</span><span class="badge ${isDef ? 'teal' : (hot ? 'danger' : '')}">${isDef ? 'DIRECT' : (name === 'mlp' ? 'SOURCE' : 'TRANSFER')}</span></div>
        <div class="ev-big">${fmtPct(ev, 1)}</div>
        <div class="ev-sub">of previously caught flows evaded</div>
        <div class="ev-foot"><span>${fmt(r.detection_before)} → ${fmt(r.detection_after)}</span>${deltaHtml}</div>
      </div>`;
    }).join('');

    const evs = keys.map((k) => Number(models[k] && models[k].evasion_rate)).filter(Number.isFinite);
    const peak = evs.length ? Math.max(...evs) : 0;
    state.lastLabStatus = `${String(res.method || '').toUpperCase()} complete`;
    state.lastLabMeta = `ε=${fmt(res.eps)} · Peak evasion ${fmtPct(peak, 1)}${src ? ' (PREVIEW)' : ''}`;

    transferField.setEvasion(models.mlp ? Number(models.mlp.evasion_rate) : peak, src);
    updateOverviewKPIs();
    renderAttackD3Chart();
    renderAnalyticsEvasionChart();
    renderTransferSummary();

    keys.forEach((k) => {
      const r = models[k] || {};
      logLine('info', `  ${k}: before ${fmt(r.detection_before)} -> after ${fmt(r.detection_after)} · evasion ${fmt(r.evasion_rate)}${src ? ' [PREVIEW]' : ''}`);
    });
  }

  /* ---------------- Defense Lab Comparison ---------------- */
  function renderDefenseComparison() {
    const wrap = $('defense-comparison-wrap');
    if (!wrap) return;
    const m = state.metrics || {};
    const base = m.mlp;
    const def = m.mlp_defended;
    if (!base) {
      wrap.innerHTML = '<div class="empty-state"><h3>Waiting for model metrics</h3><p>Metrics will appear once the backend responds or preview mode activates.</p></div>';
      return;
    }
    if (!def) {
      wrap.innerHTML = `<div class="empty-state">
        <div class="empty-icon"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></div>
        <h3>mlp_defended is not yet trained</h3>
        <p>Run <strong>Train Defended Model</strong> on the left to execute adversarial training at <code>ε = ${state.eps.toFixed(2)}</code> and compare clean metrics against the baseline <code>mlp</code>.</p>
      </div>`;
      $('defense-d3-chart').innerHTML = '';
      return;
    }

    const rows = ['accuracy', 'precision', 'recall', 'f1'].map((k) => {
      const b = Number(base[k]);
      const d = Number(def[k]);
      const diff = Number.isFinite(b) && Number.isFinite(d) ? d - b : null;
      const diffBadge = diff === null ? '—' : `<span class="badge mono ${diff >= 0 ? 'success' : 'warning'}">${diff >= 0 ? '+' : ''}${fmt(diff, 3)}</span>`;
      return `<tr>
        <td style="font-weight:600">${METRIC_META[k].label}</td>
        <td class="mono">${fmt(b, 3)}</td>
        <td class="mono" style="font-weight:700;color:var(--teal)">${fmt(d, 3)}</td>
        <td>${diffBadge}</td>
      </tr>`;
    }).join('');

    wrap.innerHTML = `<div class="table-wrap" style="border:0">
      <table class="data-table" style="min-width:400px">
        <thead><tr><th>Metric</th><th>mlp (baseline)</th><th>mlp_defended</th><th>Delta</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;

    renderDefenseD3Chart(base, def);
  }

  /* ---------------- D3 Charts ---------------- */
  function renderGroupedBarChart(containerId, { data, series, height = 250, yLabel = 'Score (0–1)' }) {
    const el = $(containerId);
    if (!el || !window.d3) return;
    if (!data || !data.length || !series.length) {
      el.innerHTML = '<div class="empty-state" style="padding:28px"><p>No data available yet.</p></div>';
      return;
    }

    const width = Math.max(320, el.clientWidth || 640);
    const margin = { top: 18, right: 16, bottom: 42, left: 44 };
    const innerW = width - margin.left - margin.right;
    const innerH = height - margin.top - margin.bottom;

    el.innerHTML = '';
    const svg = d3.select(el).append('svg')
      .attr('viewBox', `0 0 ${width} ${height}`)
      .attr('width', '100%')
      .attr('height', height);

    const g = svg.append('g').attr('transform', `translate(${margin.left},${margin.top})`);

    const x0 = d3.scaleBand().domain(data.map((d) => d.group)).range([0, innerW]).paddingInner(0.24).paddingOuter(0.12);
    const x1 = d3.scaleBand().domain(series.map((s) => s.key)).range([0, x0.bandwidth()]).padding(0.12);
    const y = d3.scaleLinear().domain([0, 1]).range([innerH, 0]);

    // Horizontal gridlines
    g.append('g')
      .call(d3.axisLeft(y).ticks(5).tickSize(-innerW).tickFormat(d3.format('.2f')))
      .call((ax) => ax.select('.domain').remove())
      .call((ax) => ax.selectAll('.tick line').attr('stroke', '#E2E8F0').attr('stroke-dasharray', (d) => d === 0.5 ? '4 4' : null))
      .call((ax) => ax.selectAll('.tick text').attr('fill', '#64748B').attr('font-family', 'IBM Plex Mono, monospace').attr('font-size', 11));

    // X Axis
    g.append('g')
      .attr('transform', `translate(0,${innerH})`)
      .call(d3.axisBottom(x0).tickSize(0))
      .call((ax) => ax.select('.domain').attr('stroke', '#CBD5E1'))
      .call((ax) => ax.selectAll('.tick text').attr('fill', '#172033').attr('font-family', 'IBM Plex Mono, monospace').attr('font-size', 11).attr('font-weight', 600).attr('dy', 16));

    // Y label
    svg.append('text')
      .attr('x', -height / 2)
      .attr('y', 12)
      .attr('transform', 'rotate(-90)')
      .attr('text-anchor', 'middle')
      .attr('fill', '#94A3B8')
      .attr('font-size', 10.5)
      .text(yLabel);

    const groups = g.selectAll('.bar-group').data(data).enter().append('g')
      .attr('class', 'bar-group')
      .attr('transform', (d) => `translate(${x0(d.group)},0)`);

    groups.selectAll('rect')
      .data((d) => series.map((s) => ({
        group: d.group,
        key: s.key,
        label: s.label,
        color: typeof s.color === 'function' ? s.color(d) : s.color,
        value: Number(d[s.key]) || 0,
        extra: d.extra || ''
      })))
      .enter().append('rect')
      .attr('class', 'chart-bar-rect')
      .attr('x', (d) => x1(d.key))
      .attr('y', innerH)
      .attr('width', x1.bandwidth())
      .attr('height', 0)
      .attr('rx', 4)
      .attr('fill', (d) => d.color)
      .style('cursor', 'pointer')
      .on('mouseenter', function (event, d) {
        d3.select(this).attr('opacity', 0.88);
        showTooltip(event, `<div class="tt-title">${esc(d.group)}</div><div class="tt-row"><span>${esc(d.label)}</span><strong>${fmt(d.value, 3)} (${fmtPct(d.value, 1)})</strong></div>${d.extra ? `<div class="tt-row"><span>Note</span><strong>${esc(d.extra)}</strong></div>` : ''}`);
      })
      .on('mousemove', moveTooltip)
      .on('mouseleave', function () {
        d3.select(this).attr('opacity', 1);
        hideTooltip();
      })
      .transition()
      .duration(prefersReducedMotion() ? 0 : 540)
      .delay((_, i) => (prefersReducedMotion() ? 0 : i * 45))
      .ease(d3.easeCubicOut)
      .attr('y', (d) => y(d.value))
      .attr('height', (d) => Math.max(0, innerH - y(d.value)));
  }

  function renderOverviewMetricsChart() {
    const m = state.metrics || {};
    const keys = orderedKeys(m);
    if (!keys.length) return;
    const data = keys.map((k) => ({ group: k, f1: m[k].f1, recall: m[k].recall }));
    renderGroupedBarChart('ov-metrics-chart', {
      data,
      series: [
        { key: 'f1', label: 'F1 Score', color: '#2563EB' },
        { key: 'recall', label: 'Recall', color: '#0F766E' }
      ],
      height: 255
    });
  }

  function renderAttackD3Chart() {
    const el = $('attack-d3-chart');
    if (!el || !window.d3) return;
    if (!state.lastAttack || !state.lastAttack.models) {
      const m = state.metrics || {};
      const keys = orderedKeys(m);
      if (!keys.length) { el.innerHTML = ''; return; }
      const data = keys.map((k) => ({
        group: k,
        recall: m[k].recall
      }));
      renderGroupedBarChart('attack-d3-chart', {
        data,
        series: [{ key: 'recall', label: 'Clean Recall', color: '#2563EB' }],
        height: 210,
        yLabel: 'Recall'
      });
      return;
    }
    const models = state.lastAttack.models;
    const data = orderedKeys(models).map((k) => ({
      group: k,
      before: models[k].detection_before,
      after: models[k].detection_after,
      extra: `Evasion ${fmtPct(models[k].evasion_rate, 1)}`
    }));
    renderGroupedBarChart('attack-d3-chart', {
      data,
      series: [
        { key: 'before', label: 'Detection Before', color: '#2563EB' },
        { key: 'after', label: 'Detection After', color: '#DC2626' }
      ],
      height: 230,
      yLabel: 'Detection Rate'
    });
  }

  function renderDefenseD3Chart(base, def) {
    const data = ['accuracy', 'precision', 'recall', 'f1'].map((k) => ({
      group: METRIC_META[k].label,
      mlp: base[k],
      mlp_defended: def[k]
    }));
    renderGroupedBarChart('defense-d3-chart', {
      data,
      series: [
        { key: 'mlp', label: 'mlp (baseline)', color: '#64748B' },
        { key: 'mlp_defended', label: 'mlp_defended', color: '#0F766E' }
      ],
      height: 230
    });
  }

  function renderAnalyticsChart() {
    const m = state.metrics || {};
    const keys = orderedKeys(m);
    const activeKeys = state.metricFilter === 'all' ? ['accuracy', 'precision', 'recall', 'f1'] : [state.metricFilter];
    const series = activeKeys.map((k) => ({ key: k, label: METRIC_META[k].label, color: METRIC_META[k].color }));
    const legend = $('analytics-legend');
    if (legend) {
      legend.innerHTML = series.map((s) => `<span class="legend-item"><i class="legend-swatch" style="background:${s.color}"></i>${esc(s.label)}</span>`).join('');
    }
    const data = keys.map((name) => Object.assign({ group: name }, m[name]));
    renderGroupedBarChart('analytics-d3-chart', { data, series, height: 280 });
  }

  function renderAnalyticsEvasionChart() {
    const el = $('analytics-evasion-chart');
    if (!el || !window.d3) return;
    if (!state.lastAttack || !state.lastAttack.models) {
      el.innerHTML = '<div class="empty-state" style="padding:28px"><h3>No attack results yet</h3><p>Run an FGSM or PGD attack in <strong>Attack Lab</strong> to visualize evasion rates across models.</p></div>';
      return;
    }
    const models = state.lastAttack.models;
    const data = orderedKeys(models).map((name) => ({
      group: name,
      evasion: Number(models[name].evasion_rate) || 0,
      before: models[name].detection_before,
      after: models[name].detection_after,
      extra: `${fmt(models[name].detection_before)} → ${fmt(models[name].detection_after)}`
    }));
    renderGroupedBarChart('analytics-evasion-chart', {
      data,
      series: [{
        key: 'evasion',
        label: 'Evasion Rate',
        color: (d) => d.group === 'mlp_defended' ? '#0F766E' : '#DC2626'
      }],
      height: 240,
      yLabel: 'Evasion Rate'
    });
  }

  $$('[data-metric-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.metricFilter = btn.dataset.metricFilter;
      $$('[data-metric-filter]').forEach((b) => b.classList.toggle('active', b === btn));
      renderAnalyticsChart();
    });
  });

  function rerenderVisibleCharts() {
    if (state.activeView === 'overview') renderOverviewMetricsChart();
    else if (state.activeView === 'attack') renderAttackD3Chart();
    else if (state.activeView === 'defense') renderDefenseComparison();
    else if (state.activeView === 'analytics') {
      renderAnalyticsChart();
      renderAnalyticsEvasionChart();
    }
  }

  let resizeTimer = null;
  window.addEventListener('resize', () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(rerenderVisibleCharts, 180);
  });

  /* ---------------- Synchronized Epsilon Controls ---------------- */
  function setEps(v) {
    const n = clamp(Math.round(Number(v) * 100) / 100, 0.01, 1);
    if (!Number.isFinite(n)) return;
    state.eps = n;
    const s = n.toFixed(2);
    ['eps-range', 'def-eps-range'].forEach((id) => { if ($(id)) $(id).value = String(n); });
    ['eps-num', 'def-eps-num'].forEach((id) => { if ($(id)) $(id).value = s; });
    if ($('eps-scale-marker')) $('eps-scale-marker').style.left = (n * 100) + '%';
    if ($('attack-eps-pill')) $('attack-eps-pill').textContent = 'ε = ' + s;
    if ($('def-eps-pill')) $('def-eps-pill').textContent = 'ε = ' + s;
    if ($('nav-eps-badge')) $('nav-eps-badge').textContent = s;
    if ($('ov-eps')) $('ov-eps').textContent = s;
    $$('[data-eps-preset]').forEach((b) => {
      b.classList.toggle('active', Math.abs(Number(b.dataset.epsPreset) - n) < 0.005);
    });
  }

  ['eps-range', 'def-eps-range'].forEach((id) => {
    $(id)?.addEventListener('input', (e) => setEps(Number(e.target.value)));
  });
  ['eps-num', 'def-eps-num'].forEach((id) => {
    $(id)?.addEventListener('input', (e) => {
      const v = parseFloat(e.target.value);
      if (Number.isFinite(v) && v > 0 && v <= 1) setEps(v);
    });
    $(id)?.addEventListener('change', (e) => {
      const v = parseFloat(e.target.value);
      setEps(Number.isFinite(v) ? clamp(v, 0.01, 1) : 0.1);
    });
  });
  $$('[data-eps-preset]').forEach((b) => b.addEventListener('click', () => setEps(Number(b.dataset.epsPreset))));

  function stateMethod() {
    const r = document.querySelector('input[name="attack-method"]:checked');
    return r ? r.value : 'pgd';
  }

  $$('input[name="attack-method"]').forEach((r) => r.addEventListener('change', () => {
    const m = stateMethod();
    $('method-note').textContent = m === 'fgsm'
      ? 'FGSM takes one step in the sign of the loss gradient, scaled by ε. Fast and blunt.'
      : 'PGD applies 20 small gradient steps and projects each back into the ε-ball for stronger evasion.';
  }));

  /* ---------------- Simulated Preview Responses (clearly labelled) ---------------- */
  function simulateAttack(method, eps) {
    const base = state.metrics || BASE_PREVIEW_METRICS;
    const clampF = (v) => Math.round(clamp(v, 0.01, 1) * 100) / 100;
    const models = {};
    const mlpBefore = Number(base.mlp && base.mlp.recall) || 0.69;
    const strength = method === 'pgd' ? 1.95 : 1.38;
    const mlpAfter = Math.max(0.04, mlpBefore - strength * eps * (0.75 + 0.25 * eps));
    models.mlp = {
      detection_before: clampF(mlpBefore),
      detection_after: clampF(Math.min(mlpBefore, mlpAfter)),
      evasion_rate: clampF((mlpBefore - mlpAfter) / mlpBefore)
    };
    [['random_forest', 0.62], ['logistic', 0.85]].forEach(([name, transferFactor]) => {
      const b = Number(base[name] && base[name].recall) || 0.62;
      const after = Math.max(0.08, b - strength * eps * transferFactor);
      models[name] = {
        detection_before: clampF(b),
        detection_after: clampF(Math.min(b, after)),
        evasion_rate: clampF((b - after) / b)
      };
    });
    if (state.defended) {
      const db = Number(base.mlp_defended && base.mlp_defended.recall) || 0.70;
      const robust = 0.22 + eps * 0.35;
      const da = Math.max(0.25, db - robust * db);
      models.mlp_defended = {
        detection_before: clampF(db),
        detection_after: clampF(Math.min(db, da)),
        evasion_rate: clampF(Math.max(0, (db - da) / db))
      };
    }
    return { method, eps, malicious_samples: MALICIOUS_TOTAL, models };
  }

  function mulberry32(a) {
    return function () {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function seedFrom(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
    return h >>> 0;
  }

  function simulatePredict(index, model) {
    if (index === 0 && model === 'mlp') {
      return { model, index, attack_probability: 0.99, verdict: 'attack', truth: 'attack' };
    }
    const rng = mulberry32(seedFrom(`${index}:${model}:sentinel`));
    const truth = rng() < 0.56 ? 'attack' : 'normal';
    const skillMap = { mlp: 0.8, random_forest: 0.84, logistic: 0.72, mlp_defended: 0.83 };
    const skill = skillMap[model] || 0.78;
    let p;
    if (truth === 'attack') p = rng() < skill ? (0.56 + rng() * 0.43) : (0.04 + rng() * 0.42);
    else p = rng() < skill ? (0.01 + rng() * 0.44) : (0.53 + rng() * 0.45);
    p = Math.round(clamp(p, 0.01, 0.99) * 100) / 100;
    return { model, index, attack_probability: p, verdict: p >= 0.5 ? 'attack' : 'normal', truth };
  }

  function simulateCapture(seconds, emptyOnly) {
    if (emptyOnly) return { packets: 0, connections: 0, alerts: 0, results: [] };
    const rng = mulberry32(Math.floor(Math.random() * 1e9) + seconds);
    const targetPorts = [443, 443, 80, 53, 22, 8080, 8443];
    const publicIps = ['93.184.216.34', '142.250.72.14', '151.101.0.223', '104.16.132.229', '198.51.100.42'];
    const targetConns = clamp(Math.round(seconds * (1.5 + rng() * 3)), 2, 120);
    const flows = [];
    for (let i = 0; i < targetConns; i++) {
      const inbound = rng() < 0.28;
      const privIp = '192.168.1.' + (2 + Math.floor(rng() * 220));
      const extIp = publicIps[Math.floor(rng() * publicIps.length)];
      const privPort = 49152 + Math.floor(rng() * 15000);
      const tPort = targetPorts[Math.floor(rng() * targetPorts.length)];
      const src = inbound ? `${extIp}:${tPort}` : `${privIp}:${privPort}`;
      const dst = inbound ? `${privIp}:${privPort}` : `${extIp}:${tPort}`;
      const proto = rng() < 0.83 ? 'tcp' : 'udp';
      const sr = rng();
      const stateCode = proto === 'udp' ? 'SF' : (sr < 0.78 ? 'SF' : (sr < 0.86 ? 'S0' : (sr < 0.93 ? 'REJ' : 'RSTO')));
      let score = rng() * 0.38;
      if (stateCode === 'S0' || stateCode === 'REJ') score = 0.28 + rng() * 0.66;
      else if (rng() < 0.08) score = 0.55 + rng() * 0.44;
      score = Math.round(clamp(score, 0, 0.99) * 100) / 100;
      flows.push({ source: src, target: dst, protocol: proto, state: stateCode, score, alert: score >= 0.5 });
    }
    const alerts = flows.filter((f) => f.alert).length;
    flows.sort((a, b) => b.score - a.score);
    const packets = Math.min(5000, flows.reduce((acc) => acc + 4 + Math.floor(rng() * 45), 0));
    return { packets, connections: flows.length, alerts, results: flows.slice(0, 50) };
  }

  /* ---------------- Actions: Attack / Defend / Metrics ---------------- */
  $('btn-attack')?.addEventListener('click', () => {
    $('btn-attack').classList.remove('attention');
    runAttack();
  });
  $('btn-post-defend-attack')?.addEventListener('click', () => {
    navigateTo('attack', true);
    runAttack();
  });

  async function runAttack() {
    clearError('bench-error');
    const method = stateMethod();
    const eps = state.eps;
    if (!Number.isFinite(eps) || eps <= 0 || eps > 1) {
      showError('bench-error', new ApiError(422, `eps must be > 0 and <= 1 (got ${eps}).`), 'attack');
      return;
    }
    $('post-defend-banner').hidden = true;
    const preview = state.mode === 'preview';
    beginProgress('attack', `Running ${method.toUpperCase()} at ε=${eps.toFixed(2)}`,
      preview ? 'Simulating POST /attack in PREVIEW mode.' : 'POST /attack perturbing malicious NSL-KDD flows.');
    try {
      let res;
      if (preview) {
        await sleep(1100);
        res = simulateAttack(method, eps);
        logLine('info', `Simulated POST /attack preview for ${method} ε=${eps}`);
      } else {
        res = await apiCall('attack', { method: 'POST', body: { method, eps } });
      }
      state.attackSource = preview ? 'preview' : 'live';
      renderAttackResults(res || {});
      pulseClass($('attack-results-card'), 'attack-flash');
      showToast(`${method.toUpperCase()} attack finished${preview ? ' (PREVIEW)' : ''}`, preview ? 'warning' : 'success');
    } catch (err) {
      showError('bench-error', err, 'attack');
      showToast('Attack request failed', 'error');
    } finally {
      endProgress('attack');
    }
  }

  $('btn-defend')?.addEventListener('click', async () => {
    clearError('defense-error');
    const eps = state.eps;
    if (!Number.isFinite(eps) || eps <= 0 || eps > 1) {
      showError('defense-error', new ApiError(422, `eps must be > 0 and <= 1 (got ${eps}).`), 'defend');
      return;
    }

    const preview = state.mode === 'preview';
    const confirmed = await askConfirm({
      title: preview ? 'Simulate Adversarial Training?' : 'Run Adversarial Training?',
      body: preview
        ? `This will simulate <code>POST /defend</code> at <strong>ε = ${eps.toFixed(2)}</strong> in <strong>PREVIEW mode</strong> (no real model weights are modified).`
        : `This will run <strong>20 epochs</strong> of adversarial training (5-step PGD per batch) at <strong>ε = ${eps.toFixed(2)}</strong> and overwrite <code>models/mlp_defended.joblib</code> on the server.`,
      proceedLabel: preview ? 'Run Simulation' : 'Start Training'
    });
    if (!confirmed) return;

    beginProgress('defend', `Training mlp_defended (ε=${eps.toFixed(2)})`,
      preview ? 'Simulating POST /defend in PREVIEW mode…' : 'Server is running 20 epochs of PGD adversarial training.');
    try {
      let d;
      if (preview) {
        await sleep(1600);
        d = { accuracy: 0.80, precision: 0.92, recall: 0.70, f1: 0.80 };
        state.simMetricsExtra.mlp_defended = d;
        logLine('ok', `Simulated POST /defend preview: ${JSON.stringify(d)}`);
      } else {
        d = await apiCall('defend', { method: 'POST', body: { eps } });
        logLine('ok', `POST /defend completed: ${JSON.stringify(d)}`);
      }
      const defMetrics = (d && d.mlp_defended && typeof d.mlp_defended === 'object') ? d.mlp_defended : d;
      state.lastAttack = null;
      state.lastLabStatus = 'Defense trained';
      state.lastLabMeta = `mlp_defended @ ε=${eps.toFixed(2)}${preview ? ' (PREVIEW)' : ''}`;

      if (preview) {
        applyMetrics(Object.assign({}, BASE_PREVIEW_METRICS, state.simMetricsExtra), 'preview');
      } else {
        try {
          updateProgressDetail('defend', 'Reloading GET /metrics…');
          const m = await apiCall('metrics');
          const merged = Object.assign({}, m);
          if (!merged.mlp_defended && defMetrics) merged.mlp_defended = defMetrics;
          applyMetrics(merged, 'live');
        } catch (mErr) {
          logLine('err', 'Reloading /metrics after defend failed: ' + mErr.message);
          applyMetrics(Object.assign({}, state.metrics || {}, { mlp_defended: defMetrics }), 'live');
        }
      }
      renderBaselineBars();
      $('post-defend-banner').hidden = false;
      $('btn-attack').classList.add('attention');
      pulseClass($('defense-results-card'), 'defense-flash');
      showToast(`mlp_defended ready${preview ? ' (PREVIEW)' : ''}`, preview ? 'warning' : 'success');
    } catch (err) {
      showError('defense-error', err, 'defend');
      showToast('Defense training failed', 'error');
    } finally {
      endProgress('defend');
    }
  });

  ['btn-metrics', 'btn-analytics-refresh', 'btn-topbar-refresh'].forEach((id) => {
    $(id)?.addEventListener('click', () => refreshMetrics(false).catch(() => {}));
  });

  $('btn-retry-live')?.addEventListener('click', async () => {
    $('btn-retry-live').disabled = true;
    logLine('info', 'Retrying live GET /health…');
    try {
      const h = await apiCall('health');
      switchToLive(h);
    } catch (err) {
      logLine('err', `Still unreachable: ${err.message}`);
      $('preview-reason').textContent = `Still unreachable (${err.message}). Showing PREVIEW data only.`;
      showToast('Backend still unreachable', 'error', 3500);
    } finally {
      $('btn-retry-live').disabled = isGlobalBusy();
    }
  });

  function switchToLive(h) {
    const fromPreview = state.mode === 'preview';
    state.mode = 'live';
    document.body.classList.remove('is-preview');
    setModeBadge('live');
    $('preview-banner').hidden = true;
    $('warmup-banner').hidden = true;
    const upList = (h && Array.isArray(h.models) && h.models.length) ? h.models : ORDER.slice(0, 3);
    ORDER.slice(0, 3).forEach((m) => setPillUI(m, upList.includes(m) ? 'up' : 'idle', upList.includes(m) ? 'Online' : 'Offline'));
    $('hero-models-status').textContent = 'Connected to live backend — models loaded: ' + upList.join(', ');
    logLine('ok', `GET /health OK — models up: ${upList.join(', ')}`);
    if (fromPreview) showToast('Connected to live backend', 'success');
    refreshMetrics(true).then(() => {
      if (!state.lastPredict || state.predictSource === 'preview') {
        runPredict(false);
      }
    }).catch(() => {});
  }

  /* ---------------- Flow Classifier ---------------- */
  function syncIndexUI(v) {
    const n = clamp(Math.round(Number(v) || 0), 0, MAX_INDEX);
    $('idx-range').value = String(n);
    $('idx-num').value = String(n);
  }
  $('idx-range')?.addEventListener('input', (e) => syncIndexUI(Number(e.target.value)));
  $('idx-num')?.addEventListener('input', (e) => {
    const v = Number(e.target.value);
    if (Number.isFinite(v) && v >= 0 && v <= MAX_INDEX) $('idx-range').value = String(Math.round(v));
  });
  $('idx-num')?.addEventListener('change', (e) => syncIndexUI(Number(e.target.value)));

  $$('.index-preset').forEach((btn) => btn.addEventListener('click', () => {
    if (state.busy.predict || isGlobalBusy()) return;
    const raw = btn.dataset.index;
    const idx = raw === 'random' ? Math.floor(Math.random() * (MAX_INDEX + 1)) : Number(raw);
    syncIndexUI(idx);
    runPredict(false);
  }));
  $('btn-predict')?.addEventListener('click', () => runPredict(false));

  async function runPredict(isAuto) {
    clearError('predict-error');
    const idx = Number($('idx-num').value);
    if (!Number.isInteger(idx) || idx < 0 || idx > MAX_INDEX) {
      showError('predict-error', new ApiError(422, `index must be an integer from 0 to ${MAX_INDEX}.`), 'predict');
      return;
    }
    const checked = document.querySelector('input[name="pmodel"]:checked');
    const model = checked ? checked.value : 'mlp';
    if (model === 'mlp_defended' && !state.defended) {
      showError('predict-error', new ApiError(404, 'mlp_defended is not available yet — run POST /defend first.'), 'predict');
      return;
    }
    const preview = state.mode === 'preview';
    beginProgress('predict', `Classifying row #${idx} on ${model}`,
      preview ? `Simulated POST /predict in PREVIEW mode.` : `POST /predict {"index":${idx},"model":"${model}"}`);
    try {
      let res;
      if (preview) {
        await sleep(isAuto ? 240 : 220);
        res = simulatePredict(idx, model);
      } else {
        res = await apiCall('predict', { method: 'POST', body: { index: idx, model } });
      }
      state.lastPredict = res;
      state.predictSource = preview ? 'preview' : 'live';
      renderPrediction(res, state.predictSource);
    } catch (err) {
      showError('predict-error', err, 'predict');
    } finally {
      endProgress('predict');
    }
  }

  function renderPrediction(r, source) {
    const p = Number(r.attack_probability);
    const pct = Number.isFinite(p) ? clamp(p * 100, 0, 100) : 0;
    animateNumber('prob-value', p, { formatter: (v) => fmt(v, 2), duration: 420 });
    $('prob-fill').style.width = pct + '%';
    $('prob-fill').style.background = (r.verdict === 'attack') ? 'var(--danger)' : 'var(--success)';
    $('prob-marker').style.left = pct + '%';
    $('prob-meter').setAttribute('aria-valuenow', Number.isFinite(p) ? fmt(p) : '0');

    const vs = $('verdict-stamp');
    vs.textContent = String(r.verdict || '—').toUpperCase();
    vs.className = 'stamp ' + (r.verdict === 'attack' ? 'attack' : 'normal');
    vs.style.opacity = '1';
    pulseClass(vs, 'stamp-reveal');

    const ts = $('truth-stamp');
    ts.textContent = String(r.truth || '—').toUpperCase();
    ts.className = 'stamp ' + (r.truth === 'attack' ? 'attack' : 'normal');
    ts.style.opacity = '1';
    pulseClass(ts, 'stamp-reveal');

    const correct = r.verdict === r.truth;
    const oc = $('outcome-text');
    oc.className = 'outcome-strip ' + (correct ? 'ok' : 'miss');
    pulseClass(oc, 'outcome-reveal');
    if (r.truth === 'attack' && r.verdict === 'attack') oc.textContent = 'TRUE POSITIVE — Intrusion correctly detected.';
    else if (r.truth === 'normal' && r.verdict === 'normal') oc.textContent = 'TRUE NEGATIVE — Benign flow correctly cleared.';
    else if (r.truth === 'attack') oc.textContent = 'FALSE NEGATIVE — Malicious flow missed by the detector.';
    else oc.textContent = 'FALSE POSITIVE — Normal flow incorrectly flagged as attack.';

    $('predict-meta').textContent = `model: ${r.model} · row index: ${fmtInt(r.index)}`;
    const badge = $('predict-source-badge');
    badge.className = 'badge mono ' + (source === 'preview' ? 'warning' : 'success');
    badge.textContent = source === 'preview' ? 'PREVIEW' : 'LIVE · POST /predict';
  }

  /* ---------------- Live Monitor ---------------- */
  function syncSecUI(v) {
    const n = clamp(Math.round(Number(v) || 1), 1, 60);
    $('sec-range').value = String(n);
    $('sec-num').value = String(n);
  }
  $('sec-range')?.addEventListener('input', (e) => syncSecUI(Number(e.target.value)));
  $('sec-num')?.addEventListener('input', (e) => {
    const v = Number(e.target.value);
    if (Number.isFinite(v)) $('sec-range').value = String(clamp(Math.round(v), 1, 60));
  });
  $('sec-num')?.addEventListener('change', (e) => syncSecUI(Number(e.target.value)));
  $$('.sec-preset').forEach((b) => b.addEventListener('click', () => syncSecUI(Number(b.dataset.sec))));

  $('btn-capture')?.addEventListener('click', () => runCapture(false));
  $('btn-capture-test')?.addEventListener('click', runCaptureTest);
  $('btn-sim-empty')?.addEventListener('click', () => runCapture(true));

  const dropzone = $('pcap-dropzone');
  const fileInput = $('pcap-file-input');
  $('btn-capture-pcap')?.addEventListener('click', (e) => {
    e.stopPropagation();
    fileInput.click();
  });
  dropzone?.addEventListener('click', () => fileInput.click());
  dropzone?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInput.click();
    }
  });
  dropzone?.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzone.classList.add('dragover');
  });
  dropzone?.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
  dropzone?.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('dragover');
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) analyzePcapFile(file);
  });
  fileInput?.addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    e.target.value = '';
    if (file) analyzePcapFile(file);
  });

  async function runCaptureTest() {
    clearError('live-error');
    const preview = state.mode === 'preview';
    setCaptureState('capturing', 'STATE: CAPTURING');
    beginProgress('capture', 'Running synthetic Scapy packet test',
      preview ? 'PREVIEW mode — generating simulated flows.' : 'POST /capture/test is classifying synthetic traffic.');
    try {
      const res = preview ? simulateCapture(6, false) : await apiCall('capture/test', { method: 'POST' });
      state.lastCapture = res || {};
      state.captureSource = preview ? 'preview' : 'live';
      renderCapture(res || {}, state.captureSource);
      setCaptureState('completed', 'STATE: COMPLETED');
      showToast(`Traffic test complete${preview ? ' (PREVIEW)' : ''}`, preview ? 'warning' : 'success');
    } catch (err) {
      setCaptureState('failed', 'STATE: FAILED');
      showError('live-error', err, 'capture/test');
      showToast('Traffic test failed', 'error');
    } finally {
      endProgress('capture');
    }
  }

  async function analyzePcapFile(file) {
    clearError('live-error');
    if (state.mode === 'preview') {
      setCaptureState('failed', 'STATE: LIVE REQUIRED');
      showError('live-error', new ApiError(0, `PCAP parsing requires the live FastAPI backend (${file.name} was not uploaded).`), 'capture/pcap');
      showToast('PCAP upload requires live backend', 'warning');
      return;
    }
    setCaptureState('capturing', 'STATE: ANALYZING PCAP');
    beginProgress('capture', `Analyzing ${file.name}`, 'POST /capture/pcap is parsing packets and classifying flows.');
    try {
      const r = await fetch('/capture/pcap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: await file.arrayBuffer()
      });
      if (!r.ok) {
        const msg = await r.text();
        throw new ApiError(r.status, msg);
      }
      const res = await r.json();
      state.lastCapture = res || {};
      state.captureSource = 'live';
      renderCapture(res || {}, 'live');
      setCaptureState('completed', 'STATE: COMPLETED');
      showToast(`PCAP analyzed: ${file.name}`, 'success');
    } catch (err) {
      setCaptureState('failed', 'STATE: FAILED');
      showError('live-error', err, 'capture/pcap');
      showToast('PCAP analysis failed', 'error');
    } finally {
      endProgress('capture');
    }
  }

  async function runCapture(forceEmptyPreview) {
    clearError('live-error');
    const sec = Number($('sec-num').value);
    if (!Number.isInteger(sec) || sec < 1 || sec > 60) {
      showError('live-error', new ApiError(422, `seconds must be an integer from 1 to 60 (received ${$('sec-num').value}).`), 'capture');
      return;
    }
    const ifaceRaw = $('iface-input').value.trim();
    const iface = ifaceRaw ? ifaceRaw : null;
    const body = { seconds: sec, interface: iface };
    const preview = state.mode === 'preview';
    const simMs = Math.min(sec * 1000, 2600);
    setCaptureState('capturing', 'STATE: CAPTURING');
    beginProgress('capture', `Capturing on ${iface || 'default interface'} (${sec}s)`,
      preview ? `Simulated ${sec}s capture compressed to ${(simMs / 1000).toFixed(1)}s.` : 'POST /capture is sniffing packets on the backend.');
    try {
      let res;
      if (preview) {
        await sleep(simMs);
        res = simulateCapture(sec, forceEmptyPreview);
        logLine('info', `Simulated POST /capture preview: packets=${res.packets}, connections=${res.connections}, alerts=${res.alerts}`);
      } else {
        res = await apiCall('capture', { method: 'POST', body });
      }
      state.lastCapture = res || {};
      state.captureSource = preview ? 'preview' : 'live';
      renderCapture(res || {}, state.captureSource);
      setCaptureState('completed', 'STATE: COMPLETED');
      showToast(`Capture complete (${res.connections || 0} flows)${preview ? ' (PREVIEW)' : ''}`, preview ? 'warning' : 'success');
    } catch (err) {
      setCaptureState('failed', 'STATE: FAILED');
      showError('live-error', err, 'capture');
      showToast('Capture failed', 'error');
    } finally {
      endProgress('capture');
    }
  }

  function renderCapture(res, source) {
    const packets = Number(res.packets) || 0;
    const conns = Number(res.connections) || 0;
    const alerts = Number(res.alerts) || 0;
    const rows = Array.isArray(res.results) ? res.results : [];
    const shown = Math.min(50, rows.length);

    animateNumber('stat-packets', packets, { formatter: (v) => fmtInt(v), duration: 480 });
    animateNumber('stat-connections', conns, { formatter: (v) => fmtInt(v), duration: 420 });
    animateNumber('stat-alerts', alerts, { formatter: (v) => fmtInt(v), duration: 420 });
    animateNumber('stat-shown', shown, { formatter: (v) => fmtInt(v), duration: 360 });
    $('alerts-tile').classList.toggle('alert-on', alerts > 0);

    const navBadge = $('nav-alert-badge');
    if (navBadge) {
      navBadge.hidden = alerts <= 0;
      navBadge.textContent = String(alerts);
      navBadge.style.background = alerts > 0 ? 'var(--danger-soft)' : '';
      navBadge.style.color = alerts > 0 ? 'var(--danger)' : '';
    }

    const cb = $('capture-source-badge');
    cb.className = 'badge mono ' + (source === 'preview' ? 'warning' : 'success');
    cb.textContent = source === 'preview' ? 'PREVIEW CAPTURE' : 'LIVE CAPTURE';
    $('capture-initial').hidden = true;
    $('capture-footnote').hidden = false;

    if (rows.length === 0) {
      $('capture-table-wrap').hidden = true;
      $('capture-empty').hidden = false;
      $('empty-title').textContent = packets === 0 ? 'Zero packets captured' : 'No flow records returned';
      $('empty-detail').textContent = `Capture completed with ${fmtInt(packets)} packets and ${fmtInt(conns)} connections (${fmtInt(alerts)} alerts).`;
    } else {
      $('capture-empty').hidden = true;
      $('capture-table-wrap').hidden = false;
      $('capture-tbody').innerHTML = rows.slice(0, 50).map((r, i) => {
        const sc = Number(r.score);
        const w = Number.isFinite(sc) ? clamp(sc * 100, 0, 100) : 0;
        const isAlert = Boolean(r.alert);
        const col = sc >= 0.75 ? 'var(--danger)' : (sc >= 0.5 ? 'var(--warning)' : 'var(--success)');
        const statusBadge = isAlert
          ? `<span class="badge ${sc >= 0.75 ? 'solid-danger' : 'danger'}">${sc >= 0.75 ? 'HIGH RISK' : 'ALERT'}</span>`
          : '<span class="badge success">Normal</span>';
        return `<tr class="${isAlert ? 'row-alert' : ''}" style="--row-i:${Math.min(i, 16)}">
          <td class="mono" style="color:var(--text-muted)">${i + 1}</td>
          <td class="mono" style="font-weight:500">${esc(r.source)}</td>
          <td class="mono" style="font-weight:500">${esc(r.target)}</td>
          <td><span class="proto-pill">${esc(String(r.protocol || '').toUpperCase())}</span></td>
          <td class="mono">${esc(r.state)}</td>
          <td class="score-cell">
            <span class="mono" style="font-weight:600">${fmt(sc, 3)}</span>
            <div class="score-bar" aria-hidden="true"><i style="width:${w}%;background:${col}"></i></div>
          </td>
          <td>${statusBadge}</td>
        </tr>`;
      }).join('');
    }
  }

  /* ---------------- Adversarial Transfer D3 Force Graph ---------------- */
  function renderTransferSummary() {
    const wrap = $('transfer-side-summary');
    if (!wrap) return;
    const m = state.metrics || {};
    const atk = state.lastAttack && state.lastAttack.models ? state.lastAttack.models : null;

    const items = [
      { id: 'mlp', role: 'Source Model (White-Box)', badge: 'primary', desc: 'FGSM/PGD gradients are computed directly against this network.' },
      { id: 'random_forest', role: 'Transfer Target (Black-Box)', badge: '', desc: 'Receives adversarial samples crafted on mlp without exposing its trees.' },
      { id: 'logistic', role: 'Transfer Target (Black-Box)', badge: '', desc: 'Receives the same transferred examples crafted on mlp.' }
    ];
    if (state.defended) {
      items.push({ id: 'mlp_defended', role: 'Hardened Model (Direct)', badge: 'teal', desc: 'Adversarially trained MLP attacked directly to measure true robustness.' });
    }

    wrap.innerHTML = items.map((it) => {
      const met = m[it.id];
      const ar = atk ? atk[it.id] : null;
      return `<div style="border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px;background:var(--bg)">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:4px">
          <span class="mono" style="font-weight:700;font-size:12.5px">${esc(it.id)}</span>
          <span class="badge ${it.badge}">${esc(it.role)}</span>
        </div>
        <p style="margin:0 0 8px;font-size:12px;color:var(--text-secondary)">${esc(it.desc)}</p>
        <div class="mono" style="font-size:11px;display:flex;justify-content:space-between;color:var(--text)">
          <span>Clean F1: <strong>${met ? fmt(met.f1) : '—'}</strong></span>
          <span>Evasion: <strong style="color:${ar ? (it.id === 'mlp_defended' ? 'var(--teal)' : 'var(--danger)') : 'var(--text-secondary)'}">${ar ? fmtPct(ar.evasion_rate, 1) : '—'}</strong></span>
        </div>
      </div>`;
    }).join('');
  }

  function createTransferField() {
    const svg = $('transfer-svg');
    if (!svg) return { setDefended() {}, setEvasion() {} };

    const hubs = [
      { id: 'mlp', fx: 128, fy: 180, label: 'mlp', sub: 'SOURCE · GRADIENTS', kind: 'source' },
      { id: 'random_forest', fx: 536, fy: 88, label: 'random_forest', sub: 'TRANSFER TARGET', kind: 'target' },
      { id: 'logistic', fx: 536, fy: 272, label: 'logistic', sub: 'TRANSFER TARGET', kind: 'target' }
    ];
    let defended = false;
    let evasionLevel = 0.25;
    let previewAttack = false;

    svg.innerHTML = `
      <defs>
        <pattern id="tf-grid" width="24" height="24" patternUnits="userSpaceOnUse">
          <circle cx="1.5" cy="1.5" r="1" fill="#CBD5E1" opacity="0.65"/>
        </pattern>
      </defs>
      <rect width="680" height="360" fill="url(#tf-grid)"></rect>
      <g id="tf-links"></g>
      <g id="tf-flows"></g>
      <g id="tf-hubs"></g>
    `;
    const linksG = svg.querySelector('#tf-links');
    const flowsG = svg.querySelector('#tf-flows');
    const hubsG = svg.querySelector('#tf-hubs');

    let nodeList = hubs.slice();
    let linkList = [];
    let sim = null;
    const particles = [];
    const P_COUNT = 36;

    for (let i = 0; i < P_COUNT; i++) {
      particles.push({
        id: 'p' + i, x: 128, y: 180, vx: 0, vy: 0,
        t: i / P_COUNT, speed: 0.003 + (i % 5) * 0.00045,
        lane: i % 3, offset: Math.sin(i * 7.3) * 16
      });
    }
    let particleEls = [];

    function bezier(s, c, t, e) {
      const u = 1 - t;
      return {
        x: u * u * s.fx + 2 * u * t * c.x + t * t * e.fx,
        y: u * u * s.fy + 2 * u * t * c.y + t * t * e.fy
      };
    }

    function laneInfo(p) {
      const byId = (id) => nodeList.find((n) => n.id === id) || nodeList[0];
      const src = byId('mlp');
      if (p.lane === 0) {
        const t = byId('random_forest');
        return { s: src, e: t, c: { x: (src.fx + t.fx) / 2, y: (src.fy + t.fy) / 2 - 74 } };
      }
      if (p.lane === 1) {
        const t = byId('logistic');
        return { s: src, e: t, c: { x: (src.fx + t.fx) / 2, y: (src.fy + t.fy) / 2 + 74 } };
      }
      if (p.lane === 2 && defended) {
        const d = byId('mlp_defended');
        return { s: src, e: d, c: { x: (src.fx + d.fx) / 2, y: d.fy - 60 } };
      }
      return { s: src, e: src, c: { x: src.fx + 44, y: src.fy - 34 }, local: true };
    }

    function assignLane(p, i) {
      const r = i % 6;
      p.lane = r < 2 ? 0 : (r < 4 ? 1 : 2);
    }

    function nodeTooltipHtml(h) {
      const met = state.metrics && state.metrics[h.id];
      const ar = state.lastAttack && state.lastAttack.models && state.lastAttack.models[h.id];
      let html = `<div class="tt-title">${esc(h.label)}</div>`;
      html += `<div class="tt-row"><span>Role</span><strong>${esc(h.sub)}</strong></div>`;
      if (met) {
        html += `<div class="tt-row"><span>Clean F1</span><strong>${fmt(met.f1, 3)}</strong></div>`;
        html += `<div class="tt-row"><span>Clean Recall</span><strong>${fmt(met.recall, 3)}</strong></div>`;
      }
      if (ar) {
        html += `<div class="tt-row"><span>Detection Before</span><strong>${fmtPct(ar.detection_before, 1)}</strong></div>`;
        html += `<div class="tt-row"><span>Detection After</span><strong>${fmtPct(ar.detection_after, 1)}</strong></div>`;
        html += `<div class="tt-row"><span>Evasion Rate</span><strong>${fmtPct(ar.evasion_rate, 1)}</strong></div>`;
      }
      return html;
    }

    function rebuild() {
      nodeList = hubs.map((h) => Object.assign({}, h));
      if (defended) {
        nodeList.push({ id: 'mlp_defended', fx: 332, fy: 180, label: 'mlp_defended', sub: 'HARDENED · DIRECT', kind: 'def' });
      }
      linkList = [
        { source: 'mlp', target: 'random_forest', kind: 'transfer' },
        { source: 'mlp', target: 'logistic', kind: 'transfer' }
      ];
      if (defended) linkList.push({ source: 'mlp', target: 'mlp_defended', kind: 'harden' });

      linksG.innerHTML = linkList.map((l) => {
        const s = nodeList.find((n) => n.id === l.source);
        const t = nodeList.find((n) => n.id === l.target);
        const mx = (s.fx + t.fx) / 2, my = (s.fy + t.fy) / 2;
        const nx = -(t.fy - s.fy) * 0.22, ny = (t.fx - s.fx) * 0.22;
        const cx = mx + nx, cy = my + ny;
        const stroke = l.kind === 'harden' ? '#0F766E' : '#94A3B8';
        const dash = l.kind === 'harden' ? 'stroke-dasharray="6 5"' : '';
        return `<path d="M${s.fx} ${s.fy} Q${cx.toFixed(1)} ${cy.toFixed(1)} ${t.fx} ${t.fy}" fill="none" stroke="${stroke}" stroke-width="${l.kind === 'harden' ? 2.5 : 2}" stroke-opacity="0.7" ${dash}/>`;
      }).join('');

      hubsG.innerHTML = nodeList.map((h) => {
        const isDef = h.kind === 'def';
        const isSrc = h.kind === 'source';
        const fill = isDef ? '#0F766E' : (isSrc ? '#2563EB' : '#FFFFFF');
        const stroke = isDef ? '#0F766E' : (isSrc ? '#1D4ED8' : '#CBD5E1');
        return `<g class="tf-node" data-node="${esc(h.id)}" transform="translate(${h.fx},${h.fy})" style="cursor:pointer">
          ${(isSrc || isDef) ? `<circle class="tf-pulse-ring" r="24" fill="none" stroke="${fill}" stroke-width="2" opacity="0.4"/>` : ''}
          <circle r="30" fill="${fill}" opacity="0.1"/>
          <circle r="20" fill="${fill}" stroke="${stroke}" stroke-width="2.5"/>
          ${isSrc ? '<circle r="6" fill="#FFFFFF"/>' : ''}
          ${isDef ? '<path d="M-7 0L-2 5L7 -6" fill="none" stroke="#FFFFFF" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>' : ''}
          ${!isDef && !isSrc ? '<circle r="6" fill="#DC2626"/>' : ''}
          <text y="38" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="12.5" font-weight="700" fill="#172033">${esc(h.label)}</text>
          <text y="53" text-anchor="middle" font-family="Inter, sans-serif" font-size="9.5" font-weight="600" letter-spacing="0.06em" fill="${isDef ? '#0F766E' : '#64748B'}">${esc(h.sub)}</text>
        </g>`;
      }).join('');

      hubsG.querySelectorAll('.tf-node').forEach((gEl) => {
        const id = gEl.dataset.node;
        const h = nodeList.find((n) => n.id === id);
        if (!h) return;
        gEl.addEventListener('mouseenter', (ev) => showTooltip(ev, nodeTooltipHtml(h)));
        gEl.addEventListener('mousemove', moveTooltip);
        gEl.addEventListener('mouseleave', hideTooltip);
      });

      flowsG.innerHTML = particles.map(() => '<circle class="tf-p" r="3.8" fill="#2563EB"/>').join('');
      particleEls = Array.from(flowsG.querySelectorAll('.tf-p'));
      particles.forEach((p, i) => assignLane(p, i));

      if (window.d3) {
        if (sim) sim.stop();
        sim = d3.forceSimulation(particles)
          .force('collide', d3.forceCollide(6).strength(0.45))
          .velocityDecay(0.35)
          .alphaTarget(0.08)
          .stop();
      }
    }

    function step(dtScale) {
      particles.forEach((p, i) => {
        const info = laneInfo(p);
        p.t += p.speed * dtScale * 1.45;
        if (p.t >= 1) p.t -= 1;
        let tx, ty;
        if (info.local) {
          const a = p.t * Math.PI * 2;
          tx = info.s.fx + 44 * Math.cos(a + i);
          ty = info.s.fy + 42 * Math.sin(a + i);
        } else {
          const pos = bezier(info.s, info.c, p.t, info.e);
          const nx = -(info.e.fy - info.s.fy), ny = info.e.fx - info.s.fx;
          const len = Math.hypot(nx, ny) || 1;
          tx = pos.x + (nx / len) * p.offset * Math.sin(p.t * Math.PI);
          ty = pos.y + (ny / len) * p.offset * Math.sin(p.t * Math.PI);
        }
        p.vx += (tx - p.x) * 0.08 * dtScale;
        p.vy += (ty - p.y) * 0.08 * dtScale;
      });
      if (sim) sim.tick();
      else {
        for (const p of particles) { p.x += p.vx; p.y += p.vy; p.vx *= 0.65; p.vy *= 0.65; }
      }

      particles.forEach((p, i) => {
        const info = laneInfo(p);
        const onDef = p.lane === 2 && defended && !info.local;
        const onTarget = p.lane === 0 || p.lane === 1;
        const evading = onTarget && p.t > 0.45 && (i % 10) < Math.round(evasionLevel * 10);
        let fill = '#2563EB';
        if (onDef) fill = '#0F766E';
        else if (evading) fill = '#DC2626';
        particleEls[i].setAttribute('fill', fill);
        particleEls[i].setAttribute('transform', `translate(${p.x.toFixed(1)},${p.y.toFixed(1)})`);
      });
    }

    rebuild();
    particles.forEach((p) => {
      const info = laneInfo(p);
      if (info.local) { p.x = info.s.fx + 38; p.y = info.s.fy; }
      else { const b = bezier(info.s, info.c, p.t, info.e); p.x = b.x; p.y = b.y; }
    });

    let lastT = performance.now();
    function loop(now) {
      requestAnimationFrame(loop);
      if (state.activeView !== 'transfer' || document.hidden) { lastT = now; return; }
      const dt = clamp((now - lastT) / 16.67, 0.3, 2.5);
      lastT = now;
      step(dt);
    }
    requestAnimationFrame(loop);

    return {
      setDefended(v) {
        const next = Boolean(v);
        $('transfer-caption-right').textContent = next ? 'mlp_defended: ACTIVE (DIRECT ATTACKS)' : 'mlp_defended: NOT TRAINED';
        if (next === defended) return;
        defended = next;
        rebuild();
      },
      setEvasion(rate, isPreview) {
        if (Number.isFinite(rate)) evasionLevel = clamp(rate, 0.02, 1);
        previewAttack = Boolean(isPreview);
        $('transfer-caption-left').textContent = `LAST mlp EVASION ${fmtPct(evasionLevel, 1)}${previewAttack ? ' (PREVIEW)' : ''} · RED = EVADING`;
      }
    };
  }

  /* ---------------- Boot Sequence ---------------- */
  let warmupTicker = null;
  let manualPreviewDuringWarmup = false;

  async function boot() {
    logLine('info', 'SENTINEL booting — checking GET /health via same-origin relative path.');
    setPillUI('mlp', 'pending', 'Checking');
    setPillUI('random_forest', 'pending', 'Checking');
    setPillUI('logistic', 'pending', 'Checking');
    setEps(0.1);
    staggerCardsInView('overview');
    updateOverviewKPIs();

    // Respect initial URL hash on load
    const initialHash = window.location.hash.replace(/^#/, '').trim();
    if (VIEWS[initialHash]) navigateTo(initialHash, false);

    setTimeout(() => {
      if (state.mode !== 'connecting') return;
      $('warmup-banner').hidden = false;
      const start = Date.now();
      warmupTicker = setInterval(() => {
        $('warmup-elapsed').textContent = String(Math.floor((Date.now() - start) / 1000) + 6);
      }, 1000);
    }, 6000);

    setTimeout(() => {
      if (state.mode === 'connecting') {
        manualPreviewDuringWarmup = true;
        enterPreview('No response from /health after 35s (server still starting or unreachable).');
      }
    }, 35000);

    try {
      const h = await apiCall('health');
      if (warmupTicker) clearInterval(warmupTicker);
      if (state.mode === 'live') return;
      switchToLive(h);
      if (manualPreviewDuringWarmup) logLine('ok', 'Live /health responded — switched from preview to live data.');
    } catch (err) {
      if (warmupTicker) clearInterval(warmupTicker);
      if (state.mode !== 'live') {
        enterPreview(`Live /health failed: ${err.message}.`);
      }
    }
  }

  $('btn-preview-now')?.addEventListener('click', () => {
    if (warmupTicker) clearInterval(warmupTicker);
    manualPreviewDuringWarmup = true;
    enterPreview('Preview mode selected while waiting for backend startup.');
  });

  // Initialize safely
  let transferField = { setDefended() {}, setEvasion() {} };
  try { transferField = createTransferField(); } catch (e) { console.error('Transfer field init failed', e); }
  boot();
})();
