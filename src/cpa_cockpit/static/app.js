let rfbClassPromise = null;
function loadRFB() {
  if (!rfbClassPromise) {
    rfbClassPromise = import('./vendor/novnc/core/rfb.js').then((mod) => mod.default);
  }
  return rfbClassPromise;
}

const TOKEN_STORAGE_KEY = 'cpa_cockpit_admin_token';
const THEME_STORAGE_KEY = 'cpa_cockpit_theme';
const LEGACY_TOKEN_STORAGE_KEY = 'cpa_clean_login_admin_token';
const LEGACY_THEME_STORAGE_KEY = 'cpa_clean_login_theme';

function storageGet(key, fallback = '') {
  try {
    const val = window.localStorage.getItem(key);
    if (val) return val;
    if (key === TOKEN_STORAGE_KEY) {
      const legacy = window.localStorage.getItem(LEGACY_TOKEN_STORAGE_KEY);
      if (legacy) {
        window.localStorage.setItem(TOKEN_STORAGE_KEY, legacy);
        return legacy;
      }
    }
    if (key === THEME_STORAGE_KEY) {
      const legacy = window.localStorage.getItem(LEGACY_THEME_STORAGE_KEY);
      if (legacy) {
        window.localStorage.setItem(THEME_STORAGE_KEY, legacy);
        return legacy;
      }
    }
    return fallback;
  } catch {
    return fallback;
  }
}

function storageSet(key, val) {
  try {
    window.localStorage.setItem(key, val);
  } catch {}
}

function storageRemove(key) {
  try {
    window.localStorage.removeItem(key);
  } catch {}
}

const state = {
  token: storageGet(TOKEN_STORAGE_KEY, ''),
  accounts: [],
  proxies: [],
  vaultList: [],
  activeVault: null,
  lastEmailCode: '',
  settings: null,
  priorityGuard: null,
  healthEngine: null,
  healthPollTimer: null,
  candyEval: null,
  candyPollTimer: null,
  evalFilter: 'all',
  evalSearch: '',
  evalSelected: new Set(),
  activeSession: null,
  launching: null,
  rfb: null,
  zoomMode: 'fit',
  zoomPct: 100,
  connectedSessionId: null,
  connectedVncToken: null,
  watchedAutoJobs: new Set(),
  pollTimer: null,
  accountFilter: 'all',
  accountSearch: '',
  accountSort: 'default',
  proxyFilter: 'all',
  proxySearch: '',
  proxySort: 'default',
  openMenuFor: null,
  drawer: {
    cpaName: null,
    tab: 'overview',
    siwc: null,
    siwcError: null,
    siwcLoading: false,
    siwcLoadedFor: null,
    vaultEntry: null,
    vaultLoading: false,
    vaultLoadedFor: null,
    emailCode: '',
    fetchingCode: false,
  },
  busy: {
    probeAll: false,
    probingIds: new Set(),
    scoringProxyId: null,
    batchScoreJob: null,
    checkingAccountKey: null,
    testingCpa: false,
    pollingGuard: false,
    runningHealth: false,
    probingAudioName: null,
    rotatingWorkspaceFp: false,
    fetchingEmailCode: false,
  },
  totp: {
    code: '',
    remaining: 0,
    period: 30,
    timer: null,
    fetching: false,
  },
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showToast(msg, isError = false) {
  const el = $('toast');
  el.textContent = msg;
  el.style.borderColor = isError ? 'var(--danger)' : 'var(--accent)';
  el.classList.remove('hidden');
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add('hidden'), 4200);
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (state.token) {
    headers['Authorization'] = `Bearer ${state.token}`;
  }
  if (options.body && typeof options.body !== 'string') {
    headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(options.body);
  }
  const resp = await fetch(path, { ...options, headers });
  if (resp.status === 401) {
    showAuthGate('Admin Token 无效或已失效，请重新输入。');
    throw new Error('Unauthorized');
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const err = new Error(data.error || data.detail || `HTTP ${resp.status}`);
    err.status = resp.status;
    err.code = data.code;
    throw err;
  }
  return data;
}

function showAuthGate(errMsg = '') {
  $('authGate').classList.remove('hidden');
  $('appShell').classList.add('hidden');
  if (errMsg) {
    $('authError').textContent = errMsg;
    $('authError').classList.remove('hidden');
  } else {
    $('authError').classList.add('hidden');
  }
}

function showAppShell() {
  $('authGate').classList.add('hidden');
  $('appShell').classList.remove('hidden');
}

function switchTab(tabName) {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `tab-${tabName}`);
  });
  const mainEl = document.querySelector('.main-content');
  if (mainEl) mainEl.classList.toggle('workspace-wide', tabName === 'workspace');
  if (tabName === 'health') {
    loadCandyEval().catch(() => {});
  }
}

// ---- Theme & Embedded Detection ----
function initTheme() {
  if (window.self !== window.top) {
    document.body.classList.add('is-embedded');
  }
  const saved = storageGet(THEME_STORAGE_KEY, 'dark');
  document.documentElement.setAttribute('data-theme', saved);
  $('themeToggleBtn').addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    storageSet(THEME_STORAGE_KEY, next);
  });
}

// ---- Modal Helpers ----
function openModal(title, htmlContent, onMount) {
  $('modalTitle').textContent = title;
  $('modalBody').innerHTML = htmlContent;
  $('modalBackdrop').classList.remove('hidden');
  if (onMount) onMount($('modalBody'));
}

function closeModal() {
  $('modalBackdrop').classList.add('hidden');
  $('modalBody').innerHTML = '';
}

function isFpWarnAccount(a) {
  return Boolean(
    a.identity?.os_renderer_mismatch ||
    (a.last_identity_check && a.last_identity_check.status && a.last_identity_check.status !== 'pass')
  );
}

function isDegradedAccount(a) {
  return Boolean((a.hits_529_window ?? 0) > 0 || (a.cpa_priority !== null && a.cpa_priority !== undefined && a.cpa_priority < 100 && a.cpa_priority > 0));
}

function isHealthBadAccount(a) {
  return Boolean(a.audio_status === 'unavailable' || a.candy_status === 'degraded' || a.health_verdict === 'degraded');
}

function accountMatchesFilter(a, filter) {
  if (filter === 'all') return true;
  if (filter === 'vault_only') return Boolean(a.vault_only);
  if (filter === 'relogin') return Boolean(a.requires_sign_in);
  if (filter === 'degraded') return isDegradedAccount(a);
  if (filter === 'health_bad') return isHealthBadAccount(a);
  if (filter === 'cooldown') return Boolean(a.in_cooldown);
  if (filter === 'quota_brake') return Boolean(a.quota_throttled);
  if (filter === 'drift') return Boolean(a.proxy_drift);
  if (filter === 'fp_warn') return isFpWarnAccount(a);
  if (filter === 'unchecked') return Boolean(a.isolated && !a.last_identity_check && !a.missing_in_cpa);
  if (filter === 'missing') return Boolean(a.missing_in_cpa);
  return true;
}

function isAbnormalAccount(a) {
  const st = String(a.cpa_status || '').trim().toLowerCase();
  return Boolean(
    a.requires_sign_in ||
    a.unavailable ||
    a.missing_in_cpa ||
    a.proxy_drift ||
    isHealthBadAccount(a) ||
    Boolean(a.in_cooldown) ||
    Boolean(a.quota_throttled) ||
    isFpWarnAccount(a) ||
    (a.hits_529_window ?? 0) > 0 ||
    (st && !['active', 'disabled', 'pending_login'].includes(st))
  );
}

function accountSortTier(a) {
  if (a.vault_only) return 0;
  if (a.requires_sign_in) return 1;
  if (isAbnormalAccount(a)) return 2;
  if (a.disabled) return 4;
  return 3;
}

function getFilteredSortedAccounts() {
  const q = (state.accountSearch || '').trim().toLowerCase();
  const list = state.accounts.filter((a) => {
    if (!accountMatchesFilter(a, state.accountFilter)) return false;
    if (!q) return true;
    const hay = [a.email, a.cpa_name, a.proxy_label, a.cpa_proxy_url_redacted, a.plan_type]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
    return hay.includes(q);
  });

  const sort = state.accountSort || 'default';
  if (sort === 'hits_desc') {
    list.sort((a, b) => (b.hits_529_window ?? 0) - (a.hits_529_window ?? 0) || (b.hits_529_24h ?? 0) - (a.hits_529_24h ?? 0));
  } else if (sort === 'prio_asc') {
    list.sort((a, b) => (a.cpa_priority ?? 0) - (b.cpa_priority ?? 0));
  } else if (sort === 'prio_desc') {
    list.sort((a, b) => (b.cpa_priority ?? 0) - (a.cpa_priority ?? 0));
  } else if (sort === 'email_asc') {
    list.sort((a, b) => String(a.email || a.cpa_name || '').localeCompare(String(b.email || b.cpa_name || '')));
  } else {
    list.sort((a, b) => accountSortTier(a) - accountSortTier(b));
  }
  return list;
}

// ---- Render Accounts & 529 Priority Guard ----
async function loadAccounts() {
  const [data, guardData, healthData] = await Promise.all([
    api('/api/accounts'),
    api('/api/priority-guard').catch(() => null),
    api('/api/health-engine').catch(() => null),
  ]);
  state.accounts = data.accounts || [];
  if (guardData) {
    state.priorityGuard = guardData;
  }
  if (healthData) {
    state.healthEngine = healthData;
    if (healthData.running) scheduleHealthPolling();
  }
  const stats = data.stats || {};
  const fpWarnCount = state.accounts.filter(isFpWarnAccount).length;
  const degradedCount = state.accounts.filter(isDegradedAccount).length;
  const healthBadCount = state.accounts.filter(isHealthBadAccount).length;
  const uncheckedCount = state.accounts.filter((a) => accountMatchesFilter(a, 'unchecked')).length;
  const missingCount = stats.missing_in_cpa ?? state.accounts.filter((a) => a.missing_in_cpa).length;

  const driftCnt = stats.drift ?? state.accounts.filter((a) => a.proxy_drift).length;
  const reloginCnt = stats.requires_sign_in ?? state.accounts.filter((a) => a.requires_sign_in).length;
  $('statTotal').textContent = stats.total ?? 0;
  $('statIsolated').textContent = stats.isolated ?? 0;
  $('statDrift').textContent = driftCnt;
  $('statRelogin').textContent = reloginCnt;
  if ($('statFpWarn')) $('statFpWarn').textContent = fpWarnCount;
  $('statCardDrift')?.classList.toggle('stat-kpi-warn-active', driftCnt > 0);
  $('statCardRelogin')?.classList.toggle('stat-kpi-alert', reloginCnt > 0);
  $('statCardFpWarn')?.classList.toggle('stat-kpi-purple-active', fpWarnCount > 0);

  const setCount = (id, val) => { const el = $(id); if (el) el.textContent = val; };
  setCount('fcAll', state.accounts.length);
  setCount('fcVaultOnly', stats.pending_vault ?? state.accounts.filter((a) => a.vault_only).length);
  setCount('fcRelogin', stats.requires_sign_in ?? state.accounts.filter((a) => a.requires_sign_in).length);
  setCount('fcDegraded', degradedCount);
  setCount('fcHealthBad', healthBadCount);
  setCount('fcCooldown', stats.in_cooldown ?? state.accounts.filter((a) => a.in_cooldown).length);
  setCount('fcQuotaBrake', stats.quota_throttled ?? state.accounts.filter((a) => a.quota_throttled).length);
  setCount('fcDrift', stats.drift ?? state.accounts.filter((a) => a.proxy_drift).length);
  const wsMissCnt = stats.ws_missing ?? state.accounts.filter((a) => !a.vault_only && !a.missing_in_cpa && a.cpa_websockets !== true).length;
  const wsBtn = $('enableAllWsBtn');
  if (wsBtn) {
    wsBtn.textContent = `补齐 WS (${wsMissCnt})`;
    wsBtn.classList.toggle('hidden', wsMissCnt === 0);
  }
  setCount('fcFpWarn', fpWarnCount);
  setCount('fcUnchecked', uncheckedCount);
  setCount('fcMissing', missingCount);

  const banner = $('cpaAlertBanner');
  if (data.cpa_error) {
    banner.textContent = `无法连接 CLIProxyAPI v8：${data.cpa_error}（请前往「环境与设置」核对 CPA 地址与 Management Key）`;
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }

  const pruneBtn = $('pruneMissingBtn');
  if (pruneBtn) {
    pruneBtn.classList.toggle('hidden', missingCount <= 0);
    pruneBtn.textContent = `清理已移除 (${missingCount})`;
  }

  renderPriorityGuard();
  renderHealthEngine();
  renderAccounts();
  if (state.drawer.cpaName) {
    if (state.accounts.some((a) => a.cpa_name === state.drawer.cpaName)) {
      renderAccountDrawer();
    } else {
      closeAccountDrawer();
    }
  }
}

function renderPriorityGuard() {
  const g = state.priorityGuard;
  const toggle = $('guardEnabledToggle');
  const badge = $('guardStatusBadge');
  const summary = $('guardSummaryText');
  const pollBtn = $('guardPollBtn');
  const logsHint = $('guardLogsDisabledHint');
  if (!toggle || !badge || !summary || !pollBtn || !logsHint) return;

  if (!g) {
    toggle.checked = false;
    badge.className = 'pill pill-muted';
    badge.textContent = '未就绪';
    return;
  }

  const p = g.policy || {};
  toggle.checked = Boolean(p.enabled);

  if (state.busy.pollingGuard) {
    badge.className = 'pill pill-info btn-inline';
    badge.innerHTML = '<span class="spinner-sm"></span>巡检中…';
    pollBtn.disabled = true;
    pollBtn.innerHTML = '<span class="spinner-sm"></span> 巡检中…';
  } else {
    pollBtn.disabled = false;
    pollBtn.textContent = '立即巡检';
    if (g.last_error) {
      badge.className = 'pill pill-danger';
      badge.textContent = '巡检异常';
    } else if (p.enabled) {
      badge.className = 'pill pill-ok';
      badge.textContent = '守护中';
    } else {
      badge.className = 'pill pill-muted';
      badge.textContent = '已暂停';
    }
  }

  const lastPoll = g.last_poll_at ? new Date(g.last_poll_at).toLocaleTimeString() : '尚未巡检';
  const hits = g.total_hits_window ?? 0;
  const degraded = g.degraded_accounts ?? 0;
  const hitsCls = hits === 0 ? 'chip-ok' : hits < 3 ? 'chip-warn' : 'chip-danger';
  const degradedCls = degraded === 0 ? 'chip-muted' : 'chip-danger';
  const errChip = g.last_error
    ? `<span class="deck-chip chip-danger" title="${escapeHtml(g.last_error)}">异常: ${escapeHtml(g.last_error)}</span>`
    : '';
  summary.innerHTML =
    `<span class="deck-group" title="守护参数">` +
      `<span class="deck-chip chip-info">窗口 ${escapeHtml(p.window_minutes ?? 60)}m</span>` +
      `<span class="deck-chip chip-muted">间隔 ${escapeHtml(p.poll_interval_sec ?? 15)}s</span>` +
    `</span>` +
    `<span class="deck-group" title="窗口命中与降权">` +
      `<span class="deck-chip ${hitsCls}">529: ${hits} 次</span>` +
      `<span class="deck-chip ${degradedCls}">降权 ${degraded} 号</span>` +
    `</span>` +
    `<span class="deck-group" title="最近扫描">` +
      `<span class="deck-chip chip-muted">最近 ${escapeHtml(lastPoll)}</span>` +
      errChip +
    `</span>`;

  renderEventsHistory();
  logsHint.classList.toggle('hidden', !g.logs_disabled);
  updateAccountsHealthHint();
}

function updateAccountsHealthHint() {
  const gb = $('accHintGuardBadge');
  const hb = $('accHintHealthBadge');
  const ht = $('accHintText');
  const g = state.priorityGuard;
  const h = state.healthEngine;
  if (gb) {
    if (!g) {
      gb.className = 'pill pill-muted';
      gb.textContent = '529守护: 未就绪';
    } else if (g.last_error) {
      gb.className = 'pill pill-danger';
      gb.textContent = '529守护: 异常';
    } else if (g.policy?.enabled) {
      gb.className = 'pill pill-ok';
      gb.textContent = `529守护: 开启 (${g.total_hits_window ?? 0})`;
    } else {
      gb.className = 'pill pill-muted';
      gb.textContent = '529守护: 已暂停';
    }
  }
  if (hb) {
    if (!h) {
      hb.className = 'pill pill-muted';
      hb.textContent = '健康巡检: 未就绪';
    } else if (h.running) {
      hb.className = 'pill pill-info';
      hb.textContent = '健康巡检: 运行中';
    } else if ((h.counts?.degraded ?? 0) > 0) {
      hb.className = 'pill pill-danger';
      hb.textContent = `健康巡检: 异常 ${h.counts.degraded}`;
    } else if (h.policy?.enabled) {
      hb.className = 'pill pill-ok';
      hb.textContent = `健康巡检: 定时 ${h.policy.interval_minutes ?? 180}m`;
    } else {
      hb.className = 'pill pill-muted';
      hb.textContent = '健康巡检: 手动模式';
    }
  }
  if (ht && h?.counts) {
    ht.textContent = `健康 ${h.counts.healthy ?? 0} · 异常 ${h.counts.degraded ?? 0}（无音频 ${h.counts.audio_unavailable ?? 0}） · 含糖果/指纹/鹈鹕降智测试`;
  }
}

// ---- Built-in Self-Contained Codex Eval Workbench (Zero External Plugin Dependency) ----
function evalMatchesFilter(row, filter) {
  const lastCandy = (row.candies || []).slice(-1)[0];
  const isAudioBad = row.audio_status === 'unavailable';
  const isCandyBad = lastCandy?.status === 'wrong';
  const is529 = (row.hits_529_window ?? 0) > 0;
  const isBad = isAudioBad || isCandyBad || row.health_verdict === 'degraded';
  const isUntested = !row.audio_status && !(row.candies || []).length && !(row.pelicans || []).length;
  if (filter === 'all') return true;
  if (filter === 'healthy') return !isBad && (row.audio_status === 'ok' || lastCandy?.status === 'correct');
  if (filter === 'bad') return isBad;
  if (filter === 'audio_bad') return isAudioBad;
  if (filter === 'candy_bad') return isCandyBad;
  if (filter === 'degraded_529') return is529;
  if (filter === 'untested') return isUntested;
  return true;
}

async function loadCandyEval() {
  try {
    const data = await api('/api/eval/state');
    state.candyEval = data;
    if ((data.running_count ?? 0) > 0) {
      scheduleCandyPolling();
    }
  } catch (err) {
    state.candyEval = { builtin: true, running_count: 0, accounts: [], error: err.message };
  }
  renderCandyEval();
}

function scheduleCandyPolling() {
  if (state.candyPollTimer) return;
  state.candyPollTimer = setInterval(async () => {
    try {
      const data = await api('/api/eval/state');
      state.candyEval = data;
      renderCandyEval();
      if ((data.running_count ?? 0) === 0) {
        clearInterval(state.candyPollTimer);
        state.candyPollTimer = null;
        showToast('Codex 评测任务已完成');
        loadAccounts().catch(() => {});
      }
    } catch {
      clearInterval(state.candyPollTimer);
      state.candyPollTimer = null;
    }
  }, 2500);
}

function updateEvalActionStrip() {
  const label = $('evalSelectionLabel');
  const clearSelBtn = $('evalClearSelBtn');
  const cancelBtn = $('candyCancelAllBtn');
  const n = state.evalSelected.size;
  if (label) {
    label.textContent = n > 0 ? `已选 ${n} 个账号，执行：` : '全池快捷评测：';
  }
  if (clearSelBtn) clearSelBtn.classList.toggle('hidden', n === 0);
  const runningCount = state.candyEval?.running_count ?? 0;
  if (cancelBtn) cancelBtn.classList.toggle('hidden', runningCount === 0);
}

function renderCandyEval() {
  const badge = $('candyPluginBadge');
  const runBadge = $('candyRunningBadge');
  const tbody = $('candyEvalTbody');
  if (!tbody) return;

  const data = state.candyEval;
  const rowsAll = data?.accounts || [];
  if (badge) {
    badge.className = 'pill pill-ok pill-xs';
    badge.textContent = '内置原生引擎';
  }
  const runningCount = data?.running_count ?? rowsAll.filter((r) => Boolean(r.running)).length;
  if (runBadge) {
    runBadge.classList.toggle('hidden', runningCount === 0);
    runBadge.innerHTML = `<span class="spinner-sm"></span> 运行中 ${runningCount}`;
  }

  // Update KPI cards & filter pill counts
  const setTxt = (id, v) => { const el = $(id); if (el) el.textContent = v; };
  const healthyCnt = rowsAll.filter((r) => evalMatchesFilter(r, 'healthy')).length;
  const badCnt = rowsAll.filter((r) => evalMatchesFilter(r, 'bad')).length;
  const audioBadCnt = rowsAll.filter((r) => evalMatchesFilter(r, 'audio_bad')).length;
  const candyBadCnt = rowsAll.filter((r) => evalMatchesFilter(r, 'candy_bad')).length;
  const c529Cnt = rowsAll.filter((r) => evalMatchesFilter(r, 'degraded_529')).length;
  const untestedCnt = rowsAll.filter((r) => evalMatchesFilter(r, 'untested')).length;
  setTxt('hkHealthy', healthyCnt);
  setTxt('hkBad', badCnt);
  setTxt('hk529', c529Cnt);
  setTxt('hkUntested', untestedCnt);
  setTxt('efcAll', rowsAll.length);
  setTxt('efcBad', badCnt);
  setTxt('efcAudioBad', audioBadCnt);
  setTxt('efcCandyBad', candyBadCnt);
  setTxt('efc529', c529Cnt);
  setTxt('efcUntested', untestedCnt);

  updateEvalActionStrip();

  if (data?.error) {
    tbody.innerHTML = `<tr><td colspan="9" class="muted">加载评测状态失败：${escapeHtml(data.error)}</td></tr>`;
    return;
  }

  const q = (state.evalSearch || '').trim().toLowerCase();
  const rows = rowsAll.filter((r) => {
    if (!evalMatchesFilter(r, state.evalFilter)) return false;
    if (!q) return true;
    return [r.email, r.cpa_name, r.plan_type].filter(Boolean).join(' ').toLowerCase().includes(q);
  });

  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="muted">${rowsAll.length ? '当前筛选条件下没有匹配的账号。' : '暂无可评测的 Codex 凭据（请确认 CPA 连接正常）。'}</td></tr>`;
    return;
  }

  const activeRows = rows.filter((r) => !r.disabled && !r.unavailable && !r.missing_in_cpa);
  for (const r of rows) {
    if (r.disabled || r.unavailable || r.missing_in_cpa) {
      state.evalSelected.delete(r.cpa_name);
    }
  }
  const selectAllCb = $('evalSelectAllCb');
  if (selectAllCb) {
    selectAllCb.checked = activeRows.length > 0 && activeRows.every((r) => state.evalSelected.has(r.cpa_name));
  }

  tbody.innerHTML = rows
    .map((r) => {
      const isInactive = Boolean(r.disabled || r.unavailable || r.missing_in_cpa);
      const checked = !isInactive && state.evalSelected.has(r.cpa_name);
      const isRun = Boolean(r.running);
      const candies = (r.candies || []).slice(-5);
      const lastCandy = candies[candies.length - 1];
      const isBad = evalMatchesFilter(r, 'bad');
      const isHealthy = evalMatchesFilter(r, 'healthy');
      const inactiveBadge = r.missing_in_cpa
        ? '<span class="pill pill-warn pill-xs">已移除</span>'
        : r.disabled
        ? '<span class="pill pill-muted pill-xs">已禁用</span>'
        : r.unavailable
        ? '<span class="pill pill-warn pill-xs">不可用</span>'
        : '';

      const hasInconclusive = r.audio_status === 'error' || lastCandy?.status === 'error';
      const verdictHtml = isRun
        ? `<span class="pill pill-info pill-xs"><span class="spinner-sm"></span>${escapeHtml(r.running?.test || '中')}</span>`
        : isInactive
        ? (inactiveBadge || '<span class="pill pill-muted pill-xs">未启用</span>')
        : isBad
        ? '<span class="pill pill-danger pill-xs">异常</span>'
        : isHealthy
        ? '<span class="pill pill-ok pill-xs">健康</span>'
        : hasInconclusive
        ? `<span class="pill pill-warn pill-xs" title="${escapeHtml(r.audio_message || '检测异常或无定论，可悬停音频/糖果查看详情')}">无定论</span>`
        : '<span class="pill pill-muted pill-xs">待测</span>';

      const audioHtml = r.audio_status === 'ok'
        ? '<span class="pill pill-ok pill-xs" title="接受 input_audio">通过</span>'
        : r.audio_status === 'unavailable'
        ? `<span class="pill pill-danger pill-xs" title="${escapeHtml(r.audio_message || '拒收音频')}">拒收</span>`
        : r.audio_status === 'error'
        ? `<span class="pill pill-warn pill-xs" title="${escapeHtml(r.audio_message || '异常')}">无定论</span>`
        : '<span class="muted">-</span>';

      const candyHtml = candies.length
        ? `<div class="spark-dots">${candies
            .map((c) => {
              const cls = c.status === 'correct' ? 'ok' : c.status === 'wrong' ? 'bad' : 'err';
              const tip = `${c.status === 'correct' ? '答对' : c.status === 'wrong' ? '答错' : '异常'} · 答案:${c.answer ?? '-'} · ${c.duration_ms ? (c.duration_ms / 1000).toFixed(1) + 's' : ''}`;
              return `<button type="button" class="spark-dot ${cls}" data-eview="candy" data-name="${escapeHtml(r.cpa_name)}" data-rid="${escapeHtml(c.id || '')}" title="${escapeHtml(tip)}"></button>`;
            })
            .join('')}</div>`
        : '<span class="muted">-</span>';

      const pels = r.pelicans || [];
      const lastPel = pels[pels.length - 1];
      const pelHtml = lastPel
        ? `<div class="cell-main"><span class="pill ${lastPel.status === 'completed' ? 'pill-ok' : 'pill-warn'} pill-xs">${lastPel.status === 'completed' ? '已绘' : '失败'}</span><button type="button" class="btn btn-ghost btn-sm" style="padding:2px 6px;font-size:11px;" data-eview="pelican" data-name="${escapeHtml(r.cpa_name)}" data-rid="${escapeHtml(lastPel.id || '')}">预览</button></div>`
        : '<span class="muted">-</span>';

      const lastSiwc = (r.siwc || []).slice(-1)[0];
      const siwcHtml = lastSiwc
        ? `<span class="pill ${lastSiwc.status === 'valid' ? 'pill-ok' : lastSiwc.status === 'invalid' ? 'pill-danger' : 'pill-muted'} pill-xs">${escapeHtml(lastSiwc.status || 'off')}</span>`
        : '<span class="muted">-</span>';

      const hits = r.hits_529_window ?? 0;
      const hitsHtml = hits > 0
        ? `<span class="pill ${hits >= 2 ? 'pill-danger' : 'pill-warn'} pill-xs">${hits}</span>`
        : '<span class="muted">0</span>';

      return `
        <tr class="${checked ? 'eval-sel-row' : ''} ${isInactive ? 'eval-row-inactive' : ''}">
          <td style="text-align:center;"><input type="checkbox" class="eval-row-cb" data-name="${escapeHtml(r.cpa_name)}" ${checked ? 'checked' : ''} ${isInactive ? 'disabled title="账号未启用或不可用，默认不参与勾选和测试"' : ''} style="width:auto;"></td>
          <td>
            <div class="cell-main">
              <span class="cell-ellipsis" style="font-weight:600;" title="${escapeHtml(r.cpa_name)}">${escapeHtml(r.email || r.cpa_name)}</span>
              ${r.plan_type ? `<span class="pill pill-muted pill-xs">${escapeHtml(r.plan_type)}</span>` : ''}
              ${inactiveBadge}
              ${r.routing_locked ? '<span class="pill pill-info pill-xs">锁</span>' : ''}
            </div>
            <div class="cell-sub">P:${escapeHtml(r.priority ?? 0)} · W:${escapeHtml(r.weight ?? 1)} · ${escapeHtml(r.cpa_name)}</div>
          </td>
          <td>${verdictHtml}</td>
          <td>${audioHtml}</td>
          <td>${candyHtml}</td>
          <td>${pelHtml}</td>
          <td>${siwcHtml}</td>
          <td>${hitsHtml}</td>
          <td style="text-align:right;">
            <div class="row-actions">
              ${isRun
                ? `<button type="button" class="btn btn-danger btn-sm" data-eact="cancel" data-name="${escapeHtml(r.cpa_name)}">停止</button>`
                : `
                  <button type="button" class="btn btn-secondary btn-sm" data-eact="candy" data-name="${escapeHtml(r.cpa_name)}" ${isInactive ? 'disabled title="未启用账号"' : ''}>糖果</button>
                  <button type="button" class="btn btn-secondary btn-sm" data-eact="audio" data-name="${escapeHtml(r.cpa_name)}" ${isInactive ? 'disabled title="未启用账号"' : ''}>音频</button>
                  <button type="button" class="btn btn-ghost btn-sm" data-eact="pelican" data-name="${escapeHtml(r.cpa_name)}" title="画鹈鹕测试" ${isInactive ? 'disabled' : ''}>鹈鹕</button>
                `}
            </div>
          </td>
        </tr>`;
    })
    .join('');

  tbody.querySelectorAll('.eval-row-cb').forEach((cb) => {
    cb.addEventListener('change', () => {
      if (cb.checked) state.evalSelected.add(cb.dataset.name);
      else state.evalSelected.delete(cb.dataset.name);
      updateEvalActionStrip();
      cb.closest('tr')?.classList.toggle('eval-sel-row', cb.checked);
    });
  });
  tbody.querySelectorAll('button[data-eact]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const act = btn.dataset.eact;
      const name = btn.dataset.name;
      if (act === 'cancel') cancelCandyTests([name]);
      else runCandyTest(act, [name], false);
    });
  });
  tbody.querySelectorAll('[data-eview]').forEach((el) => {
    el.addEventListener('click', () => viewCandyRecord(el.dataset.eview, el.dataset.name, el.dataset.rid));
  });
}

async function runCandyTest(kind, cpaNames = [], runAll = false) {
  const model = ($('candyModelInput')?.value || 'gpt-6.3-astra').trim();
  const effort = $('candyEffortSelect')?.value || 'low';
  const runs = Number($('candyRunsSelect')?.value || 1);
  const variant = $('candyPelicanVariant')?.value || 'original';

  // If invoked from toolbar with selected checkboxes, target selected rows only
  let targets = cpaNames;
  let allFlag = runAll;
  if (runAll && state.evalSelected.size > 0) {
    targets = [...state.evalSelected];
    allFlag = false;
  }

  try {
    const res = await api('/api/eval/run', {
      method: 'POST',
      body: {
        kind,
        cpa_names: allFlag ? [] : targets,
        all: allFlag,
        model,
        effort,
        runs,
        variant,
      },
    });
    showToast(`已启动内置 ${kind} 评测：${res.started ?? 0} 个账号${res.busy ? `（忙碌跳过 ${res.busy}）` : ''}`);
    await loadCandyEval();
  } catch (err) {
    showToast(err.message, true);
  }
}

async function cancelCandyTests(cpaNames) {
  try {
    await api('/api/eval/cancel', { method: 'POST', body: { cpa_names: cpaNames || [] } });
    showToast('已发送停止请求');
    await loadCandyEval();
  } catch (err) {
    showToast(err.message, true);
  }
}

async function viewCandyRecord(kind, cpaName, recordId) {
  if (!cpaName || !recordId) return;
  try {
    const data = await api(
      `/api/eval/record/${encodeURIComponent(kind)}?cpa_name=${encodeURIComponent(cpaName)}&id=${encodeURIComponent(recordId)}`
    );
    if (kind === 'pelican') {
      const code = data.code || '';
      const srcDoc = code.includes('<html') || code.includes('<!doctype')
        ? code
        : `<!doctype html><html><body style="margin:0;display:flex;align-items:center;justify-content:center;background:#fff;">${code}</body></html>`;
      openModal(
        `画鹈鹕预览 — ${cpaName} (${data.variant || 'original'})`,
        code
          ? `<iframe class="pelican-preview-frame" sandbox="allow-scripts" id="pelicanPreviewFrame"></iframe>
             <div class="muted" style="font-size:11px;margin-top:8px;">模型: ${escapeHtml(data.model || '')} · 耗时: ${data.duration_ms ? (data.duration_ms / 1000).toFixed(1) + 's' : '-'} · 已使用 sandbox 隔离渲染。</div>`
          : `<div class="error-text">${escapeHtml(data.error || '未提取到 HTML/SVG 内容')}</div>`,
        (root) => {
          const fr = root.querySelector('#pelicanPreviewFrame');
          if (fr) fr.srcdoc = srcDoc;
        }
      );
    } else {
      const stCls = data.status === 'correct' ? 'pill-ok' : data.status === 'wrong' ? 'pill-danger' : 'pill-warn';
      const stTxt = data.status === 'correct' ? '答对' : data.status === 'wrong' ? '答错' : '异常';
      openModal(
        `糖果题详情 — ${cpaName}`,
        `<div class="kv-grid" style="margin-bottom:10px;">
          <div class="kv-k">判定</div><div class="kv-v"><span class="pill ${stCls}">${stTxt}</span></div>
          <div class="kv-k">提取答案</div><div class="kv-v"><strong>${escapeHtml(data.answer ?? '-')}</strong>（标准答案：${escapeHtml(data.expected ?? 21)}）</div>
          <div class="kv-k">模型 / 强度</div><div class="kv-v">${escapeHtml(data.model || '-')} / ${escapeHtml(data.effort || '-')}</div>
          <div class="kv-k">耗时</div><div class="kv-v">${data.duration_ms ? (data.duration_ms / 1000).toFixed(2) + 's' : '-'}</div>
          ${data.error ? `<div class="kv-k">错误</div><div class="kv-v error-text" style="margin:0;">${escapeHtml(data.error)}</div>` : ''}
        </div>
        <div class="muted" style="font-size:12px;margin-bottom:4px;">回复末尾摘录：</div>
        <pre style="max-height:280px;overflow:auto;font-size:12px;background:var(--bg);padding:10px;border-radius:8px;border:1px solid var(--border);white-space:pre-wrap;">${escapeHtml(data.excerpt || '(无)')}</pre>`
      );
    }
  } catch (err) {
    showToast(err.message, true);
  }
}

function scheduleHealthPolling() {
  if (state.healthPollTimer) return;
  state.healthPollTimer = setInterval(async () => {
    try {
      const snap = await api('/api/health-engine');
      state.healthEngine = snap;
      renderHealthEngine();
      if (!snap.running) {
        clearInterval(state.healthPollTimer);
        state.healthPollTimer = null;
        showToast(snap.last_run_summary || '健康巡检已完成');
        await loadAccounts();
      }
    } catch {
      clearInterval(state.healthPollTimer);
      state.healthPollTimer = null;
    }
  }, 1200);
}

let eventsHistoryTab = 'health';
let eventsHistoryOpen = false;
let healthLogExpanded = true;

function renderHealthProgress() {
  const panel = $('healthLiveProgressPanel');
  const h = state.healthEngine;
  if (!panel || !h) return;
  const prog = h.progress || {};
  const logs = prog.live_logs || [];
  const isRun = Boolean(h.running || state.busy.runningHealth);
  if (!isRun && !logs.length) {
    panel.classList.add('hidden');
    return;
  }
  panel.classList.remove('hidden');
  const total = Number(prog.total || 0);
  const done = Number(prog.done || 0);
  const pct = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : isRun ? 8 : 100;
  $('healthProgSpinner')?.classList.toggle('hidden', !isRun);
  const phaseEl = $('healthProgPhase');
  if (phaseEl) phaseEl.textContent = prog.phase_label || (isRun ? '巡检中…' : '最近一次巡检过程');
  const accEl = $('healthProgAccount');
  if (accEl) accEl.textContent = prog.current_account ? `当前：${prog.current_account}` : (isRun ? '' : (h.last_run_summary || ''));
  const cntEl = $('healthProgCounter');
  if (cntEl) cntEl.textContent = total > 0 ? `${done} / ${total} (${pct}%)` : (isRun ? '准备中…' : '已完成');
  const barEl = $('healthProgBar');
  if (barEl) barEl.style.width = `${pct}%`;
  const logBox = $('healthLiveLogBox');
  const toggleBtn = $('healthProgToggleLogBtn');
  if (logBox) {
    logBox.classList.toggle('hidden', !healthLogExpanded);
    logBox.textContent = logs.length ? logs.join('\n') : '等待输出日志…';
    if (isRun && healthLogExpanded) {
      logBox.scrollTop = logBox.scrollHeight;
    }
  }
  if (toggleBtn) toggleBtn.textContent = healthLogExpanded ? '收起日志' : '展开日志';
}

function renderEventsHistory() {
  const body = $('eventsHistoryBody');
  const toggleBtn = $('eventsHistoryToggleBtn');
  const hEvents = state.healthEngine?.recent_events || [];
  const gEvents = state.priorityGuard?.recent_events || [];
  const hCntEl = $('evCntHealth');
  const gCntEl = $('evCntGuard');
  if (hCntEl) hCntEl.textContent = hEvents.length;
  if (gCntEl) gCntEl.textContent = gEvents.length;
  if (!body) return;
  if (toggleBtn) toggleBtn.textContent = eventsHistoryOpen ? '收起记录' : '展开记录';
  body.classList.toggle('hidden', !eventsHistoryOpen);
  if (!eventsHistoryOpen) return;

  const list = eventsHistoryTab === 'guard' ? gEvents : hEvents;
  if (!list.length) {
    body.innerHTML = `<div class="muted" style="font-size:12px;padding:6px 0;">暂无${eventsHistoryTab === 'guard' ? '529 降权' : '健康巡检'}事件记录。</div>`;
    return;
  }
  const kindMeta = {
    audio_ok: ['pill-ok', '音频通过'],
    audio_unavailable: ['pill-danger', '无音频'],
    candy_pass: ['pill-ok', '糖果通过'],
    candy_degraded: ['pill-danger', '糖果降智'],
    adjusted: ['pill-warn', '已降权'],
    recovered: ['pill-ok', '已恢复'],
    run: ['pill-info', '巡检汇总'],
    notify: ['pill-info', '已通知'],
    error: ['pill-danger', '异常'],
    hit: ['pill-warn', '529命中'],
    hit_529: ['pill-warn', '529命中'],
    cooldown: ['pill-purple', '静置隔离'],
    quota_brake: ['pill-warn', '额度刹车'],
    degraded: ['pill-danger', '降权'],
    affinity_cleared: ['pill-info', '清粘性'],
    reset: ['pill-muted', '重置'],
  };
  body.innerHTML = list.slice(0, 80).map((ev) => {
    const k = ev.kind || 'run';
    const [cls, label] = kindMeta[k] || ['pill-muted', k];
    const t = ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '-';
    const namePart = ev.cpa_name ? `<span class="muted" style="font-size:11px;">${escapeHtml(ev.cpa_name)}</span>` : '';
    return `<div class="event-row">
      <span class="event-time">${escapeHtml(t)}</span>
      <span class="pill ${cls} pill-xs">${escapeHtml(label)}</span>
      <span class="event-msg">${escapeHtml(ev.message || '')} ${namePart}</span>
    </div>`;
  }).join('');
}

function formatCountdown(targetIso) {
  if (!targetIso) return '';
  const diffSec = Math.floor((new Date(targetIso).getTime() - Date.now()) / 1000);
  if (Number.isNaN(diffSec)) return '';
  if (diffSec <= 0) return '即将执行';
  const h = Math.floor(diffSec / 3600);
  const m = Math.floor((diffSec % 3600) / 60);
  const s = diffSec % 60;
  const pad = (n) => String(n).padStart(2, '0');
  return h > 0 ? `${pad(h)}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}

function updateHealthCountdownChip() {
  const el = $('healthCountdownChip');
  const h = state.healthEngine;
  if (!el || !h) return;
  if (h.running || state.busy.runningHealth) {
    el.textContent = '巡检执行中…';
    el.className = 'deck-chip chip-info';
    return;
  }
  if (!h.policy?.enabled || !h.next_run_at) {
    el.textContent = '未开启定时';
    el.className = 'deck-chip chip-muted';
    return;
  }
  const cd = formatCountdown(h.next_run_at);
  el.textContent = cd === '即将执行' ? '下次: 即将执行' : `下次: ${cd}`;
  el.className = 'deck-chip chip-live';
}

let healthCountdownTimer = null;
function ensureHealthCountdownTimer() {
  if (healthCountdownTimer) return;
  healthCountdownTimer = setInterval(updateHealthCountdownChip, 1000);
}

function renderHealthEngine() {
  const h = state.healthEngine;
  const toggle = $('healthEnabledToggle');
  const badge = $('healthStatusBadge');
  const summary = $('healthSummaryText');
  const runBtn = $('healthRunBtn');
  const audioBtn = $('healthAudioBtn');
  if (!toggle || !badge || !summary || !runBtn || !audioBtn) return;

  if (!h) {
    toggle.checked = false;
    badge.className = 'pill pill-muted';
    badge.textContent = '未就绪';
    return;
  }

  const p = h.policy || {};
  toggle.checked = Boolean(p.enabled);
  const isRunning = Boolean(h.running || state.busy.runningHealth);

  if (isRunning) {
    badge.className = 'pill pill-info btn-inline';
    badge.innerHTML = `<span class="spinner-sm"></span>${escapeHtml(h.current_phase || '巡检中')}…`;
    runBtn.disabled = true;
    audioBtn.disabled = true;
  } else {
    runBtn.disabled = false;
    audioBtn.disabled = false;
    if (h.last_error) {
      badge.className = 'pill pill-warn';
      badge.textContent = '部分异常';
    } else if (p.enabled) {
      badge.className = 'pill pill-ok';
      badge.textContent = `定时 ${p.interval_minutes ?? 180}m`;
    } else {
      badge.className = 'pill pill-muted';
      badge.textContent = '手动模式';
    }
  }

  const lastRun = h.last_run_at ? new Date(h.last_run_at).toLocaleTimeString() : '尚未巡检';
  const c = h.counts || {};
  const healthyCnt = c.healthy ?? 0;
  const degradedCnt = c.degraded ?? 0;
  const audioBadCnt = c.audio_unavailable ?? 0;
  const notifLabel = h.notifications_configured ? '通知已配' : '未配通知';
  const notifCls = h.notifications_configured ? 'chip-ok' : 'chip-warn';
  const candyLabel = p.enable_candy_eval ? '内置糖果 1+2' : '糖果关';
  const candyCls = p.enable_candy_eval ? 'chip-purple' : 'chip-muted';
  const audioLabel = p.enable_audio_probe ? '音频探针' : '音频关';
  const audioCls = p.enable_audio_probe ? 'chip-cyan' : 'chip-muted';
  const nextInitial = isRunning
    ? '巡检执行中…'
    : p.enabled && h.next_run_at
    ? (() => {
        const cd = formatCountdown(h.next_run_at);
        return cd === '即将执行' ? '下次: 即将执行' : `下次: ${cd}`;
      })()
    : '未开启定时';
  const nextCls = isRunning ? 'chip-info' : p.enabled && h.next_run_at ? 'chip-live' : 'chip-muted';
  const errChip = h.last_error
    ? `<span class="deck-chip chip-danger" title="${escapeHtml(h.last_error)}">${escapeHtml(h.last_error)}</span>`
    : '';
  summary.innerHTML =
    `<span class="deck-group" title="巡检策略">` +
      `<span class="deck-chip chip-info">${escapeHtml(p.model || 'gpt-6.3-astra')}</span>` +
      `<span class="deck-chip ${audioCls}">${audioLabel}</span>` +
      `<span class="deck-chip ${candyCls}">${candyLabel}</span>` +
    `</span>` +
    `<span class="deck-group" title="最近结果">` +
      `<span class="deck-chip ${healthyCnt > 0 ? 'chip-ok' : 'chip-muted'}">健康 ${healthyCnt}</span>` +
      `<span class="deck-chip ${degradedCnt > 0 ? 'chip-danger' : 'chip-muted'}">异常 ${degradedCnt}</span>` +
      `<span class="deck-chip ${audioBadCnt > 0 ? 'chip-warn' : 'chip-muted'}">无音频 ${audioBadCnt}</span>` +
    `</span>` +
    `<span class="deck-group" title="定时与告警">` +
      `<span id="healthCountdownChip" class="deck-chip ${nextCls}">${escapeHtml(nextInitial)}</span>` +
      `<span class="deck-chip chip-muted">最近 ${escapeHtml(lastRun)}</span>` +
      `<span class="deck-chip ${notifCls}">${notifLabel}</span>` +
      errChip +
    `</span>`;
  ensureHealthCountdownTimer();
  renderHealthProgress();
  renderEventsHistory();
  if (isRunning) scheduleHealthPolling();
  updateAccountsHealthHint();
}

function renderAccounts() {
  const tbody = $('accountsTbody');
  if (!state.accounts.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">暂无 Codex 账号。先在「Clash 代理池」导入 50 个端口，再点击右上角「+ 新增干净登录」。</td></tr>`;
    return;
  }

  const rows = getFilteredSortedAccounts();
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">当前筛选或搜索条件下没有匹配的账号。</td></tr>`;
    return;
  }

  tbody.innerHTML = rows
    .map((a) => {
      if (a.vault_only) {
        const em = a.email || '';
        return `
          <tr class="vault-pending-row">
            <td>
              <div class="cell-main">
                <span class="cell-email" data-vonly-edit="${escapeHtml(em)}" title="点击编辑凭据：${escapeHtml(em)}">${escapeHtml(em)}</span>
              </div>
              <div class="cell-sub">已有保存凭据，尚未登录并绑定到 CPA</div>
            </td>
            <td><span class="pill pill-info">待首登</span></td>
            <td><span class="muted" style="font-size:12px;">待选出口</span></td>
            <td><span class="muted" style="font-size:12px;">-</span></td>
            <td><span class="muted" style="font-size:12px;">-</span></td>
            <td><span class="pill pill-muted pill-xs">未隔离</span></td>
            <td style="text-align:right;">
              <div class="row-actions">
                <button class="btn btn-primary btn-sm" data-vonly-login="${escapeHtml(em)}" title="加载凭据到工作台并启动干净登录">登录绑定</button>
                <button class="btn btn-ghost btn-sm" data-vonly-edit="${escapeHtml(em)}">编辑</button>
                <button class="btn btn-ghost btn-sm" data-vonly-del="${escapeHtml(em)}" style="color:var(--danger);">删除</button>
              </div>
            </td>
          </tr>`;
      }
      const isQuotaErr = String(a.cpa_status_message || '').trim().toLowerCase() === 'credential_quota';
      const cdRemainH = a.in_cooldown && a.cooldown_until
        ? Math.max(0.1, (new Date(a.cooldown_until).getTime() - Date.now()) / 3600000)
        : 0;
      const cdLabel = cdRemainH >= 1 ? `${Math.ceil(cdRemainH)}h` : `${Math.max(1, Math.round(cdRemainH * 60))}m`;
      const cpaBadge = a.requires_sign_in
        ? '<span class="pill pill-danger">需续登</span>'
        : a.in_cooldown
        ? `<span class="pill pill-purple" title="静置隔离中：${escapeHtml(a.cooldown_reason || '')}（至 ${escapeHtml(a.cooldown_until ? new Date(a.cooldown_until).toLocaleString() : '-')}）">静置 ${cdLabel}</span>`
        : a.quota_throttled
        ? `<span class="pill pill-warn" title="${escapeHtml(a.quota_throttle_reason || '已触发周额度安全刹车')}">额度休眠</span>`
        : isQuotaErr
        ? '<span class="pill pill-warn" title="CPA 返回 credential_quota">额度耗尽</span>'
        : a.disabled
        ? '<span class="pill pill-muted">已禁用</span>'
        : a.missing_in_cpa
        ? '<span class="pill pill-warn">已移除</span>'
        : `<span class="pill pill-ok">${escapeHtml(a.cpa_status || 'active')}</span>`;

      const proxyTitle = a.proxy_label
        ? `${a.proxy_label}${a.proxy_drift ? '（CPA proxy_url 漂移）' : ''}`
        : a.cpa_proxy_url_redacted || '未绑定 Clash 出口';
      const proxyCell = a.proxy_label
        ? `<div class="cell-main">
             <span class="cell-ellipsis" title="${escapeHtml(proxyTitle)}">${escapeHtml(a.proxy_label)}</span>
             ${a.proxy_drift ? '<span class="pill pill-warn pill-xs" title="CPA proxy_url 与本地绑定不一致">漂移</span>' : ''}
           </div>`
        : a.cpa_proxy_url_redacted
        ? `<div class="cell-main">
             <span class="cell-ellipsis muted" title="${escapeHtml(proxyTitle)}">${escapeHtml(a.cpa_proxy_url_redacted)}</span>
             <span class="pill pill-muted pill-xs">仅CPA</span>
           </div>`
        : '<span class="pill pill-warn pill-xs">未绑定</span>';

      const hitsW = a.hits_529_window ?? 0;
      const hits24 = a.hits_529_24h ?? 0;
      const hitsCls = hitsW === 0 ? 'pill-muted' : hitsW === 1 ? 'pill-warn' : 'pill-danger';
      const lastHitTitle = `近 24h 529: ${hits24} 次${a.last_529_at ? ' · 最近: ' + a.last_529_at : ''}`;
      const lockBadge = a.routing_locked
        ? '<span class="pill pill-info pill-xs" title="已锁定，不参与自动降权">锁</span>'
        : '';
      const healthBadge = a.audio_status === 'unavailable'
        ? `<span class="pill pill-danger pill-xs" title="${escapeHtml(a.audio_message || '音频探针拒收 input_audio')}">无音频</span>`
        : a.candy_status === 'degraded'
        ? `<span class="pill pill-danger pill-xs" title="${escapeHtml(a.candy_message || '糖果三次答错')}">降智</span>`
        : '';
      const routingHtml = `
        <div class="routing-inline">
          <div class="routing-row">
            <strong>P:${escapeHtml(a.cpa_priority ?? 0)}</strong>
            <span class="muted">W:${escapeHtml(a.cpa_weight ?? 1)}</span>
          </div>
          <div class="routing-row">
            <span class="pill ${hitsCls} pill-xs" title="${escapeHtml(lastHitTitle)}">529:${hitsW}</span>
            ${healthBadge}${lockBadge}
          </div>
        </div>`;

      const isChecking = Boolean(a.account_key && state.busy.checkingAccountKey === a.account_key);
      let fpHtml = '<span class="pill pill-muted pill-xs">未隔离</span>';
      if (a.isolated && a.identity) {
        const chk = a.last_identity_check;
        const mismatch = Boolean(a.identity.os_renderer_mismatch);
        const chkBadge = isChecking
          ? '<span class="pill pill-info pill-xs"><span class="spinner-sm"></span></span>'
          : mismatch
          ? `<span class="pill pill-danger pill-xs" title="OS (${escapeHtml(a.identity.os)}) 与 GPU (${escapeHtml(a.identity.webgl_renderer || '')}) 不匹配">⚠</span>`
          : !chk
          ? '<span class="pill pill-muted pill-xs">未自检</span>'
          : chk.status === 'pass'
          ? '<span class="pill pill-ok pill-xs" title="指纹自检通过">✓</span>'
          : chk.status === 'warn'
          ? '<span class="pill pill-warn pill-xs" title="指纹自检警告">⚠</span>'
          : '<span class="pill pill-danger pill-xs" title="指纹自检异常">✕</span>';
        const gpuShort = a.identity.webgl_renderer || '';
        fpHtml = `
          <div class="cell-main" title="${escapeHtml(gpuShort)}">
            <span class="pill pill-info pill-xs">${escapeHtml(a.identity.os || 'macos')}</span>
            ${chkBadge}
          </div>`;
      }

      const renderQuotaRow = (tag, pct, resetAt, ageTag) => {
        if (pct == null || Number.isNaN(Number(pct))) {
          return `<div class="quota-row"><span class="quota-tag">${tag}</span><span class="muted">未拉取</span></div>`;
        }
        const v = Math.max(0, Math.min(100, Math.round(Number(pct))));
        const cls = v >= 90 ? 'danger' : v >= 75 ? 'warn' : 'ok';
        const tip = `${tag}已用 ${v}%${ageTag ? ` · ${ageTag}` : ''}${resetAt ? ` · 重置: ${new Date(resetAt).toLocaleString()}` : ''}`;
        return `<div class="quota-row" title="${escapeHtml(tip)}">
          <span class="quota-tag">${tag}</span>
          <span class="quota-pct">${v}%</span>
          <div class="quota-bar-track"><div class="quota-bar-fill ${cls}" style="width:${v}%;"></div></div>
        </div>`;
      };
      const ageHint = a.age_days != null ? `${a.is_new_account ? '新号' : '老号'} ${a.age_days}天` : '';
      const quotaCell = a.weekly_used_pct == null && a.five_hour_used_pct == null
        ? '<span class="muted" style="font-size:11px;">未拉取</span>'
        : `<div class="quota-stack">
             ${renderQuotaRow('周', a.weekly_used_pct, a.weekly_reset_at, ageHint)}
             ${renderQuotaRow('5h', a.five_hour_used_pct, a.five_hour_reset_at, '')}
           </div>`;

      const displayName = a.email || a.cpa_name;
      const wsPill = a.cpa_websockets === true
        ? '<span class="pill pill-ok pill-xs" title="CPA 已开启 websockets: true">WS</span>'
        : a.cpa_websockets === false && !a.missing_in_cpa
        ? '<span class="pill pill-warn pill-xs" title="未开启 websockets: true，建议点击补齐 WS">无WS</span>'
        : '';
      const vaultPill = a.has_vault ? '<span class="pill pill-info pill-xs" title="凭据库已保存账号密码/2FA">凭据</span>' : '';
      const siwcPill = a.siwc_bound === true
        ? `<span class="pill pill-ok pill-xs" title="SIWC 已绑定（${escapeHtml(a.siwc_status || 'bound')}${a.use_siwc ? ' · 已启用' : ''}）">SIWC</span>`
        : a.siwc_bind_supported === true
        ? '<span class="pill pill-muted pill-xs" title="SIWC 未绑定（可从 ··· 或详情抽屉发起绑定）">SIWC:未绑</span>'
        : '';
      const subText = `${a.cpa_name}${a.plan_type ? ` · ${a.plan_type}` : ''}`;

      const abnormalCls = isAbnormalAccount(a) ? ' class="acct-abnormal-row"' : '';
      return `
        <tr${abnormalCls}>
          <td>
            <div class="cell-main">
              <span class="cell-email" data-act="drawer" data-name="${escapeHtml(a.cpa_name)}" title="点击查看详情：${escapeHtml(displayName)}">${escapeHtml(displayName)}</span>
              ${wsPill}${vaultPill}${siwcPill}
            </div>
            <div class="cell-sub" title="${escapeHtml(subText)}">${escapeHtml(subText)}</div>
          </td>
          <td>${cpaBadge}</td>
          <td>${proxyCell}</td>
          <td>${quotaCell}</td>
          <td>${routingHtml}</td>
          <td>${fpHtml}</td>
          <td style="text-align:right;">
            <div class="row-actions">
              ${a.missing_in_cpa && a.account_key ? `
                <button class="btn btn-secondary btn-sm" data-act="drawer" data-name="${escapeHtml(a.cpa_name)}">详情</button>
                <button class="btn btn-danger btn-sm" data-act="delete_local" data-key="${escapeHtml(a.account_key)}" data-name="${escapeHtml(a.cpa_name)}">删除</button>
              ` : `
                <button class="btn btn-primary btn-sm" data-act="relogin" data-name="${escapeHtml(a.cpa_name)}" title="打开隔离浏览器定向续登">续登</button>
                <button class="btn btn-secondary btn-sm" data-act="drawer" data-name="${escapeHtml(a.cpa_name)}">详情</button>
                <button class="btn btn-ghost btn-sm" data-act="menu" data-name="${escapeHtml(a.cpa_name)}" title="更多操作" aria-label="更多操作">···</button>
              `}
            </div>
          </td>
        </tr>`;
    })
    .join('');

  tbody.querySelectorAll('[data-act]').forEach((el) => {
    el.addEventListener('click', (ev) => {
      ev.stopPropagation();
      const act = el.dataset.act;
      if (act === 'menu') {
        openRowMenu(el, el.dataset.name);
        return;
      }
      if (act === 'drawer') {
        openAccountDrawer(el.dataset.name, 'overview');
        return;
      }
      handleAccountAction(act, el.dataset.name, el.dataset.key);
    });
  });
  tbody.querySelectorAll('[data-vonly-login]').forEach((btn) => {
    btn.addEventListener('click', async (ev) => {
      ev.stopPropagation();
      const em = btn.dataset.vonlyLogin;
      try {
        await loadVaultEntryIntoWorkspace(em);
      } catch {}
      openBindOrLoginModal('new');
    });
  });
  tbody.querySelectorAll('[data-vonly-edit]').forEach((el) => {
    el.addEventListener('click', (ev) => {
      ev.stopPropagation();
      openVaultEditModal(el.dataset.vonlyEdit);
    });
  });
  tbody.querySelectorAll('[data-vonly-del]').forEach((btn) => {
    btn.addEventListener('click', async (ev) => {
      ev.stopPropagation();
      const em = btn.dataset.vonlyDel;
      if (!confirm(`确认从凭据库删除待首登账号 ${em}？`)) return;
      try {
        await api(`/api/vault/${encodeURIComponent(em)}`, { method: 'DELETE' });
        showToast(`已删除凭据 ${em}`);
        await Promise.all([loadVaultList(), loadAccounts()]);
      } catch (err) {
        showToast(err.message, true);
      }
    });
  });
}

function closeRowMenu() {
  const menu = $('rowActionMenu');
  if (menu) {
    menu.classList.add('hidden');
    menu.innerHTML = '';
  }
  state.openMenuFor = null;
}

function openRowMenu(anchorBtn, cpaName) {
  if (state.openMenuFor === cpaName) {
    closeRowMenu();
    return;
  }
  const acct = state.accounts.find((a) => a.cpa_name === cpaName);
  if (!acct) return;
  const menu = $('rowActionMenu');
  if (!menu) return;
  const isChecking = Boolean(acct.account_key && state.busy.checkingAccountKey === acct.account_key);
  const bgBusy = Boolean(state.busy.checkingAccountKey || state.busy.scoringProxyId || state.busy.batchScoreJob);

  menu.innerHTML = `
    <button type="button" class="action-menu-item" data-mact="bind">${acct.proxy_drift ? '同步 / 改绑代理' : '绑定代理'}</button>
    <button type="button" class="action-menu-item" data-mact="routing">调权 / 锁定</button>
    <button type="button" class="action-menu-item" data-mact="edit_vault">编辑凭据 (密码/2FA)</button>
    <button type="button" class="action-menu-item" data-mact="clear_affinity">清粘性会话</button>
    ${acct.cpa_websockets !== true && !acct.missing_in_cpa ? `<button type="button" class="action-menu-item" data-mact="enable_ws">开启 WebSockets</button>` : ''}
    ${acct.in_cooldown
      ? `<button type="button" class="action-menu-item" data-mact="cooldown_release">解除静置隔离</button>`
      : `<button type="button" class="action-menu-item" data-mact="cooldown_48h">静置 48h 隔离</button>`}
    <div class="action-menu-sep"></div>
    <button type="button" class="action-menu-item" data-mact="audio_probe" ${state.busy.probingAudioName ? 'disabled' : ''}>${state.busy.probingAudioName === cpaName ? '探针检测中…' : '测音频探针'}</button>
    <button type="button" class="action-menu-item" data-mact="siwc_bind">绑定 SIWC</button>
    <button type="button" class="action-menu-item" data-mact="siwc">查询 SIWC 状态</button>
    ${acct.isolated && acct.account_key ? `
      <button type="button" class="action-menu-item" data-mact="idcheck" ${bgBusy ? 'disabled' : ''}>${isChecking ? '自检中…' : '指纹自检'}</button>
      <button type="button" class="action-menu-item danger" data-mact="rotate" ${isChecking ? 'disabled' : ''}>换指纹并重置</button>
    ` : ''}
    ${acct.account_key ? `
      <div class="action-menu-sep"></div>
      <button type="button" class="action-menu-item danger" data-mact="delete_local">删除本地记录</button>
    ` : ''}
  `;

  menu.classList.remove('hidden');
  const rect = anchorBtn.getBoundingClientRect();
  const menuW = 186;
  const menuH = menu.offsetHeight || 220;
  let left = rect.right - menuW;
  if (left < 8) left = 8;
  let top = rect.bottom + 4;
  if (top + menuH > window.innerHeight - 8) {
    top = Math.max(8, rect.top - menuH - 4);
  }
  menu.style.left = `${left}px`;
  menu.style.top = `${top}px`;
  state.openMenuFor = cpaName;

  menu.querySelectorAll('button[data-mact]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      const mact = btn.dataset.mact;
      closeRowMenu();
      if (mact === 'edit_vault') {
        openAccountDrawer(cpaName, 'vault');
      } else if (mact === 'siwc') {
        openAccountDrawer(cpaName, 'fingerprint', { fetchSiwc: true });
      } else {
        handleAccountAction(mact, cpaName, acct.account_key);
      }
    });
  });
}

async function openAccountDrawer(cpaName, tab = 'overview', { fetchSiwc = false } = {}) {
  closeRowMenu();
  const changed = state.drawer.cpaName !== cpaName;
  state.drawer.cpaName = cpaName;
  state.drawer.tab = tab;
  if (changed) {
    state.drawer.siwc = null;
    state.drawer.siwcError = null;
    state.drawer.siwcLoadedFor = null;
    state.drawer.vaultEntry = null;
    state.drawer.vaultLoadedFor = null;
    state.drawer.emailCode = '';
  }
  $('accountDrawerBackdrop').classList.remove('hidden');
  renderAccountDrawer();
  if (tab === 'vault') {
    await ensureDrawerVaultLoaded(cpaName);
  } else if (tab === 'fingerprint' && (fetchSiwc || state.drawer.siwcLoadedFor !== cpaName)) {
    await fetchDrawerSiwcStatus(cpaName);
  }
}

function closeAccountDrawer() {
  state.drawer.cpaName = null;
  $('accountDrawerBackdrop').classList.add('hidden');
  $('drawerBody').innerHTML = '';
}

async function ensureDrawerVaultLoaded(cpaName) {
  const acct = state.accounts.find((a) => a.cpa_name === cpaName);
  if (!acct || !acct.email) return;
  if (state.drawer.vaultLoadedFor === acct.email) return;
  state.drawer.vaultLoading = true;
  renderAccountDrawer();
  try {
    const res = await api(`/api/vault/${encodeURIComponent(acct.email)}`);
    state.drawer.vaultEntry = res.entry || null;
  } catch (err) {
    state.drawer.vaultEntry = null;
    if (err.status !== 404) {
      showToast(err.message, true);
    }
  } finally {
    state.drawer.vaultLoading = false;
    state.drawer.vaultLoadedFor = acct.email;
    if (state.drawer.cpaName === cpaName) renderAccountDrawer();
  }
}

async function fetchDrawerSiwcStatus(cpaName) {
  state.drawer.siwcLoading = true;
  state.drawer.siwcError = null;
  renderAccountDrawer();
  try {
    const res = await api(`/api/accounts/${encodeURIComponent(cpaName)}/siwc-status`);
    state.drawer.siwc = res;
    state.drawer.siwcLoadedFor = cpaName;
  } catch (err) {
    state.drawer.siwc = null;
    state.drawer.siwcError = err.message;
  } finally {
    state.drawer.siwcLoading = false;
    if (state.drawer.cpaName === cpaName) renderAccountDrawer();
  }
}

function renderAccountDrawer() {
  const cpaName = state.drawer.cpaName;
  const acct = state.accounts.find((a) => a.cpa_name === cpaName);
  if (!acct) return;

  $('drawerTitle').textContent = acct.email || acct.cpa_name;
  $('drawerSub').textContent = `${acct.cpa_name}${acct.plan_type ? ` · ${acct.plan_type}` : ''}${acct.cpa_websockets === true ? ' · WS' : ''}`;
  const badge = $('drawerStatusBadge');
  if (acct.requires_sign_in) {
    badge.className = 'pill pill-danger';
    badge.textContent = '需续登';
  } else if (acct.disabled) {
    badge.className = 'pill pill-muted';
    badge.textContent = '已禁用';
  } else if (acct.missing_in_cpa) {
    badge.className = 'pill pill-warn';
    badge.textContent = '已移除';
  } else {
    badge.className = 'pill pill-ok';
    badge.textContent = acct.cpa_status || 'active';
  }

  $('drawerTabs').querySelectorAll('.drawer-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.dtab === state.drawer.tab);
  });

  const body = $('drawerBody');
  const tab = state.drawer.tab;

  if (tab === 'overview') {
    const driftAlert = acct.proxy_drift
      ? `<div class="alert alert-warn" style="margin:0;padding:8px 10px;font-size:12px;">
           <span>检测到 CPA <code>proxy_url</code> 与本地绑定不一致，建议同步代理。</span>
         </div>`
      : '';
    const audioBadge = acct.audio_status === 'ok'
      ? '<span class="pill pill-ok pill-xs">接受 input_audio</span>'
      : acct.audio_status === 'unavailable'
      ? '<span class="pill pill-danger pill-xs">拒收音频</span>'
      : acct.audio_status === 'error'
      ? '<span class="pill pill-warn pill-xs">探针异常</span>'
      : '<span class="pill pill-muted pill-xs">未测</span>';
    const candyBadge = acct.candy_status === 'pass'
      ? '<span class="pill pill-ok pill-xs">通过</span>'
      : acct.candy_status === 'degraded'
      ? '<span class="pill pill-danger pill-xs">降智</span>'
      : acct.candy_status === 'inconclusive'
      ? '<span class="pill pill-warn pill-xs">无定论</span>'
      : '<span class="pill pill-muted pill-xs">未测</span>';
    const isProbingThis = state.busy.probingAudioName === acct.cpa_name;
    body.innerHTML = `
      <div class="drawer-section">
        <h4>出口代理与快捷操作</h4>
        ${driftAlert}
        <div class="kv-grid">
          <div class="kv-k">绑定出口</div>
          <div class="kv-v">${escapeHtml(acct.proxy_label || '未绑定 Clash 出口')}</div>
          <div class="kv-k">CPA 代理</div>
          <div class="kv-v"><code>${escapeHtml(acct.cpa_proxy_url_redacted || '-')}</code></div>
          <div class="kv-k">WebSockets</div>
          <div class="kv-v">${acct.cpa_websockets === true ? '<span class="pill pill-ok pill-xs">已开启</span>' : '<span class="pill pill-warn pill-xs">未开启</span>'}</div>
          <div class="kv-k">账号年龄</div>
          <div class="kv-v">${acct.age_days != null ? `${acct.is_new_account ? '新号' : '老号'}（${acct.age_days} 天）` : '未知（按新号阈值）'}</div>
          <div class="kv-k">周 / 5h 额度</div>
          <div class="kv-v">
            周 ${acct.weekly_used_pct != null ? `${Math.round(acct.weekly_used_pct)}%` : '-'}${acct.weekly_reset_at ? ` <span class="muted" style="font-size:11px;">(${escapeHtml(new Date(acct.weekly_reset_at).toLocaleString())} 重置)</span>` : ''}
            · 5h ${acct.five_hour_used_pct != null ? `${Math.round(acct.five_hour_used_pct)}%` : '-'}
            ${acct.quota_throttled ? ` <span class="pill pill-warn pill-xs" title="${escapeHtml(acct.quota_throttle_reason || '')}">刹车休眠</span>` : ''}
          </div>
          <div class="kv-k">静置隔离</div>
          <div class="kv-v">${acct.in_cooldown
            ? `<span class="pill pill-purple pill-xs">静置中</span> <span class="muted" style="font-size:11px;">${escapeHtml(acct.cooldown_reason || '')}（至 ${escapeHtml(acct.cooldown_until ? new Date(acct.cooldown_until).toLocaleString() : '-')}）</span>`
            : '<span class="muted">未静置</span>'}</div>
          <div class="kv-k">近窗口 529</div>
          <div class="kv-v"><strong>${acct.hits_529_window ?? 0}</strong> 次（24h 共 ${acct.hits_529_24h ?? 0} 次）</div>
          <div class="kv-k">音频探针</div>
          <div class="kv-v">${audioBadge}${acct.audio_message ? ` <span class="muted" style="font-size:11px;">${escapeHtml(acct.audio_message)}</span>` : ''}</div>
          <div class="kv-k">糖果巡检</div>
          <div class="kv-v">${candyBadge}${acct.candy_message ? ` <span class="muted" style="font-size:11px;">${escapeHtml(acct.candy_message)}</span>` : ''}</div>
        </div>
        <div class="btn-row">
          ${acct.missing_in_cpa ? '' : `
            <button type="button" class="btn btn-primary btn-sm" id="drReloginBtn">定向续登</button>
            <button type="button" class="btn btn-secondary btn-sm" id="drBindBtn">绑定代理</button>
            <button type="button" class="btn btn-secondary btn-sm btn-inline" id="drAudioProbeBtn" ${isProbingThis ? 'disabled' : ''}>
              ${isProbingThis ? '<span class="spinner-sm"></span>探测中…' : '测音频探针'}
            </button>
            <button type="button" class="btn btn-secondary btn-sm" id="drClearAffinityBtn">清粘性会话</button>
            <button type="button" class="btn btn-secondary btn-sm" id="drCooldownBtn">${acct.in_cooldown ? '解除静置隔离' : '静置 48h 隔离'}</button>
            <button type="button" class="btn btn-ghost btn-sm" id="drReset529Btn">重置 529</button>
          `}
        </div>
      </div>
      ${acct.missing_in_cpa ? '' : `
      <div class="drawer-section">
        <h4>调度权重与锁定</h4>
        <form id="drRoutingForm">
          <div class="inline-pair">
            <label style="flex:1;"><span>Priority（越大越优先）</span>
              <input id="drPriority" type="number" min="-1000" max="100000" value="${escapeHtml(acct.cpa_priority ?? 0)}" required>
            </label>
            <label style="flex:1;"><span>Weight（0 = 摘流）</span>
              <input id="drWeight" type="number" min="0" max="1000000" value="${escapeHtml(acct.cpa_weight ?? 1)}" required>
            </label>
          </div>
          <label class="inline-check" style="margin-top:8px;">
            <input id="drLocked" type="checkbox" ${acct.routing_locked ? 'checked' : ''}>
            <span>锁定该账号（不参与 529 自动降权/恢复）</span>
          </label>
          <div class="btn-row" style="justify-content:flex-end;margin-top:10px;">
            <button type="submit" class="btn btn-primary btn-sm">应用到 CPA</button>
          </div>
        </form>
      </div>`}`;

    body.querySelector('#drReloginBtn')?.addEventListener('click', () => {
      closeAccountDrawer();
      handleAccountAction('relogin', acct.cpa_name, acct.account_key);
    });
    body.querySelector('#drBindBtn')?.addEventListener('click', () => openBindModal(acct));
    body.querySelector('#drAudioProbeBtn')?.addEventListener('click', () => handleAccountAction('audio_probe', acct.cpa_name, acct.account_key));
    body.querySelector('#drClearAffinityBtn')?.addEventListener('click', () => handleAccountAction('clear_affinity', acct.cpa_name, acct.account_key));
    body.querySelector('#drCooldownBtn')?.addEventListener('click', () => handleAccountAction(acct.in_cooldown ? 'cooldown_release' : 'cooldown_48h', acct.cpa_name, acct.account_key));
    body.querySelector('#drReset529Btn')?.addEventListener('click', async () => {
      try {
        const snap = await api('/api/priority-guard/reset', { method: 'POST', body: { cpa_name: acct.cpa_name } });
        state.priorityGuard = snap;
        showToast(`已重置 ${acct.cpa_name} 的 529 计数`);
        await loadAccounts();
      } catch (err) {
        showToast(err.message, true);
      }
    });
    body.querySelector('#drRoutingForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const snap = await api(`/api/accounts/${encodeURIComponent(acct.cpa_name)}/routing`, {
          method: 'POST',
          body: {
            priority: Number(body.querySelector('#drPriority').value),
            weight: Number(body.querySelector('#drWeight').value),
            locked: body.querySelector('#drLocked').checked,
          },
        });
        state.priorityGuard = snap;
        showToast('优先级与权重已热更新到 CPA');
        await loadAccounts();
      } catch (err) {
        showToast(err.message, true);
      }
    });
  } else if (tab === 'vault') {
    if (!acct.email) {
      body.innerHTML = `<div class="drawer-section"><div class="muted">该凭据缺少邮箱字段，请到「账号凭据库」手动管理。</div></div>`;
      return;
    }
    if (state.drawer.vaultLoading) {
      body.innerHTML = `<div class="drawer-section"><div class="btn-row"><span class="spinner-sm"></span><span>读取凭据库…</span></div></div>`;
      return;
    }
    const v = state.drawer.vaultEntry;
    const passHint = v?.password ? '已保存（留空保持原密码）' : '未保存，可直接输入';
    const totpHint = v?.totp_secret ? '已保存（留空保持原密钥）' : '未保存，可粘贴 Base32 或 otpauth://';
    const codeHtml = state.drawer.emailCode
      ? `<div class="email-code-box" style="margin-top:8px;"><span class="email-code-val">${escapeHtml(state.drawer.emailCode)}</span><button type="button" class="btn btn-secondary btn-sm" id="drCopyCodeBtn">复制</button></div>`
      : '';
    body.innerHTML = `
      <div class="drawer-section">
        <h4>编辑账号凭据（0600 本机加密权限保存）</h4>
        <div class="muted" style="font-size:12px;">账号：<strong>${escapeHtml(acct.email)}</strong></div>
        <form id="drVaultForm" class="assistant-stack">
          <label><span>密码</span>
            <input id="dvPass" type="password" autocomplete="new-password" placeholder="${passHint}">
          </label>
          ${v?.password ? `<label class="inline-check"><input id="dvClearPass" type="checkbox"><span>清空已保存密码</span></label>` : ''}
          <label><span>2FA (TOTP) 密钥</span>
            <input id="dvTotp" type="text" autocomplete="off" spellcheck="false" placeholder="${totpHint}">
          </label>
          ${v?.totp_secret ? `<label class="inline-check"><input id="dvClearTotp" type="checkbox"><span>清空已保存 2FA 密钥</span></label>` : ''}
          <label><span>邮箱验证码提取链接</span>
            <input id="dvUrl" type="url" value="${escapeHtml(v?.email_code_url || '')}" placeholder="https://mail.example.com/code?email=...">
          </label>
          ${v?.email_code_url ? `<label class="inline-check"><input id="dvClearUrl" type="checkbox"><span>清空取码链接</span></label>` : ''}
          <label><span>备注</span>
            <input id="dvNote" type="text" value="${escapeHtml(v?.note || '')}" placeholder="可选备注">
          </label>
          <div class="btn-row" style="justify-content:flex-end;margin-top:6px;">
            <button type="submit" class="btn btn-primary btn-sm">保存凭据修改</button>
          </div>
        </form>
      </div>
      <div class="drawer-section">
        <h4>便捷测试</h4>
        <div class="btn-row">
          <button type="button" class="btn btn-secondary btn-sm btn-inline" id="drTestCodeBtn" ${!v?.email_code_url || state.drawer.fetchingCode ? 'disabled' : ''}>
            ${state.drawer.fetchingCode ? '<span class="spinner-sm"></span>提取中…' : '测试提取验证码'}
          </button>
          <button type="button" class="btn btn-secondary btn-sm" id="drLoadWsBtn" ${!v ? 'disabled' : ''}>载入到登录工作台</button>
        </div>
        ${codeHtml}
      </div>`;

    body.querySelector('#drVaultForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api(`/api/vault/${encodeURIComponent(acct.email)}`, {
          method: 'PATCH',
          body: {
            password: body.querySelector('#dvPass').value || null,
            totp_secret: body.querySelector('#dvTotp').value.trim() || null,
            email_code_url: body.querySelector('#dvUrl').value.trim(),
            note: body.querySelector('#dvNote').value.trim(),
            clear_password: Boolean(body.querySelector('#dvClearPass')?.checked),
            clear_totp: Boolean(body.querySelector('#dvClearTotp')?.checked),
            clear_email_code_url: Boolean(body.querySelector('#dvClearUrl')?.checked),
          },
        });
        state.drawer.vaultEntry = res.entry;
        state.drawer.vaultLoadedFor = acct.email;
        if (state.activeVault?.email?.toLowerCase() === acct.email.toLowerCase()) {
          state.activeVault = res.entry;
          renderActiveVaultBox();
        }
        showToast('凭据已更新');
        await Promise.all([loadVaultList(), loadAccounts()]);
      } catch (err) {
        showToast(err.message, true);
      }
    });
    body.querySelector('#drTestCodeBtn')?.addEventListener('click', async () => {
      const url = state.drawer.vaultEntry?.email_code_url;
      if (!url) return;
      state.drawer.fetchingCode = true;
      renderAccountDrawer();
      try {
        const res = await api('/api/vault/fetch-email-code', {
          method: 'POST',
          body: { url, proxy_id: acct.proxy_id || null },
        });
        state.drawer.emailCode = res.code || '';
        showToast(res.code ? `提取成功：${res.code}` : '未找到验证码字段', !res.code);
      } catch (err) {
        showToast(err.message, true);
      } finally {
        state.drawer.fetchingCode = false;
        if (state.drawer.cpaName === cpaName) renderAccountDrawer();
      }
    });
    body.querySelector('#drCopyCodeBtn')?.addEventListener('click', () =>
      copyTextWithFallback(state.drawer.emailCode).then(() => showToast('已复制验证码')).catch((err) => showToast(err.message, true))
    );
    body.querySelector('#drLoadWsBtn')?.addEventListener('click', async () => {
      await loadVaultEntryIntoWorkspace(acct.email);
      closeAccountDrawer();
      switchTab('workspace');
      showToast(`已载入 ${acct.email} 到登录工作台`);
    });
  } else if (tab === 'fingerprint') {
    const id = acct.identity || {};
    const chk = acct.last_identity_check;
    const isChecking = Boolean(acct.account_key && state.busy.checkingAccountKey === acct.account_key);
    const mismatchBanner = id.os_renderer_mismatch
      ? `<div class="alert alert-danger" style="margin:0;padding:8px 10px;font-size:12px;">
           <span><strong>OS / GPU 指纹不匹配：</strong>当前 OS 为 <code>${escapeHtml(id.os)}</code>，但渲染器为 <code>${escapeHtml(id.webgl_renderer || '')}</code>。建议尽快换指纹。</span>
         </div>`
      : '';
    let siwcHtml = '';
    if (state.drawer.siwcLoading) {
      siwcHtml = `<div class="btn-row"><span class="spinner-sm"></span><span class="muted">查询 CPA SIWC 状态…</span></div>`;
    } else if (state.drawer.siwcError) {
      siwcHtml = `<div class="error-text" style="margin:0;">查询失败：${escapeHtml(state.drawer.siwcError)}</div>`;
    } else if (state.drawer.siwc) {
      const s = state.drawer.siwc;
      const st = s.status || s.siwc_status || 'unknown';
      const cls = st === 'valid' ? 'pill-ok' : st === 'invalid' ? 'pill-danger' : 'pill-muted';
      siwcHtml = `
        <div class="kv-grid">
          <div class="kv-k">状态</div>
          <div class="kv-v"><span class="pill ${cls}">${escapeHtml(st)}</span></div>
          <div class="kv-k">详情</div>
          <div class="kv-v"><code>${escapeHtml(JSON.stringify(s))}</code></div>
        </div>`;
    } else {
      siwcHtml = `<div class="muted" style="font-size:12px;">点击下方按钮查询 CPA <code>/v8/management/credentials/siwc/status</code>。</div>`;
    }

    body.innerHTML = `
      <div class="drawer-section">
        <h4>固定指纹与自检</h4>
        ${mismatchBanner}
        ${acct.isolated && acct.identity ? `
          <div class="kv-grid">
            <div class="kv-k">系统 OS</div><div class="kv-v">${escapeHtml(id.os || '-')}</div>
            <div class="kv-k">WebGL Vendor</div><div class="kv-v">${escapeHtml(id.webgl_vendor || '-')}</div>
            <div class="kv-k">WebGL 渲染器</div><div class="kv-v">${escapeHtml(id.webgl_renderer || '-')}</div>
            <div class="kv-k">分辨率</div><div class="kv-v">${escapeHtml(id.screen_width || '-')} × ${escapeHtml(id.screen_height || '-')}</div>
            <div class="kv-k">User-Agent</div><div class="kv-v">${escapeHtml(id.user_agent || '-')}</div>
            <div class="kv-k">上次自检</div><div class="kv-v">${chk ? `${escapeHtml(chk.status)} · WebRTC 泄漏: ${chk.webrtc_leak ? '是' : '否'}${chk.exit_ip ? ` · IP: ${escapeHtml(chk.exit_ip)}` : ''}` : '未自检'}</div>
          </div>
          <div class="btn-row">
            <button type="button" class="btn btn-secondary btn-sm btn-inline" id="drIdCheckBtn" ${isChecking || state.busy.scoringProxyId || state.busy.batchScoreJob ? 'disabled' : ''}>
              ${isChecking ? '<span class="spinner-sm"></span>自检中…' : '指纹自检'}
            </button>
            <button type="button" class="btn btn-danger btn-sm" id="drRotateBtn" ${isChecking ? 'disabled' : ''}>换指纹并重置</button>
          </div>` : `<div class="muted" style="font-size:12px;">尚未生成隔离指纹，请先使用「定向续登」或「新增干净登录」。</div>`}
      </div>
      <div class="drawer-section">
        <h4>SIWC 绑定状态</h4>
        ${siwcHtml}
        <div class="btn-row">
          ${acct.missing_in_cpa ? '' : `<button type="button" class="btn btn-primary btn-sm" id="drBindSiwcBtn">绑定 / 重绑 SIWC</button>`}
          <button type="button" class="btn btn-secondary btn-sm" id="drRefreshSiwcBtn" ${state.drawer.siwcLoading ? 'disabled' : ''}>刷新 SIWC 状态</button>
        </div>
      </div>`;

    body.querySelector('#drIdCheckBtn')?.addEventListener('click', () => handleAccountAction('idcheck', acct.cpa_name, acct.account_key));
    body.querySelector('#drRotateBtn')?.addEventListener('click', () => handleAccountAction('rotate', acct.cpa_name, acct.account_key));
    body.querySelector('#drBindSiwcBtn')?.addEventListener('click', () => {
      closeAccountDrawer();
      handleAccountAction('siwc_bind', acct.cpa_name, acct.account_key);
    });
    body.querySelector('#drRefreshSiwcBtn')?.addEventListener('click', () => fetchDrawerSiwcStatus(acct.cpa_name));
  } else if (tab === 'events') {
    const events = (state.priorityGuard?.recent_events || []).filter((ev) => ev.cpa_name === acct.cpa_name);
    const listHtml = events.length
      ? events
          .map(
            (ev) => `
          <div class="event-item">
            <div class="event-meta">
              <span class="pill ${ev.kind === 'hit_529' ? 'pill-danger' : ev.kind === 'adjusted' ? 'pill-warn' : 'pill-ok'}">${escapeHtml(ev.kind)}</span>
              <span class="muted">${escapeHtml(new Date(ev.timestamp).toLocaleString())}</span>
            </div>
            <div class="muted" style="font-size:12px;">${escapeHtml(ev.message)}</div>
          </div>`
          )
          .join('')
      : '<div class="muted" style="font-size:12px;">暂无该账号的 529 命中或调权事件记录。</div>';
    body.innerHTML = `<div class="drawer-section"><h4>近期 529 与调度事件（${events.length}）</h4><div class="events-list" style="max-height:none;">${listHtml}</div></div>`;
  }
}

async function handleAccountAction(act, cpaName, accountKey) {
  if (act === 'relogin') {
    const acct = state.accounts.find((a) => a.cpa_name === cpaName);
    if (!acct) return;
    if (acct.has_vault && acct.email) {
      loadVaultEntryIntoWorkspace(acct.email).catch(() => {});
    }
    if (acct.proxy_id) {
      await startLoginFlow({ mode: 'relogin', cpa_name: cpaName, proxy_id: acct.proxy_id });
    } else {
      openBindOrLoginModal('relogin', acct);
    }
  } else if (act === 'delete_local') {
    if (!confirm(`确认删除已从 CPA 移除的本地隔离记录 ${cpaName}（包含旧指纹和 Profile）？`)) return;
    try {
      await api(`/api/accounts/${encodeURIComponent(accountKey)}`, { method: 'DELETE' });
      showToast(`已删除本地记录 ${cpaName}`);
      await Promise.all([loadAccounts(), loadProxies()]);
    } catch (err) {
      showToast(err.message, true);
    }
  } else if (act === 'bind') {
    const acct = state.accounts.find((a) => a.cpa_name === cpaName);
    openBindModal(acct);
  } else if (act === 'routing') {
    const acct = state.accounts.find((a) => a.cpa_name === cpaName);
    if (acct) openRoutingModal(acct);
  } else if (act === 'clear_affinity') {
    try {
      const res = await api(`/api/accounts/${encodeURIComponent(cpaName)}/clear-affinity`, { method: 'POST' });
      showToast(`已清理粘性会话 ${res.removed ?? 0} 条`);
    } catch (err) {
      showToast(err.message, true);
    }
  } else if (act === 'enable_ws') {
    try {
      const res = await api('/api/accounts/enable-websockets', { method: 'POST', body: { cpa_names: [cpaName] } });
      showToast(res.updated ? `已为 ${cpaName} 开启 WebSockets` : `${cpaName} 已开启 WebSockets`);
      await loadAccounts();
    } catch (err) {
      showToast(err.message, true);
    }
  } else if (act === 'cooldown_48h' || act === 'cooldown_release') {
    const hours = act === 'cooldown_48h' ? 48 : 0;
    try {
      const snap = await api(`/api/accounts/${encodeURIComponent(cpaName)}/cooldown`, {
        method: 'POST',
        body: { hours, reason: '手动静置隔离', restore_routing: true },
      });
      state.healthEngine = snap;
      showToast(hours > 0 ? `已将 ${cpaName} 静置隔离 48h` : `已解除 ${cpaName} 的静置隔离`);
      await loadAccounts();
    } catch (err) {
      showToast(err.message, true);
    }
  } else if (act === 'audio_probe') {
    state.busy.probingAudioName = cpaName;
    if (state.drawer.cpaName === cpaName) renderAccountDrawer();
    showToast(`正在对 ${cpaName} 发送 input_audio 探针…`);
    try {
      const snap = await api('/api/health-engine/run?sync=true', {
        method: 'POST',
        body: { cpa_names: [cpaName], mode: 'audio_only' },
      });
      state.healthEngine = snap;
      const rec = snap.accounts?.[cpaName];
      const msg = rec?.audio_status === 'ok'
        ? `音频探针通过：${cpaName}`
        : rec?.audio_status === 'unavailable'
        ? `音频探针拒收（已标记异常）：${cpaName}`
        : `音频探针无定论：${rec?.audio_message || 'error'}`;
      showToast(msg, rec?.audio_status !== 'ok');
    } catch (err) {
      showToast(err.message, true);
    } finally {
      state.busy.probingAudioName = null;
      await loadAccounts();
    }
  } else if (act === 'siwc_bind') {
    const acct = state.accounts.find((a) => a.cpa_name === cpaName);
    if (!acct) return;
    if (acct.has_vault && acct.email) {
      loadVaultEntryIntoWorkspace(acct.email).catch(() => {});
    }
    if (acct.proxy_id) {
      await startLoginFlow({ mode: 'siwc_bind', cpa_name: cpaName, proxy_id: acct.proxy_id });
    } else {
      showToast('请先为该账号绑定一个 Clash 出口代理后再绑定 SIWC', true);
      openBindModal(acct);
    }
  } else if (act === 'idcheck') {
    state.busy.checkingAccountKey = accountKey;
    renderAccounts();
    renderProxies();
    try {
      const res = await api(`/api/accounts/${encodeURIComponent(accountKey)}/identity-check`, { method: 'POST' });
      showToast('已启动无头指纹自检，请稍候…');
      const doneJob = await pollJobUntilDone(res.job.job_id);
      const r = doneJob.result || {};
      showToast(`指纹自检完成：${r.status || 'done'}（WebRTC 泄漏：${r.webrtc_leak ? '是' : '否'}）`, r.status === 'fail');
    } catch (err) {
      showToast(err.message, true);
    } finally {
      state.busy.checkingAccountKey = null;
      await loadAccounts();
      renderProxies();
    }
  } else if (act === 'rotate') {
    if (!confirm('确认要安全轮换该账号的指纹并清空旧浏览器 Profile 吗？（下次登录需重新输入账号密码）')) return;
    try {
      await api(`/api/accounts/${encodeURIComponent(accountKey)}/rotate-fingerprint`, {
        method: 'POST',
        body: { confirm: true },
      });
      showToast('指纹已安全轮换，Profile 已重置');
      await loadAccounts();
    } catch (err) {
      showToast(err.message, true);
    }
  }
}

function proxyOptionsHtml(selectedId = '') {
  if (!state.proxies.length) {
    return '<option value="">请先导入 Clash 代理</option>';
  }
  return state.proxies
    .map((p) => {
      const occ = (p.bound_accounts || []).length;
      const tag = occ > 0 ? ` [已占 ${occ}]` : ' [空闲]';
      const ipInfo = p.last_probe?.exit_ip ? ` · ${p.last_probe.exit_ip} (${p.last_probe.country || '?'})` : '';
      return `<option value="${escapeHtml(p.id)}" ${p.id === selectedId ? 'selected' : ''}>${escapeHtml(p.label)}${escapeHtml(ipInfo)}${tag}</option>`;
    })
    .join('');
}

function openRoutingModal(acct) {
  openModal(
    `调度优先级 / 权重 — ${acct.email || acct.cpa_name}`,
    `<form id="routingForm">
      <div class="muted" style="font-size:12px;">
        近窗口 529：<strong>${acct.hits_529_window ?? 0}</strong> 次 · 近 24h：<strong>${acct.hits_529_24h ?? 0}</strong> 次
      </div>
      <div class="inline-pair" style="margin-top:8px;">
        <label style="flex:1;"><span>Priority（越大越优先）</span>
          <input id="rtPriority" type="number" min="-1000" max="100000" value="${escapeHtml(acct.cpa_priority ?? 0)}" required>
        </label>
        <label style="flex:1;"><span>Weight（0 = 临时摘流）</span>
          <input id="rtWeight" type="number" min="0" max="1000000" value="${escapeHtml(acct.cpa_weight ?? 1)}" required>
        </label>
      </div>
      <label class="inline-check" style="margin-top:10px;">
        <input id="rtLocked" type="checkbox" ${acct.routing_locked ? 'checked' : ''}>
        <span>锁定该账号（不参与 529 自动降权/恢复）</span>
      </label>
      <div class="btn-row" style="justify-content:space-between;margin-top:14px;">
        <button type="button" class="btn btn-secondary btn-sm" id="rtResetBtn">清零 529 并恢复满分</button>
        <div class="btn-row">
          <button type="button" class="btn btn-secondary" id="rtCancel">取消</button>
          <button type="submit" class="btn btn-primary">应用到 CPA</button>
        </div>
      </div>
    </form>`,
    (root) => {
      root.querySelector('#rtCancel').addEventListener('click', closeModal);
      root.querySelector('#rtResetBtn').addEventListener('click', async () => {
        try {
          const snap = await api('/api/priority-guard/reset', {
            method: 'POST',
            body: { cpa_name: acct.cpa_name },
          });
          state.priorityGuard = snap;
          closeModal();
          showToast(`已清零 ${acct.cpa_name} 的 529 计数并恢复优先级`);
          await loadAccounts();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      root.querySelector('#routingForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const snap = await api(`/api/accounts/${encodeURIComponent(acct.cpa_name)}/routing`, {
            method: 'POST',
            body: {
              priority: Number(root.querySelector('#rtPriority').value),
              weight: Number(root.querySelector('#rtWeight').value),
              locked: root.querySelector('#rtLocked').checked,
            },
          });
          state.priorityGuard = snap;
          closeModal();
          showToast('优先级与权重已热更新到 CPA');
          await loadAccounts();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  );
}

function openPriorityGuardModal() {
  const g = state.priorityGuard || {};
  const p = g.policy || {
    enabled: false,
    poll_interval_sec: 15,
    window_minutes: 60,
    dedup_seconds: 10,
    sync_weight: true,
    tiers: [
      { min_hits: 0, priority: 100, weight: 10 },
      { min_hits: 1, priority: 80, weight: 5 },
      { min_hits: 2, priority: 50, weight: 2 },
      { min_hits: 3, priority: 10, weight: 1 },
    ],
  };
  const tiers = p.tiers || [];
  const tierRowsHtml = tiers
    .map(
      (t, idx) => `
      <div class="tier-row" data-idx="${idx}">
        <input type="number" class="tier-hits" min="0" value="${t.min_hits}" ${idx === 0 ? 'readonly title="起始档位固定为 0 次"' : ''}>
        <input type="number" class="tier-prio" min="-1000" max="100000" value="${t.priority}">
        <input type="number" class="tier-weight" min="0" max="1000000" value="${t.weight}">
      </div>`
    )
    .join('');

  const events = g.recent_events || [];
  const eventsHtml = events.length
    ? events
        .slice(0, 20)
        .map(
          (ev) => `
        <div class="event-item">
          <div class="event-meta">
            <span class="pill ${ev.kind === 'hit_529' ? 'pill-danger' : ev.kind === 'adjusted' ? 'pill-warn' : 'pill-ok'}">${escapeHtml(ev.kind)}</span>
            <strong>${escapeHtml(ev.cpa_name)}</strong>
            <span class="muted">${escapeHtml(new Date(ev.timestamp).toLocaleTimeString())}</span>
          </div>
          <div class="muted" style="font-size:12px;">${escapeHtml(ev.message)}</div>
        </div>`
        )
        .join('')
    : '<div class="muted" style="font-size:12px;">暂无 529 命中或调权记录。</div>';

  openModal(
    '529 智能降权策略与记录',
    `<form id="guardPolicyForm">
      <div class="inline-pair">
        <label style="flex:1;"><span>滑动统计窗口（分钟）</span>
          <input id="gpWindowMin" type="number" min="5" max="1440" value="${p.window_minutes ?? 60}" required>
        </label>
        <label style="flex:1;"><span>巡检间隔（秒）</span>
          <input id="gpPollSec" type="number" min="5" max="300" value="${p.poll_interval_sec ?? 15}" required>
        </label>
        <label style="flex:1;"><span>防抖去重（秒）</span>
          <input id="gpDedupSec" type="number" min="1" max="300" value="${p.dedup_seconds ?? 10}" required>
        </label>
      </div>
      <label class="inline-check" style="margin-top:8px;">
        <input id="gpSyncWeight" type="checkbox" ${p.sync_weight !== false ? 'checked' : ''}>
        <span>同时按阶梯调整 weight（配合 CPA <code>weighted-round-robin</code> 策略）</span>
      </label>
      <label class="inline-check" style="margin-top:6px;">
        <input id="gpClearAffinity" type="checkbox" ${Boolean(p.clear_affinity_on_degrade) ? 'checked' : ''}>
        <span>降权时自动清理该账号的粘性会话绑定（不推荐：易致跨号连续对话连坐）</span>
      </label>
      <div style="margin-top:10px;">
        <div class="tier-head muted" style="font-size:12px;">
          <span>触发次数 &ge;</span><span>目标 Priority</span><span>目标 Weight</span>
        </div>
        <div id="gpTiersBox" class="tier-list">${tierRowsHtml}</div>
      </div>
      <div class="btn-row" style="justify-content:flex-end;margin-top:12px;">
        <button type="button" class="btn btn-secondary" id="gpCancel">关闭</button>
        <button type="submit" class="btn btn-primary">保存策略</button>
      </div>
    </form>
    <div style="border-top:1px solid var(--border);padding-top:10px;margin-top:4px;">
      <strong style="font-size:13px;">最近事件（最多 20 条）</strong>
      <div class="events-list">${eventsHtml}</div>
    </div>`,
    (root) => {
      root.querySelector('#gpCancel').addEventListener('click', closeModal);
      root.querySelector('#guardPolicyForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const rows = [...root.querySelectorAll('.tier-row')];
        const parsedTiers = rows.map((row) => ({
          min_hits: Number(row.querySelector('.tier-hits').value),
          priority: Number(row.querySelector('.tier-prio').value),
          weight: Number(row.querySelector('.tier-weight').value),
        }));
        try {
          const snap = await api('/api/priority-guard/policy', {
            method: 'PUT',
            body: {
              window_minutes: Number(root.querySelector('#gpWindowMin').value),
              poll_interval_sec: Number(root.querySelector('#gpPollSec').value),
              dedup_seconds: Number(root.querySelector('#gpDedupSec').value),
              sync_weight: root.querySelector('#gpSyncWeight').checked,
              clear_affinity_on_degrade: root.querySelector('#gpClearAffinity').checked,
              tiers: parsedTiers,
            },
          });
          state.priorityGuard = snap;
          closeModal();
          showToast('529 降权策略已保存');
          await loadAccounts();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  );
}

function openHealthEngineModal() {
  const h = state.healthEngine || {};
  const p = h.policy || {};
  const n = p.notifications || {};
  const events = h.recent_events || [];
  const eventsHtml = events.length
    ? events
        .slice(0, 20)
        .map(
          (ev) => `
        <div class="event-item">
          <div class="event-meta">
            <span class="pill ${ev.kind.includes('unavailable') || ev.kind.includes('degraded') || ev.kind === 'error' ? 'pill-danger' : ev.kind === 'adjusted' ? 'pill-warn' : 'pill-ok'}">${escapeHtml(ev.kind)}</span>
            ${ev.cpa_name ? `<strong>${escapeHtml(ev.cpa_name)}</strong>` : ''}
            <span class="muted">${escapeHtml(new Date(ev.timestamp).toLocaleTimeString())}</span>
          </div>
          <div class="muted" style="font-size:12px;">${escapeHtml(ev.message)}</div>
        </div>`
        )
        .join('')
    : '<div class="muted" style="font-size:12px;">暂无健康巡检事件记录。</div>';

  openModal(
    '健康巡检引擎 & 通知配置（音频探针 + 糖果 1+2）',
    `<form id="healthPolicyForm" class="assistant-stack">
      <div class="inline-pair">
        <label style="flex:1;"><span>定时周期（分钟）</span>
          <input id="hpInterval" type="number" min="10" max="1440" value="${p.interval_minutes ?? 180}" required>
        </label>
        <label style="flex:1;"><span>测试模型</span>
          <input id="hpModel" type="text" value="${escapeHtml(p.model || 'gpt-6.3-astra')}" required>
        </label>
        <label style="flex:1;"><span>推理强度</span>
          <select id="hpEffort">
            ${['none', 'low', 'medium', 'high', 'xhigh', 'max']
              .map((ef) => `<option value="${ef}" ${(p.effort || 'low') === ef ? 'selected' : ''}>${ef}</option>`)
              .join('')}
          </select>
        </label>
      </div>
      <div class="inline-pair">
        <label style="flex:1;"><span>正常 Priority</span>
          <input id="hpNormPrio" type="number" min="-1000" max="100000" value="${p.normal_priority ?? 100}">
        </label>
        <label style="flex:1;"><span>正常 Weight</span>
          <input id="hpNormWeight" type="number" min="0" max="1000000" value="${p.normal_weight ?? 10}">
        </label>
        <label style="flex:1;"><span>降智 Priority</span>
          <input id="hpDegPrio" type="number" min="-1000" max="100000" value="${p.degraded_priority ?? 0}">
        </label>
        <label style="flex:1;"><span>降智 Weight</span>
          <input id="hpDegWeight" type="number" min="0" max="1000000" value="${p.degraded_weight ?? 0}">
        </label>
      </div>
      <label><span>糖果恢复复测等待（秒）</span>
        <input id="hpRecDelay" type="number" min="0" max="1800" value="${p.candy_recovery_delay_sec ?? 240}">
      </label>
      <div class="inline-pair">
        <label style="flex:1;"><span>静置冷却（小时）</span>
          <input id="hpCooldownHours" type="number" min="1" max="720" value="${p.cooldown_hours ?? 48}">
        </label>
        <label style="flex:1;"><span>529 触发静置次数</span>
          <input id="hpCooldown529" type="number" min="0" max="50" value="${p.cooldown_on_529_hits ?? 4}">
        </label>
        <label style="flex:1;"><span>新号天数界限</span>
          <input id="hpNewDays" type="number" min="1" max="365" value="${p.new_account_days ?? 14}">
        </label>
      </div>
      <div class="inline-pair">
        <label style="flex:1;"><span>新号周限额阈值 (%)</span>
          <input id="hpNewWkPct" type="number" min="10" max="100" value="${p.new_account_weekly_limit_pct ?? 80}">
        </label>
        <label style="flex:1;"><span>老号周限额阈值 (%)</span>
          <input id="hpOldWkPct" type="number" min="10" max="100" value="${p.old_account_weekly_limit_pct ?? 95}">
        </label>
        <label style="flex:1;"><span>5h 窗口阈值 (%)</span>
          <input id="hp5hPct" type="number" min="10" max="100" value="${p.five_hour_limit_pct ?? 90}">
        </label>
      </div>
      <div class="settings-toggles" style="margin-top:4px;padding-top:8px;">
        <label class="inline-check"><input id="hpAudio" type="checkbox" ${p.enable_audio_probe !== false ? 'checked' : ''}><span>启用 input_audio 音频探针</span></label>
        <label class="inline-check"><input id="hpCandy" type="checkbox" ${p.enable_candy_eval !== false ? 'checked' : ''}><span>启用内置糖果 1+2 复测</span></label>
        <label class="inline-check"><input id="hpCooldownEn" type="checkbox" ${p.cooldown_enabled !== false ? 'checked' : ''}><span>启用 48h 静置隔离舱（跳过唤醒）</span></label>
        <label class="inline-check"><input id="hpQuotaBrake" type="checkbox" ${p.quota_brake_enabled !== false ? 'checked' : ''}><span>启用周额度安全水位软熔断</span></label>
        <label class="inline-check"><input id="hpRefreshQuota" type="checkbox" ${p.refresh_quota_on_inspect !== false ? 'checked' : ''}><span>巡检前刷新 wham/usage 额度</span></label>
        <label class="inline-check"><input id="hpSkipFree" type="checkbox" ${p.skip_free !== false ? 'checked' : ''}><span>跳过 Free 订阅账号</span></label>
        <label class="inline-check"><input id="hpAdjust" type="checkbox" ${p.adjust_priority !== false ? 'checked' : ''}><span>自动调整 Priority</span></label>
        <label class="inline-check"><input id="hpSyncW" type="checkbox" ${p.sync_weight !== false ? 'checked' : ''}><span>同步调整 Weight</span></label>
        <label class="inline-check"><input id="hpClearAff" type="checkbox" ${Boolean(p.clear_affinity_on_degrade) ? 'checked' : ''}><span>降权时清理粘性会话（不推荐：易连坐）</span></label>
      </div>
      <div class="modal-section-title">通知渠道（ntfy / Bark）</div>
      <div class="inline-pair">
        <label style="flex:1;"><span>ntfy Server</span>
          <input id="hpNtfyServer" type="url" value="${escapeHtml(n.ntfy_server || 'https://ntfy.sh')}">
        </label>
        <label style="flex:1;"><span>ntfy Topic（留空不发送）</span>
          <input id="hpNtfyTopic" type="text" value="${escapeHtml(n.ntfy_topic || '')}" placeholder="my-cpa-alerts">
        </label>
      </div>
      <div class="inline-pair">
        <label style="flex:1;"><span>ntfy 用户名（可选）</span>
          <input id="hpNtfyUser" type="text" value="${escapeHtml(n.ntfy_username || '')}">
        </label>
        <label style="flex:1;"><span>ntfy 密码 / Token</span>
          <input id="hpNtfyPass" type="password" autocomplete="new-password" placeholder="${n.ntfy_password_set ? `已配置 (${n.ntfy_password_masked})，留空不变` : '可选'}">
        </label>
      </div>
      ${n.ntfy_password_set ? '<label class="inline-check"><input id="hpClearNtfyPass" type="checkbox"><span>清空已保存 ntfy 密码</span></label>' : ''}
      <label><span>Bark 推送 URL（留空不变或填写新地址）</span>
        <input id="hpBarkUrl" type="url" placeholder="${n.bark_url_set ? `已配置 (${n.bark_url_masked})，留空不变` : 'https://api.day.app/<your-key>'}">
      </label>
      ${n.bark_url_set ? '<label class="inline-check"><input id="hpClearBark" type="checkbox"><span>清空已保存 Bark URL</span></label>' : ''}
      <div class="btn-row" style="justify-content:space-between;margin-top:8px;">
        <button type="button" class="btn btn-secondary btn-sm" id="hpTestNotifBtn">发送测试通知</button>
        <div class="btn-row">
          <button type="button" class="btn btn-secondary" id="hpCancel">关闭</button>
          <button type="submit" class="btn btn-primary">保存配置</button>
        </div>
      </div>
    </form>
    <div style="border-top:1px solid var(--border);padding-top:10px;margin-top:6px;">
      <strong style="font-size:13px;">最近巡检事件（最多 20 条）</strong>
      <div class="events-list">${eventsHtml}</div>
    </div>`,
    (root) => {
      root.querySelector('#hpCancel').addEventListener('click', closeModal);
      root.querySelector('#hpTestNotifBtn').addEventListener('click', async () => {
        try {
          const res = await api('/api/health-engine/test-notification', { method: 'POST', body: {} });
          if (res.ok) {
            showToast(`测试通知发送成功：${(res.sent || []).join(', ')}`);
          } else {
            showToast(`测试通知失败：${(res.errors || []).join('; ')}`, true);
          }
        } catch (err) {
          showToast(err.message, true);
        }
      });
      root.querySelector('#healthPolicyForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const snap = await api('/api/health-engine/policy', {
            method: 'PUT',
            body: {
              interval_minutes: Number(root.querySelector('#hpInterval').value),
              model: root.querySelector('#hpModel').value.trim(),
              effort: root.querySelector('#hpEffort').value,
              normal_priority: Number(root.querySelector('#hpNormPrio').value),
              normal_weight: Number(root.querySelector('#hpNormWeight').value),
              degraded_priority: Number(root.querySelector('#hpDegPrio').value),
              degraded_weight: Number(root.querySelector('#hpDegWeight').value),
              candy_recovery_delay_sec: Number(root.querySelector('#hpRecDelay').value),
              cooldown_enabled: root.querySelector('#hpCooldownEn').checked,
              cooldown_hours: Number(root.querySelector('#hpCooldownHours').value),
              cooldown_on_529_hits: Number(root.querySelector('#hpCooldown529').value),
              quota_brake_enabled: root.querySelector('#hpQuotaBrake').checked,
              refresh_quota_on_inspect: root.querySelector('#hpRefreshQuota').checked,
              new_account_days: Number(root.querySelector('#hpNewDays').value),
              new_account_weekly_limit_pct: Number(root.querySelector('#hpNewWkPct').value),
              old_account_weekly_limit_pct: Number(root.querySelector('#hpOldWkPct').value),
              five_hour_limit_pct: Number(root.querySelector('#hp5hPct').value),
              enable_audio_probe: root.querySelector('#hpAudio').checked,
              enable_candy_eval: root.querySelector('#hpCandy').checked,
              skip_free: root.querySelector('#hpSkipFree').checked,
              adjust_priority: root.querySelector('#hpAdjust').checked,
              sync_weight: root.querySelector('#hpSyncW').checked,
              clear_affinity_on_degrade: root.querySelector('#hpClearAff').checked,
              notifications: {
                ntfy_server: root.querySelector('#hpNtfyServer').value.trim(),
                ntfy_topic: root.querySelector('#hpNtfyTopic').value.trim(),
                ntfy_username: root.querySelector('#hpNtfyUser').value.trim(),
                ntfy_password: root.querySelector('#hpNtfyPass').value || null,
                clear_ntfy_password: Boolean(root.querySelector('#hpClearNtfyPass')?.checked),
                bark_url: root.querySelector('#hpBarkUrl').value.trim() || null,
                clear_bark_url: Boolean(root.querySelector('#hpClearBark')?.checked),
              },
            },
          });
          state.healthEngine = snap;
          closeModal();
          showToast('健康巡检与通知配置已保存');
          renderHealthEngine();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  );
}

function openBindModal(acct) {
  openModal(
    `绑定 / 同步代理 — ${acct.cpa_name}`,
    `<form id="bindForm">
      <label><span>选择 Clash 出口端口</span>
        <select id="bindProxySelect" required>${proxyOptionsHtml(acct.proxy_id || '')}</select>
      </label>
      <label style="display:flex;align-items:center;gap:8px;margin-top:8px;">
        <input id="bindForceShared" type="checkbox" style="width:auto;">
        <span>允许与已有账号共用同一出口（不建议）</span>
      </label>
      <div class="btn-row" style="justify-content:flex-end;margin-top:12px;">
        <button type="button" class="btn btn-secondary" id="bindCancel">取消</button>
        <button type="submit" class="btn btn-primary">绑定并同步到 CPA</button>
      </div>
    </form>`,
    (root) => {
      root.querySelector('#bindCancel').addEventListener('click', closeModal);
      root.querySelector('#bindForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api(`/api/accounts/${encodeURIComponent(acct.cpa_name)}/bind`, {
            method: 'POST',
            body: {
              proxy_id: root.querySelector('#bindProxySelect').value,
              force_shared_proxy: root.querySelector('#bindForceShared').checked,
            },
          });
          closeModal();
          showToast('代理绑定成功，已同步写入 CPA 凭据');
          await Promise.all([loadAccounts(), loadProxies()]);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  );
}

function openBindOrLoginModal(mode, acct = null) {
  const title = mode === 'relogin' ? `定向续登 — ${acct.cpa_name}` : '新增 Codex 干净登录';
  const defaultProxy = acct?.proxy_id || (state.proxies.find((p) => (p.bound_accounts || []).length === 0)?.id || '');
  const defaultOs = acct?.identity?.os || state.settings?.default_os || 'macos';
  const emptyProxyBanner = !state.proxies.length
    ? `<div class="alert alert-warn" style="margin-bottom:4px;">
        <span>尚未导入 Clash 代理端口，请先一键识别本机 Clash 配置或导入端口段。</span>
        <button type="button" class="btn btn-primary btn-sm" id="gotoClashDiscoverBtn">去识别本机 Clash</button>
      </div>`
    : '';
  openModal(
    title,
    `<form id="startLoginForm">
      ${emptyProxyBanner}
      <label><span>选择专属 Clash 出口端口（优先选 [空闲]）</span>
        <select id="loginProxySelect" required>${proxyOptionsHtml(defaultProxy)}</select>
      </label>
      <label><span>模拟浏览器系统指纹</span>
        <select id="loginOsSelect">
          <option value="macos" ${defaultOs === 'macos' ? 'selected' : ''}>macOS（推荐）</option>
          <option value="windows" ${defaultOs === 'windows' ? 'selected' : ''}>Windows</option>
        </select>
      </label>
      <label style="display:flex;align-items:center;gap:8px;">
        <input id="loginForceShared" type="checkbox" style="width:auto;">
        <span>忽略端口占用警告（强制共用出口）</span>
      </label>
      <div class="btn-row" style="justify-content:flex-end;margin-top:12px;">
        <button type="button" class="btn btn-secondary" id="loginModalCancel">取消</button>
        <button type="submit" class="btn btn-primary" id="loginModalSubmit">启动隔离浏览器</button>
      </div>
    </form>`,
    (root) => {
      const gotoBtn = root.querySelector('#gotoClashDiscoverBtn');
      if (gotoBtn) {
        gotoBtn.addEventListener('click', () => {
          closeModal();
          switchTab('proxies');
          openDiscoverClashModal();
        });
      }
      root.querySelector('#loginModalCancel').addEventListener('click', closeModal);
      root.querySelector('#startLoginForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const proxyId = root.querySelector('#loginProxySelect').value;
        if (!proxyId) {
          showToast('请先在「Clash 代理池」导入至少一个代理端口', true);
          return;
        }
        const osFamily = root.querySelector('#loginOsSelect').value;
        const forceShared = root.querySelector('#loginForceShared').checked;
        closeModal();
        await startLoginFlow({
          mode,
          cpa_name: acct?.cpa_name || null,
          proxy_id: proxyId,
          os_family: osFamily,
          force_shared_proxy: forceShared,
        });
      });
    }
  );
}

// ---- Render Proxies ----
async function loadProxies() {
  const data = await api('/api/proxies');
  state.proxies = data.proxies || [];
  renderProxies();
}

function proxyMatchesFilter(p, filter) {
  const occ = (p.bound_accounts || []).length;
  const probe = p.last_probe;
  const sc = p.last_score;
  if (filter === 'all') return true;
  if (filter === 'free') return occ === 0;
  if (filter === 'bound') return occ > 0;
  if (filter === 'openai_ok') return Boolean(probe?.openai_ok);
  if (filter === 'high_score') return Boolean(sc?.score != null && sc.score >= 80);
  if (filter === 'slow') return Boolean(!probe || !probe.ok || (probe.latency_ms ?? 0) >= 800 || probe.openai_ok === false);
  if (filter === 'unscored') return !sc || sc.score == null;
  return true;
}

function getFilteredSortedProxies() {
  const q = (state.proxySearch || '').trim().toLowerCase();
  const list = state.proxies.filter((p) => {
    if (!proxyMatchesFilter(p, state.proxyFilter)) return false;
    if (!q) return true;
    const boundNames = (p.bound_accounts || []).map((b) => b.email || b.cpa_name || '').join(' ');
    const hay = [p.label, p.display_url, String(p.port), p.last_probe?.exit_ip, p.last_probe?.country, p.last_probe?.asn, boundNames]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
    return hay.includes(q);
  });
  const sort = state.proxySort || 'default';
  if (sort === 'latency_asc') {
    list.sort((a, b) => (a.last_probe?.latency_ms ?? 999999) - (b.last_probe?.latency_ms ?? 999999));
  } else if (sort === 'score_desc') {
    list.sort((a, b) => (b.last_score?.score ?? -1) - (a.last_score?.score ?? -1));
  } else if (sort === 'free_first') {
    list.sort((a, b) => (a.bound_accounts || []).length - (b.bound_accounts || []).length);
  } else if (sort === 'history_desc') {
    list.sort((a, b) => (b.bound_history_count ?? 0) - (a.bound_history_count ?? 0));
  }
  return list;
}

function renderProxies() {
  const tbody = $('proxiesTbody');
  const setTxt = (id, v) => { const el = $(id); if (el) el.textContent = v; };
  const allCnt = state.proxies.length;
  const freeCnt = state.proxies.filter((p) => (p.bound_accounts || []).length === 0).length;
  const boundCnt = allCnt - freeCnt;
  const openaiOkCnt = state.proxies.filter((p) => p.last_probe?.openai_ok).length;
  const highScoreCnt = state.proxies.filter((p) => p.last_score?.score != null && p.last_score.score >= 80).length;
  const slowCnt = state.proxies.filter((p) => proxyMatchesFilter(p, 'slow')).length;
  const unscoredCnt = state.proxies.filter((p) => proxyMatchesFilter(p, 'unscored')).length;
  setTxt('pkTotal', allCnt);
  setTxt('pkFree', freeCnt);
  setTxt('pkOpenaiOk', openaiOkCnt);
  setTxt('pkHighScore', highScoreCnt);
  setTxt('pfcAll', allCnt);
  setTxt('pfcFree', freeCnt);
  setTxt('pfcBound', boundCnt);
  setTxt('pfcSlow', slowCnt);
  setTxt('pfcUnscored', unscoredCnt);

  if (!state.proxies.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted">暂无代理。点击上方「一键识别本机 Clash」或「端口段导入」。</td></tr>`;
    return;
  }

  const anyBgBusy = Boolean(state.busy.scoringProxyId || state.busy.batchScoreJob || state.busy.checkingAccountKey);
  const batchBar = $('proxyBatchScoreBar');
  if (batchBar) {
    const bj = state.busy.batchScoreJob;
    if (bj && bj.status === 'running') {
      const pr = bj.progress || {};
      batchBar.classList.remove('hidden');
      $('proxyBatchScoreText').textContent =
        `批量测纯净度中：已完成 ${pr.completed ?? 0} / ${pr.total ?? 0}（成功 ${pr.succeeded ?? 0}，失败 ${pr.failed ?? 0}）` +
        (pr.current_label ? ` · 当前：${pr.current_label}` : '');
    } else {
      batchBar.classList.add('hidden');
    }
  }

  const rows = getFilteredSortedProxies();
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted">当前筛选或搜索条件下没有匹配的代理端口。</td></tr>`;
    return;
  }

  tbody.innerHTML = rows
    .map((p) => {
      const isProbing = state.busy.probeAll || state.busy.probingIds.has(p.id);
      const isScoring =
        state.busy.scoringProxyId === p.id ||
        Boolean(state.busy.batchScoreJob?.progress?.current_proxy_id === p.id);
      const probe = p.last_probe;
      const latMs = probe?.latency_ms;
      const latCls = latMs == null ? 'pill-muted' : latMs < 300 ? 'pill-ok' : latMs < 800 ? 'pill-warn' : 'pill-danger';
      const latHtml = latMs != null
        ? `<span class="pill ${latCls} pill-xs latency-pill latency-pill-fixed" title="代理测活延迟">${escapeHtml(latMs)}ms</span>`
        : `<span class="pill pill-muted pill-xs latency-pill-fixed">-</span>`;
      const probeHtml = isProbing
        ? '<span class="pill pill-info pill-xs btn-inline"><span class="spinner-sm"></span>测活中…</span>'
        : !probe
        ? '<span class="pill pill-muted pill-xs">未测活</span>'
        : probe.ok
        ? `<div class="cell-main">
             <span class="pill pill-ok pill-xs country-pill">${escapeHtml(probe.country || '?')}</span>
             <strong class="cell-ellipsis" style="font-size:12px;font-variant-numeric:tabular-nums;" title="${escapeHtml(probe.exit_ip || '-')}">${escapeHtml(probe.exit_ip || '-')}</strong>
           </div>
           <div class="cell-main" style="margin-top:3px;">
             ${latHtml}
             <span class="cell-ellipsis muted" style="font-size:11px;" title="${escapeHtml(probe.asn || '')}">${escapeHtml(probe.asn || '-')}</span>
           </div>`
        : `<span class="pill pill-danger pill-xs" title="${escapeHtml(probe.error || '')}">不可用</span>`;

      const openaiHtml = isProbing
        ? '<span class="muted">…</span>'
        : !probe
        ? '<span class="muted">-</span>'
        : probe.openai_ok
        ? '<span class="pill pill-ok pill-xs">可达</span>'
        : '<span class="pill pill-danger pill-xs">失败</span>';

      const sc = p.last_score;
      let scoreHtml = `<button class="btn btn-secondary btn-sm btn-inline" data-pact="score" data-id="${escapeHtml(p.id)}" ${anyBgBusy ? 'disabled' : ''}>测纯净度</button>`;
      if (isScoring) {
        scoreHtml = `<span class="pill pill-info pill-xs btn-inline"><span class="spinner-sm"></span>测分中…</span>`;
      } else if (sc) {
        if (sc.status === 'done' && sc.score != null) {
          const cls = sc.score >= 80 ? 'pill-ok' : sc.score >= 50 ? 'pill-warn' : 'pill-danger';
          scoreHtml = `<div class="cell-main"><span class="pill ${cls} pill-xs">${sc.score} 分</span><button class="btn btn-ghost btn-sm" style="padding:2px 6px;font-size:11px;" data-pact="score" data-id="${escapeHtml(p.id)}" ${anyBgBusy ? 'disabled' : ''}>重测</button></div>`;
        } else {
          scoreHtml = `<div class="cell-main"><span class="pill pill-warn pill-xs">${escapeHtml(sc.error_code || sc.status)}</span><button class="btn btn-ghost btn-sm" style="padding:2px 6px;font-size:11px;" data-pact="score" data-id="${escapeHtml(p.id)}" ${anyBgBusy ? 'disabled' : ''}>重测</button></div>`;
        }
      }

      const bound = p.bound_accounts || [];
      const boundText = bound.length === 1 ? (bound[0].email || bound[0].cpa_name) : '';
      const histList = p.bound_history || [];
      const histCnt = p.bound_history_count ?? histList.length;
      const histCls = histCnt >= 4 ? 'pill-danger' : histCnt >= 2 ? 'pill-warn' : 'pill-muted';
      const histTitle = histList.length ? `历史绑定过 ${histCnt} 个账号：\n${histList.join('\n')}` : '暂无绑定历史';
      const histChip = histCnt > 0
        ? `<span class="pill ${histCls} pill-xs" title="${escapeHtml(histTitle)}" style="flex-shrink:0;">历史 ${histCnt}</span>`
        : '';
      const mainBound = bound.length === 0
        ? '<span class="pill pill-muted pill-xs">空闲</span>'
        : bound.length === 1
        ? `<span class="pill pill-info pill-xs cell-ellipsis" style="max-width:148px;" title="${escapeHtml(boundText)}">${escapeHtml(boundText)}</span>`
        : `<span class="pill pill-danger pill-xs">多号共用 (${bound.length})</span>`;
      const boundHtml = `<div class="cell-main">${mainBound}${histChip}</div>`;

      return `
        <tr>
          <td>
            <div class="cell-main">
              <strong class="cell-ellipsis" style="font-size:13px;" title="${escapeHtml(p.label)}">${escapeHtml(p.label)}</strong>
            </div>
            <div class="cell-sub" title="${escapeHtml(p.display_url)}">${escapeHtml(p.display_url)}</div>
          </td>
          <td>${probeHtml}</td>
          <td>${openaiHtml}</td>
          <td>${scoreHtml}</td>
          <td>${boundHtml}</td>
          <td style="text-align:right;">
            <div class="row-actions">
              <button class="btn btn-secondary btn-sm btn-inline" data-pact="probe" data-id="${escapeHtml(p.id)}" ${isProbing ? 'disabled' : ''}>
                ${isProbing ? '<span class="spinner-sm"></span>' : '测活'}
              </button>
              <button class="btn btn-secondary btn-sm" data-pact="edit" data-id="${escapeHtml(p.id)}">编辑</button>
              <button class="btn btn-ghost btn-sm" style="color:var(--danger);" data-pact="del" data-id="${escapeHtml(p.id)}">删除</button>
            </div>
          </td>
        </tr>`;
    })
    .join('');

  tbody.querySelectorAll('button[data-pact]').forEach((btn) => {
    btn.addEventListener('click', () => handleProxyAction(btn.dataset.pact, btn.dataset.id));
  });
}

async function handleProxyAction(act, proxyId) {
  const proxy = state.proxies.find((p) => p.id === proxyId);
  if (!proxy) return;
  if (act === 'probe') {
    state.busy.probingIds.add(proxyId);
    renderProxies();
    try {
      showToast(`正在测活 ${proxy.label}…`);
      await api('/api/proxies/probe', { method: 'POST', body: { proxy_ids: [proxyId] } });
      showToast(`${proxy.label} 测活完成`);
    } catch (err) {
      showToast(err.message, true);
    } finally {
      state.busy.probingIds.delete(proxyId);
      await loadProxies();
    }
  } else if (act === 'score') {
    state.busy.scoringProxyId = proxyId;
    renderProxies();
    renderAccounts();
    try {
      const res = await api(`/api/proxies/${encodeURIComponent(proxyId)}/score`, { method: 'POST' });
      showToast(`已启动 ${proxy.label} IP 纯净度评分（约需 10-40 秒）…`);
      const job = await pollJobUntilDone(res.job.job_id);
      const r = job.result || {};
      if (r.score != null) {
        showToast(`${proxy.label} 纯净度评分：${r.score} 分`);
      } else {
        showToast(`${proxy.label} 评分结束：${r.error_message || r.status}`, true);
      }
    } catch (err) {
      showToast(err.message, true);
    } finally {
      state.busy.scoringProxyId = null;
      await loadProxies();
      renderAccounts();
    }
  } else if (act === 'edit') {
    openProxyEditModal(proxy);
  } else if (act === 'del') {
    if (!confirm(`确认删除代理 ${proxy.label}？`)) return;
    try {
      await api(`/api/proxies/${encodeURIComponent(proxyId)}`, { method: 'DELETE' });
      showToast('代理已删除');
      await loadProxies();
    } catch (err) {
      showToast(err.message, true);
    }
  }
}

function openRangeImportModal() {
  openModal(
    '批量导入 Clash 端口段',
    `<form id="rangeImportForm">
      <div class="form-grid">
        <label><span>Clash 监听 Host</span><input id="riHost" value="127.0.0.1" required></label>
        <label><span>协议（Clash mixed 端口选 http）</span>
          <select id="riProto">
            <option value="http">http</option>
            <option value="socks5">socks5</option>
            <option value="socks5h">socks5h</option>
            <option value="https">https</option>
          </select>
        </label>
        <label><span>起始端口</span><input id="riStart" type="number" value="7890" min="1" max="65535" required></label>
        <label><span>端口数量</span><input id="riCount" type="number" value="50" min="1" max="500" required></label>
        <label><span>标签前缀</span><input id="riPrefix" value="clash" required></label>
        <label><span>用户名（无鉴权留空）</span><input id="riUser"></label>
        <label><span>密码（无鉴权留空）</span><input id="riPass" type="password"></label>
      </div>
      <label class="inline-check" style="margin-top:8px;">
        <input id="riOverwriteLabels" type="checkbox" checked>
        <span>端口已存在时，使用本次名称覆盖已有名称</span>
      </label>
      <div class="btn-row" style="justify-content:flex-end;margin-top:12px;">
        <button type="button" class="btn btn-secondary" id="riCancel">取消</button>
        <button type="submit" class="btn btn-primary">批量生成</button>
      </div>
    </form>`,
    (root) => {
      root.querySelector('#riCancel').addEventListener('click', closeModal);
      root.querySelector('#rangeImportForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const res = await api('/api/proxies/import-range', {
            method: 'POST',
            body: {
              host: root.querySelector('#riHost').value,
              protocol: root.querySelector('#riProto').value,
              start_port: Number(root.querySelector('#riStart').value),
              count: Number(root.querySelector('#riCount').value),
              label_prefix: root.querySelector('#riPrefix').value,
              username: root.querySelector('#riUser').value || null,
              password: root.querySelector('#riPass').value || null,
              overwrite_labels: root.querySelector('#riOverwriteLabels').checked,
            },
          });
          closeModal();
          showToast(
            `导入完成：新增 ${res.added_count} 条，更新名称 ${res.updated_count || 0} 条，跳过 ${res.skipped_count} 条` +
              (res.auto_probe_started ? '（已自动后台测活）' : '')
          );
          await loadProxies();
          if (res.auto_probe_started) watchAutoProbe(res.added_ids || []);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  );
}

function openYamlImportModal() {
  openModal(
    '导入 Clash / Mihomo YAML listeners',
    `<form id="yamlImportForm">
      <label><span>默认 Host（当 listen 为 0.0.0.0 或 :: 时替换）</span>
        <input id="yiHost" value="127.0.0.1" required>
      </label>
      <label><span>粘贴 Clash 配置 YAML（包含 listeners: 列表）</span>
        <textarea id="yiText" placeholder="listeners:&#10;  - name: us-1&#10;    type: mixed&#10;    port: 7890&#10;    proxy: US-Node-01" required></textarea>
      </label>
      <label class="inline-check" style="margin-top:8px;">
        <input id="yiOverwriteLabels" type="checkbox" checked>
        <span>端口已存在时，使用配置中的名称覆盖已有名称</span>
      </label>
      <div class="btn-row" style="justify-content:flex-end;margin-top:12px;">
        <button type="button" class="btn btn-secondary" id="yiCancel">取消</button>
        <button type="submit" class="btn btn-primary">解析并导入</button>
      </div>
    </form>`,
    (root) => {
      root.querySelector('#yiCancel').addEventListener('click', closeModal);
      root.querySelector('#yamlImportForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const res = await api('/api/proxies/import-clash', {
            method: 'POST',
            body: {
              default_host: root.querySelector('#yiHost').value,
              yaml_text: root.querySelector('#yiText').value,
              overwrite_labels: root.querySelector('#yiOverwriteLabels').checked,
            },
          });
          closeModal();
          showToast(
            `YAML 导入完成：新增 ${res.added_count} 条，更新名称 ${res.updated_count || 0} 条，跳过 ${res.skipped_count} 条` +
              (res.auto_probe_started ? '（已自动后台测活）' : '')
          );
          await loadProxies();
          if (res.auto_probe_started) watchAutoProbe(res.added_ids || []);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  );
}

async function openDiscoverClashModal() {
  openModal(
    '一键识别本机 Clash / Mihomo 配置',
    `<div id="dcBody" class="muted">正在扫描运行中的 Clash/Mihomo 进程及常见配置路径…</div>`,
    async (root) => {
      let candidates = [];
      try {
        const res = await api('/api/proxies/discover-clash');
        candidates = res.candidates || [];
      } catch (err) {
        root.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
        return;
      }

      const best = candidates.find((c) => c.readable && c.listener_count > 0) || candidates[0] || null;
      const listHtml = candidates.length
        ? candidates
            .map((c, idx) => {
              const srcBadge = c.source === 'process'
                ? '<span class="pill pill-ok">运行中进程</span>'
                : '<span class="pill pill-muted">常见路径</span>';
              const statBadge = !c.readable
                ? '<span class="pill pill-danger">无读取权限</span>'
                : c.listener_count > 0
                ? `<span class="pill pill-info">${c.listener_count} 个端口</span>`
                : '<span class="pill pill-warn">0 个 listeners</span>';
              return `
                <button type="button" class="btn btn-secondary" data-dc-idx="${idx}"
                  style="text-align:left;display:flex;justify-content:space-between;align-items:center;gap:8px;width:100%;">
                  <span style="overflow:hidden;text-overflow:ellipsis;"><code>${escapeHtml(c.path)}</code></span>
                  <span class="btn-row">${srcBadge}${statBadge}</span>
                </button>`;
            })
            .join('')
        : '<div class="muted">未在常见路径或运行进程中自动发现配置文件，可在下方手动填写本机路径。</div>';

      root.innerHTML = `
        <form id="discoverClashForm">
          <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:12px;">
            <span class="muted" style="font-size:12px;">已发现的配置文件（点击即可填入路径）：</span>
            ${listHtml}
          </div>
          <label><span>本机 Clash 配置文件路径（留空则自动选用最佳可读取配置）</span>
            <input id="dcPath" value="${escapeHtml(best?.path || '')}" placeholder="/etc/mihomo/config.yaml">
          </label>
          <label><span>默认监听 Host（当 listen 为 0.0.0.0 或 :: 时替换）</span>
            <input id="dcHost" value="127.0.0.1" required>
          </label>
          <label class="inline-check" style="margin-top:8px;">
            <input id="dcOverwriteLabels" type="checkbox" checked>
            <span>端口已存在时，使用配置中的名称覆盖已有名称</span>
          </label>
          <div class="btn-row" style="justify-content:flex-end;margin-top:12px;">
            <button type="button" class="btn btn-secondary" id="dcCancel">取消</button>
            <button type="submit" class="btn btn-primary" id="dcSubmit">读取并导入全部端口</button>
          </div>
        </form>`;

      root.querySelectorAll('button[data-dc-idx]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const item = candidates[Number(btn.dataset.dcIdx)];
          if (item) root.querySelector('#dcPath').value = item.path;
        });
      });

      root.querySelector('#dcCancel').addEventListener('click', closeModal);
      root.querySelector('#discoverClashForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const pathVal = root.querySelector('#dcPath').value.trim() || null;
        const defaultHost = root.querySelector('#dcHost').value.trim() || '127.0.0.1';
        const overwriteLabels = root.querySelector('#dcOverwriteLabels').checked;
        try {
          const res = await api('/api/proxies/import-local-clash', {
            method: 'POST',
            body: { path: pathVal, default_host: defaultHost, overwrite_labels: overwriteLabels },
          });
          closeModal();
          showToast(
            `已从 ${res.config_path} 导入：新增 ${res.added_count} 条，更新名称 ${res.updated_count || 0} 条，跳过 ${res.skipped_count} 条` +
              (res.auto_probe_started ? '（已自动后台测活）' : '')
          );
          await Promise.all([loadProxies(), loadAccounts()]);
          if (res.auto_probe_started) watchAutoProbe(res.added_ids || []);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  );
}

function openProxyEditModal(proxy = null) {
  const isEdit = Boolean(proxy);
  openModal(
    isEdit ? `编辑代理 — ${proxy.label}` : '手动添加代理',
    `<form id="proxyEditForm">
      <div class="form-grid">
        <label><span>标签</span><input id="peLabel" value="${escapeHtml(proxy?.label || '')}" required></label>
        <label><span>协议</span>
          <select id="peProto">
            ${['http', 'https', 'socks5', 'socks5h']
              .map((opt) => `<option value="${opt}" ${proxy?.protocol === opt ? 'selected' : ''}>${opt}</option>`)
              .join('')}
          </select>
        </label>
        <label><span>Host</span><input id="peHost" value="${escapeHtml(proxy?.host || '127.0.0.1')}" required></label>
        <label><span>端口</span><input id="pePort" type="number" value="${proxy?.port || 7890}" min="1" max="65535" required></label>
        <label><span>用户名（可选）</span><input id="peUser" value="${escapeHtml(proxy?.username || '')}"></label>
        <label><span>密码（${isEdit ? '留空保持原密码' : '可选'}）</span><input id="pePass" type="password"></label>
      </div>
      <div class="btn-row" style="justify-content:flex-end;margin-top:12px;">
        <button type="button" class="btn btn-secondary" id="peCancel">取消</button>
        <button type="submit" class="btn btn-primary">${isEdit ? '保存并同步绑定账号' : '添加'}</button>
      </div>
    </form>`,
    (root) => {
      root.querySelector('#peCancel').addEventListener('click', closeModal);
      root.querySelector('#proxyEditForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const body = {
            label: root.querySelector('#peLabel').value,
            protocol: root.querySelector('#peProto').value,
            host: root.querySelector('#peHost').value,
            port: Number(root.querySelector('#pePort').value),
            username: root.querySelector('#peUser').value || null,
            password: root.querySelector('#pePass').value || null,
          };
          if (isEdit) {
            const res = await api(`/api/proxies/${encodeURIComponent(proxy.id)}`, { method: 'PUT', body });
            const synced = res.cpa_sync?.synced?.length || 0;
            showToast(synced ? `代理已更新，并已自动同步给 ${synced} 个 CPA 账号` : '代理已更新');
            closeModal();
            await Promise.all([loadProxies(), loadAccounts()]);
          } else {
            const res = await api('/api/proxies', { method: 'POST', body });
            showToast('代理已添加' + (res.auto_probe_started ? '，已自动后台测活…' : ''));
            closeModal();
            await Promise.all([loadProxies(), loadAccounts()]);
            if (res.auto_probe_started && res.proxy?.id) watchAutoProbe([res.proxy.id]);
          }
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  );
}

function watchAutoProbe(ids) {
  if (!ids || !ids.length) return;
  ids.forEach((id) => state.busy.probingIds.add(id));
  renderProxies();
  let attempts = 0;
  const timer = setInterval(async () => {
    attempts += 1;
    await loadProxies().catch(() => {});
    const pending = ids.filter((id) => {
      const p = state.proxies.find((x) => x.id === id);
      return p && !p.last_probe;
    });
    if (!pending.length || attempts >= 10) {
      ids.forEach((id) => state.busy.probingIds.delete(id));
      renderProxies();
      clearInterval(timer);
    }
  }, 1500);
}

function openBatchScoreModal() {
  const total = state.proxies.length;
  if (!total) {
    showToast('代理池为空，请先导入 Clash 端口', true);
    return;
  }
  const unscored = state.proxies.filter(
    (p) => !(p.last_score && p.last_score.status === 'done' && p.last_score.score != null)
  ).length;
  openModal(
    '批量 IP 纯净度评分',
    `<div class="muted" style="font-size:13px;">
      当前共 <strong>${total}</strong> 个代理端口，其中 <strong>${unscored}</strong> 个尚未评分。
      因使用无头浏览器逐个访问评分站点，将串行执行并实时更新表格进度。
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px;">
      <button type="button" class="btn btn-secondary" id="bsCancel">取消</button>
      <button type="button" class="btn btn-secondary" id="bsAll">全量重测 (${total})</button>
      <button type="button" class="btn btn-primary" id="bsUnscored" ${unscored === 0 ? 'disabled' : ''}>仅测未评分 (${unscored})</button>
    </div>`,
    (root) => {
      root.querySelector('#bsCancel').addEventListener('click', closeModal);
      const startBatch = async (onlyUnscored) => {
        closeModal();
        try {
          const res = await api('/api/proxies/score-batch', {
            method: 'POST',
            body: { only_unscored: onlyUnscored },
          });
          state.busy.batchScoreJob = res.job;
          renderProxies();
          renderAccounts();
          showToast('已启动批量 IP 纯净度评分，表格将实时更新进度…');
          await watchBatchScoreJob(res.job.job_id);
        } catch (err) {
          showToast(err.message, true);
        }
      };
      root.querySelector('#bsAll').addEventListener('click', () => startBatch(false));
      root.querySelector('#bsUnscored').addEventListener('click', () => startBatch(true));
    }
  );
}

async function watchBatchScoreJob(jobId) {
  let prevCompleted = -1;
  while (true) {
    await new Promise((r) => setTimeout(r, 1500));
    try {
      const res = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
      const job = res.job;
      state.busy.batchScoreJob = job;
      const doneCnt = job.progress?.completed ?? 0;
      if (doneCnt !== prevCompleted) {
        prevCompleted = doneCnt;
        await loadProxies();
      } else {
        renderProxies();
      }
      if (job.status !== 'running') {
        const r = job.result || {};
        state.busy.batchScoreJob = null;
        await loadProxies();
        renderAccounts();
        if (job.status === 'cancelled') {
          showToast(`批量测分已停止（已完成 ${r.completed ?? 0} 个）`);
        } else {
          showToast(`批量纯净度评分完成：成功 ${r.succeeded ?? 0}，失败 ${r.failed ?? 0}`);
        }
        return;
      }
    } catch (err) {
      state.busy.batchScoreJob = null;
      renderProxies();
      renderAccounts();
      showToast(err.message, true);
      return;
    }
  }
}

// ---- Account Credential Vault (aaa----bbb----ccc----ddd) ----
async function loadVaultList() {
  try {
    const res = await api('/api/vault');
    state.vaultList = res.entries || [];
  } catch {
    state.vaultList = [];
  }
  renderVaultSelect();
}

function renderVaultSelect() {
  const sel = $('wsVaultSelect');
  if (!sel) return;
  const curEmail = state.activeVault?.email || '';
  const opts = state.vaultList.map((e) => {
    const flags = [
      e.has_password ? '密' : '',
      e.has_totp ? '2FA' : '',
      e.has_email_code_url ? '码' : '',
    ].filter(Boolean).join('/');
    return `<option value="${escapeHtml(e.email)}" ${e.email.toLowerCase() === curEmail.toLowerCase() ? 'selected' : ''}>${escapeHtml(e.email)}${flags ? ` [${flags}]` : ''}</option>`;
  });
  sel.innerHTML = `<option value="">选择已保存账号凭据（${state.vaultList.length}）…</option>${opts.join('')}`;
  renderActiveVaultBox();
}

function renderActiveVaultBox() {
  const box = $('wsVaultLoadedBox');
  if (!box) return;
  const v = state.activeVault;
  if (!v) {
    box.classList.add('hidden');
    return;
  }
  box.classList.remove('hidden');
  $('wsVaultEmailDisplay').textContent = v.email;
  const canInteract = isSessionInteractive(state.activeSession);
  $('wsFillEmailBtn').disabled = !(canInteract && v.email);
  $('wsFillPassBtn').disabled = !(canInteract && v.password);
  $('wsSyncTotpBtn').disabled = !v.totp_secret;
  $('wsFetchEmailCodeBtn').disabled = !v.email_code_url || state.busy.fetchingEmailCode;
  $('wsFetchEmailCodeBtn').innerHTML = state.busy.fetchingEmailCode
    ? '<span class="spinner-sm"></span> 提取中…'
    : '提取邮箱验证码';

  const codeBox = $('wsEmailCodeBox');
  if (state.lastEmailCode) {
    codeBox.classList.remove('hidden');
    $('wsEmailCodeDisplay').textContent = state.lastEmailCode;
    $('wsEmailCodeFillBtn').disabled = !canInteract;
    $('wsEmailCodeCopyBtn').disabled = false;
  } else {
    codeBox.classList.add('hidden');
  }
}

async function loadVaultEntryIntoWorkspace(email, { syncTotp = true } = {}) {
  if (!email) {
    state.activeVault = null;
    state.lastEmailCode = '';
    renderActiveVaultBox();
    return;
  }
  const res = await api(`/api/vault/${encodeURIComponent(email)}`);
  state.activeVault = res.entry;
  state.lastEmailCode = '';
  renderVaultSelect();
  if (syncTotp && res.entry?.totp_secret) {
    $('totpSecretInput').value = res.entry.totp_secret;
    refreshTotpCode();
  }
}

function openVaultManagerModal() {
  const rows = state.vaultList.length
    ? state.vaultList
        .map(
          (e) => `
        <div class="event-item" style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
          <div style="min-width:0;">
            <div style="font-weight:600;word-break:break-all;">${escapeHtml(e.email)}</div>
            <div class="muted" style="font-size:11px;">
              ${e.has_password ? '密码✓' : '无密码'} · ${e.has_totp ? '2FA✓' : '无2FA'} · ${e.has_email_code_url ? '取码链接✓' : '无取码链接'}
            </div>
          </div>
          <div class="btn-row" style="flex-shrink:0;">
            <button type="button" class="btn btn-secondary btn-sm" data-vact="edit" data-email="${escapeHtml(e.email)}">编辑</button>
            <button type="button" class="btn btn-secondary btn-sm" data-vact="use" data-email="${escapeHtml(e.email)}">载入工作台</button>
            <button type="button" class="btn btn-danger btn-sm" data-vact="del" data-email="${escapeHtml(e.email)}">删除</button>
          </div>
        </div>`
        )
        .join('')
    : '<div class="muted" style="font-size:12px;">凭据库为空，可在上方批量导入。</div>';

  openModal(
    '账号凭据库（邮箱 / 密码 / 2FA / 取码链接）',
    `<form id="vaultImportForm">
      <label><span>批量粘贴（每行一条：<code>账号----密码----2FA密钥----邮箱验证码链接</code>，本机 0600 权限存储）</span>
        <textarea id="viText" placeholder="user@icloud.com----pass-123----JBSWY3DPEHPK3PXP----https://mail.example.com/code?email=user@icloud.com" required></textarea>
      </label>
      <div class="btn-row" style="justify-content:flex-end;margin-top:10px;">
        <button type="button" class="btn btn-secondary" id="viCancel">关闭</button>
        <button type="submit" class="btn btn-primary">解析并保存</button>
      </div>
    </form>
    <div style="border-top:1px solid var(--border);padding-top:10px;margin-top:6px;">
      <strong style="font-size:13px;">已保存账号（${state.vaultList.length}）</strong>
      <div class="events-list">${rows}</div>
    </div>`,
    (root) => {
      root.querySelector('#viCancel').addEventListener('click', closeModal);
      root.querySelector('#vaultImportForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const res = await api('/api/vault/import', {
            method: 'POST',
            body: { text: root.querySelector('#viText').value },
          });
          const skipCnt = res.skipped_count ?? (res.errors?.length || 0);
          const errNote = skipCnt ? `（已跳过 ${skipCnt} 行无法识别或无邮箱的内容）` : '';
          showToast(`成功保存 ${res.imported_count} 条账号凭据${errNote}`);
          await Promise.all([loadVaultList(), loadAccounts()]);
          openVaultManagerModal();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      root.querySelectorAll('button[data-vact]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const email = btn.dataset.email;
          if (btn.dataset.vact === 'edit') {
            await openVaultEditModal(email);
          } else if (btn.dataset.vact === 'use') {
            await loadVaultEntryIntoWorkspace(email);
            closeModal();
            switchTab('workspace');
            showToast(`已载入 ${email} 的凭据到工作台`);
          } else if (btn.dataset.vact === 'del') {
            if (!confirm(`确认删除已保存凭据 ${email}？`)) return;
            await api(`/api/vault/${encodeURIComponent(email)}`, { method: 'DELETE' });
            if (state.activeVault?.email?.toLowerCase() === email.toLowerCase()) {
              state.activeVault = null;
              state.lastEmailCode = '';
            }
            await Promise.all([loadVaultList(), loadAccounts()]);
            openVaultManagerModal();
          }
        });
      });
    }
  );
}

async function openVaultEditModal(email) {
  let entry = null;
  try {
    const res = await api(`/api/vault/${encodeURIComponent(email)}`);
    entry = res.entry || null;
  } catch (err) {
    if (err.status !== 404) {
      showToast(err.message, true);
      return;
    }
  }
  const passHint = entry?.password ? '已保存（留空保持原密码）' : '未保存，可直接输入';
  const totpHint = entry?.totp_secret ? '已保存（留空保持原密钥）' : '未保存，可粘贴 Base32 或 otpauth://';
  openModal(
    `编辑凭据 — ${email}`,
    `<form id="vaultEditForm" class="assistant-stack">
      <label><span>密码</span>
        <input id="vePass" type="password" autocomplete="new-password" placeholder="${passHint}">
      </label>
      ${entry?.password ? `<label class="inline-check"><input id="veClearPass" type="checkbox"><span>清空已保存密码</span></label>` : ''}
      <label><span>2FA (TOTP) 密钥</span>
        <input id="veTotp" type="text" autocomplete="off" spellcheck="false" placeholder="${totpHint}">
      </label>
      ${entry?.totp_secret ? `<label class="inline-check"><input id="veClearTotp" type="checkbox"><span>清空已保存 2FA 密钥</span></label>` : ''}
      <label><span>邮箱验证码提取链接</span>
        <input id="veUrl" type="url" value="${escapeHtml(entry?.email_code_url || '')}" placeholder="https://mail.example.com/code?email=...">
      </label>
      ${entry?.email_code_url ? `<label class="inline-check"><input id="veClearUrl" type="checkbox"><span>清空取码链接</span></label>` : ''}
      <label><span>备注</span>
        <input id="veNote" type="text" value="${escapeHtml(entry?.note || '')}" placeholder="可选备注">
      </label>
      <div class="btn-row" style="justify-content:flex-end;margin-top:10px;">
        <button type="button" class="btn btn-secondary" id="veCancel">返回列表</button>
        <button type="submit" class="btn btn-primary">保存修改</button>
      </div>
    </form>`,
    (root) => {
      root.querySelector('#veCancel').addEventListener('click', openVaultManagerModal);
      root.querySelector('#vaultEditForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const res = await api(`/api/vault/${encodeURIComponent(email)}`, {
            method: 'PATCH',
            body: {
              password: root.querySelector('#vePass').value || null,
              totp_secret: root.querySelector('#veTotp').value.trim() || null,
              email_code_url: root.querySelector('#veUrl').value.trim(),
              note: root.querySelector('#veNote').value.trim(),
              clear_password: Boolean(root.querySelector('#veClearPass')?.checked),
              clear_totp: Boolean(root.querySelector('#veClearTotp')?.checked),
              clear_email_code_url: Boolean(root.querySelector('#veClearUrl')?.checked),
            },
          });
          if (state.activeVault?.email?.toLowerCase() === email.toLowerCase()) {
            state.activeVault = res.entry;
            renderActiveVaultBox();
          }
          if (state.drawer.vaultLoadedFor?.toLowerCase() === email.toLowerCase()) {
            state.drawer.vaultEntry = res.entry;
          }
          showToast(`已更新 ${email} 的凭据`);
          await Promise.all([loadVaultList(), loadAccounts()]);
          openVaultManagerModal();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  );
}

// ---- Login Workspace & noVNC ----
function setOverlayLoading(title, activeStep = 1) {
  const overlay = $('vncOverlay');
  if (!overlay) return;
  const steps = [
    '1. 向 CPA 申请隔离代理 OAuth 会话',
    '2. 启动 Xvfb 虚拟显示与 Camoucat 指纹内核',
    '3. 建立 noVNC 实时浏览器画面流',
  ];
  overlay.innerHTML = `
    <div class="spinner-lg"></div>
    <div style="font-size:15px;font-weight:600;">${escapeHtml(title)}</div>
    <ul class="launch-steps">
      ${steps
        .map((txt, idx) => {
          const stepNum = idx + 1;
          const cls = stepNum < activeStep ? 'done' : stepNum === activeStep ? 'active' : '';
          const icon = stepNum < activeStep ? '✓' : stepNum === activeStep ? '●' : '○';
          return `<li class="${cls}">${icon} ${escapeHtml(txt)}</li>`;
        })
        .join('')}
    </ul>`;
  overlay.classList.remove('hidden');
}

function setOverlayMessage(msg) {
  const overlay = $('vncOverlay');
  if (!overlay) return;
  overlay.innerHTML = `<div>${escapeHtml(msg)}</div>`;
  overlay.classList.remove('hidden');
}

function applyVncZoom() {
  const stage = $('vncContainer');
  const viewport = $('vncViewport');
  const modeBtn = $('wsZoomModeBtn');
  if (!stage || !viewport || !modeBtn) return;

  if (state.zoomMode === 'fit') {
    stage.classList.add('mode-fit');
    stage.classList.remove('mode-zoom');
    viewport.style.zoom = '';
    viewport.style.transform = '';
    modeBtn.textContent = '铺满';
    if (state.rfb) state.rfb.scaleViewport = true;
  } else {
    stage.classList.remove('mode-fit');
    stage.classList.add('mode-zoom');
    const factor = state.zoomPct / 100;
    if ('zoom' in viewport.style) {
      viewport.style.zoom = String(factor);
      viewport.style.transform = '';
    } else {
      viewport.style.transform = `scale(${factor})`;
    }
    modeBtn.textContent = `${state.zoomPct}%`;
    if (state.rfb) state.rfb.scaleViewport = false;
  }
}

function adjustZoom(deltaPct) {
  if (state.zoomMode === 'fit') {
    state.zoomMode = 'manual';
    state.zoomPct = Math.max(50, Math.min(250, 100 + deltaPct));
  } else {
    state.zoomPct = Math.max(50, Math.min(250, state.zoomPct + deltaPct));
  }
  applyVncZoom();
}

let wsLatencyTimer = null;
function stopWsLatencyTimer() {
  if (wsLatencyTimer) {
    clearInterval(wsLatencyTimer);
    wsLatencyTimer = null;
  }
  const pill = $('wsLatencyPill');
  if (pill) pill.classList.add('hidden');
}

async function pollWsLatency() {
  const pill = $('wsLatencyPill');
  const s = state.activeSession;
  if (!pill || !s || !s.proxy_id || !['starting', 'awaiting_login'].includes(s.status)) {
    if (pill) pill.classList.add('hidden');
    return;
  }
  try {
    const res = await api(`/api/proxies/${encodeURIComponent(s.proxy_id)}/latency`);
    const ms = res.latency_ms;
    pill.classList.remove('hidden');
    if (res.ok && ms != null) {
      const cls = ms < 300 ? 'pill-ok' : ms < 800 ? 'pill-warn' : 'pill-danger';
      pill.className = `pill ${cls} pill-xs`;
      pill.textContent = `${ms}ms`;
      pill.title = `当前出口实时延迟: ${ms}ms（HTTP ${res.status_code ?? '-'}）`;
    } else {
      pill.className = 'pill pill-danger pill-xs';
      pill.textContent = '超时/异常';
      pill.title = res.error || '测速失败';
    }
  } catch {
    pill.classList.remove('hidden');
    pill.className = 'pill pill-danger pill-xs';
    pill.textContent = '测速失败';
  }
}

function ensureWsLatencyTimer() {
  const s = state.activeSession;
  if (!s || !s.proxy_id || !['starting', 'awaiting_login'].includes(s.status)) {
    stopWsLatencyTimer();
    return;
  }
  if (!wsLatencyTimer) {
    pollWsLatency();
    wsLatencyTimer = setInterval(pollWsLatency, 5000);
  }
}

async function startLoginFlow(payload) {
  const proxyObj = state.proxies.find((p) => p.id === payload.proxy_id);
  state.launching = {
    mode: payload.mode,
    cpaName: payload.cpa_name || null,
    proxyLabel: proxyObj ? proxyObj.label : payload.proxy_id,
    error: null,
  };
  switchTab('workspace');
  renderWorkspace();
  setOverlayLoading('正在启动隔离浏览器与虚拟显示…', 2);

  try {
    const res = await api('/api/login/start', { method: 'POST', body: payload });
    state.launching = null;
    state.activeSession = res.session;
    renderWorkspace();
    startSessionPolling();
    ensureWsLatencyTimer();
  } catch (err) {
    if (err?.code === 'login_busy') {
      state.launching = null;
      renderWorkspace();
      openModal(
        '检测到进行中的登录会话',
        `<div style="font-size:13px;line-height:1.6;">
          <p class="muted" style="margin:0 0 12px;">${escapeHtml(err.message)}</p>
          <p style="margin:0;">你可以关闭旧会话并立即启动本次登录，或回到当前正在进行的会话。</p>
          <div class="btn-row" style="justify-content:flex-end;margin-top:16px;">
            <button type="button" class="btn btn-secondary" id="busyKeepBtn">回到当前会话</button>
            <button type="button" class="btn btn-danger" id="busyReplaceBtn">关闭旧会话并继续</button>
          </div>
        </div>`,
        (root) => {
          root.querySelector('#busyKeepBtn').addEventListener('click', async () => {
            closeModal();
            try {
              const act = await api('/api/login/active');
              if (act.session) {
                state.activeSession = act.session;
                renderWorkspace();
                startSessionPolling();
                ensureWsLatencyTimer();
              }
            } catch {}
          });
          root.querySelector('#busyReplaceBtn').addEventListener('click', async () => {
            closeModal();
            await startLoginFlow({ ...payload, replace_active: true });
          });
        }
      );
      return;
    }
    state.launching = {
      ...state.launching,
      error: err.message,
    };
    renderWorkspace();
    showToast(err.message, true);
  }
}

function disconnectVnc() {
  if (state.rfb) {
    try { state.rfb.disconnect(); } catch {}
    state.rfb = null;
  }
  state.connectedSessionId = null;
  state.connectedVncToken = null;
}

let vncConnectSeq = 0;

function connectVnc(session) {
  if (!session || !session.vnc_ws_token) return;
  if (
    state.connectedSessionId === session.session_id &&
    state.connectedVncToken === session.vnc_ws_token &&
    state.rfb
  ) {
    return;
  }
  disconnectVnc();

  const seq = ++vncConnectSeq;
  const viewport = $('vncViewport');
  const overlay = $('vncOverlay');
  viewport.innerHTML = '';
  setOverlayLoading('正在加载远程画面组件并连接 noVNC…', 3);

  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${proto}//${location.host}/ws/vnc/${encodeURIComponent(session.session_id)}?token=${encodeURIComponent(session.vnc_ws_token)}`;

  loadRFB()
    .then((RFB) => {
      if (seq !== vncConnectSeq || !state.activeSession || state.activeSession.session_id !== session.session_id) {
        return;
      }
      setOverlayLoading('正在连接 noVNC 浏览器画面…', 3);
      const rfb = new RFB(viewport, wsUrl, { wsProtocols: ['binary'] });
      rfb.scaleViewport = state.zoomMode === 'fit';
      rfb.resizeSession = false;
      rfb.background = '#020617';

      rfb.addEventListener('connect', () => {
        overlay.classList.add('hidden');
        applyVncZoom();
      });
      rfb.addEventListener('disconnect', (ev) => {
        if (state.activeSession && ['awaiting_login', 'starting'].includes(state.activeSession.status)) {
          setOverlayMessage(ev.detail?.clean ? 'noVNC 连接已断开，点击右上角「重连」恢复' : 'noVNC 连接中断，可点击「重连」恢复');
        }
        state.connectedSessionId = null;
        state.connectedVncToken = null;
        state.rfb = null;
      });

      state.rfb = rfb;
      state.connectedSessionId = session.session_id;
      state.connectedVncToken = session.vnc_ws_token;
      applyVncZoom();
    })
    .catch((err) => {
      if (seq !== vncConnectSeq) return;
      setOverlayMessage(`加载 noVNC 组件失败：${err?.message || err}，请刷新页面重试`);
    });
}

function isSessionInteractive(s) {
  return Boolean(s && ['starting', 'awaiting_login', 'callback_captured', 'exchanging', 'reconciling'].includes(s.status));
}

function updateSidebarControls() {
  const canInteract = isSessionInteractive(state.activeSession);
  if ($('wsPasteBtn')) $('wsPasteBtn').disabled = !canInteract;
  if ($('wsCallbackBtn')) $('wsCallbackBtn').disabled = !canInteract;
  if ($('totpFillBtn')) $('totpFillBtn').disabled = !(canInteract && state.totp.code);
  if ($('totpCopyBtn')) $('totpCopyBtn').disabled = !state.totp.code;
  if ($('wsRotateFpBtn')) {
    const canRotate = Boolean(
      state.activeSession &&
      ['starting', 'awaiting_login', 'error'].includes(state.activeSession.status) &&
      !state.busy.rotatingWorkspaceFp
    );
    $('wsRotateFpBtn').disabled = !canRotate;
  }
  renderActiveVaultBox();
}

function formatTotpDisplay(code) {
  if (!code) return '--- ---';
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

function stopTotpTimer() {
  if (state.totp.timer) {
    clearInterval(state.totp.timer);
    state.totp.timer = null;
  }
}

function renderTotpBox() {
  const { code, remaining, period } = state.totp;
  $('totpCodeDisplay').textContent = formatTotpDisplay(code);
  const cd = $('totpCountdown');
  const bar = $('totpBar');
  if (!code) {
    cd.textContent = '--s';
    cd.className = 'pill pill-muted';
    bar.style.width = '0%';
    bar.classList.remove('expiring');
  } else {
    const pct = Math.max(0, Math.min(100, Math.round((remaining / Math.max(1, period)) * 100)));
    cd.textContent = `${remaining}s`;
    const expiring = remaining <= 4;
    cd.className = `pill ${expiring ? 'pill-warn' : 'pill-info'}`;
    bar.style.width = `${pct}%`;
    bar.classList.toggle('expiring', expiring);
  }
  updateSidebarControls();
}

async function refreshTotpCode() {
  const secret = ($('totpSecretInput')?.value || '').trim();
  const errEl = $('totpError');
  if (!secret) {
    stopTotpTimer();
    state.totp.code = '';
    state.totp.remaining = 0;
    $('totpLabel').textContent = '等待输入 2FA 密钥';
    errEl.classList.add('hidden');
    renderTotpBox();
    return;
  }
  if (state.totp.fetching) return;
  state.totp.fetching = true;
  try {
    const data = await api('/api/tools/totp', { method: 'POST', body: { secret } });
    errEl.classList.add('hidden');
    state.totp.code = data.code;
    state.totp.remaining = data.remaining_sec;
    state.totp.period = data.period;
    $('totpLabel').textContent = data.label || `${data.algorithm} · ${data.digits} 位`;
    renderTotpBox();
    if (!state.totp.timer) {
      state.totp.timer = setInterval(() => {
        if (!state.totp.code) {
          stopTotpTimer();
          return;
        }
        state.totp.remaining -= 1;
        if (state.totp.remaining <= 0) {
          refreshTotpCode();
        } else {
          renderTotpBox();
        }
      }, 1000);
    }
  } catch (err) {
    stopTotpTimer();
    state.totp.code = '';
    state.totp.remaining = 0;
    $('totpLabel').textContent = '密钥格式无效';
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
    renderTotpBox();
  } finally {
    state.totp.fetching = false;
  }
}

async function copyTextWithFallback(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  document.body.removeChild(ta);
  if (!ok) throw new Error('浏览器拒绝复制，请手动选择验证码');
}

function renderWorkspace() {
  const s = state.activeSession;
  const launching = state.launching;
  const activeStatuses = ['starting', 'awaiting_login', 'callback_captured', 'exchanging', 'reconciling', 'conflict'];
  const isActive = Boolean((s && activeStatuses.includes(s.status)) || (launching && !launching.error));
  $('activeSessionDot').classList.toggle('hidden', !isActive);
  updateSidebarControls();
  if (s && ['starting', 'awaiting_login'].includes(s.status) && !launching) {
    ensureWsLatencyTimer();
  } else {
    stopWsLatencyTimer();
  }

  if (launching) {
    $('workspaceEmpty').classList.add('hidden');
    $('workspaceActive').classList.remove('hidden');
    const badge = $('wsStatusBadge');
    badge.textContent = launching.error ? '启动失败' : '启动中';
    badge.className = `pill ${launching.error ? 'pill-danger' : 'pill-info'}`;
    $('wsSessionMeta').textContent = `模式：${launching.mode === 'siwc_bind' ? `SIWC 绑定 (${launching.cpaName})` : launching.mode === 'relogin' ? `定向续登 (${launching.cpaName})` : '新增干净登录'} · 出口：${launching.proxyLabel}`;
    $('wsConflictBox').classList.add('hidden');
    $('wsPageTabs').innerHTML = '';
    const errBox = $('wsErrorBox');
    if (launching.error) {
      errBox.textContent = launching.error;
      errBox.classList.remove('hidden');
      setOverlayMessage(`启动失败：${launching.error}`);
    } else {
      errBox.classList.add('hidden');
    }
    return;
  }

  if (!s) {
    $('workspaceEmpty').classList.remove('hidden');
    $('workspaceActive').classList.add('hidden');
    disconnectVnc();
    return;
  }

  $('workspaceEmpty').classList.add('hidden');
  $('workspaceActive').classList.remove('hidden');

  const statusLabels = {
    starting: ['启动中', 'pill-info'],
    awaiting_login: ['等待你在画面中完成登录', 'pill-warn'],
    callback_captured: ['已捕获 OAuth 回调', 'pill-info'],
    exchanging: ['CPA 正在通过代理换取 Token…', 'pill-info'],
    reconciling: ['正在归档隔离指纹与 Profile…', 'pill-info'],
    done: ['登录成功并已完成隔离', 'pill-ok'],
    conflict: ['检测到同账号已存在隔离 Profile', 'pill-warn'],
    error: ['登录失败', 'pill-danger'],
    cancelled: ['已取消', 'pill-muted'],
  };
  const [label, cls] = statusLabels[s.status] || [s.status, 'pill-muted'];
  const badge = $('wsStatusBadge');
  badge.textContent = label;
  badge.className = `pill ${cls}`;

  const proxyObj = state.proxies.find((p) => p.id === s.proxy_id);
  const osLabel = s.os_family ? ` · ${s.os_family}` : '';
  const gpuLabel = s.identity_summary?.webgl_renderer ? ` · ${s.identity_summary.webgl_renderer.slice(0, 28)}` : '';
  $('wsSessionMeta').textContent = `模式：${s.mode === 'siwc_bind' ? `SIWC 绑定 (${s.target_cpa_name})` : s.mode === 'relogin' ? `定向续登 (${s.target_cpa_name})` : '新增干净登录'} · 出口：${proxyObj ? proxyObj.label : s.proxy_id}${osLabel}${gpuLabel}`;

  const conflictBox = $('wsConflictBox');
  if (s.status === 'conflict') {
    $('wsConflictText').textContent = `CPA 账号 ${s.result_cpa_name || ''} 已绑定本地隔离记录 (${s.conflict_existing_key})，请选择保留旧指纹还是替换为本次新指纹。`;
    conflictBox.classList.remove('hidden');
  } else {
    conflictBox.classList.add('hidden');
  }

  const errBox = $('wsErrorBox');
  if (s.status === 'error' && s.error) {
    errBox.textContent = s.error;
    errBox.classList.remove('hidden');
  } else {
    errBox.classList.add('hidden');
  }

  const tabsEl = $('wsPageTabs');
  tabsEl.innerHTML = (s.pages || [])
    .map(
      (pg) =>
        `<button type="button" class="btn btn-secondary btn-sm" data-pidx="${pg.index}">${escapeHtml(pg.title || pg.url || `窗口 ${pg.index + 1}`)}</button>`
    )
    .join('');
  tabsEl.querySelectorAll('button[data-pidx]').forEach((btn) => {
    btn.addEventListener('click', () =>
      api(`/api/login/${encodeURIComponent(s.session_id)}/focus`, {
        method: 'POST',
        body: { index: Number(btn.dataset.pidx) },
      }).catch((e) => showToast(e.message, true))
    );
  });

  if (['awaiting_login', 'callback_captured', 'exchanging'].includes(s.status)) {
    connectVnc(s);
  } else if (['done', 'error', 'cancelled', 'conflict'].includes(s.status)) {
    disconnectVnc();
    setOverlayMessage(label);
  }
}

async function watchAutoIdentityCheck(session) {
  if (!session || !session.auto_check_job_id) return;
  if (state.watchedAutoJobs.has(session.auto_check_job_id)) return;
  state.watchedAutoJobs.add(session.auto_check_job_id);
  const jobId = session.auto_check_job_id;
  state.busy.checkingAccountKey = session.result_account_key || null;
  renderAccounts();
  showToast('登录成功！已自动启动指纹自检，请稍候…');
  try {
    const doneJob = await pollJobUntilDone(jobId);
    const r = doneJob.result || {};
    showToast(`自动指纹自检完成：${r.status || 'done'}（WebRTC 泄漏：${r.webrtc_leak ? '是' : '否'}）`, r.status === 'fail');
  } catch (err) {
    showToast(`自动指纹自检异常：${err.message}`, true);
  } finally {
    state.busy.checkingAccountKey = null;
    await loadAccounts();
  }
}

function startSessionPolling() {
  clearInterval(state.pollTimer);
  state.pollTimer = setInterval(async () => {
    if (!state.activeSession) {
      clearInterval(state.pollTimer);
      return;
    }
    try {
      const res = await api(`/api/login/${encodeURIComponent(state.activeSession.session_id)}`);
      const prevStatus = state.activeSession.status;
      state.activeSession = res.session;
      renderWorkspace();
      if (prevStatus !== res.session.status && res.session.status === 'done') {
        const doneSess = res.session;
        showToast(`登录完成！已归档账号 ${doneSess.result_cpa_name || ''}`);
        await Promise.all([loadAccounts(), loadProxies()]);
        clearInterval(state.pollTimer);
        if (doneSess.auto_check_job_id) {
          watchAutoIdentityCheck(doneSess);
        }
        if (
          doneSess.mode === 'new' &&
          doneSess.result_cpa_name &&
          doneSess.proxy_id &&
          state.settings?.auto_siwc_on_new
        ) {
          showToast(`新号 ${doneSess.result_cpa_name} 已归档，正在自动拉起 SIWC 绑定…`);
          await startLoginFlow({
            mode: 'siwc_bind',
            cpa_name: doneSess.result_cpa_name,
            proxy_id: doneSess.proxy_id,
          });
        }
      } else if (['error', 'cancelled'].includes(res.session.status)) {
        clearInterval(state.pollTimer);
      }
    } catch {
      clearInterval(state.pollTimer);
    }
  }, 1500);
}

async function pollJobUntilDone(jobId) {
  while (true) {
    await new Promise((r) => setTimeout(r, 1500));
    const res = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
    if (res.job.status !== 'running') return res.job;
  }
}

// ---- Environment & Settings ----
async function loadHealthAndSettings() {
  const [health, settings] = await Promise.all([api('/api/health'), api('/api/settings')]);
  state.settings = settings;

  const env = health.environment || {};
  const pw = health.prewarm || {};
  const cards = [
    { name: 'CLIProxyAPI v8', ok: health.cpa?.ok, info: health.cpa?.ok ? `已连接 (${health.cpa.server_id || 'ok'})` : health.cpa?.error || '未连接' },
    { name: '浏览器预热池', ok: pw.enabled ? pw.ready : false, info: !pw.enabled ? '未启用' : pw.ready ? '已就绪（点击登录秒开显示）' : pw.warming ? '正在预热 Xvfb 与内核…' : '待预热' },
    { name: 'Xvfb 虚拟显示', ok: env.xvfb?.ok, info: env.xvfb?.path || '未安装（Ubuntu 运行 install-ubuntu.sh）' },
    { name: 'x11vnc', ok: env.x11vnc?.ok, info: env.x11vnc?.path || '未安装' },
    { name: 'openbox 窗口管理', ok: env.openbox?.ok, info: env.openbox?.path || '可选（建议安装以支持弹窗）' },
    { name: 'Camoucat / Camoufox', ok: env.camoucat?.ok && env.camoucat?.binary_ok, info: env.camoucat?.binary_path || (env.camoucat?.ok ? '包已装但浏览器未 fetch' : '未安装') },
    { name: 'fpgen & Playwright', ok: env.fpgen?.ok && env.playwright?.ok, info: env.fpgen?.ok && env.playwright?.ok ? '就绪' : '缺少 Python 依赖' },
    { name: 'GeoIP 数据库', ok: env.geoip_db?.ok, info: env.geoip_db?.ok ? '就绪' : '需执行 camoucat fetch' },
  ];

  $('healthGrid').innerHTML = cards
    .map(
      (c) => `
      <div class="health-card">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
          <strong>${escapeHtml(c.name)}</strong>
          <span class="pill ${c.ok ? 'pill-ok' : 'pill-warn'}">${c.ok ? '正常' : '缺失'}</span>
        </div>
        <div class="muted" style="font-size:12px;word-break:break-all;">${escapeHtml(c.info)}</div>
      </div>`
    )
    .join('');

  $('cfgCpaUrl').value = settings.cpa_base_url || '';
  $('cfgCpaKey').value = '';
  $('cfgCpaKey').placeholder = settings.cpa_management_key_set
    ? `已配置 (${settings.cpa_management_key_masked})，留空不修改`
    : '请输入 CPA Management Key';
  $('cfgDefaultOs').value = settings.default_os || 'macos';
  $('cfgWidth').value = settings.display_width || 1280;
  $('cfgHeight').value = settings.display_height || 820;
  $('cfgScoreUrl').value = settings.score_url || '';
  $('cfgIdentityUrl').value = settings.identity_check_url || '';
  if ($('cfgAutoIdentityCheck')) $('cfgAutoIdentityCheck').checked = settings.auto_identity_check_on_new !== false;
  if ($('cfgEnableWsOnNew')) $('cfgEnableWsOnNew').checked = settings.enable_websockets_on_new !== false;
  if ($('cfgAutoSiwcOnNew')) $('cfgAutoSiwcOnNew').checked = Boolean(settings.auto_siwc_on_new);
  if ($('cfgAutoProbe')) $('cfgAutoProbe').checked = settings.auto_probe_on_add !== false;
  if ($('cfgPrewarmWorker')) $('cfgPrewarmWorker').checked = settings.prewarm_browser_worker !== false;
  if ($('cfgAutoPrune')) $('cfgAutoPrune').checked = Boolean(settings.auto_prune_missing_accounts);
}

async function loadSafetyAudit() {
  const bar = $('antiBanSafetyBar');
  if (!bar) return;
  try {
    const audit = await api('/api/safety/audit');
    state.safetyAudit = audit;
    renderSafetyAudit();
  } catch {
    bar.classList.add('hidden');
  }
}

function renderSafetyAudit() {
  const bar = $('antiBanSafetyBar');
  const audit = state.safetyAudit;
  if (!bar || !audit) return;
  bar.classList.remove('hidden');
  const issues = audit.issues || [];
  bar.classList.toggle('safety-ok', issues.length === 0);
  if (!issues.length) {
    bar.innerHTML = `
      <div class="safety-audit-list">
        <div class="safety-audit-item">
          <span class="pill pill-ok pill-xs">防封控已加固</span>
          <span class="muted">降权不强拆粘性、静置隔离舱与周额度软熔断已启用，且存量账号均已开启 WebSockets。</span>
        </div>
      </div>
      <div class="btn-row">
        <button type="button" class="btn btn-ghost btn-sm" id="viewCpaSafetyYamlBtn">查看 CPA 防连坐配置</button>
      </div>`;
  } else {
    const itemsHtml = issues.slice(0, 4).map((it) => {
      const cls = it.severity === 'high' ? 'pill-danger' : 'pill-warn';
      return `<div class="safety-audit-item"><span class="pill ${cls} pill-xs">${it.severity === 'high' ? '高危' : '提示'}</span><strong>${escapeHtml(it.title)}</strong></div>`;
    }).join('');
    bar.innerHTML = `
      <div class="safety-audit-list">${itemsHtml}</div>
      <div class="btn-row">
        ${audit.auto_fixable_count > 0 ? `<button type="button" class="btn btn-primary btn-sm" id="applySafetyDefaultsBtn">一键加固 &amp; 补齐 WS</button>` : ''}
        <button type="button" class="btn btn-secondary btn-sm" id="viewCpaSafetyYamlBtn">查看 CPA 防连坐配置</button>
      </div>`;
  }
  bar.querySelector('#viewCpaSafetyYamlBtn')?.addEventListener('click', () => {
    openModal(
      '推荐 CPA config.yaml 防连坐路由配置',
      `<div style="font-size:13px;line-height:1.55;">
        <p class="muted" style="margin:0 0 8px;">将以下片段写入 <code>/home/ubuntu/cliproxyapi/config.yaml</code> 并重启 <code>cliproxyapi.service</code>，可彻底杜绝半截对话跨号接力连坐：</p>
        <pre style="margin:0;padding:12px;border-radius:8px;background:var(--bg);border:1px solid var(--border);font-size:12px;overflow:auto;">${escapeHtml(audit.recommended_cpa_yaml || '')}</pre>
      </div>`
    );
  });
  bar.querySelector('#applySafetyDefaultsBtn')?.addEventListener('click', async () => {
    const btn = bar.querySelector('#applySafetyDefaultsBtn');
    if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner-sm"></span> 加固中…'; }
    try {
      const res = await api('/api/safety/apply', { method: 'POST' });
      state.safetyAudit = res.audit;
      const wsUpd = res.websockets?.updated ?? 0;
      showToast(`防封控默认策略已加固，已补齐 ${wsUpd} 个账号的 WebSockets`);
      renderSafetyAudit();
      await loadAccounts();
    } catch (err) {
      showToast(`加固失败：${err.message}`, true);
      if (btn) { btn.disabled = false; btn.textContent = '一键加固 & 补齐 WS'; }
    }
  });
}

async function bootstrapApp() {
  showAppShell();
  const [, , , , activeRes] = await Promise.all([
    loadProxies(),
    loadAccounts(),
    loadVaultList(),
    loadHealthAndSettings(),
    api('/api/login/active'),
  ]);
  loadCandyEval().catch(() => {});
  loadSafetyAudit().catch(() => {});
  if (activeRes.session) {
    state.activeSession = activeRes.session;
    renderWorkspace();
    if (['starting', 'awaiting_login', 'callback_captured', 'exchanging', 'reconciling'].includes(activeRes.session.status)) {
      startSessionPolling();
    }
  } else {
    renderWorkspace();
  }
}

function bindEvents() {
  $('authForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const tok = $('adminTokenInput').value.trim();
    if (!tok) return;
    state.token = tok;
    let check;
    try {
      check = await api('/api/auth/status');
    } catch {
      state.token = '';
      showAuthGate('Admin Token 验证失败');
      return;
    }
    if (!check.authenticated) {
      state.token = '';
      showAuthGate('Admin Token 错误');
      return;
    }
    storageSet(TOKEN_STORAGE_KEY, tok);
    try {
      await bootstrapApp();
    } catch (err) {
      if (err?.message !== 'Unauthorized') {
        showToast(`初始化页面失败：${err?.message || err}`, true);
      }
    }
  });

  $('logoutBtn').addEventListener('click', () => {
    storageRemove(TOKEN_STORAGE_KEY);
    state.token = '';
    clearInterval(state.pollTimer);
    stopTotpTimer();
    disconnectVnc();
    showAuthGate();
  });

  $('navTabs').querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  $('modalCloseBtn').addEventListener('click', closeModal);
  $('modalBackdrop').addEventListener('click', (e) => {
    if (e.target === $('modalBackdrop')) closeModal();
  });

  // Accounts toolbar filters, search, sort
  $('accountFilterPills')?.querySelectorAll('.filter-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.accountFilter = btn.dataset.filter || 'all';
      $('accountFilterPills').querySelectorAll('.filter-pill').forEach((b) => {
        b.classList.toggle('active', b === btn);
      });
      renderAccounts();
    });
  });
  $('accountSearchInput')?.addEventListener('input', (e) => {
    state.accountSearch = e.target.value || '';
    renderAccounts();
  });
  $('accountSortSelect')?.addEventListener('change', (e) => {
    state.accountSort = e.target.value || 'default';
    renderAccounts();
  });
  $('accountStats')?.querySelectorAll('.health-kpi[data-akpi]').forEach((card) => {
    card.addEventListener('click', () => {
      const f = card.dataset.akpi || 'all';
      state.accountFilter = f;
      $('accountFilterPills')?.querySelectorAll('.filter-pill').forEach((b) => {
        b.classList.toggle('active', b.dataset.filter === f);
      });
      renderAccounts();
    });
  });

  // Proxies toolbar filters, search, sort & KPI shortcuts
  $('proxyFilterPills')?.querySelectorAll('.filter-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.proxyFilter = btn.dataset.pfilter || 'all';
      $('proxyFilterPills').querySelectorAll('.filter-pill').forEach((b) => b.classList.toggle('active', b === btn));
      renderProxies();
    });
  });
  $('proxySearchInput')?.addEventListener('input', (e) => {
    state.proxySearch = e.target.value || '';
    renderProxies();
  });
  $('proxySortSelect')?.addEventListener('change', (e) => {
    state.proxySort = e.target.value || 'default';
    renderProxies();
  });
  $('proxyKpiGrid')?.querySelectorAll('.health-kpi[data-pkpi]').forEach((card) => {
    card.addEventListener('click', () => {
      const f = card.dataset.pkpi || 'all';
      state.proxyFilter = f;
      $('proxyFilterPills')?.querySelectorAll('.filter-pill').forEach((b) => b.classList.toggle('active', b.dataset.pfilter === f));
      renderProxies();
    });
  });

  // Slide-over Account Detail Drawer
  $('drawerCloseBtn')?.addEventListener('click', closeAccountDrawer);
  $('accountDrawerBackdrop')?.addEventListener('click', (e) => {
    if (e.target === $('accountDrawerBackdrop')) closeAccountDrawer();
  });
  $('drawerTabs')?.querySelectorAll('.drawer-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (!state.drawer.cpaName) return;
      openAccountDrawer(state.drawer.cpaName, btn.dataset.dtab || 'overview');
    });
  });

  // Close floating row menu on outside click, scroll, resize, or Escape
  document.addEventListener('click', () => closeRowMenu());
  window.addEventListener('resize', () => closeRowMenu());
  window.addEventListener('scroll', () => closeRowMenu(), true);
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (state.openMenuFor) {
      closeRowMenu();
    } else if (!$('modalBackdrop').classList.contains('hidden')) {
      closeModal();
    } else if (state.drawer.cpaName) {
      closeAccountDrawer();
    }
  });

  $('pruneMissingBtn').addEventListener('click', async () => {
    if (!confirm('确认一键清理所有已在 CPA 中移除的本地隔离记录（含旧指纹和 Profile）？')) return;
    try {
      const res = await api('/api/accounts/prune-missing', { method: 'POST' });
      showToast(`已清理 ${res.deleted_count} 条已移除账号的本地记录`);
      await Promise.all([loadAccounts(), loadProxies()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });
  $('openVaultModalBtn').addEventListener('click', openVaultManagerModal);
  $('wsOpenVaultBtn').addEventListener('click', openVaultManagerModal);
  $('checkAuthBtn')?.addEventListener('click', async () => {
    const btn = $('checkAuthBtn');
    btn.disabled = true;
    const oldText = btn.textContent;
    btn.innerHTML = '<span class="spinner-sm"></span> 检测中…';
    try {
      const res = await api('/api/accounts/check-auth', { method: 'POST' });
      const c = res.counts || {};
      showToast(`登录态检测完成：有效 ${c.ok ?? 0} · 需续登 ${c.requires_sign_in ?? 0} · 异常 ${c.error ?? 0}`);
      await loadAccounts();
    } catch (err) {
      showToast(`检测登录态失败：${err.message}`, true);
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
  });
  $('refreshAccountsBtn').addEventListener('click', () => loadAccounts().then(() => showToast('账号列表已刷新')));
  $('openNewLoginBtn').addEventListener('click', () => openBindOrLoginModal('new'));
  $('workspaceStartBtn').addEventListener('click', () => openBindOrLoginModal('new'));

  $('wsVaultSelect').addEventListener('change', (e) => {
    loadVaultEntryIntoWorkspace(e.target.value).catch((err) => showToast(err.message, true));
  });

  $('wsVaultParseBtn').addEventListener('click', async () => {
    const raw = $('wsVaultRawInput').value.trim();
    if (!raw) return;
    try {
      const parsed = await api('/api/vault/parse', { method: 'POST', body: { text: raw } });
      if (!parsed.entries?.length) {
        const msg = parsed.errors?.[0]?.error || '未解析到有效凭据';
        showToast(msg, true);
        return;
      }
      const entry = parsed.entries[0];
      state.activeVault = entry;
      state.lastEmailCode = '';
      if (entry.totp_secret) {
        $('totpSecretInput').value = entry.totp_secret;
        refreshTotpCode();
      }
      if ($('wsVaultAutoSave').checked) {
        await api('/api/vault/import', { method: 'POST', body: { text: raw } });
        await Promise.all([loadVaultList(), loadAccounts()]);
      } else {
        renderActiveVaultBox();
      }
      $('wsVaultRawInput').value = '';
      showToast(`已解析 ${entry.email}${$('wsVaultAutoSave').checked ? ' 并保存到凭据库' : ''}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  const sendVaultText = async (text, label) => {
    if (!state.activeSession || !text) return;
    const pressEnter = $('wsPasteEnter').checked;
    try {
      await api(`/api/login/${encodeURIComponent(state.activeSession.session_id)}/paste`, {
        method: 'POST',
        body: { text, press_enter: pressEnter },
      });
      showToast(`已填入${label}${pressEnter ? '并回车' : ''}`);
    } catch (err) {
      showToast(err.message, true);
    }
  };
  $('wsFillEmailBtn').addEventListener('click', () => sendVaultText(state.activeVault?.email, '邮箱'));
  $('wsFillPassBtn').addEventListener('click', () => sendVaultText(state.activeVault?.password, '密码'));
  $('wsSyncTotpBtn').addEventListener('click', () => {
    if (!state.activeVault?.totp_secret) return;
    $('totpSecretInput').value = state.activeVault.totp_secret;
    refreshTotpCode();
    showToast('已同步 2FA 密钥到下方计算器');
  });
  $('wsFetchEmailCodeBtn').addEventListener('click', async () => {
    const url = state.activeVault?.email_code_url;
    if (!url || state.busy.fetchingEmailCode) return;
    state.busy.fetchingEmailCode = true;
    renderActiveVaultBox();
    try {
      const res = await api('/api/vault/fetch-email-code', {
        method: 'POST',
        body: { url, proxy_id: state.activeSession?.proxy_id || null },
      });
      if (res.ok && res.code) {
        state.lastEmailCode = res.code;
        showToast(`提取成功：${res.code}（字段 ${res.matched_field || 'auto'}）`);
      } else {
        state.lastEmailCode = '';
        showToast('接口返回成功但未找到验证码字段', true);
      }
    } catch (err) {
      state.lastEmailCode = '';
      showToast(err.message, true);
    } finally {
      state.busy.fetchingEmailCode = false;
      renderActiveVaultBox();
    }
  });
  $('wsEmailCodeFillBtn').addEventListener('click', () => sendVaultText(state.lastEmailCode, '邮箱验证码'));
  $('wsEmailCodeCopyBtn').addEventListener('click', async () => {
    if (!state.lastEmailCode) return;
    try {
      await copyTextWithFallback(state.lastEmailCode);
      showToast(`已复制邮箱验证码：${state.lastEmailCode}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('guardEnabledToggle').addEventListener('change', async (e) => {
    const enabled = e.target.checked;
    try {
      const snap = await api('/api/priority-guard/policy', {
        method: 'PUT',
        body: { enabled },
      });
      state.priorityGuard = snap;
      showToast(enabled ? '已开启 529 智能降权守护' : '已暂停 529 智能降权守护');
      await loadAccounts();
    } catch (err) {
      e.target.checked = !enabled;
      showToast(err.message, true);
    }
  });

  $('guardPollBtn').addEventListener('click', async () => {
    if (state.busy.pollingGuard) return;
    state.busy.pollingGuard = true;
    renderPriorityGuard();
    try {
      const snap = await api('/api/priority-guard/poll', { method: 'POST' });
      state.priorityGuard = snap;
      showToast(`巡检完成：窗口内 529 共 ${snap.total_hits_window ?? 0} 次`);
      await loadAccounts();
    } catch (err) {
      showToast(err.message, true);
    } finally {
      state.busy.pollingGuard = false;
      renderPriorityGuard();
    }
  });

  $('guardConfigBtn').addEventListener('click', openPriorityGuardModal);

  $('guardResetAllBtn').addEventListener('click', async () => {
    if (!confirm('确认清零所有未锁定账号的 529 计数，并恢复到起始优先级吗？')) return;
    try {
      const snap = await api('/api/priority-guard/reset', { method: 'POST', body: {} });
      state.priorityGuard = snap;
      showToast('已重置所有未锁定账号的 529 计数与优先级');
      await loadAccounts();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Unified Health Engine (audio probe + candy 1+2 + notifications)
  $('healthEnabledToggle')?.addEventListener('change', async (e) => {
    const enabled = e.target.checked;
    try {
      const snap = await api('/api/health-engine/policy', {
        method: 'PUT',
        body: { enabled },
      });
      state.healthEngine = snap;
      showToast(enabled ? '已开启定时健康巡检引擎' : '已切换为手动巡检模式');
      renderHealthEngine();
    } catch (err) {
      e.target.checked = !enabled;
      showToast(err.message, true);
    }
  });

  const triggerHealthRun = async (mode) => {
    try {
      const res = await api('/api/health-engine/run', {
        method: 'POST',
        body: { mode },
      });
      state.healthEngine = res.engine;
      renderHealthEngine();
      scheduleHealthPolling();
      showToast(mode === 'audio_only' ? '已启动全池音频探针巡检' : '已启动完整健康巡检（音频探针 + 糖果 1+2）');
    } catch (err) {
      showToast(err.message, true);
    }
  };
  $('healthAudioBtn')?.addEventListener('click', () => triggerHealthRun('audio_only'));
  $('healthRunBtn')?.addEventListener('click', () => triggerHealthRun('full'));
  $('healthConfigBtn')?.addEventListener('click', openHealthEngineModal);

  $('gotoHealthTabBtn')?.addEventListener('click', () => switchTab('health'));
  $('enableAllWsBtn')?.addEventListener('click', async () => {
    const btn = $('enableAllWsBtn');
    btn.disabled = true;
    const oldText = btn.textContent;
    btn.innerHTML = '<span class="spinner-sm"></span> 补齐中…';
    try {
      const res = await api('/api/accounts/enable-websockets', { method: 'POST' });
      showToast(`WebSockets 补齐完成：新开启 ${res.updated ?? 0} 个，已开启 ${res.already_enabled ?? 0} 个${res.errors?.length ? `（失败 ${res.errors.length}）` : ''}`);
      await Promise.all([loadAccounts(), loadSafetyAudit()]);
    } catch (err) {
      showToast(`补齐 WebSockets 失败：${err.message}`, true);
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
  });
  $('refreshQuotaBtn')?.addEventListener('click', async () => {
    const btn = $('refreshQuotaBtn');
    btn.disabled = true;
    const oldText = btn.textContent;
    btn.innerHTML = '<span class="spinner-sm"></span> 拉取中…';
    try {
      const res = await api('/api/accounts/refresh-quota', { method: 'POST' });
      showToast(`额度刷新完成：检测 ${res.checked ?? 0} 个 · 触发软刹车 ${res.throttled_count ?? 0} 个 · 需续登 ${res.counts?.requires_sign_in ?? 0} 个`);
      await loadAccounts();
    } catch (err) {
      showToast(`刷新额度失败：${err.message}`, true);
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
  });
  $('refreshHealthTabBtn')?.addEventListener('click', async () => {
    await Promise.all([loadAccounts(), loadCandyEval(), loadSafetyAudit()]);
    showToast('健康与降权状态已刷新');
  });
  $('candyRefreshBtn')?.addEventListener('click', () => loadCandyEval().then(() => showToast('降智测试结果已刷新')));
  $('candyClearBtn')?.addEventListener('click', async () => {
    if (!confirm('确认清空所有内置评测记录（糖果/画鹈鹕/音频/SIWC）吗？')) return;
    try {
      await api('/api/eval/records/all', { method: 'DELETE' });
      showToast('已清空评测记录');
      await loadCandyEval();
    } catch (err) {
      showToast(err.message, true);
    }
  });
  $('candyRunAllBtn')?.addEventListener('click', () => runCandyTest('candy', [], true));
  $('evalAudioAllBtn')?.addEventListener('click', () => runCandyTest('audio', [], true));
  $('candyPelicanAllBtn')?.addEventListener('click', () => runCandyTest('pelican', [], true));
  $('candySiwcAllBtn')?.addEventListener('click', () => runCandyTest('siwc', [], true));
  $('evalClearSelBtn')?.addEventListener('click', () => {
    state.evalSelected.clear();
    renderCandyEval();
  });
  $('evalSelectAllCb')?.addEventListener('change', (e) => {
    const q = (state.evalSearch || '').trim().toLowerCase();
    const visible = (state.candyEval?.accounts || []).filter((r) => {
      if (r.disabled || r.unavailable || r.missing_in_cpa) return false;
      if (!evalMatchesFilter(r, state.evalFilter)) return false;
      if (!q) return true;
      return [r.email, r.cpa_name, r.plan_type].filter(Boolean).join(' ').toLowerCase().includes(q);
    });
    if (e.target.checked) visible.forEach((r) => state.evalSelected.add(r.cpa_name));
    else visible.forEach((r) => state.evalSelected.delete(r.cpa_name));
    renderCandyEval();
  });
  $('healthProgToggleLogBtn')?.addEventListener('click', () => {
    healthLogExpanded = !healthLogExpanded;
    renderHealthProgress();
  });
  $('eventsHistoryToggleBtn')?.addEventListener('click', () => {
    eventsHistoryOpen = !eventsHistoryOpen;
    renderEventsHistory();
  });
  $('eventsHistoryTabs')?.querySelectorAll('.filter-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      eventsHistoryTab = btn.dataset.evtab || 'health';
      eventsHistoryOpen = true;
      $('eventsHistoryTabs').querySelectorAll('.filter-pill').forEach((b) => b.classList.toggle('active', b === btn));
      renderEventsHistory();
    });
  });
  $('evalFilterPills')?.querySelectorAll('.filter-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.evalFilter = btn.dataset.efilter || 'all';
      $('evalFilterPills').querySelectorAll('.filter-pill').forEach((b) => b.classList.toggle('active', b === btn));
      renderCandyEval();
    });
  });
  $('evalSearchInput')?.addEventListener('input', (e) => {
    state.evalSearch = e.target.value || '';
    renderCandyEval();
  });
  document.querySelectorAll('.health-kpi[data-hkpi]').forEach((card) => {
    card.addEventListener('click', () => {
      const f = card.dataset.hkpi || 'all';
      state.evalFilter = f;
      $('evalFilterPills')?.querySelectorAll('.filter-pill').forEach((b) => b.classList.toggle('active', b.dataset.efilter === f));
      renderCandyEval();
    });
  });
  $('candyCancelAllBtn')?.addEventListener('click', () => {
    cancelCandyTests([]);
  });

  $('probeAllBtn').addEventListener('click', async () => {
    if (state.busy.probeAll) return;
    const btn = $('probeAllBtn');
    state.busy.probeAll = true;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-sm"></span> 全量测活中…';
    renderProxies();
    showToast('正在批量测活所有 Clash 端口…');
    try {
      const res = await api('/api/proxies/probe', { method: 'POST', body: {} });
      showToast(`批量测活完成，共探测 ${res.probed_count} 条`);
    } catch (err) {
      showToast(err.message, true);
    } finally {
      state.busy.probeAll = false;
      btn.disabled = false;
      btn.textContent = '全量测活';
      await loadProxies();
    }
  });
  $('scoreBatchBtn').addEventListener('click', openBatchScoreModal);
  $('stopBatchScoreBtn').addEventListener('click', async () => {
    const job = state.busy.batchScoreJob;
    if (!job) return;
    try {
      await api(`/api/jobs/${encodeURIComponent(job.job_id)}/cancel`, { method: 'POST' });
      showToast('正在停止批量纯净度评分…');
    } catch (err) {
      showToast(err.message, true);
    }
  });
  $('discoverClashBtn').addEventListener('click', openDiscoverClashModal);
  $('openRangeImportBtn').addEventListener('click', openRangeImportModal);
  $('openYamlImportBtn').addEventListener('click', openYamlImportModal);
  $('openAddProxyBtn').addEventListener('click', () => openProxyEditModal(null));

  $('wsZoomOutBtn').addEventListener('click', () => adjustZoom(-10));
  $('wsZoomInBtn').addEventListener('click', () => adjustZoom(10));
  $('wsZoomModeBtn').addEventListener('click', () => {
    if (state.zoomMode === 'fit') {
      state.zoomMode = 'manual';
      state.zoomPct = 100;
    } else {
      state.zoomMode = 'fit';
    }
    applyVncZoom();
  });
  $('vncContainer').addEventListener(
    'wheel',
    (e) => {
      if (!(e.ctrlKey || e.metaKey)) return;
      e.preventDefault();
      adjustZoom(e.deltaY < 0 ? 10 : -10);
    },
    { passive: false }
  );

  $('wsFullscreenBtn').addEventListener('click', () => {
    const stage = $('vncContainer');
    if (document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    } else if (stage.requestFullscreen) {
      stage.requestFullscreen().catch((e) => showToast(`全屏失败: ${e.message}`, true));
    }
  });

  $('wsRotateFpBtn').addEventListener('click', () => {
    if (!state.activeSession) return;
    const s = state.activeSession;
    const curOs = s.os_family || state.settings?.default_os || 'macos';
    openModal(
      '更换指纹并重启隔离浏览器',
      `<form id="wsRotateFpForm">
        <div class="muted" style="font-size:13px;">
          若当前指纹无法通过 Cloudflare 验证循环，可在此立即生成全新指纹并重启浏览器（保持同一 Clash 出口不变）。
          ${s.mode === 'relogin' ? '<br><strong>提示：定向续登模式会清空该账号旧 Profile。</strong>' : ''}
        </div>
        <label style="margin-top:8px;"><span>新指纹系统类型</span>
          <select id="wsRotateOsSelect">
            <option value="macos" ${curOs === 'macos' ? 'selected' : ''}>macOS（推荐）</option>
            <option value="windows" ${curOs === 'windows' ? 'selected' : ''}>Windows</option>
          </select>
        </label>
        <div class="btn-row" style="justify-content:flex-end;margin-top:12px;">
          <button type="button" class="btn btn-secondary" id="wsRotateCancel">取消</button>
          <button type="submit" class="btn btn-primary">立即换指纹重开</button>
        </div>
      </form>`,
      (root) => {
        root.querySelector('#wsRotateCancel').addEventListener('click', closeModal);
        root.querySelector('#wsRotateFpForm').addEventListener('submit', async (e) => {
          e.preventDefault();
          const targetOs = root.querySelector('#wsRotateOsSelect').value;
          closeModal();
          state.busy.rotatingWorkspaceFp = true;
          updateSidebarControls();
          disconnectVnc();
          $('wsErrorBox')?.classList.add('hidden');
          setOverlayLoading('正在更换新指纹并重启隔离浏览器…', 2);
          try {
            const res = await api(
              `/api/login/${encodeURIComponent(s.session_id)}/rotate-fingerprint`,
              { method: 'POST', body: { os_family: targetOs } }
            );
            state.activeSession = res.session;
            showToast(`已切换为全新 ${targetOs} 指纹并重启浏览器`);
            renderWorkspace();
            startSessionPolling();
            ensureWsLatencyTimer();
          } catch (err) {
            setOverlayMessage(`换指纹失败：${err.message}`);
            showToast(err.message, true);
          } finally {
            state.busy.rotatingWorkspaceFp = false;
            updateSidebarControls();
          }
        });
      }
    );
  });

  $('wsReconnectBtn').addEventListener('click', () => {
    disconnectVnc();
    if (state.activeSession) connectVnc(state.activeSession);
  });

  $('wsCancelBtn').addEventListener('click', async () => {
    if (state.launching && !state.activeSession) {
      state.launching = null;
      renderWorkspace();
      return;
    }
    if (!state.activeSession) return;
    const res = await api(`/api/login/${encodeURIComponent(state.activeSession.session_id)}/cancel`, { method: 'POST' });
    state.activeSession = res.session;
    clearInterval(state.pollTimer);
    renderWorkspace();
    showToast('已关闭隔离浏览器并取消本次登录');
  });

  $('wsPasteForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const text = $('wsPasteInput').value;
    const pressEnter = $('wsPasteEnter').checked;
    if (!text || !state.activeSession) return;
    try {
      await api(`/api/login/${encodeURIComponent(state.activeSession.session_id)}/paste`, {
        method: 'POST',
        body: { text, press_enter: pressEnter },
      });
      $('wsPasteInput').value = '';
      showToast(pressEnter ? '已发送文本并按回车' : '已发送文本到远程浏览器');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  let totpDebounce = null;
  $('totpSecretInput').addEventListener('input', () => {
    clearTimeout(totpDebounce);
    totpDebounce = setTimeout(refreshTotpCode, 180);
  });

  $('totpToggleMaskBtn').addEventListener('click', () => {
    const inp = $('totpSecretInput');
    const isHidden = inp.type === 'password';
    inp.type = isHidden ? 'text' : 'password';
    $('totpToggleMaskBtn').textContent = isHidden ? '隐藏' : '显示';
  });

  $('totpClearBtn').addEventListener('click', () => {
    $('totpSecretInput').value = '';
    refreshTotpCode();
  });

  $('totpFillBtn').addEventListener('click', async () => {
    if (!state.activeSession || !state.totp.code) return;
    const pressEnter = $('wsPasteEnter').checked;
    try {
      await api(`/api/login/${encodeURIComponent(state.activeSession.session_id)}/paste`, {
        method: 'POST',
        body: { text: state.totp.code, press_enter: pressEnter },
      });
      showToast(`已将 2FA 验证码 ${state.totp.code} 填入浏览器${pressEnter ? '并回车' : ''}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('totpCopyBtn').addEventListener('click', async () => {
    if (!state.totp.code) return;
    try {
      await copyTextWithFallback(state.totp.code);
      showToast(`已复制 2FA 验证码：${state.totp.code}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('wsCallbackForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const url = $('wsCallbackInput').value.trim();
    if (!url || !state.activeSession) return;
    try {
      const res = await api(`/api/login/${encodeURIComponent(state.activeSession.session_id)}/callback`, {
        method: 'POST',
        body: { redirect_url: url },
      });
      state.activeSession = res.session;
      renderWorkspace();
      await Promise.all([loadAccounts(), loadProxies()]);
      if (res.session.auto_check_job_id) watchAutoIdentityCheck(res.session);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('resolveKeepBtn').addEventListener('click', async () => {
    if (!state.activeSession) return;
    const res = await api(`/api/login/${encodeURIComponent(state.activeSession.session_id)}/resolve-conflict`, {
      method: 'POST',
      body: { resolution: 'keep_existing' },
    });
    state.activeSession = res.session;
    renderWorkspace();
    await Promise.all([loadAccounts(), loadProxies()]);
    showToast('已保留原指纹并同步新凭据代理');
  });

  $('resolveReplaceBtn').addEventListener('click', async () => {
    if (!state.activeSession) return;
    const res = await api(`/api/login/${encodeURIComponent(state.activeSession.session_id)}/resolve-conflict`, {
      method: 'POST',
      body: { resolution: 'replace_profile' },
    });
    state.activeSession = res.session;
    renderWorkspace();
    await Promise.all([loadAccounts(), loadProxies()]);
    showToast('已替换为本次新指纹与 Profile');
    if (res.session.auto_check_job_id) watchAutoIdentityCheck(res.session);
  });

  $('refreshHealthBtn').addEventListener('click', () => loadHealthAndSettings().then(() => showToast('环境状态已刷新')));
  $('testCpaBtn').addEventListener('click', async () => {
    if (state.busy.testingCpa) return;
    const btn = $('testCpaBtn');
    state.busy.testingCpa = true;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-sm"></span> 测试中…';
    try {
      const res = await api('/api/settings/test-cpa', { method: 'POST' });
      showToast(`CPA 连接正常！当前共 ${res.codex_count} 个 Codex 凭据`);
    } catch (err) {
      showToast(err.message, true);
    } finally {
      state.busy.testingCpa = false;
      btn.disabled = false;
      btn.textContent = '测试 CPA 连接';
    }
  });

  $('settingsForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/settings', {
        method: 'PUT',
        body: {
          cpa_base_url: $('cfgCpaUrl').value.trim(),
          cpa_management_key: $('cfgCpaKey').value.trim() || null,
          default_os: $('cfgDefaultOs').value,
          display_width: Number($('cfgWidth').value),
          display_height: Number($('cfgHeight').value),
          score_url: $('cfgScoreUrl').value.trim(),
          identity_check_url: $('cfgIdentityUrl').value.trim(),
          auto_identity_check_on_new: $('cfgAutoIdentityCheck').checked,
          enable_websockets_on_new: $('cfgEnableWsOnNew').checked,
          auto_siwc_on_new: $('cfgAutoSiwcOnNew').checked,
          auto_probe_on_add: $('cfgAutoProbe').checked,
          prewarm_browser_worker: $('cfgPrewarmWorker').checked,
          auto_prune_missing_accounts: $('cfgAutoPrune').checked,
        },
      });
      showToast('设置已保存');
      await Promise.all([loadHealthAndSettings(), loadAccounts()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });
}

(async function init() {
  initTheme();
  bindEvents();
  if (!state.token) {
    showAuthGate();
    return;
  }
  let check;
  try {
    check = await api('/api/auth/status');
  } catch {
    showAuthGate();
    return;
  }
  if (!check.authenticated) {
    showAuthGate();
    return;
  }
  try {
    await bootstrapApp();
  } catch (err) {
    if (err?.message !== 'Unauthorized') {
      showToast(`初始化页面失败：${err?.message || err}`, true);
    }
  }
})();
