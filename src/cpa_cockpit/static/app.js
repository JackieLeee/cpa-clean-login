import { createProtectionController } from './protection.js';
import { createDotController } from './dot.js';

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
  routingFlow: null,
  liveWorkSummary: null,
  proxies: [],
  codexModels: ['gpt-6.3-astra', 'gpt-5.4', 'gpt-5.3-codex', 'gpt-5.2-codex', 'gpt-5.1-codex-max', 'gpt-5.1-codex', 'gpt-5.1-codex-mini', 'gpt-5-codex', 'o4-mini', 'o3'],
  autoRefresh: storageGet('cpa_cockpit_auto_refresh', 'on') !== 'off',
  autoRefreshTimer: null,
  lastAutoRefreshAt: 0,
  recommendedProxyId: null,
  vaultList: [],
  activeVault: null,
  lastEmailCode: '',
  settings: null,
  protection: null,
  candyEval: null,
  candyPollTimer: null,
  evalFilter: 'all',
  evalSearch: '',
  evalSelected: new Set(),
  selectedAccounts: new Set(),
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
  accountView: 'grouped',
  collapsedAccountGroups: new Set(),
  proxyFilter: 'all',
  proxySearch: '',
  proxySort: 'cleanliness_desc',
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
    totpRotation: false,
    totpRotationCapture: false,
  },
  totpRotation: {
    active: false,
    hasPending: false,
    pendingSecret: '',
    pendingSecretRevealed: false,
    pending: { code: '', remaining: 0, period: 30, timer: null },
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
  if (tabName === 'protection') {
    protectionCtrl.load({ includeAudit: true }).catch(() => {});
  } else if (tabName === 'eval') {
    loadCandyEval().catch(() => {});
  } else if (tabName === 'dot') {
    dotCtrl?.load().catch(() => {});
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

function debounce(fn, wait = 120) {
  let timer = null;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), wait);
  };
}

function renderSkeletonRows(tbody, cols, count = 5) {
  if (!tbody) return;
  const widths = [74, 56, 82, 64, 48, 70, 62, 58];
  tbody.innerHTML = Array.from({ length: count }, (_, r) => {
    const tds = Array.from({ length: cols }, (__, c) => {
      const w = widths[(r + c) % widths.length];
      return `<td><span class="skeleton-bar" style="width:${w}%;"></span></td>`;
    }).join('');
    return `<tr>${tds}</tr>`;
  }).join('');
}

function formatShortDate(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '-';
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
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

function hasUserTag(a, tag) {
  return Array.isArray(a.user_tags) && a.user_tags.includes(tag);
}

function accountHasManualEvalPending(a) {
  const p = a.manual_eval_pending;
  return Boolean(p && (p.audio || p.candy));
}

function evalRowPendingAdopt(row) {
  const p = row.manual_eval_pending;
  return Boolean(p && (p.audio || p.candy));
}

function accountMatchesFilter(a, filter) {
  if (filter === 'all') return true;
  if (filter === 'vault_only') return Boolean(a.vault_only);
  if (filter === 'working') return Boolean(a.live_work?.is_working);
  if (filter === 'fast_drain') return Boolean(a.fast_drain);
  if (filter === 'dot_enabled') return Boolean(a.dot_enabled);
  if (filter === 'relogin') return Boolean(a.requires_sign_in);
  if (filter === 'degraded') return isDegradedAccount(a);
  if (filter === 'health_bad') return isHealthBadAccount(a);
  if (filter === 'cooldown') return Boolean(a.in_cooldown);
  if (filter === 'true_idle') return Boolean(a.in_true_idle);
  if (filter === 'quota_brake') return Boolean(a.quota_throttled);
  if (filter === 'drift') return Boolean(a.proxy_drift);
  if (filter === 'fp_warn') return isFpWarnAccount(a);
  if (filter === 'unchecked') return Boolean(a.isolated && !a.last_identity_check && !a.missing_in_cpa);
  if (filter === 'missing') return Boolean(a.missing_in_cpa);
  if (filter === 'user_tag_jiangzhi') return hasUserTag(a, '降智');
  if (filter === 'manual_eval_pending') return accountHasManualEvalPending(a);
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

// ---- Unified Protection & Dot Controllers ----
let protectionCtrl = null;
let dotCtrl = null;

function initProtectionController() {
  protectionCtrl = createProtectionController({
    $,
    api,
    escapeHtml,
    showToast,
    openModal,
    closeModal,
    onReloadAccounts: () => loadAccounts({ refreshProtection: false }),
    onSwitchTab: (tabName) => switchTab(tabName),
    getCodexModels: () => state.codexModels,
    getAccountsMeta: () => ({
      routingFlow: state.routingFlow,
      liveWorkSummary: state.liveWorkSummary,
    }),
  });
  dotCtrl = createDotController({
    $,
    api,
    showToast,
    escapeHtml,
    openModal,
    closeModal,
    onAccountsChanged: () => loadAccounts({ refreshProtection: true }),
  });
}

function populateModelSelect(selectEl, models, preferred = '') {
  if (!selectEl) return;
  const keepVal = preferred || selectEl.value || models[0] || 'gpt-6.3-astra';
  const merged = [...models];
  if (keepVal && !merged.includes(keepVal)) merged.unshift(keepVal);
  selectEl.innerHTML = merged
    .map((m) => `<option value="${escapeHtml(m)}" ${m === keepVal ? 'selected' : ''}>${escapeHtml(m)}</option>`)
    .join('');
}

async function loadCodexModels() {
  try {
    const data = await api('/api/models/codex');
    if (Array.isArray(data.models) && data.models.length) {
      state.codexModels = data.models;
    }
  } catch {}
  populateModelSelect($('candyModelInput'), state.codexModels);
  const policyModel = state.protection?.policy?.health_probe?.model || $('ppHealthModel')?.value || '';
  populateModelSelect($('ppHealthModel'), state.codexModels, policyModel);
}

function updateAutoRefreshBtn() {
  const btn = $('autoRefreshBtn');
  const lbl = $('autoRefreshLabel');
  if (!btn) return;
  btn.classList.toggle('auto-refresh-on', state.autoRefresh);
  btn.classList.toggle('auto-refresh-off', !state.autoRefresh);
  if (lbl) lbl.textContent = state.autoRefresh ? '15s 自动' : '已暂停';
}

async function triggerActiveTabRefresh() {
  if (!state.token || !state.autoRefresh || document.visibilityState !== 'visible') return;
  const modalOpen = !$('modalBackdrop')?.classList.contains('hidden');
  const drawerOpen = Boolean(state.drawer?.cpaName);
  const tag = (document.activeElement?.tagName || '').toUpperCase();
  if (modalOpen || drawerOpen || ['INPUT', 'TEXTAREA', 'SELECT'].includes(tag)) return;
  const activePanel = document.querySelector('.tab-panel.active');
  if (!activePanel) return;
  state.lastAutoRefreshAt = Date.now();
  try {
    if (activePanel.id === 'tab-accounts') {
      await loadAccounts({ refreshProtection: true });
    } else if (activePanel.id === 'tab-protection') {
      await protectionCtrl?.load({ includeAudit: false });
    } else if (activePanel.id === 'tab-proxies') {
      await loadProxies();
    } else if (activePanel.id === 'tab-eval') {
      await loadCandyEval();
    } else if (activePanel.id === 'tab-dot') {
      await dotCtrl?.load();
    }
  } catch {}
}

function startAutoRefreshLoop() {
  clearInterval(state.autoRefreshTimer);
  updateAutoRefreshBtn();
  state.autoRefreshTimer = setInterval(() => {
    triggerActiveTabRefresh();
  }, 15000);
}

// ---- Render Accounts ----
async function loadAccounts({ refreshProtection = true } = {}) {
  const reqs = [api('/api/accounts')];
  if (refreshProtection) reqs.push(api('/api/protection').catch(() => null));
  const [data, protSnap] = await Promise.all(reqs);
  state.accounts = data.accounts || [];
  state.routingFlow = data.routing_flow || null;
  state.liveWorkSummary = data.live_work_summary || null;
  if (protSnap) {
    state.protection = protSnap;
    protectionCtrl?.updateFromExternalSnapshot(protSnap);
  } else {
    protectionCtrl?.refreshFlowchart?.();
  }
  const liveNames = new Set(state.accounts.filter((a) => !a.vault_only && !a.missing_in_cpa).map((a) => a.cpa_name));
  for (const n of Array.from(state.selectedAccounts)) {
    if (!liveNames.has(n)) state.selectedAccounts.delete(n);
  }
  const stats = data.stats || {};
  const fpWarnCount = state.accounts.filter(isFpWarnAccount).length;
  const degradedCount = state.accounts.filter(isDegradedAccount).length;
  const healthBadCount = state.accounts.filter(isHealthBadAccount).length;
  const uncheckedCount = state.accounts.filter((a) => accountMatchesFilter(a, 'unchecked')).length;
  const missingCount = stats.missing_in_cpa ?? state.accounts.filter((a) => a.missing_in_cpa).length;

  const driftCnt = stats.drift ?? state.accounts.filter((a) => a.proxy_drift).length;
  const reloginCnt = stats.requires_sign_in ?? state.accounts.filter((a) => a.requires_sign_in).length;
  const workingCnt = stats.working ?? state.accounts.filter((a) => a.live_work?.is_working).length;
  $('statTotal').textContent = stats.total ?? 0;
  if ($('statWorking')) $('statWorking').textContent = workingCnt;
  $('statCardWorking')?.classList.toggle('stat-kpi-working-active', workingCnt > 0);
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
  setCount('fcWorking', stats.working ?? state.accounts.filter((a) => a.live_work?.is_working).length);
  setCount('fcFastDrain', stats.fast_drain ?? state.accounts.filter((a) => a.fast_drain).length);
  setCount('fcDotEnabled', stats.dot_enabled ?? state.accounts.filter((a) => a.dot_enabled).length);
  setCount('fcRelogin', stats.requires_sign_in ?? state.accounts.filter((a) => a.requires_sign_in).length);
  setCount('fcDegraded', degradedCount);
  setCount('fcHealthBad', healthBadCount);
  setCount('fcCooldown', stats.in_cooldown ?? state.accounts.filter((a) => a.in_cooldown).length);
  setCount('fcTrueIdle', stats.in_true_idle ?? state.accounts.filter((a) => a.in_true_idle).length);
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
  setCount('fcTagJz', state.accounts.filter((a) => hasUserTag(a, '降智')).length);
  setCount('fcPendingEval', state.accounts.filter(accountHasManualEvalPending).length);

  const banner = $('cpaAlertBanner');
  if (data.cpa_error) {
    banner.textContent = `无法连接 CLIProxyAPI v8：${data.cpa_error}（请前往「系统设置」核对 CPA 地址与 Management Key）`;
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }

  const pruneBtn = $('pruneMissingBtn');
  if (pruneBtn) {
    pruneBtn.classList.toggle('hidden', missingCount <= 0);
    pruneBtn.textContent = `清理已移除 (${missingCount})`;
  }

  updateAccountsBatchBar();
  renderAccounts();
  if (state.drawer.cpaName) {
    if (state.accounts.some((a) => a.cpa_name === state.drawer.cpaName)) {
      renderAccountDrawer();
    } else {
      closeAccountDrawer();
    }
  }
}

function updateAccountsBatchBar() {
  const bar = $('accountsBatchBar');
  const cnt = $('accountsBatchCount');
  const allCb = $('accountsSelectAllCb');
  if (!bar) return;
  const size = state.selectedAccounts.size;
  bar.classList.toggle('hidden', size === 0);
  if (cnt) cnt.textContent = `已选 ${size} 个账号`;
  if (allCb) {
    const selectable = getFilteredSortedAccounts().filter((a) => !a.vault_only && !a.missing_in_cpa);
    allCb.checked = selectable.length > 0 && selectable.every((a) => state.selectedAccounts.has(a.cpa_name));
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
  if (filter === 'pending_adopt') return evalRowPendingAdopt(row);
  return true;
}

async function loadCandyEval() {
  try {
    const data = await api('/api/eval/state');
    state.candyEval = data;
    const bankSel = $('evalBankSelect');
    if (bankSel && Array.isArray(data.bank_questions) && data.bank_questions.length) {
      const prev = bankSel.value;
      bankSel.innerHTML = data.bank_questions
        .map((q) => `<option value="${escapeHtml(q.id)}">${escapeHtml(q.label || q.id)}</option>`)
        .join('');
      if (prev && [...bankSel.options].some((o) => o.value === prev)) bankSel.value = prev;
    }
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
  setTxt('efcPending', rowsAll.filter((r) => evalMatchesFilter(r, 'pending_adopt')).length);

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
      const pendingCandy = r.manual_eval_pending?.candy;
      const verdictHtml = isRun
        ? `<span class="pill pill-info pill-xs"><span class="spinner-sm"></span>${escapeHtml(r.running?.test || '中')}</span>`
        : isInactive
        ? (inactiveBadge || '<span class="pill pill-muted pill-xs">未启用</span>')
        : pendingCandy
        ? `<span class="pill pill-warn pill-xs" title="手动糖果 ${pendingCandy.status}，尚未采纳进风控">待采纳</span>`
        : isBad
        ? '<span class="pill pill-danger pill-xs">异常</span>'
        : isHealthy
        ? '<span class="pill pill-ok pill-xs">健康</span>'
        : hasInconclusive
        ? `<span class="pill pill-warn pill-xs" title="${escapeHtml(r.audio_message || '检测异常或无定论，可悬停音频/糖果查看详情')}">无定论</span>`
        : '<span class="pill pill-muted pill-xs">待测</span>';

      const pendingAudio = r.manual_eval_pending?.audio;
      const policyAudioTip = r.policy_audio_status
        ? `风控已采纳：${r.policy_audio_status} · ${r.policy_audio_message || ''}`
        : '风控尚未采纳音频结论（账号页以风控为准）';
      const manualAudioTip = pendingAudio
        ? `手动评测（待采纳）：${pendingAudio.status} · ${pendingAudio.message || ''}`
        : '';
      let audioHtml = r.audio_status === 'ok'
        ? `<span class="pill pill-ok pill-xs" title="${escapeHtml(`${manualAudioTip ? manualAudioTip + ' | ' : ''}${policyAudioTip}`)}">通过</span>`
        : r.audio_status === 'unavailable'
        ? `<span class="pill pill-danger pill-xs" title="${escapeHtml(r.audio_message || '拒收音频')}">拒收</span>`
        : r.audio_status === 'error'
        ? `<span class="pill pill-warn pill-xs" title="${escapeHtml(r.audio_message || '异常')}">无定论</span>`
        : '<span class="muted">-</span>';
      if (pendingAudio) {
        audioHtml += ` <span class="pill pill-warn pill-xs" title="${escapeHtml(manualAudioTip)}">待采纳</span>`;
      }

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
                  ${pendingAudio ? `<button type="button" class="btn btn-primary btn-sm" data-eact="adopt" data-kind="audio" data-rid="${escapeHtml(pendingAudio.id)}" data-name="${escapeHtml(r.cpa_name)}" title="将手动音频结果写入风控">采纳音频</button>` : ''}
                  ${pendingCandy ? `<button type="button" class="btn btn-primary btn-sm" data-eact="adopt" data-kind="candy" data-rid="${escapeHtml(pendingCandy.id)}" data-name="${escapeHtml(r.cpa_name)}" title="仅标准糖果题（答案 21）可采纳进风控">采纳糖果</button>` : ''}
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
      else if (act === 'adopt') {
        adoptManualObservation(name, btn.dataset.kind, btn.dataset.rid);
      } else runCandyTest(act, [name], false);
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

async function adoptManualObservation(cpaName, kind, recordId) {
  if (!cpaName || !kind || !recordId) return;
  if (!confirm(`确认将 ${cpaName} 的手动${kind === 'audio' ? '音频' : '糖果'}评测采纳进风控？将按策略影响调度。`)) return;
  try {
    await api('/api/protection/adopt-observation', {
      method: 'POST',
      body: { cpa_name: cpaName, kind, record_id: recordId, apply_routing: true },
    });
    showToast('已采纳进风控');
    await Promise.all([loadCandyEval(), loadAccounts()]);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function runEvalCompareSelected() {
  const names = state.evalSelected.size > 0
    ? [...state.evalSelected]
    : (state.candyEval?.accounts || []).filter((r) => !r.disabled && !r.missing_in_cpa).map((r) => r.cpa_name);
  if (!names.length) {
    showToast('请先在评测表勾选账号', true);
    return;
  }
  const model = ($('candyModelInput')?.value || 'gpt-6.3-astra').trim();
  const effort = $('candyEffortSelect')?.value || 'low';
  const questionId = $('evalBankSelect')?.value || 'candy_classic';
  try {
    const res = await api('/api/eval/compare', {
      method: 'POST',
      body: { cpa_names: names, question_id: questionId, model, effort },
    });
    const rows = (res.results || []).map(
      (row) => `<tr><td>${escapeHtml(row.cpa_name || '')}</td><td>${escapeHtml(row.status || row.verdict || '-')}</td><td style="max-width:320px;white-space:pre-wrap;font-size:11px;">${escapeHtml((row.excerpt || row.answer || row.message || '').slice(0, 280))}</td></tr>`
    ).join('');
    openModal(
      `并排对比 · ${questionId}`,
      `<p class="muted" style="font-size:12px;">并排对比结果仅供展示，不会进入「待采纳」；只有评测页「标准糖果题」手动跑出的结果可点「采纳糖果」写入风控。</p>
       <table class="accounts-table"><thead><tr><th>账号</th><th>状态</th><th>摘录</th></tr></thead><tbody>${rows || '<tr><td colspan="3" class="muted">无结果</td></tr>'}</tbody></table>`
    );
    await loadCandyEval();
  } catch (err) {
    showToast(err.message, true);
  }
}

async function openAccountsTrashModal() {
  try {
    const res = await api('/api/accounts/trash');
    const items = res.items || [];
    const list = items.length
      ? items.map(
          (it) => `<div class="btn-row" style="justify-content:space-between;margin:6px 0;">
            <span><code>${escapeHtml(it.account_key || '')}</code> <span class="muted">${escapeHtml(it.trashed_at || '')}</span></span>
            <button type="button" class="btn btn-secondary btn-sm" data-trash-restore="${escapeHtml(it.account_key || '')}">恢复</button>
          </div>`
        ).join('')
      : '<p class="muted">回收站为空（软删除仅移走本地隔离目录，不删除 CPA 凭据）。</p>';
    openModal('账号回收站（本地）', `<div id="trashModalBody">${list}</div>`);
    $('trashModalBody')?.querySelectorAll('[data-trash-restore]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const key = btn.dataset.trashRestore;
        try {
          await api(`/api/accounts/trash/${encodeURIComponent(key)}/restore`, { method: 'POST' });
          showToast('已恢复账号');
          closeModal();
          await loadAccounts();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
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

const ACCOUNT_GROUP_DEFS = [
  { id: 'working', title: '正在工作 / 近期活跃', sub: '正在承接会话或近 10 分钟有请求' },
  { id: 'fast_drain', title: '⚡ 速刷专享（最高优 · 仅标记不风控）', sub: '优先级置顶、顶尖模型全量承接，风控仅标记不拦截' },
  { id: 'pending', title: '待首登凭据', sub: '已导入凭据库，尚未登录绑定到 CPA' },
  { id: 'action', title: '需立即处理', sub: '需续登、代理漂移、已移除或不可用' },
  { id: 'ready', title: '健康就绪', sub: '可正常接收请求与模型分流' },
  { id: 'degraded', title: '预警 / 降权 / 低优先', sub: '5h 预警、529 降权、低优先调度、降智隔离或手动锁定' },
  { id: 'sleeping', title: '真静置 / 额度休眠 / 已禁用', sub: '定时停流、等待额度重置或 CPA 已禁用' },
];

function classifyAccountGroup(a) {
  if (a.vault_only) return 'pending';
  if (!a.requires_sign_in && !a.disabled && a.fast_drain) return 'fast_drain';
  if (a.in_true_idle || a.protection_state === 'true_idle') return 'sleeping';
  if (a.requires_sign_in || a.missing_in_cpa || a.proxy_drift) return 'action';
  const isQuotaExhausted = Boolean(
    a.quota_throttled
    || a.quota_blocked
    || String(a.cpa_status_message || '').trim().toLowerCase() === 'credential_quota'
  );
  if (a.in_cooldown) return 'degraded';
  if (a.live_work?.is_working) return 'working';
  if (isQuotaExhausted || a.disabled) return 'sleeping';
  if (a.unavailable) return 'action';
  if (a.protection_state === 'healthy' && a.protection_label !== '5h 预警分流') return 'ready';
  if (
    a.protection_label === '5h 预警分流'
    || a.protection_state === 'overload_529'
    || a.protection_state === 'health_degraded'
    || a.protection_state === 'locked'
  ) return 'degraded';
  return 'sleeping';
}

function renderAccounts() {
  const tbody = $('accountsTbody');
  if (!state.accounts.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="muted">暂无 Codex 账号。先在「Clash 代理池」导入端口，再点击右上角「+ 新增干净登录」。</td></tr>`;
    return;
  }

  const rows = getFilteredSortedAccounts();
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="muted">当前筛选或搜索条件下没有匹配的账号。</td></tr>`;
    return;
  }

  const renderSingleRow = (a) => {
      if (a.vault_only) {
        const em = a.email || '';
        return `
          <tr class="vault-pending-row">
            <td style="text-align:center;"><input type="checkbox" disabled style="width:auto;opacity:0.35;"></td>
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
      let tiLabel = '';
      let tiTitleExtra = '';
      if (a.in_true_idle && a.true_idle_health_managed && a.true_idle_next_checkpoint_at) {
        const cpRemainH = Math.max(0.1, (new Date(a.true_idle_next_checkpoint_at).getTime() - Date.now()) / 3600000);
        tiLabel = cpRemainH >= 1 ? `复核${Math.ceil(cpRemainH)}h` : `复核${Math.max(1, Math.round(cpRemainH * 60))}m`;
        tiTitleExtra = `下次检查点 ${new Date(a.true_idle_next_checkpoint_at).toLocaleString()}；连续上限至 ${
          a.true_idle_until ? new Date(a.true_idle_until).toLocaleString() : '-'
        }`;
      } else {
        const tiRemainH = a.in_true_idle && a.true_idle_until
          ? Math.max(0.1, (new Date(a.true_idle_until).getTime() - Date.now()) / 3600000)
          : 0;
        tiLabel = tiRemainH >= 1 ? `${Math.ceil(tiRemainH)}h` : `${Math.max(1, Math.round(tiRemainH * 60))}m`;
        tiTitleExtra = a.true_idle_until ? `至 ${new Date(a.true_idle_until).toLocaleString()}` : '';
      }
      const verdictPillMap = {
        requires_sign_in: '<span class="pill pill-danger">需续登</span>',
        fast_drain: `<span class="pill pill-fast-drain" title="${escapeHtml(a.protection_reason || '速刷模式：仅标记不风控')}">${escapeHtml(a.protection_label || '⚡ 速刷')}</span>`,
        true_idle: `<span class="pill pill-danger" title="${escapeHtml(a.protection_reason || '')}（${escapeHtml(tiTitleExtra)}）">${escapeHtml(a.protection_label || '真静置')} ${tiLabel}</span>`,
        cooldown: `<span class="pill pill-purple" title="低优先：${escapeHtml(a.cooldown_reason || '')}（至 ${escapeHtml(a.cooldown_until ? new Date(a.cooldown_until).toLocaleString() : '-')}）">低优先 ${cdLabel}</span>`,
        quota_brake: `<span class="pill pill-warn" title="${escapeHtml(a.quota_throttle_reason || '已触发周额度安全刹车')}">额度休眠</span>`,
        health_degraded: `<span class="pill pill-danger" title="${escapeHtml(a.protection_reason || '健康巡检异常')}">降智/异常</span>`,
        overload_529: `<span class="pill pill-warn" title="${escapeHtml(a.protection_reason || '529 降权')}">529 降权</span>`,
        locked: '<span class="pill pill-info" title="已人工锁定调度优先级">已锁定</span>',
        disabled: '<span class="pill pill-muted">已禁用</span>',
      };
      const cpaBadge = verdictPillMap[a.protection_state]
        || (isQuotaErr ? '<span class="pill pill-warn" title="CPA 返回 credential_quota">额度耗尽</span>'
          : a.missing_in_cpa ? '<span class="pill pill-warn">已移除</span>'
          : `<span class="pill pill-ok">健康就绪</span>`);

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
      const pendingEvalBadge = accountHasManualEvalPending(a)
        ? '<span class="pill pill-warn pill-xs" title="评测页有手动结果尚未采纳进风控，账号列表以风控口径为准">评测待采纳</span>'
        : '';
      const userTagHtml = (Array.isArray(a.user_tags) ? a.user_tags : [])
        .map((t) => `<span class="pill pill-muted pill-xs" title="展示标签，不影响路由">${escapeHtml(t)}</span>`)
        .join('');
      const exclList = Array.isArray(a.excluded_models) ? a.excluded_models : [];
      const exclBadge = exclList.length
        ? `<span class="pill pill-warn pill-xs" title="已屏蔽模型：${escapeHtml(exclList.join(', '))}">屏蔽${exclList.length}模型</span>`
        : '';
      const routingHtml = `
        <div class="routing-inline">
          <div class="routing-row">
            <strong>P:${escapeHtml(a.cpa_priority ?? 0)}</strong>
            <span class="muted">W:${escapeHtml(a.cpa_weight ?? 1)}</span>
          </div>
          <div class="routing-row">
            <span class="pill ${hitsCls} pill-xs" title="${escapeHtml(lastHitTitle)}">529:${hitsW}</span>
            ${healthBadge}${pendingEvalBadge}${userTagHtml}${lockBadge}${exclBadge}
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
        const used = Math.max(0, Math.min(100, Math.round(Number(pct))));
        const remain = 100 - used;
        const cls = remain <= 10 ? 'danger' : remain <= 25 ? 'warn' : 'ok';
        const tip = `${tag}剩余 ${remain}%（已用 ${used}%）${ageTag ? ` · ${ageTag}` : ''}${resetAt ? ` · 重置: ${new Date(resetAt).toLocaleString()}` : ''}`;
        return `<div class="quota-row" title="${escapeHtml(tip)}">
          <span class="quota-tag">${tag}</span>
          <span class="quota-pct">${remain}%</span>
          <div class="quota-bar-track"><div class="quota-bar-fill ${cls}" style="width:${remain}%;"></div></div>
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
      const lw = a.live_work || {};
      const workLbl = (a.in_cooldown && lw.is_working)
        ? '仍有请求'
        : (lw.work_state === 'live' ? '工作中' : '近期活跃');
      const workExtra = lw.active_model ? ` · ${escapeHtml(lw.active_model)}` : (lw.recent_10m_requests > 0 ? ` · ${lw.recent_10m_requests}次` : '');
      const workingPill = lw.is_working
        ? `<span class="pill pill-ok pill-xs working-pill" data-act="drawer" data-name="${escapeHtml(a.cpa_name)}" title="${workLbl}${lw.active_model ? ' · ' + escapeHtml(lw.active_model) : ''}${lw.active_sessions ? ' · ' + lw.active_sessions + ' 活跃会话' : ''}${lw.recent_10m_requests ? ' · 近10m ' + lw.recent_10m_requests + ' 次' : ''}"><span class="working-dot"></span>${workLbl}${workExtra}</span>`
        : '';
      const laneBadgeMap = {
        flagship: '<span class="pill pill-ok pill-xs" title="处于旗舰专池">旗舰</span>',
        standard: '<span class="pill pill-cyan pill-xs" title="处于常规主力池">常规</span>',
        fallback: '<span class="pill pill-warn pill-xs" title="处于降级保底池">保底</span>',
      };
      const lanePill = (!a.disabled && !a.requires_sign_in && !a.in_cooldown && !a.quota_throttled)
        ? (laneBadgeMap[a.routing_lane] || '')
        : '';
      const siwcPill = a.siwc_bound === true
        ? `<span class="pill pill-ok pill-xs" title="SIWC 已绑定（${escapeHtml(a.siwc_status || 'bound')}${a.use_siwc ? ' · 已启用' : ''}）">SIWC</span>`
        : a.siwc_bind_supported === true
        ? '<span class="pill pill-muted pill-xs" title="SIWC 未绑定（可从 ··· 或详情抽屉发起绑定）">SIWC:未绑</span>'
        : '';
      const subText = `${a.cpa_name}${a.plan_type ? ` · ${a.plan_type}` : ''}`;

      const rowClasses = [];
      if (isAbnormalAccount(a)) rowClasses.push('acct-abnormal-row');
      if (lw.is_working) rowClasses.push('acct-working-row');
      if (a.fast_drain) rowClasses.push('acct-fast-drain-row');
      const abnormalCls = rowClasses.length ? ` class="${rowClasses.join(' ')}"` : '';
      const fastDrainTag = a.fast_drain ? '<span class="pill pill-fast-drain pill-xs" title="速刷模式：最高优承接顶尖模型，风控仅标记不拦截">⚡ 速刷</span>' : '';
      const dotTag = a.dot_enabled ? '<span class="pill pill-dot pill-xs" title="已手动授权接入 ChatGPT Dot">🟣 Dot</span>' : '';
      const isSelected = state.selectedAccounts.has(a.cpa_name);
      return `
        <tr${abnormalCls}>
          <td style="text-align:center;">
            ${a.missing_in_cpa ? '<input type="checkbox" disabled style="width:auto;opacity:0.35;">' : `<input type="checkbox" class="acct-select-cb" data-cname="${escapeHtml(a.cpa_name)}" ${isSelected ? 'checked' : ''} style="width:auto;">`}
          </td>
          <td>
            <div class="cell-main">
              <span class="cell-email" data-act="drawer" data-name="${escapeHtml(a.cpa_name)}" title="点击查看详情：${escapeHtml(displayName)}">${escapeHtml(displayName)}</span>
              ${fastDrainTag}${dotTag}${workingPill}${lanePill}${wsPill}${vaultPill}${siwcPill}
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
  };

  const useGrouped = state.accountView === 'grouped'
    && state.accountFilter === 'all'
    && !(state.accountSearch || '').trim();

  if (useGrouped) {
    const buckets = new Map(ACCOUNT_GROUP_DEFS.map((g) => [g.id, []]));
    for (const a of rows) {
      const gid = classifyAccountGroup(a);
      buckets.get(gid).push(a);
    }
    const htmlParts = [];
    for (const g of ACCOUNT_GROUP_DEFS) {
      const items = buckets.get(g.id) || [];
      if (!items.length) continue;
      const collapsed = state.collapsedAccountGroups.has(g.id);
      htmlParts.push(`
        <tr class="acct-group-row grp-${g.id}" data-group-toggle="${g.id}">
          <td colspan="8">
            <div class="acct-group-head">
              <span class="acct-group-dot"></span>
              <span class="acct-group-title">${escapeHtml(g.title)}</span>
              <span class="pill pill-muted pill-xs">${items.length}</span>
              <span class="acct-group-sub">${escapeHtml(g.sub)}</span>
              <span class="acct-group-caret">${collapsed ? '▸ 展开' : '▾ 收起'}</span>
            </div>
          </td>
        </tr>`);
      if (!collapsed) {
        htmlParts.push(items.map(renderSingleRow).join(''));
      }
    }
    tbody.innerHTML = htmlParts.join('');
    tbody.querySelectorAll('[data-group-toggle]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const gid = tr.dataset.groupToggle;
        if (state.collapsedAccountGroups.has(gid)) state.collapsedAccountGroups.delete(gid);
        else state.collapsedAccountGroups.add(gid);
        renderAccounts();
      });
    });
  } else {
    tbody.innerHTML = rows.map(renderSingleRow).join('');
  }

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
    <button type="button" class="action-menu-item" data-mact="${acct.fast_drain ? 'fast_drain_off' : 'fast_drain_on'}">${acct.fast_drain ? '退出速刷模式' : '⚡ 开启速刷模式（仅标记不风控）'}</button>
    <button type="button" class="action-menu-item" data-mact="${acct.dot_enabled ? 'dot_off' : 'dot_on'}">${acct.dot_enabled ? '关闭 ChatGPT Dot 授权' : '🟣 开启 ChatGPT Dot 授权'}</button>
    <button type="button" class="action-menu-item" data-mact="edit_vault">编辑凭据 (密码/2FA)</button>
    <button type="button" class="action-menu-item" data-mact="clear_affinity">清粘性会话</button>
    ${acct.cpa_websockets !== true && !acct.missing_in_cpa ? `<button type="button" class="action-menu-item" data-mact="enable_ws">开启 WebSockets</button>` : ''}
    ${acct.in_true_idle
      ? `<button type="button" class="action-menu-item" data-mact="true_idle_release">解除真静置</button>`
      : `<button type="button" class="action-menu-item" data-mact="true_idle_48h">真静置 48h</button>`}
    ${acct.in_cooldown
      ? `<button type="button" class="action-menu-item" data-mact="cooldown_release">解除低优先</button>`
      : `<button type="button" class="action-menu-item" data-mact="cooldown_48h">低优先 48h</button>`}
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
    const pendingEval = acct.manual_eval_pending || {};
    const pendingNote = (pendingEval.audio || pendingEval.candy)
      ? `<div class="alert alert-warn" style="margin:0 0 10px;padding:8px 10px;font-size:12px;">
           评测页存在<strong>未采纳</strong>的手动结果；本页音频/糖果为<strong>风控口径</strong>。请到「降智评测」点击「采纳」后再同步调度。
         </div>`
      : '';
    const tagList = Array.isArray(acct.user_tags) ? acct.user_tags : [];
    const tagEditor = `<div class="drawer-section" style="margin-top:10px;">
        <h4>展示标签（不影响路由）</h4>
        <div class="btn-row" style="flex-wrap:wrap;gap:6px;margin-bottom:8px;">
          ${['正常', '降智', '观察', '清仓'].map(
            (t) => `<button type="button" class="btn btn-sm ${tagList.includes(t) ? 'btn-primary' : 'btn-ghost'}" data-drawer-tag="${escapeHtml(t)}">${escapeHtml(t)}</button>`
          ).join('')}
        </div>
        <p class="muted" style="font-size:11px;margin:0;">当前：${tagList.length ? tagList.map((t) => escapeHtml(t)).join('、') : '无'}</p>
      </div>`;
    const isProbingThis = state.busy.probingAudioName === acct.cpa_name;
    const lw = acct.live_work || {};
    const sessions = Array.isArray(lw.sessions) ? lw.sessions : [];
    const hasExplicitSid = sessions.some((s) => s.has_explicit_session_id);
    const liveWorkSection = acct.missing_in_cpa ? '' : `
      <div class="drawer-section">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
          <h4 style="margin:0;">实时工作与活跃会话</h4>
          ${lw.is_working
            ? `<span class="pill pill-ok pill-xs working-pill"><span class="working-dot"></span>工作中 · ${lw.active_sessions || 0} 活跃</span>`
            : '<span class="pill pill-muted pill-xs">当前空闲</span>'}
        </div>
        <div class="kv-grid" style="margin-top:8px;">
          <div class="kv-k">当前分流池</div>
          <div class="kv-v"><span class="pill pill-info pill-xs">${escapeHtml(acct.routing_lane_label || '常规主力池')}</span> ${acct.routing_lane_reason ? `<span class="muted" style="font-size:11px;">${escapeHtml(acct.routing_lane_reason)}</span>` : ''}</div>
          <div class="kv-k">近 10 分钟请求</div>
          <div class="kv-v"><strong>${lw.recent_10m_requests ?? 0}</strong> 次${lw.active_model ? ` · 最近模型 <code>${escapeHtml(lw.active_model)}</code>` : ''}</div>
        </div>
        ${sessions.length ? `
          <div class="session-list">
            ${sessions.map((s) => `
              <div class="session-row ${s.is_active ? 'is-active' : ''}">
                <div style="min-width:0;">
                  <div style="display:flex;align-items:center;gap:6px;">
                    <code title="${escapeHtml(s.session_id)}">${escapeHtml(s.label)}</code>
                    <span class="pill ${s.is_active ? 'pill-ok' : 'pill-muted'} pill-xs">${escapeHtml(s.model)}</span>
                  </div>
                  <div class="muted" style="font-size:11px;">${s.requests} 次请求${s.failed ? `（失败 ${s.failed}）` : ''} · ${s.tokens ? `${Math.round(s.tokens / 1000 * 10) / 10}k tok` : '无 token 统计'}</div>
                </div>
                <span class="muted" style="font-size:11px;white-space:nowrap;">${s.seconds_ago < 60 ? `${s.seconds_ago}s 前` : `${Math.round(s.seconds_ago / 60)}m 前`}</span>
              </div>`).join('')}
          </div>
          ${hasExplicitSid ? '' : '<div class="muted" style="font-size:11px;margin-top:6px;">注：当前 CPA v8 仅回传客户端来源/API Key 标识，不提供对话标题。</div>'}
        ` : '<div class="muted" style="font-size:12px;margin-top:8px;">暂无近期活跃会话明细（需 CPA 开启 <code>observability.usage.usage-statistics-enabled: true</code> 获取完整会话/来源明细）。</div>'}
      </div>`;
    body.innerHTML = `${pendingNote}${liveWorkSection}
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
          <div class="kv-k">剩余额度 (周 / 5h)</div>
          <div class="kv-v">
            周剩余 ${acct.weekly_used_pct != null ? `${Math.max(0, 100 - Math.round(acct.weekly_used_pct))}%（已用 ${Math.round(acct.weekly_used_pct)}%）` : '-'}${acct.weekly_reset_at ? ` <span class="muted" style="font-size:11px;">(${escapeHtml(new Date(acct.weekly_reset_at).toLocaleString())} 重置)</span>` : ''}
            · 5h 剩余 ${acct.five_hour_used_pct != null ? `${Math.max(0, 100 - Math.round(acct.five_hour_used_pct))}%` : '-'}
            ${acct.quota_throttled ? ` <span class="pill pill-warn pill-xs" title="${escapeHtml(acct.quota_throttle_reason || '')}">刹车休眠</span>` : ''}
          </div>
          <div class="kv-k">低优先</div>
          <div class="kv-v">${acct.in_cooldown
            ? `<span class="pill pill-purple pill-xs">低优先</span> <span class="muted" style="font-size:11px;">${escapeHtml(acct.cooldown_reason || '')}（至 ${escapeHtml(acct.cooldown_until ? new Date(acct.cooldown_until).toLocaleString() : '-')}）</span>`
            : '<span class="muted">未降权</span>'}</div>
          <div class="kv-k">真静置</div>
          <div class="kv-v">${acct.in_true_idle
            ? `<span class="pill pill-danger pill-xs">${escapeHtml(acct.protection_label || '真静置')}</span> <span class="muted" style="font-size:11px;">${escapeHtml(acct.true_idle_reason || '')}（${
                acct.true_idle_health_managed && acct.true_idle_next_checkpoint_at
                  ? `下次检查点 ${escapeHtml(new Date(acct.true_idle_next_checkpoint_at).toLocaleString())}；连续上限至 ${escapeHtml(acct.true_idle_until ? new Date(acct.true_idle_until).toLocaleString() : '-')}`
                  : `至 ${escapeHtml(acct.true_idle_until ? new Date(acct.true_idle_until).toLocaleString() : '-')}`
              }）</span>`
            : '<span class="muted">未停流</span>'}</div>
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
            <button type="button" class="btn btn-secondary btn-sm" id="drTrueIdleBtn">${acct.in_true_idle ? '解除真静置' : '真静置 48h'}</button>
            <button type="button" class="btn btn-secondary btn-sm" id="drCooldownBtn">${acct.in_cooldown ? '解除低优先' : '低优先 48h'}</button>
            <button type="button" class="btn ${acct.fast_drain ? 'btn-primary' : 'btn-secondary'} btn-sm" id="drFastDrainBtn">${acct.fast_drain ? '退出速刷模式' : '⚡ 开启速刷模式'}</button>
            <button type="button" class="btn ${acct.dot_enabled ? 'btn-primary' : 'btn-secondary'} btn-sm" id="drDotBtn">${acct.dot_enabled ? '关闭 Dot 授权' : '🟣 开启 Dot 授权'}</button>
            <button type="button" class="btn btn-ghost btn-sm" id="drReset529Btn">重置 529</button>
          `}
        </div>
      </div>
      ${tagEditor}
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
    body.querySelector('#drTrueIdleBtn')?.addEventListener('click', () => handleAccountAction(acct.in_true_idle ? 'true_idle_release' : 'true_idle_48h', acct.cpa_name, acct.account_key));
    body.querySelector('#drCooldownBtn')?.addEventListener('click', () => handleAccountAction(acct.in_cooldown ? 'cooldown_release' : 'cooldown_48h', acct.cpa_name, acct.account_key));
    body.querySelector('#drFastDrainBtn')?.addEventListener('click', () => handleAccountAction(acct.fast_drain ? 'fast_drain_off' : 'fast_drain_on', acct.cpa_name, acct.account_key));
    body.querySelector('#drDotBtn')?.addEventListener('click', () => handleAccountAction(acct.dot_enabled ? 'dot_off' : 'dot_on', acct.cpa_name, acct.account_key));
    body.querySelector('#drReset529Btn')?.addEventListener('click', async () => {
      try {
        const snap = await api('/api/protection/reset-529', { method: 'POST', body: { cpa_name: acct.cpa_name } });
        state.protection = snap;
        protectionCtrl?.updateFromExternalSnapshot(snap);
        showToast(`已重置 ${acct.cpa_name} 的 529 计数`);
        await loadAccounts({ refreshProtection: false });
      } catch (err) {
        showToast(err.message, true);
      }
    });
    body.querySelectorAll('[data-drawer-tag]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const tag = btn.dataset.drawerTag;
        const cur = new Set(Array.isArray(acct.user_tags) ? acct.user_tags : []);
        if (cur.has(tag)) cur.delete(tag);
        else cur.add(tag);
        try {
          const res = await api(`/api/accounts/${encodeURIComponent(acct.cpa_name)}/tags`, {
            method: 'PUT',
            body: { tags: [...cur] },
          });
          acct.user_tags = res.tags || [...cur];
          showToast(`已更新标签：${(acct.user_tags || []).join('、') || '无'}`);
          renderAccountDrawer();
          renderAccounts();
        } catch (err) {
          showToast(err.message, true);
        }
      });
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
        state.protection = snap;
        protectionCtrl?.updateFromExternalSnapshot(snap);
        showToast('优先级与权重已热更新到 CPA');
        await loadAccounts({ refreshProtection: false });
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
    const events = (state.protection?.recent_events || []).filter((ev) => ev.cpa_name === acct.cpa_name);
    const listHtml = events.length
      ? events
          .map(
            (ev) => `
          <div class="event-item">
            <div class="event-meta">
              <span class="pill ${ev.category === 'overload_529' ? 'pill-danger' : ev.category === 'cooldown' ? 'pill-purple' : ev.category === 'quota' ? 'pill-warn' : 'pill-info'}">${escapeHtml(ev.category || ev.kind)}</span>
              <span class="muted">${escapeHtml(new Date(ev.timestamp).toLocaleString())}</span>
            </div>
            <div class="muted" style="font-size:12px;">${escapeHtml(ev.message)}</div>
          </div>`
          )
          .join('')
      : '<div class="muted" style="font-size:12px;">暂无该账号的风控、额度、静置或调度事件记录。</div>';
    body.innerHTML = `<div class="drawer-section"><h4>近期风控与调度事件（${events.length}）</h4><div class="events-list" style="max-height:none;">${listHtml}</div></div>`;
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
  } else if (act === 'dot_on' || act === 'dot_off') {
    const enabled = act === 'dot_on';
    try {
      const res = await api(`/api/accounts/${encodeURIComponent(cpaName)}/dot`, {
        method: 'POST',
        body: { enabled, activate_now: false },
      });
      state.protection = res.protection;
      protectionCtrl?.updateFromExternalSnapshot(res.protection);
      showToast(enabled ? `已为 ${cpaName} 开启 ChatGPT Dot 授权` : `已取消 ${cpaName} 的 ChatGPT Dot 授权`);
      await loadAccounts({ refreshProtection: false });
    } catch (err) {
      showToast(err.message, true);
    }
  } else if (act === 'fast_drain_on' || act === 'fast_drain_off') {
    const enabled = act === 'fast_drain_on';
    try {
      const res = await api(`/api/accounts/${encodeURIComponent(cpaName)}/fast-drain`, {
        method: 'POST',
        body: { enabled },
      });
      state.protection = res.protection;
      protectionCtrl?.updateFromExternalSnapshot(res.protection);
      showToast(enabled ? `已开启 ${cpaName} 速刷模式（最高优 · 仅标记不风控）` : `已退出 ${cpaName} 速刷模式`);
      await loadAccounts({ refreshProtection: false });
    } catch (err) {
      showToast(err.message, true);
    }
  } else if (act === 'cooldown_48h' || act === 'cooldown_release') {
    const hours = act === 'cooldown_48h' ? 48 : 0;
    try {
      const snap = await api('/api/protection/cooldown', {
        method: 'POST',
        body: { cpa_names: [cpaName], hours, reason: '手动低优先', restore_routing: true },
      });
      state.protection = snap;
      protectionCtrl?.updateFromExternalSnapshot(snap);
      showToast(hours > 0 ? `已将 ${cpaName} 设为低优先 48h` : `已解除 ${cpaName} 的低优先`);
      await loadAccounts({ refreshProtection: false });
    } catch (err) {
      showToast(err.message, true);
    }
  } else if (act === 'true_idle_48h' || act === 'true_idle_release') {
    const hours = act === 'true_idle_48h' ? 48 : 0;
    try {
      const snap = await api('/api/protection/true-idle', {
        method: 'POST',
        body: { cpa_names: [cpaName], hours, reason: '手动真静置', restore_routing: true },
      });
      state.protection = snap;
      protectionCtrl?.updateFromExternalSnapshot(snap);
      showToast(hours > 0 ? `已将 ${cpaName} 真静置 48h` : `已解除 ${cpaName} 的真静置`);
      await loadAccounts({ refreshProtection: false });
    } catch (err) {
      showToast(err.message, true);
    }
  } else if (act === 'audio_probe') {
    state.busy.probingAudioName = cpaName;
    if (state.drawer.cpaName === cpaName) renderAccountDrawer();
    showToast(`正在对 ${cpaName} 发送 input_audio 探针…`);
    try {
      const snap = await api('/api/protection/inspect?sync=true', {
        method: 'POST',
        body: { cpa_names: [cpaName], mode: 'audio_only' },
      });
      state.protection = snap;
      protectionCtrl?.updateFromExternalSnapshot(snap);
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
      await loadAccounts({ refreshProtection: false });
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

function sortProxiesForPicker(proxies) {
  return [...(proxies || [])].sort((a, b) => {
    const aFree = (a.bound_accounts || []).length === 0 ? 1 : 0;
    const bFree = (b.bound_accounts || []).length === 0 ? 1 : 0;
    if (aFree !== bFree) return bFree - aFree;
    const aReach = a.cleanliness?.reachable !== false ? 1 : 0;
    const bReach = b.cleanliness?.reachable !== false ? 1 : 0;
    if (aReach !== bReach) return bReach - aReach;
    const aNoCol = a.cleanliness?.ip_collision ? 0 : 1;
    const bNoCol = b.cleanliness?.ip_collision ? 0 : 1;
    if (aNoCol !== bNoCol) return bNoCol - aNoCol;
    const aScore = a.cleanliness?.total ?? -1;
    const bScore = b.cleanliness?.total ?? -1;
    if (aScore !== bScore) return bScore - aScore;
    return (a.last_probe?.latency_ms ?? 999999) - (b.last_probe?.latency_ms ?? 999999);
  });
}

function renderRecommendedProxyCards(selectedId = '') {
  const candidates = sortProxiesForPicker(state.proxies).filter((p) => (p.bound_accounts || []).length === 0);
  const top3 = candidates.slice(0, 3);
  if (!top3.length) return '';
  const ranks = ['#1 首选', '#2 推荐', '#3 备选'];
  const cards = top3
    .map((p, idx) => {
      const c = p.cleanliness || {};
      const g = c.grade || 'B';
      const total = c.total != null ? `${c.total}分` : '-';
      const probe = p.last_probe;
      const lat = probe?.latency_ms != null ? `${probe.latency_ms}ms` : '未测活';
      const geo = probe?.ok ? `${probe.country || '?'} · ${lat}` : (probe ? '不可达' : '未测活');
      const purity = p.last_score?.status === 'done' && p.last_score.score != null
        ? `纯净度 ${p.last_score.score}`
        : '未测纯净度';
      const histCnt = c.history_count ?? (p.bound_history_count ?? 0);
      const tenure = histCnt === 0
        ? '全新'
        : `历史${histCnt}${c.max_continuous_days != null ? `·${c.max_continuous_days}d` : ''}`;
      const degTxt = histCnt > 0 && c.degraded_count > 0 ? ` · 降智${c.degraded_count}` : '';
      const riskFlags = (c.flags || []).filter((f) => ['同IP已占用', '近7天有降智', '不可达'].includes(f));
      const riskHtml = riskFlags.length
        ? `<div class="rec-proxy-meta" style="color:var(--danger);font-weight:600;">${escapeHtml(riskFlags.join(' · '))}</div>`
        : '';
      return `<button type="button" class="rec-proxy-card ${p.id === selectedId ? 'selected' : ''}" data-rec-proxy="${escapeHtml(p.id)}">
        <div class="rec-proxy-top">
          <span class="rec-rank">${ranks[idx] || `#${idx + 1}`}</span>
          <span class="clean-score-btn grade-${escapeHtml(g)}" style="padding:1px 6px;font-size:10.5px;pointer-events:none;">
            <span class="clean-score-grade" style="width:14px;height:14px;font-size:9px;">${escapeHtml(g)}</span>${escapeHtml(total)}
          </span>
        </div>
        <div class="rec-proxy-label" title="${escapeHtml(p.label)}">${escapeHtml(p.label)}</div>
        <div class="rec-proxy-meta">${escapeHtml(geo)}</div>
        <div class="rec-proxy-meta">${escapeHtml(purity)} · ${escapeHtml(tenure)}${escapeHtml(degTxt)}</div>
        ${riskHtml}
      </button>`;
    })
    .join('');
  return `<div class="rec-proxy-section">
    <div class="rec-proxy-title">
      <span>智能推荐干净节点（Top ${top3.length}）</span>
      <span class="muted" style="font-weight:400;font-size:11px;">点击卡片快速选中</span>
    </div>
    <div class="rec-proxy-grid">${cards}</div>
  </div>`;
}

function wireRecProxyCards(root, selectEl) {
  if (!selectEl) return;
  const syncActive = (val) => {
    root.querySelectorAll('.rec-proxy-card').forEach((card) => {
      card.classList.toggle('selected', card.dataset.recProxy === val);
    });
  };
  root.querySelectorAll('.rec-proxy-card').forEach((card) => {
    card.addEventListener('click', () => {
      const pid = card.dataset.recProxy || '';
      selectEl.value = pid;
      syncActive(pid);
    });
  });
  selectEl.addEventListener('change', () => syncActive(selectEl.value));
}

function proxyOptionsHtml(selectedId = '') {
  if (!state.proxies.length) {
    return '<option value="">请先导入 Clash 代理</option>';
  }
  return sortProxiesForPicker(state.proxies)
    .map((p) => {
      const occ = (p.bound_accounts || []).length;
      const c = p.cleanliness;
      const statusTag = occ > 0 ? `已占 ${occ}` : '空闲';
      const prefix = c ? `[${c.grade} ${c.total}分 · ${statusTag}] ` : `[${statusTag}] `;
      const ipInfo = p.last_probe?.exit_ip ? ` · ${p.last_probe.exit_ip} (${p.last_probe.country || '?'})` : '';
      const warn = c?.ip_collision ? ' · ⚠同IP已占' : (c && !c.reachable ? ' · ⚠不可达' : '');
      return `<option value="${escapeHtml(p.id)}" ${p.id === selectedId ? 'selected' : ''}>${escapeHtml(prefix + p.label + ipInfo + warn)}</option>`;
    })
    .join('');
}

function openRoutingModal(acct) {
  const curExcl = new Set((acct.excluded_models || []).map((m) => String(m).trim()).filter(Boolean));
  const modelChoices = Array.from(new Set([...(state.codexModels || []), ...curExcl]));
  const modelChecksHtml = modelChoices
    .map((m) => {
      const checked = curExcl.has(m) ? 'checked' : '';
      return `<label class="model-check-item">
        <input type="checkbox" class="rt-excl-cb" value="${escapeHtml(m)}" ${checked}>
        <code>${escapeHtml(m)}</code>
      </label>`;
    })
    .join('');
  openModal(
    `调度优先级 / 模型分流 — ${acct.email || acct.cpa_name}`,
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
      <div style="margin-top:12px;">
        <span style="font-size:12px;font-weight:600;color:var(--muted);">按模型屏蔽分流（勾选 = 此账号不接该模型流量）</span>
        <div class="model-check-grid">${modelChecksHtml}</div>
      </div>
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
          const snap = await api('/api/protection/reset-529', {
            method: 'POST',
            body: { cpa_name: acct.cpa_name },
          });
          state.protection = snap;
          protectionCtrl?.updateFromExternalSnapshot(snap);
          closeModal();
          showToast(`已清零 ${acct.cpa_name} 的 529 计数并按仲裁器恢复优先级`);
          await loadAccounts({ refreshProtection: false });
        } catch (err) {
          showToast(err.message, true);
        }
      });
      root.querySelector('#routingForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const excludedModels = Array.from(root.querySelectorAll('.rt-excl-cb:checked')).map((el) => el.value);
        try {
          const snap = await api(`/api/accounts/${encodeURIComponent(acct.cpa_name)}/routing`, {
            method: 'POST',
            body: {
              priority: Number(root.querySelector('#rtPriority').value),
              weight: Number(root.querySelector('#rtWeight').value),
              locked: root.querySelector('#rtLocked').checked,
            },
          });
          await api(`/api/accounts/${encodeURIComponent(acct.cpa_name)}/excluded-models`, {
            method: 'POST',
            body: { excluded_models: excludedModels },
          }).catch(() => {});
          state.protection = snap;
          protectionCtrl?.updateFromExternalSnapshot(snap);
          closeModal();
          showToast('优先级、权重与模型分流已热更新到 CPA');
          await loadAccounts({ refreshProtection: false });
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  );
}

function openBindModal(acct) {
  const defaultProxy =
    acct.proxy_id ||
    state.recommendedProxyId ||
    sortProxiesForPicker(state.proxies).find((p) => (p.bound_accounts || []).length === 0)?.id ||
    '';
  openModal(
    `绑定 / 同步代理 — ${acct.cpa_name}`,
    `<form id="bindForm">
      ${renderRecommendedProxyCards(defaultProxy)}
      <label><span>选择 Clash 出口端口</span>
        <select id="bindProxySelect" required>${proxyOptionsHtml(defaultProxy)}</select>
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
      wireRecProxyCards(root, root.querySelector('#bindProxySelect'));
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
  const defaultProxy =
    acct?.proxy_id ||
    state.recommendedProxyId ||
    sortProxiesForPicker(state.proxies).find((p) => (p.bound_accounts || []).length === 0)?.id ||
    '';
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
      ${renderRecommendedProxyCards(defaultProxy)}
      <label><span>选择专属 Clash 出口端口（按综合干净度排序）</span>
        <select id="loginProxySelect" required>${proxyOptionsHtml(defaultProxy)}</select>
      </label>
      <label><span>模拟浏览器系统指纹</span>
        <select id="loginOsSelect">
          <option value="macos" ${defaultOs === 'macos' ? 'selected' : ''}>macOS（推荐）</option>
          <option value="linux" ${defaultOs === 'linux' ? 'selected' : ''}>Linux（宿主机原生，过盾最稳）</option>
          <option value="windows" ${defaultOs === 'windows' ? 'selected' : ''}>Windows</option>
        </select>
        <span class="muted" style="font-size:11px;margin-top:3px;display:block;">Linux 宿主机遇到 Cloudflare 循环时，建议切换为 Linux 原生指纹（字体与渲染一致性最高）。</span>
      </label>
      <label style="display:flex;align-items:center;gap:8px;">
        <input id="loginFastDrainCb" type="checkbox" style="width:auto;">
        <span>⚡ 启用速刷模式（登录完成后置顶 P:500 W:100 · 顶尖模型优先 · 风控仅标记不拦截）</span>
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
      wireRecProxyCards(root, root.querySelector('#loginProxySelect'));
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
        const fastDrain = Boolean(root.querySelector('#loginFastDrainCb')?.checked);
        closeModal();
        await startLoginFlow({
          mode,
          cpa_name: acct?.cpa_name || null,
          proxy_id: proxyId,
          os_family: osFamily,
          force_shared_proxy: forceShared,
          fast_drain: fastDrain,
        });
      });
    }
  );
}

// ---- Render Proxies ----
async function loadProxies() {
  const data = await api('/api/proxies');
  state.proxies = data.proxies || [];
  state.recommendedProxyId = data.recommended_proxy_id || null;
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
  const sort = state.proxySort || 'cleanliness_desc';
  if (sort === 'cleanliness_desc') {
    list.sort((a, b) => {
      const aReach = a.cleanliness?.reachable !== false ? 1 : 0;
      const bReach = b.cleanliness?.reachable !== false ? 1 : 0;
      if (aReach !== bReach) return bReach - aReach;
      const aScore = a.cleanliness?.total ?? -1;
      const bScore = b.cleanliness?.total ?? -1;
      if (aScore !== bScore) return bScore - aScore;
      return (a.last_probe?.latency_ms ?? 999999) - (b.last_probe?.latency_ms ?? 999999);
    });
  } else if (sort === 'latency_asc') {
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
    tbody.innerHTML = `<tr><td colspan="7" class="muted">暂无代理。点击上方「一键识别本机 Clash」或「端口段导入」。</td></tr>`;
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
    tbody.innerHTML = `<tr><td colspan="7" class="muted">当前筛选或搜索条件下没有匹配的代理端口。</td></tr>`;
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

      const c = p.cleanliness;
      let cleanHtml = '<span class="muted">-</span>';
      if (c) {
        const g = c.grade || 'D';
        const hasRisk = Boolean(c.ip_collision || c.recent_degrade_7d || !c.reachable);
        const riskDot = hasRisk ? '<span class="clean-risk-dot" title="存在风险标记，点击查看详情"></span>' : '';
        const flagTip = (c.flags || []).length ? `标记：${c.flags.join(' / ')}\n点击查看 5 维拆解与历史台账` : '点击查看 5 维拆解与历史台账';
        const subParts = [];
        if (c.ip_collision) subParts.push('同IP占用');
        else if (!c.reachable) subParts.push('不可达');
        else if (c.recent_degrade_7d) subParts.push('近7天降智');
        else if (c.history_count === 0) subParts.push('全新');
        else if (c.max_continuous_days != null) subParts.push(`${c.max_continuous_days}d · 降智${c.degraded_count}`);
        const subText = subParts.join(' · ') || (c.recommended ? '推荐' : '');
        const subColor = hasRisk ? 'color:var(--danger);' : (c.recommended ? 'color:var(--ok);' : '');
        cleanHtml = `<button type="button" class="clean-score-btn grade-${escapeHtml(g)}" data-pact="clean_detail" data-id="${escapeHtml(p.id)}" title="${escapeHtml(flagTip)}">
            <span class="clean-score-grade">${escapeHtml(g)}</span>${escapeHtml(c.total)}${riskDot}
          </button>
          <div class="cell-sub" style="${subColor}">${escapeHtml(subText || '-')}</div>`;
      }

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
          <td>${cleanHtml}</td>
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
}

function openProxyCleanlinessModal(proxy) {
  const c = proxy.cleanliness || {};
  const bd = c.breakdown || {};
  const g = c.grade || 'D';
  const dimBar = (label, val, maxVal) => {
    const v = Number(val ?? 0);
    const pct = Math.max(0, Math.min(100, (v / maxVal) * 100));
    const cls = pct >= 75 ? 'ok' : pct >= 45 ? 'warn' : 'danger';
    return `<div class="breakdown-item">
      <span class="muted">${escapeHtml(label)}</span>
      <div class="breakdown-track"><div class="breakdown-fill ${cls}" style="width:${pct.toFixed(1)}%;"></div></div>
      <span class="breakdown-val">${v.toFixed(1)} / ${maxVal}</span>
    </div>`;
  };
  const penaltyRow = (bd.penalties ?? 0) < 0
    ? `<div class="breakdown-item">
        <span style="color:var(--danger);font-weight:600;">风险扣分</span>
        <div class="breakdown-track"><div class="breakdown-fill danger" style="width:100%;"></div></div>
        <span class="breakdown-val" style="color:var(--danger);">${Number(bd.penalties).toFixed(1)}</span>
      </div>`
    : '';
  const flagsHtml = (c.flags || []).length
    ? (c.flags || [])
        .map((f) => {
          const isBad = ['同IP已占用', '近7天有降智', '不可达'].includes(f) || f.startsWith('高频轮换');
          const isGood = ['实战0降智', '全新未用'].includes(f);
          const cls = isBad ? 'pill-danger' : isGood ? 'pill-ok' : 'pill-warn';
          return `<span class="pill ${cls} pill-xs">${escapeHtml(f)}</span>`;
        })
        .join(' ')
    : '<span class="muted" style="font-size:12px;">无风险标记</span>';
  const collisionHtml = c.ip_collision && (c.ip_collision_with || []).length
    ? `<div class="alert alert-danger" style="margin:8px 0;padding:8px 10px;font-size:12px;">当前空闲节点出口 IP 与以下在用节点相同：<strong>${escapeHtml(c.ip_collision_with.join('、'))}</strong>（已扣 25 分）。</div>`
    : '';
  const ledgerMap = proxy.account_ledger || {};
  const ledgerRows = Object.values(ledgerMap).sort((a, b) => {
    if (a.active !== b.active) return a.active ? -1 : 1;
    return String(b.last_seen_at || '').localeCompare(String(a.last_seen_at || ''));
  });
  const ledgerHtml = ledgerRows.length
    ? `<div class="table-wrap" style="max-height:220px;overflow:auto;margin-top:8px;">
        <table class="accounts-table" style="font-size:12px;">
          <thead>
            <tr>
              <th>账号</th>
              <th style="width:66px;">状态</th>
              <th style="width:74px;">连续在线</th>
              <th style="width:126px;">风险记录</th>
              <th style="width:94px;">首次绑定</th>
              <th style="width:94px;">解绑时间</th>
            </tr>
          </thead>
          <tbody>
            ${ledgerRows.map((entry) => {
              const tags = [];
              if (entry.ever_degraded) tags.push('<span class="pill pill-danger pill-xs">降智</span>');
              if (entry.ever_audio_bad) tags.push('<span class="pill pill-danger pill-xs">无音频</span>');
              if (entry.ever_529_cooldown) tags.push('<span class="pill pill-warn pill-xs">529低优先</span>');
              const riskCell = tags.length ? tags.join(' ') : '<span class="pill pill-ok pill-xs">健康</span>';
              const stCell = entry.active
                ? '<span class="pill pill-info pill-xs">在用</span>'
                : '<span class="pill pill-muted pill-xs">已解绑</span>';
              return `<tr>
                <td class="cell-ellipsis" title="${escapeHtml(entry.identifier)}" style="max-width:170px;">${escapeHtml(entry.identifier)}</td>
                <td>${stCell}</td>
                <td style="font-variant-numeric:tabular-nums;">${Number(entry.max_continuous_days ?? 0).toFixed(1)} 天</td>
                <td>${riskCell}</td>
                <td class="muted">${escapeHtml(formatShortDate(entry.first_bound_at))}</td>
                <td class="muted">${escapeHtml(entry.active ? '-' : formatShortDate(entry.unbound_at))}</td>
              </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>`
    : '<div class="muted" style="font-size:12px;padding:10px 0;">该节点暂无历史绑定记录（全新节点）。</div>';

  openModal(
    `节点综合干净度 — ${proxy.label}`,
    `<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:10px;">
      <div style="display:flex;align-items:center;gap:10px;">
        <span class="clean-score-btn grade-${escapeHtml(g)}" style="font-size:16px;padding:5px 12px;cursor:default;">
          <span class="clean-score-grade" style="width:22px;height:22px;font-size:13px;">${escapeHtml(g)}</span>${escapeHtml(c.total ?? '-')} 分
        </span>
        <span class="pill ${c.recommended ? 'pill-ok' : 'pill-muted'} pill-xs">${c.recommended ? '可推荐给新号' : '不作为首选推荐'}</span>
      </div>
      <div style="display:flex;gap:4px;flex-wrap:wrap;">${flagsHtml}</div>
    </div>
    ${collisionHtml}
    <div class="breakdown-grid">
      ${dimBar('降智与风控', bd.degrade_score, 30)}
      ${dimBar('IP 纯净度', bd.purity_score, 25)}
      ${dimBar('历史账号数', bd.history_score, 20)}
      ${dimBar('连续在线', bd.stability_score, 15)}
      ${dimBar('延迟与可达', bd.latency_score, 10)}
      ${penaltyRow}
    </div>
    <div class="muted" style="font-size:11.5px;margin-top:8px;">
      历史账号 <strong>${c.history_count ?? 0}</strong> 个 · 曾降智/风控 <strong>${c.degraded_count ?? 0}</strong> 个 · 降智率 <strong>${c.degrade_rate != null ? `${(c.degrade_rate * 100).toFixed(1)}%` : '-'}</strong> · 均值/最长在线 <strong>${c.avg_continuous_days ?? '-'} / ${c.max_continuous_days ?? '-'} 天</strong>
    </div>
    <div class="settings-section-label" style="margin-top:14px;">永久账号历史台账（${ledgerRows.length}）</div>
    ${ledgerHtml}
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px;">
      <button type="button" class="btn btn-secondary btn-sm" id="cleanModalProbeBtn">重新测活</button>
      <button type="button" class="btn btn-secondary btn-sm" id="cleanModalScoreBtn">重测纯净度</button>
      <button type="button" class="btn btn-primary btn-sm" id="cleanModalCloseBtn">关闭</button>
    </div>`,
    (root) => {
      root.querySelector('#cleanModalCloseBtn').addEventListener('click', closeModal);
      root.querySelector('#cleanModalProbeBtn').addEventListener('click', () => {
        closeModal();
        handleProxyAction('probe', proxy.id);
      });
      root.querySelector('#cleanModalScoreBtn').addEventListener('click', () => {
        closeModal();
        handleProxyAction('score', proxy.id);
      });
    }
  );
}

async function handleProxyAction(act, proxyId) {
  const proxy = state.proxies.find((p) => p.id === proxyId);
  if (!proxy) return;
  if (act === 'clean_detail') {
    openProxyCleanlinessModal(proxy);
    return;
  }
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

function stopPendingTotpTimer() {
  if (state.totpRotation.pending.timer) {
    clearInterval(state.totpRotation.pending.timer);
    state.totpRotation.pending.timer = null;
  }
}

function renderPendingTotpBox() {
  const box = $('wsTotpRotationPendingBox');
  if (!box) return;
  const { code, remaining } = state.totpRotation.pending;
  if (!state.totpRotation.hasPending || !code) {
    box.classList.add('hidden');
    return;
  }
  box.classList.remove('hidden');
  $('wsTotpRotationPendingCode').textContent = formatTotpDisplay(code);
  $('wsTotpRotationPendingCountdown').textContent = `${remaining || 0}s`;
}

async function refreshPendingTotpCode() {
  const email = state.activeVault?.email;
  if (!email || !state.totpRotation.hasPending) {
    stopPendingTotpTimer();
    state.totpRotation.pending.code = '';
    state.totpRotation.pending.remaining = 0;
    renderPendingTotpBox();
    renderTotpRotationUi();
    return;
  }
  try {
    const data = await api(`/api/vault/${encodeURIComponent(email)}/totp-rotation/pending-totp`, {
      method: 'POST',
      body: {},
    });
    state.totpRotation.pending.code = data.code;
    state.totpRotation.pending.remaining = data.remaining_sec;
    state.totpRotation.pending.period = data.period;
    renderPendingTotpBox();
    renderTotpRotationUi();
    if (!state.totpRotation.pending.timer) {
      state.totpRotation.pending.timer = setInterval(() => {
        if (!state.totpRotation.pending.code) {
          stopPendingTotpTimer();
          return;
        }
        state.totpRotation.pending.remaining -= 1;
        if (state.totpRotation.pending.remaining <= 0) {
          refreshPendingTotpCode();
        } else {
          renderPendingTotpBox();
        }
      }, 1000);
    }
  } catch (err) {
    stopPendingTotpTimer();
    state.totpRotation.pending.code = '';
    showToast(err.message, true);
    renderPendingTotpBox();
    renderTotpRotationUi();
  }
}

function applyTotpRotationPayload(payload) {
  const rot = payload || {};
  state.totpRotation.active = Boolean(rot.active);
  state.totpRotation.hasPending = Boolean(rot.has_pending_secret);
  if (typeof rot.pending_secret === 'string' && rot.pending_secret) {
    state.totpRotation.pendingSecret = rot.pending_secret;
  } else if (!state.totpRotation.hasPending) {
    state.totpRotation.pendingSecret = '';
    state.totpRotation.pendingSecretRevealed = false;
  }
  if (!state.totpRotation.hasPending) {
    stopPendingTotpTimer();
    state.totpRotation.pending.code = '';
  }
}

function renderTotpRotationPendingSecret() {
  const box = $('wsTotpRotationPendingSecretBox');
  const inp = $('wsTotpRotationPendingSecretDisplay');
  const toggle = $('wsTotpRotationPendingSecretToggleBtn');
  if (!box || !inp) return;
  const secret = state.totpRotation.pendingSecret;
  if (!state.totpRotation.hasPending || !secret) {
    box.classList.add('hidden');
    inp.value = '';
    return;
  }
  box.classList.remove('hidden');
  inp.type = state.totpRotation.pendingSecretRevealed ? 'text' : 'password';
  inp.value = secret;
  if (toggle) {
    toggle.textContent = state.totpRotation.pendingSecretRevealed ? '隐藏' : '显示';
  }
}

async function loadTotpRotationStatus(email) {
  if (!email) {
    applyTotpRotationPayload(null);
    renderTotpRotationUi();
    return;
  }
  try {
    const res = await api(`/api/vault/${encodeURIComponent(email)}/totp-rotation`);
    applyTotpRotationPayload(res.totp_rotation);
    if (state.totpRotation.hasPending) {
      await refreshPendingTotpCode();
    }
  } catch {
    applyTotpRotationPayload(null);
  }
  renderTotpRotationUi();
}

function renderTotpRotationUi() {
  const card = $('wsTotpRotationCard');
  if (!card) return;
  const v = state.activeVault;
  const canInteract = isSessionInteractive(state.activeSession);
  const hasVaultTotp = Boolean(v?.totp_secret);
  const busy = state.busy.totpRotation || state.busy.totpRotationCapture;

  const badge = $('wsTotpRotationBadge');
  if (state.totpRotation.active) {
    badge.classList.remove('hidden');
    badge.textContent = state.totpRotation.hasPending ? '待确认新密钥' : '等待新密钥';
  } else {
    badge.classList.add('hidden');
  }

  $('wsTotpRotationStartBtn').disabled = !(
    canInteract &&
    hasVaultTotp &&
    v?.email &&
    !state.totpRotation.active &&
    !busy
  );
  $('wsTotpRotationStartBtn').textContent = state.totpRotation.active ? '更换流程进行中' : '开始更换 2FA';

  const activeBox = $('wsTotpRotationActiveBox');
  if (state.totpRotation.active) {
    activeBox.classList.remove('hidden');
  } else {
    activeBox.classList.add('hidden');
  }

  $('wsTotpRotationSavePendingBtn').disabled = !(state.totpRotation.active && !busy);
  $('wsTotpRotationCaptureBtn').disabled = !(state.totpRotation.active && canInteract && !busy);
  $('wsTotpRotationCaptureBtn').innerHTML = state.busy.totpRotationCapture
    ? '<span class="spinner-sm"></span> 抓取中…'
    : '从页面尝试抓取';

  const pendingCode = state.totpRotation.pending.code;
  $('wsTotpRotationPendingFillBtn').disabled = !(canInteract && pendingCode);
  $('wsTotpRotationPendingCopyBtn').disabled = !pendingCode;
  $('wsTotpRotationConfirmBtn').disabled = !(state.totpRotation.hasPending && !busy);
  $('wsTotpRotationFailBtn').disabled = !state.totpRotation.active || busy;
  $('wsTotpRotationCancelBtn').disabled = !state.totpRotation.active || busy;

  renderPendingTotpBox();
  renderTotpRotationPendingSecret();
}

async function loadVaultEntryIntoWorkspace(email, { syncTotp = true } = {}) {
  if (!email) {
    state.activeVault = null;
    state.lastEmailCode = '';
    applyTotpRotationPayload(null);
    renderActiveVaultBox();
    renderTotpRotationUi();
    return;
  }
  const res = await api(`/api/vault/${encodeURIComponent(email)}`);
  state.activeVault = res.entry;
  state.lastEmailCode = '';
  applyTotpRotationPayload(res.totp_rotation);
  renderVaultSelect();
  if (syncTotp && res.entry?.totp_secret) {
    $('totpSecretInput').value = res.entry.totp_secret;
    refreshTotpCode();
  }
  if (state.totpRotation.hasPending) {
    await refreshPendingTotpCode();
  }
  renderTotpRotationUi();
}

function openTokenImportModal() {
  const proxyOpts = (state.proxies || [])
    .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.label)} (${escapeHtml(p.host || '')}:${escapeHtml(p.port || '')})</option>`)
    .join('');

  openModal(
    '导入 Sub2API / CPA 凭据（无需邮箱密码）',
    `
    <div style="display:flex;flex-direction:column;gap:12px;">
      <p class="muted" style="font-size:12px;margin:0;">
        支持 <strong>Sub2API 导出 JSON</strong>、<strong>CPA 凭据 JSON</strong>、<strong>Codex CLI auth.json</strong> 及 <strong>裸 Token JSON / JSONL</strong>。没有邮箱或密码也可导入，系统会自动从 JWT 解码 <code>account_id</code>、套餐与过期时间。
      </p>
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
        <input type="file" id="tiFileInput" accept=".json,.txt,.jsonl" multiple style="width:auto;">
        <span id="tiFileCount" class="pill pill-muted pill-xs">未选择文件</span>
      </div>
      <label style="display:flex;flex-direction:column;gap:4px;">
        <span class="muted" style="font-size:12px;">或直接粘贴 JSON / JSON 数组 / JSONL（可与文件同时使用）</span>
        <textarea id="tiTextInput" rows="5" spellcheck="false" placeholder='粘贴 Sub2API 导出 JSON、CPA {"type":"codex","access_token":"...","refresh_token":"..."} 或裸 Token JSON...'></textarea>
      </label>
      <div class="form-grid-2">
        <label>
          <span>出口代理分配策略</span>
          <select id="tiProxyMode">
            <option value="auto_clean">自动分配最干净的空闲 Clash 代理</option>
            <option value="keep_json">保留 JSON 自带的 proxy_url</option>
            <option value="fixed">统一指定代理节点</option>
            <option value="none">暂不绑定代理</option>
          </select>
        </label>
        <label id="tiFixedProxyWrap" class="hidden">
          <span>指定代理节点</span>
          <select id="tiFixedProxySelect">${proxyOpts || '<option value="">暂无代理节点</option>'}</select>
        </label>
      </div>
      <div style="display:flex;gap:14px;flex-wrap:wrap;font-size:12.5px;">
        <label class="inline-check"><input type="checkbox" id="tiWsCb" checked><span>默认开启 WebSockets</span></label>
        <label class="inline-check"><input type="checkbox" id="tiSkipExistingCb" checked><span>跳过已存在账号</span></label>
        <label class="inline-check"><input type="checkbox" id="tiFastDrainCb"><span>导入为 ⚡ 速刷号 (P:500)</span></label>
        <label class="inline-check"><input type="checkbox" id="tiDotEnabledCb"><span>同时授权 🟣 ChatGPT Dot</span></label>
      </div>
      <div class="btn-row" style="justify-content:flex-end;gap:8px;">
        <button type="button" class="btn btn-secondary btn-sm" id="tiPreviewBtn">解析预览</button>
        <button type="button" class="btn btn-primary btn-sm" id="tiImportBtn" disabled>确认导入到 CPA</button>
      </div>
      <div id="tiPreviewWrap"></div>
    </div>
    `,
    (root) => {
      const fileInp = root.querySelector('#tiFileInput');
      const fileCountEl = root.querySelector('#tiFileCount');
      const textInp = root.querySelector('#tiTextInput');
      const proxyModeSel = root.querySelector('#tiProxyMode');
      const fixedWrap = root.querySelector('#tiFixedProxyWrap');
      const fixedSel = root.querySelector('#tiFixedProxySelect');
      const previewBtn = root.querySelector('#tiPreviewBtn');
      const importBtn = root.querySelector('#tiImportBtn');
      const previewWrap = root.querySelector('#tiPreviewWrap');

      const readPayload = async () => {
        const files = [];
        for (const f of Array.from(fileInp?.files || [])) {
          const content = await f.text();
          files.push({ filename: f.name, content });
        }
        return { text: textInp?.value || '', files };
      };

      fileInp?.addEventListener('change', () => {
        const n = fileInp.files?.length || 0;
        if (fileCountEl) {
          fileCountEl.textContent = n ? `已选 ${n} 个文件` : '未选择文件';
          fileCountEl.className = n ? 'pill pill-info pill-xs' : 'pill pill-muted pill-xs';
        }
      });

      proxyModeSel?.addEventListener('change', () => {
        if (fixedWrap) fixedWrap.classList.toggle('hidden', proxyModeSel.value !== 'fixed');
      });

      const renderPreview = (data) => {
        const items = data.items || [];
        const skipped = data.skipped || [];
        if (!items.length) {
          importBtn.disabled = true;
          const skHtml = skipped.length
            ? `<div class="muted" style="font-size:11.5px;margin-top:6px;">跳过明细：${skipped.map((s) => `${escapeHtml(s.source)}: ${escapeHtml(s.reason)}`).join('；')}</div>`
            : '';
          previewWrap.innerHTML = `<div class="alert alert-warn">未解析到可导入的 OpenAI / Codex 令牌账号。${skHtml}</div>`;
          return;
        }
        importBtn.disabled = false;
        const rows = items.map((it) => {
          const tokFlags = [
            it.has_access_token ? 'AT' : '',
            it.has_refresh_token ? 'RT' : '',
            it.has_id_token ? 'ID' : '',
          ].filter(Boolean).join('/');
          const warnHtml = (it.warnings || []).length
            ? `<div class="muted" style="font-size:10.5px;">${escapeHtml(it.warnings.join(' · '))}</div>`
            : '';
          return `<tr>
            <td><span class="pill pill-muted pill-xs">${escapeHtml(it.source_format)}</span></td>
            <td><strong>${escapeHtml(it.label)}</strong><div class="muted" style="font-size:10.5px;">${escapeHtml(it.suggested_name)}</div>${warnHtml}</td>
            <td>${escapeHtml(it.plan_type || '-')}</td>
            <td><code>${escapeHtml(tokFlags || '-')}</code></td>
            <td>${it.exists ? `<span class="pill pill-warn pill-xs" title="${escapeHtml(it.existing_cpa_name || '')}">已存在</span>` : '<span class="pill pill-ok pill-xs">新账号</span>'}</td>
          </tr>`;
        }).join('');
        const skipBanner = skipped.length
          ? `<div class="muted" style="font-size:11.5px;margin-top:6px;">已跳过 ${skipped.length} 条：${skipped.slice(0, 6).map((s) => `${escapeHtml(s.source)}(${escapeHtml(s.reason)})`).join('，')}${skipped.length > 6 ? '…' : ''}</div>`
          : '';
        previewWrap.innerHTML = `<div class="dot-usage-table-wrap" style="max-height:260px;overflow:auto;"><table class="dot-usage-table">
          <thead><tr><th>格式</th><th>标识 / 文件名</th><th>套餐</th><th>令牌</th><th>状态</th></tr></thead>
          <tbody>${rows}</tbody>
        </table></div>${skipBanner}`;
      };

      previewBtn?.addEventListener('click', async () => {
        previewBtn.disabled = true;
        previewBtn.textContent = '解析中...';
        try {
          const payload = await readPayload();
          const res = await api('/api/accounts/import-tokens/preview', { method: 'POST', body: payload });
          renderPreview(res);
        } catch (err) {
          showToast(`解析失败：${err.message}`, true);
        } finally {
          previewBtn.disabled = false;
          previewBtn.textContent = '解析预览';
        }
      });

      importBtn?.addEventListener('click', async () => {
        importBtn.disabled = true;
        importBtn.textContent = '导入中...';
        try {
          const payload = await readPayload();
          const res = await api('/api/accounts/import-tokens', {
            method: 'POST',
            body: {
              ...payload,
              proxy_mode: proxyModeSel?.value || 'auto_clean',
              fixed_proxy_id: fixedSel?.value || null,
              enable_websockets: Boolean(root.querySelector('#tiWsCb')?.checked),
              skip_existing: Boolean(root.querySelector('#tiSkipExistingCb')?.checked),
              fast_drain: Boolean(root.querySelector('#tiFastDrainCb')?.checked),
              dot_enabled: Boolean(root.querySelector('#tiDotEnabledCb')?.checked),
            },
          });
          showToast(`导入完成：成功 ${res.imported} · 跳过 ${res.skipped} · 失败 ${res.failed}`, res.failed > 0 && res.imported === 0);
          const resultRows = (res.results || []).map((r) => {
            const cls = r.status === 'imported' ? 'pill-ok' : r.status === 'skipped' ? 'pill-warn' : 'pill-danger';
            const note = r.status === 'imported'
              ? (r.proxy_label ? `代理 ${escapeHtml(r.proxy_label)}` : '未绑代理')
              : escapeHtml(r.reason || r.error || '');
            return `<tr><td><strong>${escapeHtml(r.label || r.suggested_name)}</strong></td><td><span class="pill ${cls} pill-xs">${escapeHtml(r.status)}</span></td><td>${note}</td></tr>`;
          }).join('');
          previewWrap.innerHTML = `<div class="dot-usage-table-wrap" style="max-height:240px;overflow:auto;"><table class="dot-usage-table">
            <thead><tr><th>账号</th><th>结果</th><th>说明</th></tr></thead>
            <tbody>${resultRows}</tbody>
          </table></div>`;
          await Promise.all([loadAccounts({ refreshProtection: true }), dotCtrl?.load().catch(() => {})]);
        } catch (err) {
          showToast(`导入失败：${err.message}`, true);
        } finally {
          importBtn.disabled = false;
          importBtn.textContent = '确认导入到 CPA';
        }
      });
    }
  );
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
  renderTotpRotationUi();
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
  let [label, cls] = statusLabels[s.status] || [s.status, 'pill-muted'];
  if (s.siwc_chained && s.status === 'awaiting_login') {
    label = '新号已归档 · 请在当前窗口确认 SIWC 授权';
    cls = 'pill-info';
  } else if (s.status === 'done' && s.siwc_status === 'skipped') {
    label = '新号已归档（已跳过 SIWC）';
  } else if (s.status === 'done' && (s.siwc_status === 'skipped_error' || s.siwc_status === 'error')) {
    label = '新号已归档（SIWC 稍后可重试）';
  }
  const badge = $('wsStatusBadge');
  badge.textContent = label;
  badge.className = `pill ${cls}`;

  const siwcBanner = $('wsSiwcBanner');
  if (siwcBanner) {
    const showSiwc = Boolean(
      s.siwc_chained && ['awaiting_login', 'callback_captured', 'exchanging', 'reconciling'].includes(s.status)
    );
    siwcBanner.classList.toggle('hidden', !showSiwc);
  }
  const cancelBtn = $('wsCancelBtn');
  if (cancelBtn) {
    cancelBtn.textContent = s.siwc_chained && s.status !== 'done' ? '跳过 SIWC 并完成' : '取消并关闭';
  }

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

  const prevVncToken = state.connectedVncToken;
  if (['starting', 'awaiting_login', 'callback_captured', 'exchanging'].includes(s.status)) {
    if (prevVncToken && s.vnc_ws_token && prevVncToken !== s.vnc_ws_token) {
      disconnectVnc();
    }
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

function sessionPollIntervalMs(session) {
  if (!session) return 1500;
  if (['callback_captured', 'exchanging', 'reconciling'].includes(session.status)) return 1200;
  if (session.status === 'awaiting_login' && state.rfb && state.connectedVncToken === session.vnc_ws_token) {
    return 3000;
  }
  return 1500;
}

function startSessionPolling() {
  clearInterval(state.pollTimer);
  const tick = async () => {
    if (!state.activeSession) {
      clearInterval(state.pollTimer);
      return;
    }
    try {
      const res = await api(`/api/login/${encodeURIComponent(state.activeSession.session_id)}`);
      const prevStatus = state.activeSession.status;
      const prevChained = Boolean(state.activeSession.siwc_chained);
      state.activeSession = res.session;
      renderWorkspace();
      if (!prevChained && res.session.siwc_chained && res.session.status === 'awaiting_login') {
        showToast('新号已创建，正在同窗口接力 SIWC 授权（免重登）');
        await Promise.all([loadAccounts(), loadProxies()]);
      } else if (prevStatus !== res.session.status && res.session.status === 'done') {
        const doneSess = res.session;
        let doneMsg = `登录完成！已归档账号 ${doneSess.result_cpa_name || ''}`;
        if (doneSess.siwc_status === 'skipped') {
          doneMsg = `已跳过 SIWC，新号 ${doneSess.result_cpa_name || ''} 已归档保存`;
        } else if (doneSess.siwc_status === 'skipped_error' || doneSess.siwc_status === 'error') {
          doneMsg = `新号 ${doneSess.result_cpa_name || ''} 已归档，SIWC 绑定失败（稍后可手动重试）`;
        } else if (doneSess.mode === 'siwc_bind' && doneSess.siwc_status) {
          doneMsg = `SIWC 绑定完成（${doneSess.siwc_status}）：${doneSess.result_cpa_name || ''}`;
        }
        showToast(doneMsg, doneSess.siwc_status === 'skipped_error' || doneSess.siwc_status === 'error');
        await Promise.all([loadAccounts(), loadProxies()]);
        clearInterval(state.pollTimer);
        state.pollTimer = null;
        if (doneSess.auto_check_job_id) {
          watchAutoIdentityCheck(doneSess);
        }
        return;
      }
      if (['error', 'cancelled', 'done'].includes(res.session.status)) {
        clearInterval(state.pollTimer);
        state.pollTimer = null;
        return;
      }
    } catch {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
      return;
    }
    clearInterval(state.pollTimer);
    state.pollTimer = setInterval(tick, sessionPollIntervalMs(state.activeSession));
  };
  state.pollTimer = setInterval(tick, sessionPollIntervalMs(state.activeSession));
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
  const [health, settings, siwcIdInfo] = await Promise.all([
    api('/api/health'),
    api('/api/settings'),
    api('/api/settings/cpa-siwc-identifier').catch(() => null),
  ]);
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
  if ($('cfgCpaConfigPath')) $('cfgCpaConfigPath').value = settings.cpa_config_path || '';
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
  renderSiwcIdentifierCard(siwcIdInfo);
}

function renderSiwcIdentifierCard(info) {
  const badge = $('cfgSiwcIdBadge');
  const input = $('cfgSiwcIdInput');
  const hint = $('cfgSiwcIdHint');
  const saveBtn = $('saveSiwcIdBtn');
  if (!badge || !input) return;
  if (!info) {
    badge.textContent = '不可用';
    badge.className = 'pill pill-muted pill-xs';
    return;
  }
  if (!info.exists) {
    badge.textContent = '未找到 config.yaml';
    badge.className = 'pill pill-warn pill-xs';
    if (hint) hint.textContent = '请在上方填写 CPA config.yaml 路径后保存设置。';
    if (saveBtn) saveBtn.disabled = true;
    if (!input.value) input.value = info.recommended_default || 'Codex Desktop';
    return;
  }
  if (saveBtn) saveBtn.disabled = !info.writable;
  if (info.is_default_cpa) {
    badge.textContent = '默认 CLIProxyAPI（建议修改）';
    badge.className = 'pill pill-warn pill-xs';
    input.value = info.recommended_default || 'Codex Desktop';
  } else {
    badge.textContent = `已自定义：${info.effective}`;
    badge.className = 'pill pill-ok pill-xs';
    input.value = info.effective;
  }
  if (hint) {
    hint.textContent = `配置文件：${info.resolved_path}${info.writable ? '' : '（只读，无写入权限）'} · 当前生效：${info.effective}`;
  }
}

async function bootstrapApp() {
  showAppShell();
  renderSkeletonRows($('accountsTbody'), 8, 6);
  renderSkeletonRows($('proxiesTbody'), 7, 5);
  const [, , , , activeRes] = await Promise.all([
    loadProxies(),
    loadAccounts(),
    loadVaultList(),
    loadHealthAndSettings(),
    api('/api/login/active'),
    loadCodexModels(),
  ]);
  startAutoRefreshLoop();
  protectionCtrl?.loadAudit().catch(() => {});
  loadCandyEval().catch(() => {});
  dotCtrl?.load().catch(() => {});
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

  $('autoRefreshBtn')?.addEventListener('click', () => {
    state.autoRefresh = !state.autoRefresh;
    storageSet('cpa_cockpit_auto_refresh', state.autoRefresh ? 'on' : 'off');
    updateAutoRefreshBtn();
    showToast(state.autoRefresh ? '已恢复每 15 秒自动刷新' : '已暂停自动刷新');
    if (state.autoRefresh) triggerActiveTabRefresh();
  });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && state.autoRefresh) {
      if (Date.now() - state.lastAutoRefreshAt >= 10000) {
        triggerActiveTabRefresh();
      }
    }
  });

  $('logoutBtn').addEventListener('click', () => {
    storageRemove(TOKEN_STORAGE_KEY);
    state.token = '';
    clearInterval(state.pollTimer);
    clearInterval(state.autoRefreshTimer);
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
  $('accountSearchInput')?.addEventListener('input', debounce((e) => {
    state.accountSearch = e.target.value || '';
    renderAccounts();
  }, 120));
  $('accountSortSelect')?.addEventListener('change', (e) => {
    state.accountSort = e.target.value || 'default';
    renderAccounts();
  });
  $('accountViewSwitch')?.querySelectorAll('.seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.accountView = btn.dataset.aview || 'grouped';
      $('accountViewSwitch').querySelectorAll('.seg-btn').forEach((b) => {
        b.classList.toggle('active', b === btn);
      });
      renderAccounts();
    });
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
  $('proxySearchInput')?.addEventListener('input', debounce((e) => {
    state.proxySearch = e.target.value || '';
    renderProxies();
  }, 120));
  $('proxySortSelect')?.addEventListener('change', (e) => {
    state.proxySort = e.target.value || 'cleanliness_desc';
    renderProxies();
  });
  $('proxiesTbody')?.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-pact]');
    if (!btn || btn.disabled) return;
    handleProxyAction(btn.dataset.pact, btn.dataset.id);
  });
  $('accountsTbody')?.addEventListener('change', (e) => {
    const cb = e.target.closest('.acct-select-cb');
    if (!cb) return;
    e.stopPropagation();
    const name = cb.dataset.cname;
    if (cb.checked) state.selectedAccounts.add(name);
    else state.selectedAccounts.delete(name);
    updateAccountsBatchBar();
  });
  $('accountsTbody')?.addEventListener('click', async (e) => {
    const cb = e.target.closest('.acct-select-cb');
    if (cb) {
      e.stopPropagation();
      return;
    }
    const actEl = e.target.closest('[data-act]');
    if (actEl) {
      e.stopPropagation();
      const act = actEl.dataset.act;
      if (act === 'menu') {
        openRowMenu(actEl, actEl.dataset.name);
        return;
      }
      if (act === 'drawer') {
        openAccountDrawer(actEl.dataset.name, 'overview');
        return;
      }
      handleAccountAction(act, actEl.dataset.name, actEl.dataset.key);
      return;
    }
    const vonlyLogin = e.target.closest('[data-vonly-login]');
    if (vonlyLogin) {
      e.stopPropagation();
      const em = vonlyLogin.dataset.vonlyLogin;
      try {
        await loadVaultEntryIntoWorkspace(em);
      } catch {}
      openBindOrLoginModal('new');
      return;
    }
    const vonlyEdit = e.target.closest('[data-vonly-edit]');
    if (vonlyEdit) {
      e.stopPropagation();
      openVaultEditModal(vonlyEdit.dataset.vonlyEdit);
      return;
    }
    const vonlyDel = e.target.closest('[data-vonly-del]');
    if (vonlyDel) {
      e.stopPropagation();
      const em = vonlyDel.dataset.vonlyDel;
      if (!confirm(`确认从凭据库删除待首登账号 ${em}？`)) return;
      try {
        await api(`/api/vault/${encodeURIComponent(em)}`, { method: 'DELETE' });
        showToast(`已删除凭据 ${em}`);
        await Promise.all([loadVaultList(), loadAccounts()]);
      } catch (err) {
        showToast(err.message, true);
      }
    }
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
    if (e.key === 'Escape') {
      if (state.openMenuFor) {
        closeRowMenu();
      } else if (!$('modalBackdrop').classList.contains('hidden')) {
        closeModal();
      } else if (state.drawer.cpaName) {
        closeAccountDrawer();
      }
      return;
    }
    if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const tag = (document.activeElement?.tagName || '').toUpperCase();
      if (['INPUT', 'TEXTAREA', 'SELECT'].includes(tag) || document.activeElement?.isContentEditable) return;
      const activePanel = document.querySelector('.tab-panel.active');
      const searchMap = {
        'tab-accounts': 'accountSearchInput',
        'tab-proxies': 'proxySearchInput',
        'tab-eval': 'evalSearchInput',
        'tab-protection': 'protEventSearchInput',
      };
      const targetId = activePanel ? searchMap[activePanel.id] : null;
      const input = targetId ? $(targetId) : null;
      if (input && input.offsetParent !== null) {
        e.preventDefault();
        input.focus();
        input.select?.();
      }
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
  $('openTokenImportModalBtn')?.addEventListener('click', openTokenImportModal);
  $('wsOpenVaultBtn').addEventListener('click', openVaultManagerModal);
  $('syncQuotasBtn')?.addEventListener('click', async () => {
    const btn = $('syncQuotasBtn');
    btn.disabled = true;
    const oldText = btn.textContent;
    btn.innerHTML = '<span class="spinner-sm"></span> 同步中…';
    try {
      const res = await api('/api/protection/sync-quotas', { method: 'POST', body: {} });
      state.protection = res.snapshot;
      protectionCtrl?.updateFromExternalSnapshot(res.snapshot);
      showToast(`同步完成：检测 ${res.probed ?? 0} · 需续登 ${res.counts?.requires_sign_in ?? 0} · 额度刹车 ${res.throttled_count ?? 0}`);
      await loadAccounts({ refreshProtection: false });
    } catch (err) {
      showToast(`同步失败：${err.message}`, true);
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
  });
  $('accountsSelectAllCb')?.addEventListener('change', (e) => {
    const selectable = getFilteredSortedAccounts().filter((a) => !a.vault_only && !a.missing_in_cpa);
    if (e.target.checked) selectable.forEach((a) => state.selectedAccounts.add(a.cpa_name));
    else selectable.forEach((a) => state.selectedAccounts.delete(a.cpa_name));
    updateAccountsBatchBar();
    renderAccounts();
  });
  $('accountsBatchClearBtn')?.addEventListener('click', () => {
    state.selectedAccounts.clear();
    updateAccountsBatchBar();
    renderAccounts();
  });
  $('accountsBatchBar')?.querySelectorAll('[data-bact]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const names = Array.from(state.selectedAccounts);
      if (!names.length) return;
      const bact = btn.dataset.bact;
      btn.disabled = true;
      try {
        if (bact === 'dot_on' || bact === 'dot_off') {
          const enabled = bact === 'dot_on';
          const res = await api('/api/accounts/dot-batch', {
            method: 'POST',
            body: { cpa_names: names, enabled },
          });
          state.protection = res.protection;
          protectionCtrl?.updateFromExternalSnapshot(res.protection);
          showToast(enabled ? `已为 ${names.length} 个账号开启 ChatGPT Dot 授权` : `已取消 ${names.length} 个账号的 Dot 授权`);
        } else if (bact === 'fast_drain_on' || bact === 'fast_drain_off') {
          const enabled = bact === 'fast_drain_on';
          const res = await api('/api/accounts/fast-drain-batch', {
            method: 'POST',
            body: { cpa_names: names, enabled },
          });
          state.protection = res.protection;
          protectionCtrl?.updateFromExternalSnapshot(res.protection);
          showToast(enabled ? `已为 ${names.length} 个账号开启速刷模式` : `已将 ${names.length} 个账号退出速刷模式`);
        } else if (bact === 'cooldown_48h' || bact === 'cooldown_release') {
          const snap = await api('/api/protection/cooldown', {
            method: 'POST',
            body: { cpa_names: names, hours: bact === 'cooldown_48h' ? 48 : 0, reason: '批量低优先', restore_routing: true },
          });
          state.protection = snap;
          protectionCtrl?.updateFromExternalSnapshot(snap);
          showToast(bact === 'cooldown_48h' ? `已批量低优先 ${names.length} 个账号 48h` : `已批量解除 ${names.length} 个账号低优先`);
        } else if (bact === 'true_idle_48h' || bact === 'true_idle_release') {
          const snap = await api('/api/protection/true-idle', {
            method: 'POST',
            body: { cpa_names: names, hours: bact === 'true_idle_48h' ? 48 : 0, reason: '批量真静置', restore_routing: true },
          });
          state.protection = snap;
          protectionCtrl?.updateFromExternalSnapshot(snap);
          showToast(bact === 'true_idle_48h' ? `已批量真静置 ${names.length} 个账号 48h` : `已批量解除 ${names.length} 个账号真静置`);
        } else if (bact === 'sync_quota') {
          const res = await api('/api/protection/sync-quotas', { method: 'POST', body: { cpa_names: names } });
          state.protection = res.snapshot;
          protectionCtrl?.updateFromExternalSnapshot(res.snapshot);
          showToast(`已同步 ${res.probed ?? 0} 个账号额度与登录态`);
        } else if (bact === 'enable_ws') {
          const res = await api('/api/accounts/enable-websockets', { method: 'POST', body: { cpa_names: names } });
          showToast(`已为 ${res.updated ?? 0} 个账号开启 WebSockets`);
        } else if (bact === 'audio_probe') {
          const snap = await api('/api/protection/inspect?sync=true', { method: 'POST', body: { mode: 'audio_only', cpa_names: names } });
          state.protection = snap;
          protectionCtrl?.updateFromExternalSnapshot(snap);
          showToast(`已完成 ${names.length} 个账号音频探针检测`);
        }
        await loadAccounts({ refreshProtection: false });
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });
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
    showToast('已同步凭据库中的当前 2FA 到下方计算器');
  });

  const rotationEmailPath = () =>
    state.activeVault?.email ? `/api/vault/${encodeURIComponent(state.activeVault.email)}/totp-rotation` : null;

  $('wsTotpRotationStartBtn')?.addEventListener('click', async () => {
    const base = rotationEmailPath();
    if (!base || state.busy.totpRotation) return;
    state.busy.totpRotation = true;
    renderTotpRotationUi();
    try {
      const res = await api(`${base}/start`, {
        method: 'POST',
        body: { session_id: state.activeSession?.session_id || null },
      });
      applyTotpRotationPayload(res.totp_rotation);
      if (state.activeVault?.totp_secret) {
        $('totpSecretInput').value = state.activeVault.totp_secret;
        refreshTotpCode();
      }
      showToast('已开始更换 2FA：请在浏览器中打开安全设置，旧验证码用下方「当前凭据库 2FA」');
    } catch (err) {
      showToast(err.message, true);
    } finally {
      state.busy.totpRotation = false;
      renderTotpRotationUi();
    }
  });

  $('wsTotpRotationSavePendingBtn')?.addEventListener('click', async () => {
    const base = rotationEmailPath();
    const secret = ($('wsTotpRotationPendingInput')?.value || '').trim();
    if (!base || !secret) return;
    try {
      const res = await api(`${base}/pending`, { method: 'PUT', body: { secret } });
      applyTotpRotationPayload(res.totp_rotation);
      state.totpRotation.pendingSecretRevealed = false;
      $('wsTotpRotationPendingInput').value = '';
      await refreshPendingTotpCode();
      showToast('已保存待确认的新 2FA 密钥（凭据库尚未更新）');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('wsTotpRotationPendingSecretToggleBtn')?.addEventListener('click', () => {
    if (!state.totpRotation.pendingSecret) return;
    state.totpRotation.pendingSecretRevealed = !state.totpRotation.pendingSecretRevealed;
    renderTotpRotationPendingSecret();
  });

  $('wsTotpRotationCaptureBtn')?.addEventListener('click', async () => {
    const base = rotationEmailPath();
    const sid = state.activeSession?.session_id;
    if (!base || !sid || state.busy.totpRotationCapture) return;
    state.busy.totpRotationCapture = true;
    renderTotpRotationUi();
    try {
      const res = await api(`${base}/capture-from-session`, {
        method: 'POST',
        body: { session_id: sid },
      });
      applyTotpRotationPayload(res.totp_rotation);
      if (res.captured) {
        state.totpRotation.pendingSecretRevealed = false;
        await refreshPendingTotpCode();
      }
      showToast(res.message || (res.captured ? '抓取成功' : '未抓取到新密钥'), !res.captured);
    } catch (err) {
      showToast(err.message, true);
    } finally {
      state.busy.totpRotationCapture = false;
      renderTotpRotationUi();
    }
  });

  $('wsTotpRotationPendingFillBtn')?.addEventListener('click', () =>
    sendVaultText(state.totpRotation.pending.code, '新 2FA 验证码')
  );
  $('wsTotpRotationPendingCopyBtn')?.addEventListener('click', async () => {
    const code = state.totpRotation.pending.code;
    if (!code) return;
    try {
      await copyTextWithFallback(code);
      showToast(`已复制新 2FA 验证码：${code}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  const finishTotpRotationCancel = async (toastMsg) => {
    const base = rotationEmailPath();
    if (!base) return;
    const vaultEmail = state.activeVault.email;
    try {
      const res = await api(`${base}/cancel`, { method: 'POST', body: {} });
      applyTotpRotationPayload(res.totp_rotation);
      stopPendingTotpTimer();
      state.totpRotation.pending.code = '';
      await loadVaultEntryIntoWorkspace(vaultEmail, { syncTotp: true });
      showToast(toastMsg);
    } catch (err) {
      showToast(err.message, true);
    }
  };

  $('wsTotpRotationConfirmBtn')?.addEventListener('click', async () => {
    const base = rotationEmailPath();
    if (!base) return;
    const vaultEmail = state.activeVault.email;
    try {
      const res = await api(`${base}/confirm`, { method: 'POST', body: {} });
      applyTotpRotationPayload(res.totp_rotation);
      stopPendingTotpTimer();
      state.totpRotation.pending.code = '';
      state.activeVault = res.entry;
      await Promise.all([loadVaultList(), loadTotpRotationStatus(vaultEmail)]);
      if (res.entry?.totp_secret) {
        $('totpSecretInput').value = res.entry.totp_secret;
        refreshTotpCode();
      }
      showToast('新 2FA 已写入凭据库');
    } catch (err) {
      showToast(err.message, true);
    }
    renderTotpRotationUi();
  });

  $('wsTotpRotationFailBtn')?.addEventListener('click', () =>
    finishTotpRotationCancel('已放弃本次更换，凭据库仍保留原 2FA')
  );
  $('wsTotpRotationCancelBtn')?.addEventListener('click', () =>
    finishTotpRotationCancel('已取消更换 2FA 流程')
  );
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

  $('gotoProtectionTabBtn')?.addEventListener('click', () => switchTab('protection'));
  $('enableAllWsBtn')?.addEventListener('click', async () => {
    const btn = $('enableAllWsBtn');
    btn.disabled = true;
    const oldText = btn.textContent;
    btn.innerHTML = '<span class="spinner-sm"></span> 补齐中…';
    try {
      const res = await api('/api/accounts/enable-websockets', { method: 'POST' });
      showToast(`WebSockets 补齐完成：新开启 ${res.updated ?? 0} 个，已开启 ${res.already_enabled ?? 0} 个${res.errors?.length ? `（失败 ${res.errors.length}）` : ''}`);
      await Promise.all([loadAccounts(), protectionCtrl?.loadAudit()]);
    } catch (err) {
      showToast(`补齐 WebSockets 失败：${err.message}`, true);
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
  });
  $('accountsTrashBtn')?.addEventListener('click', () => openAccountsTrashModal());
  $('evalCompareRunBtn')?.addEventListener('click', () => runEvalCompareSelected());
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
  $('evalFilterPills')?.querySelectorAll('.filter-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.evalFilter = btn.dataset.efilter || 'all';
      $('evalFilterPills').querySelectorAll('.filter-pill').forEach((b) => b.classList.toggle('active', b === btn));
      renderCandyEval();
    });
  });
  $('evalSearchInput')?.addEventListener('input', debounce((e) => {
    state.evalSearch = e.target.value || '';
    renderCandyEval();
  }, 120));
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

  async function cancelOrSkipActiveSession() {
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
    if (res.session.status === 'done') {
      showToast('已跳过 SIWC，新号已归档保存');
      await Promise.all([loadAccounts(), loadProxies()]);
      if (res.session.auto_check_job_id) {
        watchAutoIdentityCheck(res.session);
      }
    } else {
      showToast('已关闭隔离浏览器并取消本次登录');
    }
  }
  $('wsCancelBtn').addEventListener('click', cancelOrSkipActiveSession);
  $('wsSkipSiwcBtn')?.addEventListener('click', cancelOrSkipActiveSession);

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
  $('gotoDotTabBtn')?.addEventListener('click', () => switchTab('dot'));
  $('siwcIdPresetRow')?.querySelectorAll('button[data-siwc-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const inp = $('cfgSiwcIdInput');
      if (inp) inp.value = btn.dataset.siwcPreset || 'Codex Desktop';
    });
  });
  $('saveSiwcIdBtn')?.addEventListener('click', async () => {
    const inp = $('cfgSiwcIdInput');
    const val = (inp?.value || '').trim();
    if (!val) {
      showToast('请输入 SIWC 标识名称', true);
      return;
    }
    const btn = $('saveSiwcIdBtn');
    btn.disabled = true;
    try {
      const res = await api('/api/settings/cpa-siwc-identifier', {
        method: 'PUT',
        body: { identifier: val },
      });
      showToast(`已写入 "${res.identifier}"（已备份至 ${res.backup_path}）。请执行 ${res.restart_hint} 生效`);
      const refreshed = await api('/api/settings/cpa-siwc-identifier').catch(() => null);
      renderSiwcIdentifierCard(refreshed);
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
    }
  });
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
          cpa_config_path: $('cfgCpaConfigPath')?.value.trim() ?? '',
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
  initProtectionController();
  protectionCtrl?.bindEvents();
  dotCtrl?.bindEvents();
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
