import RFB from './vendor/novnc/core/rfb.js';

const TOKEN_STORAGE_KEY = 'cpa_clean_login_admin_token';
const THEME_STORAGE_KEY = 'cpa_clean_login_theme';

const state = {
  token: localStorage.getItem(TOKEN_STORAGE_KEY) || '',
  accounts: [],
  proxies: [],
  vaultList: [],
  activeVault: null,
  lastEmailCode: '',
  settings: null,
  priorityGuard: null,
  activeSession: null,
  launching: null,
  rfb: null,
  zoomMode: 'fit',
  zoomPct: 100,
  connectedSessionId: null,
  connectedVncToken: null,
  watchedAutoJobs: new Set(),
  pollTimer: null,
  busy: {
    probeAll: false,
    probingIds: new Set(),
    scoringProxyId: null,
    batchScoreJob: null,
    checkingAccountKey: null,
    testingCpa: false,
    pollingGuard: false,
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
}

// ---- Theme ----
function initTheme() {
  const saved = localStorage.getItem(THEME_STORAGE_KEY) || 'dark';
  document.documentElement.setAttribute('data-theme', saved);
  $('themeToggleBtn').addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem(THEME_STORAGE_KEY, next);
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

// ---- Render Accounts & 529 Priority Guard ----
async function loadAccounts() {
  const [data, guardData] = await Promise.all([
    api('/api/accounts'),
    api('/api/priority-guard').catch(() => null),
  ]);
  state.accounts = data.accounts || [];
  if (guardData) {
    state.priorityGuard = guardData;
  }
  const stats = data.stats || {};
  $('statTotal').textContent = stats.total ?? 0;
  $('statIsolated').textContent = stats.isolated ?? 0;
  $('statDrift').textContent = stats.drift ?? 0;
  $('statRelogin').textContent = stats.requires_sign_in ?? 0;

  const banner = $('cpaAlertBanner');
  if (data.cpa_error) {
    banner.textContent = `无法连接 CLIProxyAPI v8：${data.cpa_error}（请前往「环境与设置」核对 CPA 地址与 Management Key）`;
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }

  const missingCount = stats.missing_in_cpa ?? state.accounts.filter((a) => a.missing_in_cpa).length;
  const pruneBtn = $('pruneMissingBtn');
  if (pruneBtn) {
    pruneBtn.classList.toggle('hidden', missingCount <= 0);
    pruneBtn.textContent = `清理已移除 (${missingCount})`;
  }

  renderPriorityGuard();
  renderAccounts();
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
  const errPart = g.last_error ? ` · 错误: ${g.last_error}` : '';
  summary.textContent =
    `窗口 ${p.window_minutes ?? 60} 分钟 · 间隔 ${p.poll_interval_sec ?? 15}s · ` +
    `窗口内 529 共 ${g.total_hits_window ?? 0} 次（降权 ${g.degraded_accounts ?? 0} 个号） · 最近: ${lastPoll}${errPart}`;

  logsHint.classList.toggle('hidden', !g.logs_disabled);
}

function renderAccounts() {
  const tbody = $('accountsTbody');
  if (!state.accounts.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted">暂无 Codex 账号。先在「Clash 代理池」导入 50 个端口，再点击右上角「+ 新增干净登录」。</td></tr>`;
    return;
  }

  tbody.innerHTML = state.accounts
    .map((a) => {
      const cpaBadge = a.requires_sign_in
        ? '<span class="pill pill-danger">需重新登录</span>'
        : a.disabled
        ? '<span class="pill pill-muted">已禁用</span>'
        : a.missing_in_cpa
        ? '<span class="pill pill-warn">CPA 中已移除</span>'
        : `<span class="pill pill-ok">${escapeHtml(a.cpa_status || 'active')}</span>`;

      const proxyCell = a.proxy_label
        ? `<div><strong>${escapeHtml(a.proxy_label)}</strong></div>
           ${a.proxy_drift ? '<div class="pill pill-warn" style="margin-top:4px;">CPA proxy_url 漂移</div>' : ''}`
        : a.cpa_proxy_url_redacted
        ? `<div class="muted">${escapeHtml(a.cpa_proxy_url_redacted)}</div><div class="pill pill-muted">仅 CPA 侧</div>`
        : '<span class="pill pill-warn">未绑定 Clash 出口</span>';

      const hitsW = a.hits_529_window ?? 0;
      const hits24 = a.hits_529_24h ?? 0;
      const hitsCls = hitsW === 0 ? 'pill-muted' : hitsW === 1 ? 'pill-warn' : 'pill-danger';
      const lastHitTitle = `近 24h 529: ${hits24} 次${a.last_529_at ? ' · 最近: ' + a.last_529_at : ''}`;
      const lockBadge = a.routing_locked
        ? ' <span class="pill pill-info" title="已锁定，不参与自动降权">锁定</span>'
        : '';
      const routingHtml = `
        <div><strong>P:${escapeHtml(a.cpa_priority ?? 0)}</strong> · <span class="muted">W:${escapeHtml(a.cpa_weight ?? 1)}</span>${lockBadge}</div>
        <div style="margin-top:4px;"><span class="pill ${hitsCls}" title="${escapeHtml(lastHitTitle)}">529: ${hitsW}</span></div>
      `;

      const isChecking = Boolean(a.account_key && state.busy.checkingAccountKey === a.account_key);
      let fpHtml = '<span class="pill pill-muted">未生成指纹</span>';
      if (a.isolated && a.identity) {
        const chk = a.last_identity_check;
        const chkBadge = isChecking
          ? '<span class="pill pill-info btn-inline"><span class="spinner-sm"></span>自检中…</span>'
          : !chk
          ? '<span class="pill pill-muted">未自检</span>'
          : chk.status === 'pass'
          ? '<span class="pill pill-ok">自检通过</span>'
          : chk.status === 'warn'
          ? '<span class="pill pill-warn">自检警告</span>'
          : '<span class="pill pill-danger">自检异常</span>';
        fpHtml = `
          <div><span class="pill pill-info">${escapeHtml(a.identity.os || 'windows')}</span> ${chkBadge}</div>
          <div class="muted" style="font-size:12px;margin-top:4px;">${escapeHtml(a.identity.webgl_renderer || '')}</div>
        `;
      }

      return `
        <tr>
          <td>
            <div><strong>${escapeHtml(a.email || a.cpa_name)}</strong> ${a.has_vault ? '<span class="pill pill-info" title="凭据库已保存账号密码/2FA">已存凭据</span>' : ''} ${a.cpa_websockets === true ? '<span class="pill pill-ok" title="CPA 已开启 websockets: true">WS</span>' : ''}</div>
            <div class="muted" style="font-size:12px;">${escapeHtml(a.cpa_name)} ${a.plan_type ? `· ${escapeHtml(a.plan_type)}` : ''}</div>
          </td>
          <td>${cpaBadge}</td>
          <td>${proxyCell}</td>
          <td>${routingHtml}</td>
          <td>${fpHtml}</td>
          <td>
            <div class="btn-row">
              ${a.missing_in_cpa && a.account_key ? `
                <button class="btn btn-danger btn-sm" data-act="delete_local" data-key="${escapeHtml(a.account_key)}" data-name="${escapeHtml(a.cpa_name)}">删除本地记录</button>
              ` : `
                <button class="btn btn-primary btn-sm" data-act="relogin" data-name="${escapeHtml(a.cpa_name)}">定向续登</button>
                <button class="btn btn-secondary btn-sm" data-act="bind" data-name="${escapeHtml(a.cpa_name)}">${a.proxy_drift ? '同步/改绑代理' : '绑定代理'}</button>
                <button class="btn btn-secondary btn-sm" data-act="routing" data-name="${escapeHtml(a.cpa_name)}">调权</button>
                ${a.isolated ? `
                  <button class="btn btn-secondary btn-sm btn-inline" data-act="idcheck" data-key="${escapeHtml(a.account_key)}" ${state.busy.checkingAccountKey || state.busy.scoringProxyId || state.busy.batchScoreJob ? 'disabled' : ''}>
                    ${isChecking ? '<span class="spinner-sm"></span>自检中…' : '指纹自检'}
                  </button>
                  <button class="btn btn-danger btn-sm" data-act="rotate" data-key="${escapeHtml(a.account_key)}" ${isChecking ? 'disabled' : ''}>换指纹</button>
                ` : ''}
              `}
            </div>
          </td>
        </tr>`;
    })
    .join('');

  tbody.querySelectorAll('button[data-act]').forEach((btn) => {
    btn.addEventListener('click', () => handleAccountAction(btn.dataset.act, btn.dataset.name, btn.dataset.key));
  });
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

function renderProxies() {
  const tbody = $('proxiesTbody');
  if (!state.proxies.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted">暂无代理。点击上方「一键识别本机 Clash」或「批量导入端口段」。</td></tr>`;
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

  tbody.innerHTML = state.proxies
    .map((p) => {
      const isProbing = state.busy.probeAll || state.busy.probingIds.has(p.id);
      const isScoring =
        state.busy.scoringProxyId === p.id ||
        Boolean(state.busy.batchScoreJob?.progress?.current_proxy_id === p.id);
      const probe = p.last_probe;
      const probeHtml = isProbing
        ? '<span class="pill pill-info btn-inline"><span class="spinner-sm"></span>测活中…</span>'
        : !probe
        ? '<span class="pill pill-muted">未测活</span>'
        : probe.ok
        ? `<div><strong>${escapeHtml(probe.exit_ip || '-')}</strong> <span class="pill pill-ok">${escapeHtml(probe.country || '?')}</span></div>
           <div class="muted" style="font-size:12px;">${escapeHtml(probe.asn || '')} · ${probe.latency_ms ?? '-'}ms</div>`
        : `<span class="pill pill-danger">不可用</span> <span class="muted" style="font-size:12px;">${escapeHtml(probe.error || '')}</span>`;

      const openaiHtml = isProbing
        ? '<span class="muted">…</span>'
        : !probe
        ? '-'
        : probe.openai_ok
        ? '<span class="pill pill-ok">可达</span>'
        : '<span class="pill pill-danger">失败</span>';

      const sc = p.last_score;
      let scoreHtml = `<button class="btn btn-secondary btn-sm btn-inline" data-pact="score" data-id="${escapeHtml(p.id)}" ${anyBgBusy ? 'disabled' : ''}>${isScoring ? '<span class="spinner-sm"></span>评分中…' : '测纯净度'}</button>`;
      if (isScoring) {
        scoreHtml = `<span class="pill pill-info btn-inline"><span class="spinner-sm"></span>浏览器测分中…</span>`;
      } else if (sc) {
        if (sc.status === 'done' && sc.score != null) {
          const cls = sc.score >= 80 ? 'pill-ok' : sc.score >= 50 ? 'pill-warn' : 'pill-danger';
          scoreHtml = `<span class="pill ${cls}">${sc.score} 分</span> <button class="btn btn-ghost btn-sm" data-pact="score" data-id="${escapeHtml(p.id)}" ${anyBgBusy ? 'disabled' : ''}>重测</button>`;
        } else {
          scoreHtml = `<span class="pill pill-warn">${escapeHtml(sc.error_code || sc.status)}</span> <button class="btn btn-ghost btn-sm" data-pact="score" data-id="${escapeHtml(p.id)}" ${anyBgBusy ? 'disabled' : ''}>重测</button>`;
        }
      }

      const bound = p.bound_accounts || [];
      const boundHtml = bound.length === 0
        ? '<span class="pill pill-muted">空闲</span>'
        : bound.length === 1
        ? `<span class="pill pill-info">${escapeHtml(bound[0].email || bound[0].cpa_name)}</span>`
        : `<span class="pill pill-danger">多号共用 (${bound.length})</span>`;

      return `
        <tr>
          <td>
            <div><strong>${escapeHtml(p.label)}</strong></div>
            <div class="muted" style="font-size:12px;"><code>${escapeHtml(p.display_url)}</code></div>
          </td>
          <td>${probeHtml}</td>
          <td>${openaiHtml}</td>
          <td>${scoreHtml}</td>
          <td>${boundHtml}</td>
          <td>
            <div class="btn-row">
              <button class="btn btn-secondary btn-sm btn-inline" data-pact="probe" data-id="${escapeHtml(p.id)}" ${isProbing ? 'disabled' : ''}>
                ${isProbing ? '<span class="spinner-sm"></span>测活中' : '测活'}
              </button>
              <button class="btn btn-secondary btn-sm" data-pact="edit" data-id="${escapeHtml(p.id)}">编辑</button>
              <button class="btn btn-danger btn-sm" data-pact="del" data-id="${escapeHtml(p.id)}">删除</button>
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
          const errNote = res.errors?.length ? `（跳过 ${res.errors.length} 行格式异常）` : '';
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
          if (btn.dataset.vact === 'use') {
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
  } catch (err) {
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

  const viewport = $('vncViewport');
  const overlay = $('vncOverlay');
  viewport.innerHTML = '';
  setOverlayLoading('正在连接 noVNC 浏览器画面…', 3);

  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${proto}//${location.host}/ws/vnc/${encodeURIComponent(session.session_id)}?token=${encodeURIComponent(session.vnc_ws_token)}`;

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

  if (launching) {
    $('workspaceEmpty').classList.add('hidden');
    $('workspaceActive').classList.remove('hidden');
    const badge = $('wsStatusBadge');
    badge.textContent = launching.error ? '启动失败' : '启动中';
    badge.className = `pill ${launching.error ? 'pill-danger' : 'pill-info'}`;
    $('wsSessionMeta').textContent = `模式：${launching.mode === 'relogin' ? `定向续登 (${launching.cpaName})` : '新增干净登录'} · 出口：${launching.proxyLabel}`;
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
  $('wsSessionMeta').textContent = `模式：${s.mode === 'relogin' ? `定向续登 (${s.target_cpa_name})` : '新增干净登录'} · 出口：${proxyObj ? proxyObj.label : s.proxy_id}${osLabel}${gpuLabel}`;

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
        showToast(`登录完成！已归档账号 ${res.session.result_cpa_name || ''}`);
        await Promise.all([loadAccounts(), loadProxies()]);
        clearInterval(state.pollTimer);
        if (res.session.auto_check_job_id) {
          watchAutoIdentityCheck(res.session);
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
  if ($('cfgAutoProbe')) $('cfgAutoProbe').checked = settings.auto_probe_on_add !== false;
  if ($('cfgPrewarmWorker')) $('cfgPrewarmWorker').checked = settings.prewarm_browser_worker !== false;
  if ($('cfgAutoPrune')) $('cfgAutoPrune').checked = Boolean(settings.auto_prune_missing_accounts);
}

async function bootstrapApp() {
  showAppShell();
  await Promise.all([loadProxies(), loadAccounts(), loadVaultList(), loadHealthAndSettings()]);
  const activeRes = await api('/api/login/active');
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
    try {
      const check = await api('/api/auth/status');
      if (!check.authenticated) {
        state.token = '';
        showAuthGate('Admin Token 错误');
        return;
      }
      localStorage.setItem(TOKEN_STORAGE_KEY, tok);
      await bootstrapApp();
    } catch {
      state.token = '';
      showAuthGate('Admin Token 验证失败');
    }
  });

  $('logoutBtn').addEventListener('click', () => {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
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
  try {
    const check = await api('/api/auth/status');
    if (check.authenticated) {
      await bootstrapApp();
    } else {
      showAuthGate();
    }
  } catch {
    showAuthGate();
  }
})();
