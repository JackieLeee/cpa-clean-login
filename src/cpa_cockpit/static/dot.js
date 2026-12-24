/**
 * Standalone ChatGPT Dot console controller:
 * multi-account opt-in pool, degradation detection (candy / pelican / ping),
 * live connectivity test, request usage logs, and CPA mounting.
 */

function formatDotRateLimits(rl) {
  if (!rl || typeof rl !== 'object') return '';
  const fmtWin = (label, w) => {
    if (!w || typeof w !== 'object') return '';
    const used = w.usedPercent ?? w.used_percent ?? w.usedPct ?? w.used_pct;
    const rem = w.remainingPercent ?? w.remaining_percent ?? w.remainingPct ?? w.remaining_pct;
    if (used !== undefined && used !== null && Number.isFinite(Number(used))) {
      return `${label} 已用 ${Math.round(Number(used))}%`;
    }
    if (rem !== undefined && rem !== null && Number.isFinite(Number(rem))) {
      return `${label} 剩 ${Math.round(Number(rem))}%`;
    }
    return '';
  };
  const parts = [];
  const p = fmtWin('5h', rl.primary || rl.five_hour || rl.fiveHour);
  const s = fmtWin('7d', rl.secondary || rl.weekly || rl.sevenDay);
  if (p) parts.push(p);
  if (s) parts.push(s);
  if (!parts.length && (rl.usedPercent !== undefined || rl.used_percent !== undefined)) {
    const pOnly = fmtWin('额度', rl);
    if (pOnly) parts.push(pOnly);
  }
  return parts.join(' · ');
}

function formatDotTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(11, 19) || String(iso);
  return d.toLocaleTimeString('zh-CN', { hour12: false });
}

function formatShortQuota(a) {
  const fh = a.five_hour_used_pct;
  const wk = a.weekly_used_pct;
  const parts = [];
  if (fh != null && Number.isFinite(Number(fh))) parts.push(`5h:${Math.round(Number(fh))}%`);
  if (wk != null && Number.isFinite(Number(wk))) parts.push(`周:${Math.round(Number(wk))}%`);
  return parts.join(' · ') || '-';
}

export function createDotController({
  $,
  api,
  showToast,
  escapeHtml,
  openModal,
  closeModal,
  onAccountsChanged,
}) {
  const state = {
    info: null,
    accounts: [],
    filter: null, // auto-picks 'authorized' if any authorized, else 'all' on first load
    search: '',
    selected: new Set(),
    busyMap: new Map(),
    batchBusy: false,
  };

  function getEvalMap() {
    return (state.info && state.info.accounts_eval) || {};
  }

  function getAuthorizedSet() {
    return new Set((state.info && state.info.enabled_accounts) || []);
  }

  function isDegradedOrError(ev) {
    if (!ev) return false;
    return (
      ev.dot_candy_status === 'wrong' ||
      ev.dot_candy_status === 'error' ||
      ev.dot_pelican_status === 'error' ||
      ev.dot_last_test_ok === false
    );
  }

  function isUntested(ev) {
    if (!ev) return true;
    return (
      (!ev.dot_candy_status || ev.dot_candy_status === 'unknown') &&
      (!ev.dot_pelican_status || ev.dot_pelican_status === 'unknown') &&
      ev.dot_last_test_ok == null
    );
  }

  function syncNavBadge() {
    const navBadge = $('navDotBadge');
    if (!navBadge || !state.info) return;
    const cfg = state.info.config || {};
    const live = state.info.live || {};
    const count = (state.info.enabled_accounts || []).length;
    if (!cfg.enabled) {
      navBadge.classList.add('hidden');
      return;
    }
    navBadge.classList.remove('hidden');
    if (live.reachable && live.connected) {
      navBadge.textContent = count ? `${count}号` : '已连';
      navBadge.className = 'pill pill-ok pill-xs';
    } else if (live.reachable) {
      navBadge.textContent = '待同步';
      navBadge.className = 'pill pill-warn pill-xs';
    } else {
      navBadge.textContent = '离线';
      navBadge.className = 'pill pill-danger pill-xs';
    }
  }

  function updateModelSelects(models) {
    const modelList = Array.isArray(models) && models.length ? models : ['gpt-6.3-astra'];
    for (const id of ['dotEvalModelSelect', 'dotTestModelSelect']) {
      const sel = $(id);
      if (!sel) continue;
      const prev = sel.value || '';
      const keep = modelList.includes(prev) ? prev : modelList[0];
      sel.innerHTML = modelList
        .map((m) => `<option value="${escapeHtml(m)}" ${m === keep ? 'selected' : ''}>${escapeHtml(m)}</option>`)
        .join('');
    }
  }

  function renderKpisAndConfig() {
    const info = state.info;
    const badge = $('dotStatusBadge');
    const toggle = $('dotEnabledToggle');
    const kpiState = $('dotKpiState');
    const kpiDot = $('dotKpiStateDot');
    const kpiAuth = $('dotKpiAuthorized');
    const kpiActive = $('dotKpiActive');
    const kpiModels = $('dotKpiModels');
    const kpiEval = $('dotKpiEval');
    const urlInp = $('dotBridgeUrl');
    const prefixInp = $('dotModelPrefix');
    const failCb = $('dotAutoFailover');
    const activeSel = $('dotActiveAccountSelect');
    const liveEl = $('dotLiveInfo');

    if (!info) {
      if (badge) {
        badge.textContent = '不可用';
        badge.className = 'pill pill-muted pill-xs';
      }
      if (kpiState) kpiState.textContent = '不可用';
      return;
    }

    const cfg = info.config || {};
    const live = info.live || {};
    const authorized = info.enabled_accounts || [];
    const models = live.models || [];
    const evalMap = getEvalMap();

    if (toggle) toggle.checked = Boolean(cfg.enabled);
    if (urlInp) urlInp.value = cfg.bridge_url || 'http://127.0.0.1:14326';
    if (prefixInp) prefixInp.value = cfg.model_prefix ?? 'dot/';
    if (failCb) failCb.checked = cfg.auto_failover !== false;

    let stateText = '已关闭';
    let statePill = 'pill pill-muted pill-xs';
    let dotClass = 'kpi-dot dot-muted';
    if (!cfg.enabled) {
      stateText = '已关闭（默认）';
    } else if (!live.reachable) {
      stateText = '桥接未启动';
      statePill = 'pill pill-danger pill-xs';
      dotClass = 'kpi-dot dot-danger';
    } else if (live.connected) {
      stateText = '已连接运行中';
      statePill = 'pill pill-ok pill-xs';
      dotClass = 'kpi-dot dot-ok';
    } else {
      stateText = '待同步账号';
      statePill = 'pill pill-warn pill-xs';
      dotClass = 'kpi-dot dot-warn';
    }

    if (badge) {
      badge.textContent = stateText;
      badge.className = statePill;
    }
    if (kpiState) kpiState.textContent = stateText;
    if (kpiDot) kpiDot.className = dotClass;
    if (kpiAuth) kpiAuth.textContent = String(authorized.length);
    if (kpiModels) kpiModels.textContent = String(models.length);

    const rlText = formatDotRateLimits(live.rate_limits);
    if (kpiActive) {
      if (cfg.active_cpa_name) {
        const shortName = cfg.active_cpa_name.replace(/^codex-[a-f0-9]+-/, '').replace(/-(?:plus|team|pro|free)\.json$/i, '');
        kpiActive.textContent = rlText ? `${shortName} (${rlText})` : shortName;
        kpiActive.title = `${cfg.active_cpa_name}${rlText ? ` · ${rlText}` : ''}`;
      } else {
        kpiActive.textContent = '未绑定';
        kpiActive.title = '';
      }
    }

    let okCount = 0;
    let badCount = 0;
    let untestedCount = 0;
    for (const name of authorized) {
      const ev = evalMap[name];
      if (isDegradedOrError(ev)) badCount += 1;
      else if (ev && (ev.dot_candy_status === 'correct' || ev.dot_pelican_status === 'completed' || ev.dot_last_test_ok === true)) okCount += 1;
      else untestedCount += 1;
    }
    if (kpiEval) {
      kpiEval.textContent = authorized.length
        ? `正常 ${okCount} · 异常 ${badCount} · 待测 ${untestedCount}`
        : '暂无授权';
    }

    if (activeSel) {
      const curVal = cfg.active_cpa_name || '';
      const opts = ['<option value="">（自动选择已授权最佳账号）</option>']
        .concat(authorized.map((n) => `<option value="${escapeHtml(n)}" ${n === curVal ? 'selected' : ''}>${escapeHtml(n)}</option>`));
      activeSel.innerHTML = opts.join('');
    }

    updateModelSelects(models);

    if (liveEl) {
      const up = live.upstream || {};
      const parts = [];
      parts.push(`已授权账号：<strong>${authorized.length}</strong> 个${cfg.active_cpa_name ? ` · 当前绑定：<code>${escapeHtml(cfg.active_cpa_name)}</code>` : ''}`);
      const cpaDot = info.cpa_dot_channel || {};
      if (cpaDot.available) {
        parts.push(
          cpaDot.mounted
            ? `CPA 挂载：<strong>已挂载</strong>（${escapeHtml(cpaDot.storage || 'unknown')} 布局，${cpaDot.model_count || 0} 个模型${cpaDot.has_direct_proxy ? '，proxy-url direct' : ''}）`
            : 'CPA 挂载：<span class="muted">未挂载 chatgpt-dot</span>',
        );
      }
      if (live.reachable) {
        parts.push(`上游：${up.connected ? `已连接（${escapeHtml(up.email || up.plan || 'ok')}）` : '未登录'}${live.api_key_masked ? ` · 密钥 <code>${escapeHtml(live.api_key_masked)}</code>` : ''}${rlText ? ` · 上游额度：<strong>${escapeHtml(rlText)}</strong>` : ''}`);
        if (models.length) {
          parts.push(`可用模型：${models.map((m) => `<span class="pill pill-dot pill-xs" style="margin-right:4px;">${escapeHtml(m)}</span>`).join('')}`);
        }
      } else if (live.error) {
        parts.push(`提示：${escapeHtml(live.error)}（可在 Ubuntu 运行 <code>DOT_PROXY_URL=http://127.0.0.1:10004 ./scripts/install-dot-bridge.sh</code>）`);
      }
      liveEl.innerHTML = parts.join('<br>');
    }

    syncNavBadge();
  }

  function renderUsageLog() {
    const usageWrap = $('dotUsageLogWrap');
    if (!usageWrap) return;
    const history = Array.isArray(state.info?.live?.usage_history) ? state.info.live.usage_history : [];
    if (!history.length) {
      usageWrap.innerHTML = '<div class="muted" style="font-size:11.5px;">暂无近期 Dot 请求记录（点击「测试 Dot 连通性」、执行降智检测或通过 CPA 调用 <code>dot/&lt;模型&gt;</code> 后即可在此实时看到模型、耗时与 Token 用量）</div>';
      return;
    }
    const rowsHtml = history.map((item) => {
      const reqM = item.requested_model || '';
      const effM = item.effective_model || reqM || '-';
      const modelText = (reqM && effM && reqM !== effM) ? `${reqM} → ${effM}` : effM;
      const dur = item.duration_ms != null && Number.isFinite(Number(item.duration_ms))
        ? `${(Number(item.duration_ms) / 1000).toFixed(2)}s`
        : '-';
      const inTok = Number(item.input_tokens || 0);
      const cacheTok = Number(item.cached_input_tokens || 0);
      const outTok = Number(item.output_tokens || 0);
      const reasonTok = Number(item.reasoning_output_tokens || 0);
      const tokExtras = [];
      if (cacheTok > 0) tokExtras.push(`缓存${cacheTok}`);
      if (reasonTok > 0) tokExtras.push(`推理${reasonTok}`);
      const srcTag = item.usage_source === 'estimated'
        ? ' <span class="pill pill-warn pill-xs">估</span>'
        : (item.usage_source === 'upstream' ? ' <span class="pill pill-ok pill-xs">实</span>' : '');
      const tokCell = `${inTok}/${outTok}${tokExtras.length ? ` <span class="muted">(${tokExtras.join(' ')})</span>` : ''}${srcTag}`;
      const statusStr = String(item.status || 'ok');
      const stCls = /err|fail/i.test(statusStr) ? 'pill-danger' : (/warn|partial/i.test(statusStr) ? 'pill-warn' : 'pill-ok');
      return `<tr>
        <td>${escapeHtml(formatDotTime(item.at))}</td>
        <td><code>${escapeHtml(modelText)}</code></td>
        <td>${escapeHtml(item.effort || '-')}</td>
        <td>${escapeHtml(dur)}</td>
        <td>${tokCell}</td>
        <td><span class="pill ${stCls} pill-xs">${escapeHtml(statusStr)}</span></td>
      </tr>`;
    }).join('');
    usageWrap.innerHTML = `<div class="dot-usage-table-wrap"><table class="dot-usage-table">
      <thead><tr><th>时间</th><th>请求 → 实际模型</th><th>档位</th><th>耗时</th><th>Tokens (入/出)</th><th>状态</th></tr></thead>
      <tbody>${rowsHtml}</tbody>
    </table></div>`;
  }

  function getFilteredAccounts() {
    const authSet = getAuthorizedSet();
    const evalMap = getEvalMap();
    const q = state.search.trim().toLowerCase();
    const activeName = state.info?.config?.active_cpa_name || '';

    const list = state.accounts.filter((a) => {
      const name = a.cpa_name || '';
      const isAuth = authSet.has(name) || Boolean(a.dot_enabled);
      const ev = evalMap[name];
      if (state.filter === 'authorized' && !isAuth) return false;
      if (state.filter === 'degraded' && !isDegradedOrError(ev)) return false;
      if (state.filter === 'untested' && !(isAuth && isUntested(ev))) return false;
      if (q) {
        const hay = `${name} ${a.email || ''} ${a.proxy_label || ''} ${a.plan_type || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    list.sort((a, b) => {
      const aAct = a.cpa_name === activeName ? 1 : 0;
      const bAct = b.cpa_name === activeName ? 1 : 0;
      if (aAct !== bAct) return bAct - aAct;
      const aAuth = authSet.has(a.cpa_name) || a.dot_enabled ? 1 : 0;
      const bAuth = authSet.has(b.cpa_name) || b.dot_enabled ? 1 : 0;
      if (aAuth !== bAuth) return bAuth - aAuth;
      return String(a.email || a.cpa_name || '').localeCompare(String(b.email || b.cpa_name || ''));
    });
    return list;
  }

  function renderEvalBadges(ev) {
    if (!ev) return '<span class="muted" style="font-size:11.5px;">待测</span>';
    const pills = [];
    if (ev.dot_candy_status === 'correct') {
      const tip = `${ev.dot_candy_model || ''} · ${ev.dot_candy_latency_ms ? `${(ev.dot_candy_latency_ms / 1000).toFixed(1)}s` : ''} · ${ev.dot_candy_snippet || ''}`;
      pills.push(`<span class="pill pill-ok pill-xs" title="${escapeHtml(tip)}">糖果 ✓${ev.dot_candy_answer != null ? ` ${ev.dot_candy_answer}` : ''}</span>`);
    } else if (ev.dot_candy_status === 'wrong') {
      const tip = `答错（降智信号）· ${ev.dot_candy_model || ''} · ${ev.dot_candy_snippet || ''}`;
      pills.push(`<span class="pill pill-danger pill-xs" title="${escapeHtml(tip)}">糖果 ✗${ev.dot_candy_answer != null ? ` ${ev.dot_candy_answer}` : ''}</span>`);
    } else if (ev.dot_candy_status === 'error') {
      pills.push(`<span class="pill pill-warn pill-xs" title="${escapeHtml(ev.dot_candy_snippet || ev.dot_last_test_error || '糖果测试出错')}">糖果 异常</span>`);
    }

    if (ev.dot_pelican_status === 'completed') {
      pills.push(`<span class="pill pill-ok pill-xs">鹈鹕 已绘</span>`);
    } else if (ev.dot_pelican_status === 'error') {
      pills.push(`<span class="pill pill-warn pill-xs">鹈鹕 失败</span>`);
    }

    if (ev.dot_last_test_ok === true && ev.dot_candy_status === 'unknown' && ev.dot_pelican_status === 'unknown') {
      pills.push(`<span class="pill pill-ok pill-xs">连通 ✓</span>`);
    } else if (ev.dot_last_test_ok === false) {
      pills.push(`<span class="pill pill-danger pill-xs" title="${escapeHtml(ev.dot_last_test_error || '最近测试失败')}">测试失败</span>`);
    }

    if (!pills.length) return '<span class="muted" style="font-size:11.5px;">待测</span>';
    const ts = ev.dot_candy_checked_at || ev.dot_pelican_checked_at || ev.dot_last_test_at;
    return `<div style="display:flex;align-items:center;gap:4px;flex-wrap:wrap;">${pills.join('')}${ts ? `<span class="muted" style="font-size:10.5px;">${escapeHtml(formatDotTime(ts))}</span>` : ''}</div>`;
  }

  function renderAccountsTable() {
    const tbody = $('dotAccountsTableBody');
    if (!tbody) return;
    const authSet = getAuthorizedSet();
    const evalMap = getEvalMap();
    const activeName = state.info?.config?.active_cpa_name || '';

    const authCount = state.accounts.filter((a) => authSet.has(a.cpa_name) || a.dot_enabled).length;
    const degCount = state.accounts.filter((a) => isDegradedOrError(evalMap[a.cpa_name])).length;
    const untCount = state.accounts.filter((a) => (authSet.has(a.cpa_name) || a.dot_enabled) && isUntested(evalMap[a.cpa_name])).length;
    if ($('dotCountAuth')) $('dotCountAuth').textContent = String(authCount);
    if ($('dotCountAll')) $('dotCountAll').textContent = String(state.accounts.length);
    if ($('dotCountDegraded')) $('dotCountDegraded').textContent = String(degCount);
    if ($('dotCountUntested')) $('dotCountUntested').textContent = String(untCount);

    document.querySelectorAll('#dotFilterPills .filter-pill').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.dfilter === state.filter);
    });

    const rows = getFilteredAccounts();
    if (!rows.length) {
      const emptyHint = state.filter === 'authorized' && authCount === 0
        ? '当前还没有任何账号开启 ChatGPT Dot 授权。<button type="button" class="btn btn-secondary btn-sm" id="dotSwitchToAllBtn" style="margin-left:8px;">查看全部账号并授权</button>'
        : '当前筛选条件下没有账号。';
      tbody.innerHTML = `<tr><td colspan="6" class="muted" style="text-align:center;padding:24px;">${emptyHint}</td></tr>`;
      $('dotSwitchToAllBtn')?.addEventListener('click', () => {
        state.filter = 'all';
        renderAccountsTable();
      });
      return;
    }

    tbody.innerHTML = rows.map((a) => {
      const name = a.cpa_name || '';
      const isAuth = authSet.has(name) || Boolean(a.dot_enabled);
      const isActive = name === activeName;
      const ev = evalMap[name];
      const busy = state.busyMap.get(name) || '';
      const checked = state.selected.has(name);
      const cpaState = a.disabled ? '禁用' : a.requires_sign_in ? '需续登' : (a.status || 'active');
      const stCls = (a.disabled || a.requires_sign_in) ? 'pill-danger' : 'pill-ok';

      return `<tr class="${isActive ? 'dot-active-row' : ''}">
        <td style="text-align:center;"><input type="checkbox" class="dot-row-cb" data-name="${escapeHtml(name)}" ${checked ? 'checked' : ''} style="width:auto;"></td>
        <td>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <strong>${escapeHtml(a.email || name)}</strong>
            ${a.plan_type ? `<span class="pill pill-muted pill-xs">${escapeHtml(a.plan_type)}</span>` : ''}
            ${isActive ? '<span class="pill pill-dot pill-xs">当前活跃</span>' : ''}
            ${busy ? `<span class="pill pill-info pill-xs">${escapeHtml(busy)}…</span>` : ''}
          </div>
          <div class="muted" style="font-size:11px;">${escapeHtml(name)}</div>
        </td>
        <td>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <span class="pill ${stCls} pill-xs">${escapeHtml(cpaState)}</span>
            <span class="muted" style="font-size:11px;">${escapeHtml(formatShortQuota(a))}</span>
          </div>
          <div class="muted" style="font-size:11px;">${escapeHtml(a.proxy_label || '未绑代理')}</div>
        </td>
        <td style="text-align:center;">
          <label class="toggle-wrap" title="手动授权/取消此账号用于 ChatGPT Dot">
            <input type="checkbox" class="toggle-input dot-auth-toggle" data-name="${escapeHtml(name)}" ${isAuth ? 'checked' : ''}>
            <span class="toggle-track"><span class="toggle-thumb"></span></span>
          </label>
        </td>
        <td>
          ${renderEvalBadges(ev)}
          ${ev && ev.has_pelican_markup ? `<button type="button" class="btn btn-ghost btn-sm dot-pelican-view-btn" data-name="${escapeHtml(name)}" style="padding:1px 6px;font-size:11px;margin-top:2px;">预览鹈鹕</button>` : ''}
        </td>
        <td style="text-align:right;">
          <div class="btn-row" style="justify-content:flex-end;gap:4px;flex-wrap:nowrap;">
            <button type="button" class="btn btn-secondary btn-sm dot-sync-one-btn" data-name="${escapeHtml(name)}" ${(!isAuth || Boolean(busy)) ? 'disabled' : ''}>${isActive ? '已活跃' : '设为当前'}</button>
            <button type="button" class="btn btn-secondary btn-sm dot-eval-one-btn" data-type="candy" data-name="${escapeHtml(name)}" ${(!isAuth || Boolean(busy)) ? 'disabled' : ''}>糖果</button>
            <button type="button" class="btn btn-secondary btn-sm dot-eval-one-btn" data-type="pelican" data-name="${escapeHtml(name)}" ${(!isAuth || Boolean(busy)) ? 'disabled' : ''}>鹈鹕</button>
            <button type="button" class="btn btn-ghost btn-sm dot-eval-one-btn" data-type="ping" data-name="${escapeHtml(name)}" ${(!isAuth || Boolean(busy)) ? 'disabled' : ''}>连通</button>
          </div>
        </td>
      </tr>`;
    }).join('');
  }

  function renderAll() {
    renderKpisAndConfig();
    renderUsageLog();
    renderAccountsTable();
  }

  async function load() {
    const [info, acctData] = await Promise.all([
      api('/api/dot-bridge/status').catch(() => null),
      api('/api/accounts').catch(() => null),
    ]);
    if (info) state.info = info;
    if (acctData && Array.isArray(acctData.accounts)) {
      state.accounts = acctData.accounts;
    }
    if (state.filter === null) {
      const authCount = (state.info?.enabled_accounts || []).length;
      state.filter = authCount > 0 ? 'authorized' : 'all';
    }
    renderAll();
  }

  async function toggleAccountsDot(names, enabled, { activateNow = false } = {}) {
    if (!names.length) return;
    try {
      if (names.length === 1) {
        await api(`/api/accounts/${encodeURIComponent(names[0])}/dot`, {
          method: 'POST',
          body: { enabled, activate_now: activateNow },
        });
      } else {
        await api('/api/accounts/dot-batch', {
          method: 'POST',
          body: { cpa_names: names, enabled },
        });
      }
      await load();
      if (onAccountsChanged) onAccountsChanged().catch(() => {});
      showToast(enabled ? `已为 ${names.length} 个账号开启 Dot 授权` : `已取消 ${names.length} 个账号的 Dot 授权`);
    } catch (err) {
      showToast(`更新 Dot 授权失败：${err.message}`, true);
      await load();
    }
  }

  async function runEval(names, testType) {
    if (!names.length) {
      showToast('请先勾选已授权 Dot 的账号', true);
      return;
    }
    const model = $('dotEvalModelSelect')?.value || 'gpt-6.3-astra';
    const effort = $('dotEvalEffortSelect')?.value || 'low';
    const labelMap = { candy: '糖果测降智', pelican: '画鹈鹕', ping: '连通性' };
    for (const n of names) state.busyMap.set(n, labelMap[testType] || '检测');
    state.batchBusy = names.length > 1;
    renderAccountsTable();
    try {
      const res = await api('/api/dot-bridge/eval', {
        method: 'POST',
        body: { cpa_names: names, test_type: testType, model, effort },
      });
      if (res.status) state.info = res.status;
      const results = res.results || [];
      const okCnt = results.filter((r) => r.ok).length;
      const failCnt = results.length - okCnt;
      showToast(`Dot ${labelMap[testType] || testType} 完成：通过 ${okCnt}，异常/降智 ${failCnt}`, failCnt > 0 && okCnt === 0);
    } catch (err) {
      showToast(`Dot 检测失败：${err.message}`, true);
    } finally {
      for (const n of names) state.busyMap.delete(n);
      state.batchBusy = false;
      renderAll();
    }
  }

  async function openPelicanPreview(cpaName) {
    try {
      const data = await api(`/api/dot-bridge/pelican/${encodeURIComponent(cpaName)}`);
      const raw = data.markup || '';
      const doc = /^\s*</.test(raw) && /<html/i.test(raw)
        ? raw
        : `<!doctype html><html><body style="margin:0;background:#0f172a;display:flex;align-items:center;justify-content:center;min-height:100vh;">${raw}</body></html>`;
      openModal(
        `Dot 鹈鹕预览 · ${cpaName}`,
        `<div class="muted" style="font-size:12px;margin-bottom:8px;">模型：<code>${escapeHtml(data.model || '-')}</code> · 时间：${escapeHtml(formatDotTime(data.checked_at))}</div>
         <iframe id="dotPelicanFrame" sandbox="allow-scripts" style="width:100%;height:520px;border:1px solid rgba(148,163,184,0.2);border-radius:8px;background:#fff;"></iframe>`,
        (body) => {
          const frame = body.querySelector('#dotPelicanFrame');
          if (frame) frame.srcdoc = doc;
        }
      );
    } catch (err) {
      showToast(`无法加载鹈鹕预览：${err.message}`, true);
    }
  }

  async function saveConfig(overrides = {}) {
    try {
      const info = await api('/api/dot-bridge/config', {
        method: 'PUT',
        body: {
          enabled: $('dotEnabledToggle')?.checked,
          bridge_url: $('dotBridgeUrl')?.value.trim() || 'http://127.0.0.1:14326',
          model_prefix: $('dotModelPrefix')?.value.trim() ?? 'dot/',
          auto_failover: Boolean($('dotAutoFailover')?.checked),
          ...overrides,
        },
      });
      state.info = info;
      renderAll();
      showToast(info.config?.enabled ? '已保存并启用 ChatGPT Dot 桥接' : '已保存 ChatGPT Dot 配置（当前关闭）');
    } catch (err) {
      showToast(`保存 Dot 配置失败：${err.message}`, true);
    }
  }

  function getSelectedAuthorizedNames() {
    const authSet = getAuthorizedSet();
    return [...state.selected].filter((n) => authSet.has(n));
  }

  function bindEvents() {
    $('dotEnabledToggle')?.addEventListener('change', () => saveConfig());
    $('saveDotConfigBtn')?.addEventListener('click', () => saveConfig());

    $('dotRefreshStatusBtn')?.addEventListener('click', async () => {
      const btn = $('dotRefreshStatusBtn');
      if (btn) btn.disabled = true;
      try {
        await load();
        showToast('已刷新 ChatGPT Dot 状态、账号池与请求日志');
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    $('dotRefreshModelsBtn')?.addEventListener('click', async () => {
      try {
        const info = await api('/api/dot-bridge/refresh-models', { method: 'POST' });
        state.info = info;
        renderAll();
        showToast(`已刷新 Dot 模型（${(info.live?.models || []).length} 个）`);
      } catch (err) {
        showToast(`刷新模型失败：${err.message}`, true);
      }
    });

    $('dotApplyCpaBtn')?.addEventListener('click', async () => {
      try {
        const res = await api('/api/dot-bridge/apply-cpa', { method: 'POST', body: { remove: false } });
        showToast(`已写入 CPA config.yaml（备份 ${res.backup_path || ''}），请重启 cliproxyapi.service`);
      } catch (err) {
        showToast(`挂载失败：${err.message}`, true);
      }
    });

    $('dotRemoveCpaBtn')?.addEventListener('click', async () => {
      if (!confirm('确认从 CPA config.yaml 移除 chatgpt-dot 渠道？')) return;
      try {
        await api('/api/dot-bridge/apply-cpa', { method: 'POST', body: { remove: true } });
        showToast('已从 CPA config.yaml 移除 chatgpt-dot，请重启 cliproxyapi.service');
      } catch (err) {
        showToast(`移除失败：${err.message}`, true);
      }
    });

    $('dotActiveAccountSelect')?.addEventListener('change', async (e) => {
      const selName = e.target.value || '';
      try {
        const info = await api('/api/dot-bridge/sync', {
          method: 'POST',
          body: selName ? { cpa_name: selName } : {},
        });
        state.info = info;
        renderAll();
        showToast(`已同步账号 ${info.config?.active_cpa_name || ''} 到 ChatGPT Dot`);
      } catch (err) {
        showToast(`同步失败：${err.message}`, true);
      }
    });

    $('dotFilterPills')?.addEventListener('click', (e) => {
      const btn = e.target.closest('.filter-pill');
      if (!btn || !btn.dataset.dfilter) return;
      state.filter = btn.dataset.dfilter;
      renderAccountsTable();
    });

    $('dotSearchInput')?.addEventListener('input', (e) => {
      state.search = e.target.value || '';
      renderAccountsTable();
    });

    $('dotSelectAllCb')?.addEventListener('change', (e) => {
      const checked = Boolean(e.target.checked);
      const visible = getFilteredAccounts();
      for (const a of visible) {
        if (checked) state.selected.add(a.cpa_name);
        else state.selected.delete(a.cpa_name);
      }
      renderAccountsTable();
    });

    $('dotAccountsTableBody')?.addEventListener('change', async (e) => {
      const cb = e.target.closest('.dot-row-cb');
      if (cb) {
        const name = cb.dataset.name;
        if (cb.checked) state.selected.add(name);
        else state.selected.delete(name);
        return;
      }
      const toggle = e.target.closest('.dot-auth-toggle');
      if (toggle) {
        const name = toggle.dataset.name;
        await toggleAccountsDot([name], Boolean(toggle.checked));
      }
    });

    $('dotAccountsTableBody')?.addEventListener('click', async (e) => {
      const syncBtn = e.target.closest('.dot-sync-one-btn');
      if (syncBtn) {
        const name = syncBtn.dataset.name;
        try {
          const info = await api('/api/dot-bridge/sync', { method: 'POST', body: { cpa_name: name } });
          state.info = info;
          renderAll();
          showToast(`已切换活跃 Dot 账号为 ${name}`);
        } catch (err) {
          showToast(`切换失败：${err.message}`, true);
        }
        return;
      }
      const evalBtn = e.target.closest('.dot-eval-one-btn');
      if (evalBtn) {
        await runEval([evalBtn.dataset.name], evalBtn.dataset.type || 'candy');
        return;
      }
      const viewBtn = e.target.closest('.dot-pelican-view-btn');
      if (viewBtn) {
        await openPelicanPreview(viewBtn.dataset.name);
      }
    });

    $('dotBatchCandyBtn')?.addEventListener('click', () => runEval(getSelectedAuthorizedNames(), 'candy'));
    $('dotBatchPingBtn')?.addEventListener('click', () => runEval(getSelectedAuthorizedNames(), 'ping'));
    $('dotBatchEnableBtn')?.addEventListener('click', () => {
      const names = [...state.selected];
      if (!names.length) return showToast('请先勾选账号', true);
      return toggleAccountsDot(names, true);
    });
    $('dotBatchDisableBtn')?.addEventListener('click', () => {
      const names = [...state.selected];
      if (!names.length) return showToast('请先勾选账号', true);
      return toggleAccountsDot(names, false);
    });

    $('dotTestBtn')?.addEventListener('click', async () => {
      const btn = $('dotTestBtn');
      const resBox = $('dotTestResult');
      const model = $('dotTestModelSelect')?.value || 'gpt-6.3-astra';
      const effort = $('dotTestEffortSelect')?.value || 'low';
      if (btn) {
        btn.disabled = true;
        btn.textContent = '测试中...';
      }
      if (resBox) {
        resBox.className = 'dot-test-result';
        resBox.textContent = `正在向 Dot 发送实测请求（${model} / ${effort}）...`;
      }
      try {
        const payload = await api('/api/dot-bridge/test', {
          method: 'POST',
          body: { model, effort },
        });
        const r = payload.result || {};
        if (payload.status) {
          state.info = payload.status;
          renderAll();
        }
        if (resBox) {
          if (r.ok) {
            const stats = [];
            stats.push(`生效模型：<code>${escapeHtml(r.effective_model || model)}</code>`);
            if (r.ttft_ms != null) stats.push(`TTFT ${Math.round(Number(r.ttft_ms))}ms`);
            if (r.latency_ms != null) stats.push(`总耗时 ${(Number(r.latency_ms) / 1000).toFixed(2)}s`);
            if (r.tokens_per_sec != null) stats.push(`${r.tokens_per_sec} tok/s`);
            if (r.service_tier && r.service_tier !== 'default') stats.push(`tier=${escapeHtml(r.service_tier)}`);
            const reply = r.text ? `<br>返回：<code>${escapeHtml(r.text.slice(0, 120))}</code>` : '';
            resBox.className = 'dot-test-result ok';
            resBox.innerHTML = `<strong>✅ Dot 实测通过</strong> · ${stats.join(' · ')}${reply}`;
          } else {
            resBox.className = 'dot-test-result err';
            resBox.innerHTML = `<strong>❌ Dot 实测失败</strong>：${escapeHtml(r.error || '未知错误')}`;
          }
        }
        showToast(r.ok ? 'Dot 连通性实测通过' : `Dot 实测失败：${r.error || '未知错误'}`, !r.ok);
      } catch (err) {
        if (resBox) {
          resBox.className = 'dot-test-result err';
          resBox.innerHTML = `<strong>❌ Dot 实测请求异常</strong>：${escapeHtml(err.message)}`;
        }
        showToast(`测试失败：${err.message}`, true);
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.textContent = '测试 Dot 连通性';
        }
      }
    });
  }

  return {
    load,
    bindEvents,
    renderAll,
  };
}
