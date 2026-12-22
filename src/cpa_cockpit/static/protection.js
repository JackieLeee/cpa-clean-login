// Protection Control Center v2 ES Module
// Manages unified /api/protection/* views: 4-defense audit + optional CPA config.yaml writer,
// 3 decoupled schedulers (quota / 529 / deep health), quarantine queue, presets, flat policy form,
// dynamic 529 tier editor, and filterable event timeline.

export function createProtectionController(ctx) {
  const { $, api, escapeHtml, showToast, openModal, closeModal, onReloadAccounts, onSwitchTab } = ctx;
  let wfSimTimer = null;
  let wfSimRound = 0;

  let subTab = 'overview';
  let eventCategory = 'all';
  let eventSearch = '';
  let countdownTimer = null;
  let healthPollTimer = null;
  let healthLogExpanded = true;
  let dirty = false;
  let draftTiers = [];

  const localState = {
    snapshot: null,
    audit: null,
    busyQuota: false,
    busy529: false,
    busyInspect: false,
    busyAudit: false,
    busySave: false,
  };

  function getSnapshot() {
    return localState.snapshot;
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

  function formatRemainShort(targetIso) {
    if (!targetIso) return '-';
    const diffMs = new Date(targetIso).getTime() - Date.now();
    if (Number.isNaN(diffMs)) return '-';
    if (diffMs <= 0) return '即将到期';
    const hrs = diffMs / 3600000;
    if (hrs >= 1) return `${Math.ceil(hrs)}h`;
    return `${Math.max(1, Math.round(hrs * 60))}m`;
  }

  function updateCountdowns() {
    const snap = localState.snapshot;
    if (!snap) return;
    const qCd = $('protQuotaCountdown');
    if (qCd) {
      const qs = snap.schedulers?.quota_guard || {};
      if (qs.running || localState.busyQuota) {
        qCd.textContent = '同步中…';
        qCd.className = 'deck-chip chip-info';
      } else if (!qs.enabled || !qs.next_run_at) {
        qCd.textContent = '未开启定时';
        qCd.className = 'deck-chip chip-muted';
      } else {
        const cd = formatCountdown(qs.next_run_at);
        qCd.textContent = cd === '即将执行' ? '下次: 即将执行' : `下次: ${cd}`;
        qCd.className = 'deck-chip chip-live';
      }
    }
    const hCd = $('protHealthCountdown');
    if (hCd) {
      const hs = snap.schedulers?.health_probe || {};
      if (hs.running || localState.busyInspect) {
        hCd.textContent = '巡检中…';
        hCd.className = 'deck-chip chip-info';
      } else if (!hs.enabled || !hs.next_run_at) {
        hCd.textContent = '未开启定时';
        hCd.className = 'deck-chip chip-muted';
      } else {
        const cd = formatCountdown(hs.next_run_at);
        hCd.textContent = cd === '即将执行' ? '下次: 即将执行' : `下次: ${cd}`;
        hCd.className = 'deck-chip chip-live';
      }
    }
  }

  function ensureCountdownTimer() {
    if (countdownTimer) return;
    countdownTimer = setInterval(updateCountdowns, 1000);
  }

  function scheduleHealthPolling() {
    if (healthPollTimer) return;
    healthPollTimer = setInterval(async () => {
      try {
        const snap = await api('/api/protection');
        localState.snapshot = snap;
        renderOverview();
        renderEvents();
        if (!snap.schedulers?.health_probe?.running) {
          clearInterval(healthPollTimer);
          healthPollTimer = null;
          showToast(snap.schedulers?.health_probe?.last_summary || '健康巡检已完成');
          if (onReloadAccounts) await onReloadAccounts();
        }
      } catch {
        clearInterval(healthPollTimer);
        healthPollTimer = null;
      }
    }, 1200);
  }

  async function load({ includeAudit = true } = {}) {
    const reqs = [api('/api/protection')];
    if (includeAudit) reqs.push(api('/api/protection/safety-audit').catch(() => null));
    const [snap, audit] = await Promise.all(reqs);
    localState.snapshot = snap;
    if (includeAudit && audit) localState.audit = audit;
    if (snap?.schedulers?.health_probe?.running) scheduleHealthPolling();
    renderAll();
    if (!dirty) hydratePolicyForm();
    ensureCountdownTimer();
    return snap;
  }

  async function loadAudit() {
    try {
      localState.audit = await api('/api/protection/safety-audit');
      renderDefenses();
    } catch {
      // ignore transient error
    }
  }

  function setSubTab(name) {
    subTab = name;
    document.querySelectorAll('#protectionSubTabs .sub-tab-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.psub === name);
    });
    document.querySelectorAll('#tab-protection .prot-subpanel').forEach((panel) => {
      panel.classList.toggle('hidden', panel.dataset.psubpanel !== name);
    });
    if (name === 'policy' && !dirty) hydratePolicyForm();
    if (name === 'events') renderEvents();
  }

  function renderAll() {
    renderKpis();
    renderDefenses();
    renderOverview();
    renderEvents();
    renderAccountsHint();
  }

  function renderAccountsHint() {
    const snap = localState.snapshot;
    const gb = $('accHintGuardBadge');
    const hb = $('accHintHealthBadge');
    const ht = $('accHintText');
    if (!snap) return;
    const c = snap.counts || {};
    const ov = snap.schedulers?.overload_529 || {};
    const qg = snap.schedulers?.quota_guard || {};
    if (gb) {
      if (snap.last_error) {
        gb.className = 'pill pill-danger';
        gb.textContent = '风控: 异常';
      } else if (ov.enabled || qg.enabled) {
        gb.className = 'pill pill-ok';
        gb.textContent = `风控守护: 运行中`;
      } else {
        gb.className = 'pill pill-muted';
        gb.textContent = '风控守护: 已暂停';
      }
    }
    if (hb) {
      if (snap.schedulers?.health_probe?.running) {
        hb.className = 'pill pill-info';
        hb.textContent = '健康巡检: 运行中';
      } else if ((c.cooldown ?? 0) > 0) {
        hb.className = 'pill pill-purple';
        hb.textContent = `静置隔离: ${c.cooldown}`;
      } else if ((c.quota_brake ?? 0) > 0) {
        hb.className = 'pill pill-warn';
        hb.textContent = `额度休眠: ${c.quota_brake}`;
      } else {
        hb.className = 'pill pill-ok';
        hb.textContent = `健康 ${c.healthy ?? 0}`;
      }
    }
    if (ht) {
      ht.textContent = `单一裁决仲裁 · 529 降权 ${c.overload_529 ?? 0} · 静置 ${c.cooldown ?? 0} · 额度休眠 ${c.quota_brake ?? 0} · 降智 ${c.health_degraded ?? 0}`;
    }
  }

  function renderKpis() {
    const c = localState.snapshot?.counts || {};
    const set = (id, val) => { const el = $(id); if (el) el.textContent = val; };
    set('pkProtHealthy', c.healthy ?? 0);
    set('pkProt529', c.overload_529 ?? 0);
    set('pkProtQuota', c.quota_brake ?? 0);
    set('pkProtCooldown', c.cooldown ?? 0);
    set('pkProtBad', (c.health_degraded ?? 0) + (c.requires_sign_in ?? 0));
  }

  function renderDefenses() {
    const grid = $('protectionDefensesGrid');
    const actions = $('protectionDefenseActions');
    const audit = localState.audit;
    if (!grid || !audit) return;

    const defenses = audit.defenses || [];
    grid.innerHTML = defenses.map((d) => {
      const cls = d.status === 'ok' ? 'defense-ok' : d.status === 'danger' ? 'defense-danger' : 'defense-warn';
      const pCls = d.status === 'ok' ? 'pill-ok' : d.status === 'danger' ? 'pill-danger' : 'pill-warn';
      const pLbl = d.status === 'ok' ? '已加固' : d.status === 'danger' ? '高危' : '待优化';
      return `
        <div class="defense-card ${cls}">
          <div class="defense-head">
            <strong>${escapeHtml(d.title)}</strong>
            <span class="pill ${pCls} pill-xs">${pLbl}</span>
          </div>
          <div class="defense-summary">${escapeHtml(d.summary)}</div>
          <div class="muted defense-detail">${escapeHtml(d.detail)}</div>
        </div>`;
    }).join('');

    if (actions) {
      const cf = audit.cpa_config_file || {};
      const canWrite = Boolean(cf.resolved_path && cf.exists && cf.writable);
      const pathHint = cf.resolved_path
        ? `<span class="muted" style="font-size:12px;">CPA 配置：<code>${escapeHtml(cf.resolved_path)}</code>${cf.exists ? (cf.writable ? '（可写入）' : '（只读）') : '（未找到）'}</span>`
        : `<span class="muted" style="font-size:12px;">可在「系统设置」填写 CPA <code>config.yaml</code> 路径以启用自动备份写入</span>`;

      actions.innerHTML = `
        <div class="btn-row" style="gap:8px;flex-wrap:wrap;align-items:center;">
          ${pathHint}
        </div>
        <div class="btn-row" style="gap:8px;flex-wrap:wrap;">
          <button type="button" class="btn btn-primary btn-sm" id="protApplyCockpitBtn">一键加固 &amp; 补齐 WS</button>
          <button type="button" class="btn btn-secondary btn-sm" id="protWriteCpaYamlBtn" ${canWrite ? '' : 'title="可手动填写或查看 YAML"'}>写入 CPA config.yaml</button>
          <button type="button" class="btn btn-ghost btn-sm" id="protCopyCpaYamlBtn">查看 YAML 片段</button>
        </div>`;

      actions.querySelector('#protApplyCockpitBtn')?.addEventListener('click', async (ev) => {
        const btn = ev.currentTarget;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner-sm"></span> 加固中…';
        try {
          const res = await api('/api/protection/safety-apply', {
            method: 'POST',
            body: { harden_cockpit: true, enable_websockets: true, write_cpa_config: false },
          });
          localState.audit = res.audit;
          showToast(`本地防封策略已加固，补齐 WebSockets ${res.websockets?.updated ?? 0} 个`);
          await load({ includeAudit: false });
          renderDefenses();
          if (onReloadAccounts) await onReloadAccounts();
        } catch (err) {
          showToast(`加固失败：${err.message}`, true);
        } finally {
          btn.disabled = false;
          btn.textContent = '一键加固 & 补齐 WS';
        }
      });

      actions.querySelector('#protCopyCpaYamlBtn')?.addEventListener('click', () => {
        openModal(
          '推荐 CPA config.yaml 防连坐路由片段',
          `<div style="font-size:13px;line-height:1.55;">
            <p class="muted" style="margin:0 0 8px;">写入 CPA <code>config.yaml</code> 并重启 <code>cliproxyapi.service</code> 后生效：</p>
            <pre style="margin:0;padding:12px;border-radius:8px;background:var(--bg);border:1px solid var(--border);font-size:12px;overflow:auto;">${escapeHtml(audit.recommended_cpa_yaml || '')}</pre>
          </div>`
        );
      });

      actions.querySelector('#protWriteCpaYamlBtn')?.addEventListener('click', () => openWriteCpaConfigModal(audit));
    }
  }

  function openWriteCpaConfigModal(audit) {
    const cf = audit.cpa_config_file || {};
    const defaultPath = cf.resolved_path || cf.configured_path || '/home/ubuntu/cliproxyapi/config.yaml';
    openModal(
      '备份并写入 CPA config.yaml 路由加固',
      `<form id="writeCpaCfgForm" style="font-size:13px;line-height:1.5;">
        <p class="muted" style="margin:0 0 8px;">写入前会自动在同目录生成时间戳备份 <code>*.bak.cockpit.*</code>，保留所有注释和其他配置，仅修改顶层 <code>routing:</code> 下的 5 个安全参数并执行 YAML 校验。</p>
        <label>
          <span>目标 config.yaml 路径</span>
          <input id="writeCpaPathInput" type="text" value="${escapeHtml(defaultPath)}" required>
        </label>
        <pre style="margin:8px 0 0;padding:10px;border-radius:8px;background:var(--bg);border:1px solid var(--border);font-size:12px;overflow:auto;">${escapeHtml(audit.recommended_cpa_yaml || '')}</pre>
        <div class="alert alert-warn" style="margin:10px 0 0;padding:8px 10px;font-size:12px;">
          写入完成后需手动重启 CPA 服务生效：<code>systemctl --user restart cliproxyapi.service</code>
        </div>
        <div class="btn-row" style="justify-content:flex-end;margin-top:14px;">
          <button type="button" class="btn btn-secondary" id="wcCancelBtn">取消</button>
          <button type="submit" class="btn btn-primary" id="wcSubmitBtn">确认备份并写入</button>
        </div>
      </form>`,
      (root) => {
        root.querySelector('#wcCancelBtn')?.addEventListener('click', closeModal);
        root.querySelector('#writeCpaCfgForm')?.addEventListener('submit', async (e) => {
          e.preventDefault();
          const pathVal = root.querySelector('#writeCpaPathInput').value.trim();
          const sub = root.querySelector('#wcSubmitBtn');
          sub.disabled = true;
          sub.innerHTML = '<span class="spinner-sm"></span> 写入中…';
          try {
            const res = await api('/api/protection/safety-apply', {
              method: 'POST',
              body: {
                harden_cockpit: false,
                enable_websockets: false,
                write_cpa_config: true,
                cpa_config_path: pathVal,
              },
            });
            localState.audit = res.audit;
            const wr = res.cpa_config_write || {};
            closeModal();
            showToast(`已加固并备份至 ${wr.backup_path || '同目录'}，请重启 cliproxyapi.service`);
            await load({ includeAudit: false });
            renderDefenses();
          } catch (err) {
            showToast(`写入失败：${err.message}`, true);
            sub.disabled = false;
            sub.textContent = '确认备份并写入';
          }
        });
      }
    );
  }

  function renderWorkflowStage() {
    const stage = $('protWorkflowStage');
    const snap = localState.snapshot;
    if (!stage || !snap) return;
    const pol = snap.policy || {};
    const qg = pol.quota_guard || {};
    const hp = pol.health_probe || {};
    const counts = snap.counts || {};
    const accts = Object.values(snap.accounts || {});
    const total = accts.length;
    const modelName = hp.model || 'gpt-6.3-astra';
    const isModelIso = (hp.degrade_action || 'model_isolate') === 'model_isolate';

    let fiveHourYield = 0;
    let modelIsolated = 0;
    for (const a of accts) {
      if (a.protection_label === '5h 预警分流') fiveHourYield += 1;
      if ((a.isolated_models || []).length > 0) modelIsolated += 1;
    }
    const healthyFull = Math.max(0, (counts.healthy || 0) - fiveHourYield);
    const overloadCnt = counts.overload_529 || 0;
    const quarantineCnt = (counts.cooldown || 0) + (counts.quota_brake || 0);
    const healthBadCnt = counts.health_degraded || 0;

    const arrowSvg = (idx) => `<div class="wf-connector" data-wf-edge="${idx}">
      <svg viewBox="0 0 34 24" aria-hidden="true">
        <line x1="2" y1="12" x2="26" y2="12" class="wf-flow-line" data-wf-line="${idx}"></line>
        <polyline points="21,7 28,12 21,17" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" opacity="0.85"></polyline>
      </svg>
    </div>`;

    stage.innerHTML = `
      <div class="wf-header">
        <div class="wf-title">
          <span>智能风控与分流实时流水线</span>
          <span class="wf-live-pill"><span class="ar-dot"></span>LIVE</span>
        </div>
        <div class="btn-row">
          <button type="button" class="btn btn-secondary btn-sm" id="protWfSimBtn">▶ 模拟请求流转</button>
        </div>
      </div>
      <div class="wf-canvas">
        <button type="button" class="wf-node wf-cyan" data-wf-step="0" data-wf-jump="accounts">
          <div class="wf-node-head"><span class="wf-icon">🚪</span><span class="wf-count">${total}</span></div>
          <div class="wf-node-title">1. CPA 网关入口</div>
          <div class="wf-node-desc">会话粘性锁定 · 防跨号连坐</div>
        </button>
        ${arrowSvg(0)}
        <button type="button" class="wf-node wf-warn" data-wf-step="1" data-wf-jump="policy">
          <div class="wf-node-head"><span class="wf-icon">🛡️</span><span class="wf-count">${fiveHourYield + overloadCnt}</span></div>
          <div class="wf-node-title">2. 5h / 529 闸门</div>
          <div class="wf-node-desc">5h ${qg.five_hour_warn_pct ?? 65}%→${qg.five_hour_limit_pct ?? 80}% · 活跃增量探测</div>
        </button>
        ${arrowSvg(1)}
        <button type="button" class="wf-node wf-cyan" data-wf-step="2" data-wf-jump="policy">
          <div class="wf-node-head"><span class="wf-icon">🩺</span><span class="wf-count">${healthBadCnt}</span></div>
          <div class="wf-node-title">3. 音频/糖果分诊</div>
          <div class="wf-node-desc">探测 <code>${escapeHtml(modelName)}</code></div>
        </button>
        ${arrowSvg(2)}
        <button type="button" class="wf-node wf-ok" data-wf-step="3" data-wf-jump="accounts">
          <div class="wf-node-head"><span class="wf-icon">🔀</span><span class="wf-count">${healthyFull}${modelIsolated ? ` / ${modelIsolated}分流` : ''}</span></div>
          <div class="wf-node-title">4. 模型分流器</div>
          <div class="wf-node-desc">${isModelIso ? `异常仅屏蔽旗舰，其余模型继续服务` : '异常整号摘流（P:0 W:0）'}</div>
        </button>
        ${arrowSvg(3)}
        <button type="button" class="wf-node wf-purple" data-wf-step="4" data-wf-jump="quarantine">
          <div class="wf-node-head"><span class="wf-icon">🌙</span><span class="wf-count">${quarantineCnt}</span></div>
          <div class="wf-node-title">5. 静置恢复池</div>
          <div class="wf-node-desc">触顶/过载休眠，到期自动回归</div>
        </button>
      </div>
      <div id="protWfSimBar" class="wf-sim-bar">
        <span>💡 点击任意节点快速跳转，或点右上角 <strong>「模拟请求流转」</strong> 观看请求如何避开异常与耗尽账号。</span>
      </div>`;

    stage.querySelectorAll('.wf-node[data-wf-jump]').forEach((node) => {
      node.addEventListener('click', () => {
        const target = node.dataset.wfJump;
        if (target === 'policy') setSubTab('policy');
        else if (target === 'accounts' && onSwitchTab) onSwitchTab('accounts');
        else if (target === 'quarantine') {
          document.getElementById('protQuarantineBody')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }
      });
    });

    stage.querySelector('#protWfSimBtn')?.addEventListener('click', () => runWorkflowSimulation(modelName, isModelIso));
  }

  function runWorkflowSimulation(modelName, isModelIso) {
    const stage = $('protWorkflowStage');
    const bar = $('protWfSimBar');
    if (!stage || !bar) return;
    if (wfSimTimer) {
      clearInterval(wfSimTimer);
      wfSimTimer = null;
    }
    const isFallbackScenario = wfSimRound % 2 === 1;
    wfSimRound += 1;

    const steps = isFallbackScenario
      ? [
          { node: 0, edge: -1, text: `📥 收到新请求（模型 ${modelName}），正在按会话粘性挑选账号…` },
          { node: 1, edge: 0, text: `🛡️ 账号 A 的 5h 已用 72% 触发预警分流（自动降权），新会话平滑转向空闲账号 B！` },
          { node: 2, edge: 1, text: `🩺 发现账号 B 对 ${modelName} 音频探针拒收…` },
          {
            node: 3,
            edge: 2,
            text: isModelIso
              ? `🔀 模型分流生效：账号 B 仅屏蔽 ${modelName}（仍可跑 gpt-5.4 / codex），本次请求自动路由至健康旗舰账号 C ✓`
              : `🔀 整号摘流生效：账号 B 已切 P:0 W:0，请求切换至健康账号 C ✓`,
          },
          { node: 4, edge: 3, text: `🌙 模拟完成：满额/多次 529 账号留在静置池养号，窗口重置后自动满血回归！` },
        ]
      : [
          { node: 0, edge: -1, text: `📥 收到新 Codex 会话请求，CPA 网关绑定粘性账号，严防跨号连坐…` },
          { node: 1, edge: 0, text: `🛡️ 5h / 周额度余量充裕，近窗口 529 = 0，绿灯放行！` },
          { node: 2, edge: 1, text: `🩺 音频探针 + 糖果推理全部通过，状态满血！` },
          { node: 3, edge: 2, text: `🔀 直达旗舰通道（P:100 W:10），高速响应并持续复用会话缓存 ✓` },
        ];

    const clearHighlights = () => {
      stage.querySelectorAll('.wf-node').forEach((n) => n.classList.remove('wf-active-sim'));
      stage.querySelectorAll('.wf-flow-line').forEach((l) => l.classList.remove('active-sim'));
    };

    let idx = 0;
    const tick = () => {
      clearHighlights();
      if (idx >= steps.length) {
        clearInterval(wfSimTimer);
        wfSimTimer = null;
        bar.classList.remove('running');
        return;
      }
      const cur = steps[idx];
      stage.querySelector(`.wf-node[data-wf-step="${cur.node}"]`)?.classList.add('wf-active-sim');
      if (cur.edge >= 0) {
        stage.querySelector(`.wf-flow-line[data-wf-line="${cur.edge}"]`)?.classList.add('active-sim');
      }
      bar.classList.add('running');
      bar.textContent = cur.text;
      idx += 1;
    };
    tick();
    wfSimTimer = setInterval(tick, 1450);
  }

  function renderOverview() {
    const snap = localState.snapshot;
    if (!snap) return;
    renderWorkflowStage();
    const pol = snap.policy || {};
    const sc = snap.schedulers || {};

    // Scheduler 1: Quota Guard
    const qToggle = $('protQuotaToggle');
    const qBadge = $('protQuotaBadge');
    const qSum = $('protQuotaSummary');
    if (qToggle && qBadge && qSum) {
      const qs = sc.quota_guard || {};
      const qp = pol.quota_guard || {};
      qToggle.checked = Boolean(qs.enabled);
      qBadge.className = qs.running || localState.busyQuota ? 'pill pill-info' : qs.enabled ? 'pill pill-ok' : 'pill pill-muted';
      qBadge.textContent = qs.running || localState.busyQuota ? '同步中…' : qs.enabled ? `每 ${qp.interval_minutes ?? 5}m` : '已暂停';
      const qLast = qs.last_run_at ? new Date(qs.last_run_at).toLocaleTimeString() : '未同步';
      const fhLabel = (qp.five_hour_warn_pct ?? 65) > 0
        ? `5h ${qp.five_hour_warn_pct ?? 65}%→${qp.five_hour_limit_pct ?? 80}%`
        : `5h ${qp.five_hour_limit_pct ?? 80}%`;
      qSum.innerHTML = `
        <span class="deck-group">
          <span class="deck-chip chip-info">新号 ${qp.new_account_weekly_limit_pct ?? 80}%</span>
          <span class="deck-chip chip-cyan">老号 ${qp.old_account_weekly_limit_pct ?? 95}%</span>
          <span class="deck-chip chip-muted">${escapeHtml(fhLabel)}</span>
          ${qp.active_only_background !== false ? '<span class="deck-chip chip-ok">仅活跃号</span>' : ''}
        </span>
        <span class="deck-group">
          <span id="protQuotaCountdown" class="deck-chip chip-muted">-</span>
          <span class="deck-chip chip-muted">最近 ${escapeHtml(qLast)}</span>
        </span>`;
    }

    // Scheduler 2: 529 Overload Guard
    const gToggle = $('prot529Toggle');
    const gBadge = $('prot529Badge');
    const gSum = $('prot529Summary');
    if (gToggle && gBadge && gSum) {
      const gs = sc.overload_529 || {};
      const gp = pol.overload_529 || {};
      gToggle.checked = Boolean(gs.enabled);
      gBadge.className = gs.running || localState.busy529 ? 'pill pill-info' : gs.enabled ? 'pill pill-ok' : 'pill pill-muted';
      gBadge.textContent = gs.running || localState.busy529 ? '扫描中…' : gs.enabled ? '守护中' : '已暂停';
      const gLast = gs.last_run_at ? new Date(gs.last_run_at).toLocaleTimeString() : '未扫描';
      const hitCnt = snap.counts?.overload_529 ?? 0;
      gSum.innerHTML = `
        <span class="deck-group">
          <span class="deck-chip chip-info">窗口 ${gp.window_minutes ?? 60}m</span>
          <span class="deck-chip chip-muted">间隔 ${gp.poll_interval_sec ?? 15}s</span>
          <span class="deck-chip chip-purple">${gp.cooldown_on_hits ?? 4}次→静置</span>
        </span>
        <span class="deck-group">
          <span class="deck-chip ${hitCnt > 0 ? 'chip-danger' : 'chip-ok'}">降权 ${hitCnt} 号</span>
          <span class="deck-chip chip-muted">最近 ${escapeHtml(gLast)}</span>
        </span>`;
      $('protLogsDisabledHint')?.classList.toggle('hidden', !gs.logs_disabled);
    }

    // Scheduler 3: Deep Health Probe
    const hToggle = $('protHealthToggle');
    const hBadge = $('protHealthBadge');
    const hSum = $('protHealthSummary');
    if (hToggle && hBadge && hSum) {
      const hs = sc.health_probe || {};
      const hp = pol.health_probe || {};
      const isRun = Boolean(hs.running || localState.busyInspect);
      hToggle.checked = Boolean(hs.enabled);
      hBadge.className = isRun ? 'pill pill-info' : hs.enabled ? 'pill pill-ok' : 'pill pill-muted';
      hBadge.textContent = isRun ? (hs.current_phase || '巡检中') : hs.enabled ? `每 ${hp.interval_minutes ?? 180}m` : '手动模式';
      const hLast = hs.last_run_at ? new Date(hs.last_run_at).toLocaleTimeString() : '未巡检';
      hSum.innerHTML = `
        <span class="deck-group">
          <span class="deck-chip chip-info">${escapeHtml(hp.model || 'gpt-6.3-astra')}</span>
          <span class="deck-chip ${hp.enable_audio_probe ? 'chip-cyan' : 'chip-muted'}">${hp.enable_audio_probe ? '音频' : '音频关'}</span>
          <span class="deck-chip ${hp.enable_candy_eval ? 'chip-purple' : 'chip-muted'}">${hp.enable_candy_eval ? '糖果' : '糖果关'}</span>
        </span>
        <span class="deck-group">
          <span id="protHealthCountdown" class="deck-chip chip-muted">-</span>
          <span class="deck-chip chip-muted">最近 ${escapeHtml(hLast)}</span>
        </span>`;
      if ($('protInspectFullBtn')) $('protInspectFullBtn').disabled = isRun;
      if ($('protInspectAudioBtn')) $('protInspectAudioBtn').disabled = isRun;
    }

    renderHealthProgress();
    renderQuarantineQueue();
    updateCountdowns();
  }

  function renderHealthProgress() {
    const panel = $('healthLiveProgressPanel');
    const snap = localState.snapshot;
    if (!panel || !snap) return;
    const prog = snap.health_progress || {};
    const logs = prog.live_logs || [];
    const isRun = Boolean(snap.schedulers?.health_probe?.running || localState.busyInspect);
    if (!isRun && !logs.length) {
      panel.classList.add('hidden');
      return;
    }
    panel.classList.remove('hidden');
    const total = Number(prog.total || 0);
    const done = Number(prog.done || 0);
    const pct = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : isRun ? 8 : 100;
    $('healthProgSpinner')?.classList.toggle('hidden', !isRun);
    if ($('healthProgPhase')) $('healthProgPhase').textContent = prog.phase_label || (isRun ? '巡检中…' : '最近一次巡检日志');
    if ($('healthProgAccount')) $('healthProgAccount').textContent = prog.current_account ? `当前：${prog.current_account}` : (snap.schedulers?.health_probe?.last_summary || '');
    if ($('healthProgCounter')) $('healthProgCounter').textContent = total > 0 ? `${done} / ${total} (${pct}%)` : (isRun ? '准备中…' : '已完成');
    if ($('healthProgBar')) $('healthProgBar').style.width = `${pct}%`;
    const logBox = $('healthLiveLogBox');
    if (logBox) {
      logBox.classList.toggle('hidden', !healthLogExpanded);
      logBox.textContent = logs.length ? logs.join('\n') : '等待输出日志…';
      if (isRun && healthLogExpanded) logBox.scrollTop = logBox.scrollHeight;
    }
    if ($('healthProgToggleLogBtn')) $('healthProgToggleLogBtn').textContent = healthLogExpanded ? '收起日志' : '展开日志';
  }

  function renderQuarantineQueue() {
    const body = $('quarantineQueueBody');
    const cntEl = $('quarantineCountBadge');
    const relAllBtn = $('quarantineReleaseAllBtn');
    const queue = localState.snapshot?.quarantine_queue || [];
    if (cntEl) cntEl.textContent = queue.length;
    if (relAllBtn) relAllBtn.classList.toggle('hidden', !queue.some((q) => q.state === 'cooldown' || q.state === 'health_degraded'));
    if (!body) return;
    if (!queue.length) {
      body.innerHTML = '<div class="muted" style="font-size:13px;padding:12px 4px;">当前没有账号处于静置隔离、额度休眠或降智状态，全池运行健康。</div>';
      return;
    }
    body.innerHTML = queue.map((q) => {
      const pCls = q.state === 'cooldown' ? 'pill-purple' : q.state === 'health_degraded' ? 'pill-danger' : 'pill-warn';
      const remain = q.until ? `剩余 ${formatRemainShort(q.until)}` : (q.state === 'health_degraded' ? '待复测' : '等待窗口重置');
      const quotaNote = (q.weekly_used_pct != null || q.five_hour_used_pct != null)
        ? `周余 ${q.weekly_used_pct != null ? Math.max(0, 100 - Math.round(q.weekly_used_pct)) + '%' : '-'} / 5h余 ${q.five_hour_used_pct != null ? Math.max(0, 100 - Math.round(q.five_hour_used_pct)) + '%' : '-'}`
        : '';
      return `
        <div class="quarantine-row">
          <div class="quarantine-main">
            <span class="pill ${pCls} pill-xs">${escapeHtml(q.label)}</span>
            <strong class="cell-ellipsis" title="${escapeHtml(q.cpa_name)}">${escapeHtml(q.cpa_name)}</strong>
            <span class="muted" style="font-size:12px;">${escapeHtml(q.reason || '')}</span>
          </div>
          <div class="quarantine-meta">
            ${quotaNote ? `<span class="muted" style="font-size:11px;">${escapeHtml(quotaNote)}</span>` : ''}
            <span class="pill pill-muted pill-xs">${escapeHtml(remain)}</span>
            ${q.state !== 'quota_brake' ? `<button type="button" class="btn btn-secondary btn-sm" data-qact="release" data-name="${escapeHtml(q.cpa_name)}">提前放行</button>` : ''}
            <button type="button" class="btn btn-ghost btn-sm" data-qact="retest" data-name="${escapeHtml(q.cpa_name)}">复测音频</button>
          </div>
        </div>`;
    }).join('');

    body.querySelectorAll('[data-qact]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const act = btn.dataset.qact;
        const name = btn.dataset.name;
        btn.disabled = true;
        try {
          if (act === 'release') {
            localState.snapshot = await api('/api/protection/cooldown', {
              method: 'POST',
              body: { cpa_names: [name], hours: 0, restore_routing: true },
            });
            showToast(`已提前放行 ${name}`);
            renderAll();
            if (onReloadAccounts) await onReloadAccounts();
          } else if (act === 'retest') {
            const snap = await api('/api/protection/inspect?sync=true', {
              method: 'POST',
              body: { mode: 'audio_only', cpa_names: [name] },
            });
            localState.snapshot = snap;
            showToast(`已完成 ${name} 音频复测`);
            renderAll();
            if (onReloadAccounts) await onReloadAccounts();
          }
        } catch (err) {
          showToast(err.message, true);
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  // ---- Flat Policy Editor & Presets ----

  function setDirty(flag) {
    dirty = flag;
    $('protPolicySaveBar')?.classList.toggle('hidden', !dirty);
  }

  function renderTierRows() {
    const host = $('protTierRows');
    if (!host) return;
    host.innerHTML = draftTiers.map((t, idx) => `
      <tr>
        <td><input type="number" min="0" data-ti="${idx}" data-tk="min_hits" value="${t.min_hits}" ${idx === 0 ? 'readonly title="起始阶梯必须为 0"' : ''}></td>
        <td><input type="number" min="-1000" max="100000" data-ti="${idx}" data-tk="priority" value="${t.priority}"></td>
        <td><input type="number" min="0" max="1000000" data-ti="${idx}" data-tk="weight" value="${t.weight}"></td>
        <td style="text-align:right;">${idx === 0 ? '<span class="muted" style="font-size:11px;">基准</span>' : `<button type="button" class="btn btn-ghost btn-sm" data-tdel="${idx}" style="color:var(--danger);">删除</button>`}</td>
      </tr>`).join('');
    host.querySelectorAll('input[data-ti]').forEach((inp) => {
      inp.addEventListener('input', () => {
        const i = Number(inp.dataset.ti);
        draftTiers[i][inp.dataset.tk] = Number(inp.value);
        setDirty(true);
      });
    });
    host.querySelectorAll('[data-tdel]').forEach((btn) => {
      btn.addEventListener('click', () => {
        draftTiers.splice(Number(btn.dataset.tdel), 1);
        renderTierRows();
        setDirty(true);
      });
    });
  }

  function hydratePolicyForm() {
    const pol = localState.snapshot?.policy;
    if (!pol) return;
    const setVal = (id, v) => { const el = $(id); if (el) el.value = v ?? ''; };
    const setChk = (id, v) => { const el = $(id); if (el) el.checked = Boolean(v); };

    document.querySelectorAll('#protPresetGrid .preset-card').forEach((card) => {
      card.classList.toggle('active', card.dataset.preset === pol.preset);
    });
    const customPill = $('protPresetCustomBadge');
    if (customPill) customPill.classList.toggle('hidden', pol.preset !== 'custom');

    const qg = pol.quota_guard || {};
    setChk('ppQuotaEnabled', qg.enabled);
    setVal('ppQuotaInterval', qg.interval_minutes ?? 5);
    setChk('ppQuotaActiveOnly', qg.active_only_background !== false);
    setVal('ppNewDays', qg.new_account_days ?? 14);
    setVal('ppNewWeekly', qg.new_account_weekly_limit_pct ?? 80);
    setVal('ppOldWeekly', qg.old_account_weekly_limit_pct ?? 95);
    setVal('ppFiveHourWarn', qg.five_hour_warn_pct ?? 65);
    setVal('ppFiveHour', qg.five_hour_limit_pct ?? 80);
    setVal('ppFiveHourWarnPrio', qg.five_hour_warn_priority ?? 50);
    setVal('ppFiveHourWarnWeight', qg.five_hour_warn_weight ?? 3);

    const ov = pol.overload_529 || {};
    setChk('pp529Enabled', ov.enabled);
    setVal('pp529Poll', ov.poll_interval_sec ?? 15);
    setVal('pp529Window', ov.window_minutes ?? 60);
    setVal('pp529Dedup', ov.dedup_seconds ?? 10);
    setVal('pp529CooldownHits', ov.cooldown_on_hits ?? 4);
    draftTiers = (ov.tiers || []).map((t) => ({ ...t }));
    renderTierRows();

    const cd = pol.cooldown || {};
    const rt = pol.routing || {};
    setChk('ppCooldownEnabled', cd.enabled);
    setVal('ppCooldownHours', cd.hours ?? 48);
    setChk('ppCooldownSkip', cd.skip_probes_in_cooldown !== false);
    setChk('ppAdjustPrio', rt.adjust_priority !== false);
    setChk('ppSyncWeight', rt.sync_weight !== false);
    setVal('ppNormPrio', rt.normal_priority ?? 100);
    setVal('ppNormWeight', rt.normal_weight ?? 10);
    setVal('ppDegPrio', rt.degraded_priority ?? 0);
    setVal('ppDegWeight', rt.degraded_weight ?? 0);
    setChk('ppClearAffinity', Boolean(rt.clear_affinity_on_degrade));

    const hp = pol.health_probe || {};
    setChk('ppHealthEnabled', hp.enabled);
    setVal('ppHealthInterval', hp.interval_minutes ?? 180);
    const modelSel = $('ppHealthModel');
    const desiredModel = hp.model || 'gpt-6.3-astra';
    if (modelSel && !Array.from(modelSel.options).some((o) => o.value === desiredModel)) {
      const opt = document.createElement('option');
      opt.value = desiredModel;
      opt.textContent = desiredModel;
      modelSel.prepend(opt);
    }
    setVal('ppHealthModel', desiredModel);
    setVal('ppDegradeAction', hp.degrade_action || 'model_isolate');
    setVal('ppDegradeFallbackPrio', hp.degrade_fallback_priority ?? 80);
    setVal('ppDegradeFallbackWeight', hp.degrade_fallback_weight ?? 6);
    setVal('ppHealthEffort', hp.effort || 'low');
    setChk('ppHealthAudio', hp.enable_audio_probe !== false);
    setChk('ppHealthCandy', hp.enable_candy_eval !== false);
    setChk('ppHealthSkipFree', hp.skip_free !== false);
    setVal('ppHealthConc', hp.audio_probe_concurrency ?? 3);
    setVal('ppHealthDelay', hp.candy_recovery_delay_sec ?? 240);
    setVal('ppHealthInclude', (hp.include_patterns || []).join('\n'));
    setVal('ppHealthExclude', (hp.exclude_patterns || []).join('\n'));

    const nf = pol.notifications || {};
    setVal('ppNtfyServer', nf.ntfy_server || 'https://ntfy.sh');
    setVal('ppNtfyTopic', nf.ntfy_topic || '');
    setVal('ppNtfyUser', nf.ntfy_username || '');
    setVal('ppNtfyPass', '');
    if ($('ppNtfyPass')) $('ppNtfyPass').placeholder = nf.ntfy_password_set ? '已配置（留空保持不变）' : '留空或输入令牌';
    setVal('ppBarkUrl', '');
    if ($('ppBarkUrl')) $('ppBarkUrl').placeholder = nf.bark_url_set ? '已配置 Bark URL（留空保持不变）' : 'Bark URL（可选，如 https://api.day.app/KEY）';

    setDirty(false);
  }

  function parseLines(text) {
    return String(text || '').split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
  }

  async function savePolicyForm() {
    if (localState.busySave) return;
    localState.busySave = true;
    const btn = $('protPolicySaveBtn');
    if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner-sm"></span> 保存中…'; }
    try {
      const payload = {
        preset: 'custom',
        quota_guard: {
          enabled: $('ppQuotaEnabled').checked,
          interval_minutes: Number($('ppQuotaInterval').value),
          active_only_background: $('ppQuotaActiveOnly').checked,
          new_account_days: Number($('ppNewDays').value),
          new_account_weekly_limit_pct: Number($('ppNewWeekly').value),
          old_account_weekly_limit_pct: Number($('ppOldWeekly').value),
          five_hour_warn_pct: Number($('ppFiveHourWarn').value),
          five_hour_limit_pct: Number($('ppFiveHour').value),
          five_hour_warn_priority: Number($('ppFiveHourWarnPrio').value),
          five_hour_warn_weight: Number($('ppFiveHourWarnWeight').value),
        },
        overload_529: {
          enabled: $('pp529Enabled').checked,
          poll_interval_sec: Number($('pp529Poll').value),
          window_minutes: Number($('pp529Window').value),
          dedup_seconds: Number($('pp529Dedup').value),
          cooldown_on_hits: Number($('pp529CooldownHits').value),
          tiers: draftTiers.map((t) => ({
            min_hits: Number(t.min_hits),
            priority: Number(t.priority),
            weight: Number(t.weight),
          })),
        },
        cooldown: {
          enabled: $('ppCooldownEnabled').checked,
          hours: Number($('ppCooldownHours').value),
          skip_probes_in_cooldown: $('ppCooldownSkip').checked,
        },
        routing: {
          adjust_priority: $('ppAdjustPrio').checked,
          sync_weight: $('ppSyncWeight').checked,
          normal_priority: Number($('ppNormPrio').value),
          normal_weight: Number($('ppNormWeight').value),
          degraded_priority: Number($('ppDegPrio').value),
          degraded_weight: Number($('ppDegWeight').value),
          clear_affinity_on_degrade: $('ppClearAffinity').checked,
        },
        health_probe: {
          enabled: $('ppHealthEnabled').checked,
          interval_minutes: Number($('ppHealthInterval').value),
          model: $('ppHealthModel').value.trim() || 'gpt-6.3-astra',
          degrade_action: $('ppDegradeAction')?.value || 'model_isolate',
          degrade_fallback_priority: Number($('ppDegradeFallbackPrio')?.value ?? 80),
          degrade_fallback_weight: Number($('ppDegradeFallbackWeight')?.value ?? 6),
          effort: $('ppHealthEffort').value,
          enable_audio_probe: $('ppHealthAudio').checked,
          enable_candy_eval: $('ppHealthCandy').checked,
          skip_free: $('ppHealthSkipFree').checked,
          audio_probe_concurrency: Number($('ppHealthConc').value),
          candy_recovery_delay_sec: Number($('ppHealthDelay').value),
          include_patterns: parseLines($('ppHealthInclude').value),
          exclude_patterns: parseLines($('ppHealthExclude').value),
        },
        notifications: {
          ntfy_server: $('ppNtfyServer').value.trim(),
          ntfy_topic: $('ppNtfyTopic').value.trim(),
          ntfy_username: $('ppNtfyUser').value.trim(),
          ntfy_password: $('ppNtfyPass').value || undefined,
          bark_url: $('ppBarkUrl').value.trim() || undefined,
        },
      };
      localState.snapshot = await api('/api/protection/policy', { method: 'PUT', body: payload });
      setDirty(false);
      showToast('全部风控策略已保存并生效');
      renderAll();
      hydratePolicyForm();
      await loadAudit();
    } catch (err) {
      showToast(`保存失败：${err.message}`, true);
    } finally {
      localState.busySave = false;
      if (btn) { btn.disabled = false; btn.textContent = '保存全部风控策略'; }
    }
  }

  // ---- Event Timeline ----

  function renderEvents() {
    const listEl = $('protEventsList');
    if (!listEl) return;
    const all = localState.snapshot?.recent_events || [];
    const q = eventSearch.trim().toLowerCase();
    const filtered = all.filter((ev) => {
      if (eventCategory !== 'all') {
        if (eventCategory === 'audit') {
          if (!['audit', 'notify', 'error'].includes(ev.category)) return false;
        } else if (ev.category !== eventCategory) {
          return false;
        }
      }
      if (!q) return true;
      return `${ev.cpa_name || ''} ${ev.message || ''} ${ev.kind || ''}`.toLowerCase().includes(q);
    });
    if (!filtered.length) {
      listEl.innerHTML = '<div class="muted" style="font-size:13px;padding:12px 4px;">暂无匹配的风控事件记录。</div>';
      return;
    }
    const catMeta = {
      quota: ['pill-warn', '额度'],
      cooldown: ['pill-purple', '静置'],
      overload_529: ['pill-danger', '529'],
      health: ['pill-cyan', '巡检'],
      routing: ['pill-info', '调权'],
      audit: ['pill-ok', '体检'],
      notify: ['pill-info', '通知'],
      error: ['pill-danger', '异常'],
    };
    listEl.innerHTML = filtered.slice(0, 120).map((ev) => {
      const [cls, label] = catMeta[ev.category] || ['pill-muted', ev.category || '事件'];
      const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleString() : '-';
      return `
        <div class="event-row">
          <span class="event-time">${escapeHtml(ts)}</span>
          <span class="pill ${cls} pill-xs">${escapeHtml(label)}</span>
          <span class="event-msg">${escapeHtml(ev.message || '')}${ev.cpa_name ? ` <span class="muted" style="font-size:11px;">${escapeHtml(ev.cpa_name)}</span>` : ''}</span>
        </div>`;
    }).join('');
  }

  // ---- Event Bindings ----

  function bindEvents() {
    document.querySelectorAll('#protectionSubTabs .sub-tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => setSubTab(btn.dataset.psub || 'overview'));
    });

    $('refreshProtectionBtn')?.addEventListener('click', async () => {
      await load({ includeAudit: true });
      showToast('风控中枢已刷新');
    });

    // Scheduler toggles
    $('protQuotaToggle')?.addEventListener('change', async (e) => {
      const enabled = e.target.checked;
      try {
        localState.snapshot = await api('/api/protection/policy', {
          method: 'PUT',
          body: { quota_guard: { enabled } },
        });
        showToast(enabled ? '已开启独立额度软刹车守护' : '已暂停额度软刹车守护');
        renderAll();
        await loadAudit();
      } catch (err) {
        e.target.checked = !enabled;
        showToast(err.message, true);
      }
    });

    $('prot529Toggle')?.addEventListener('change', async (e) => {
      const enabled = e.target.checked;
      try {
        localState.snapshot = await api('/api/protection/policy', {
          method: 'PUT',
          body: { overload_529: { enabled } },
        });
        showToast(enabled ? '已开启 529 过载守护' : '已暂停 529 过载守护');
        renderAll();
        if (onReloadAccounts) await onReloadAccounts();
      } catch (err) {
        e.target.checked = !enabled;
        showToast(err.message, true);
      }
    });

    $('protHealthToggle')?.addEventListener('change', async (e) => {
      const enabled = e.target.checked;
      try {
        localState.snapshot = await api('/api/protection/policy', {
          method: 'PUT',
          body: { health_probe: { enabled } },
        });
        showToast(enabled ? '已开启定时深度降智巡检' : '已切换为手动巡检模式');
        renderAll();
      } catch (err) {
        e.target.checked = !enabled;
        showToast(err.message, true);
      }
    });

    // Immediate actions
    $('protSyncQuotaBtn')?.addEventListener('click', async () => {
      if (localState.busyQuota) return;
      localState.busyQuota = true;
      renderOverview();
      try {
        const res = await api('/api/protection/sync-quotas', { method: 'POST', body: {} });
        localState.snapshot = res.snapshot;
        showToast(`额度同步完成：检测 ${res.probed ?? 0} 个 · 软刹车 ${res.throttled_count ?? 0} 个 · 需续登 ${res.counts?.requires_sign_in ?? 0} 个`);
        renderAll();
        if (onReloadAccounts) await onReloadAccounts();
      } catch (err) {
        showToast(`同步失败：${err.message}`, true);
      } finally {
        localState.busyQuota = false;
        renderOverview();
      }
    });

    $('protScan529Btn')?.addEventListener('click', async () => {
      if (localState.busy529) return;
      localState.busy529 = true;
      renderOverview();
      try {
        localState.snapshot = await api('/api/protection/scan-529', { method: 'POST' });
        showToast(`529 扫描完成：当前降权 ${localState.snapshot.counts?.overload_529 ?? 0} 个`);
        renderAll();
        if (onReloadAccounts) await onReloadAccounts();
      } catch (err) {
        showToast(err.message, true);
      } finally {
        localState.busy529 = false;
        renderOverview();
      }
    });

    $('protReset529Btn')?.addEventListener('click', async () => {
      if (!confirm('确认重置所有账号的 529 计数？（处于静置隔离或额度休眠的账号仍会被安全保持低权）')) return;
      try {
        localState.snapshot = await api('/api/protection/reset-529', { method: 'POST', body: {} });
        showToast('已重置 529 计数并按单一仲裁器同步路由');
        renderAll();
        if (onReloadAccounts) await onReloadAccounts();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    const triggerInspect = async (mode) => {
      try {
        const res = await api('/api/protection/inspect', { method: 'POST', body: { mode } });
        localState.snapshot = res.protection;
        renderOverview();
        scheduleHealthPolling();
        showToast(mode === 'audio_only' ? '已启动全池音频探针' : '已启动完整深度巡检');
      } catch (err) {
        showToast(err.message, true);
      }
    };
    $('protInspectFullBtn')?.addEventListener('click', () => triggerInspect('full'));
    $('protInspectAudioBtn')?.addEventListener('click', () => triggerInspect('audio_only'));

    $('healthProgToggleLogBtn')?.addEventListener('click', () => {
      healthLogExpanded = !healthLogExpanded;
      renderHealthProgress();
    });

    $('quarantineReleaseAllBtn')?.addEventListener('click', async () => {
      const names = (localState.snapshot?.quarantine_queue || [])
        .filter((q) => q.state === 'cooldown' || q.state === 'health_degraded')
        .map((q) => q.cpa_name);
      if (!names.length || !confirm(`确认提前放行 ${names.length} 个静置/异常账号？`)) return;
      try {
        localState.snapshot = await api('/api/protection/cooldown', {
          method: 'POST',
          body: { cpa_names: names, hours: 0, restore_routing: true },
        });
        showToast(`已放行 ${names.length} 个账号`);
        renderAll();
        if (onReloadAccounts) await onReloadAccounts();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Presets
    document.querySelectorAll('#protPresetGrid .preset-card').forEach((card) => {
      card.addEventListener('click', async () => {
        const preset = card.dataset.preset;
        if (!preset) return;
        try {
          localState.snapshot = await api(`/api/protection/preset/${encodeURIComponent(preset)}`, { method: 'POST' });
          setDirty(false);
          hydratePolicyForm();
          renderAll();
          await loadAudit();
          showToast(`已切换为「${card.querySelector('strong')?.textContent || preset}」预设`);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });

    // Policy form dirty tracking
    const form = $('protectionPolicyForm');
    if (form) {
      form.addEventListener('input', () => setDirty(true));
      form.addEventListener('change', () => setDirty(true));
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        savePolicyForm();
      });
    }
    $('protPolicyDiscardBtn')?.addEventListener('click', () => {
      hydratePolicyForm();
      showToast('已放弃未保存的修改');
    });
    $('protAddTierBtn')?.addEventListener('click', () => {
      const last = draftTiers[draftTiers.length - 1] || { min_hits: 0, priority: 100, weight: 10 };
      draftTiers.push({ min_hits: last.min_hits + 1, priority: Math.max(0, last.priority - 20), weight: Math.max(0, last.weight - 1) });
      renderTierRows();
      setDirty(true);
    });
    $('protTestNotifBtn')?.addEventListener('click', async () => {
      const btn = $('protTestNotifBtn');
      const oldText = btn.textContent;
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner-sm"></span> 发送中…';
      try {
        const body = {
          ntfy_server: $('ppNtfyServer')?.value.trim() || 'https://ntfy.sh',
          ntfy_topic: $('ppNtfyTopic')?.value.trim() ?? '',
          ntfy_username: $('ppNtfyUser')?.value.trim() ?? '',
        };
        const pass = $('ppNtfyPass')?.value || '';
        if (pass) body.ntfy_password = pass;
        const bark = $('ppBarkUrl')?.value.trim() || '';
        if (bark) body.bark_url = bark;
        const res = await api('/api/protection/test-notification', { method: 'POST', body });
        if (res.ok) {
          const suffix = dirty ? '（请记得点击下方「保存策略」）' : '';
          showToast(`通知测试成功（${(res.sent || []).join(', ')}）${suffix}`);
        } else {
          showToast(`通知失败：${(res.errors || []).join('; ')}`, true);
        }
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = oldText;
      }
    });

    // Event filters
    document.querySelectorAll('#protEventCatPills .filter-pill').forEach((btn) => {
      btn.addEventListener('click', () => {
        eventCategory = btn.dataset.ecat || 'all';
        document.querySelectorAll('#protEventCatPills .filter-pill').forEach((b) => b.classList.toggle('active', b === btn));
        renderEvents();
      });
    });
    let eventSearchTimer = null;
    $('protEventSearchInput')?.addEventListener('input', (e) => {
      const val = e.target.value || '';
      clearTimeout(eventSearchTimer);
      eventSearchTimer = setTimeout(() => {
        eventSearch = val;
        renderEvents();
      }, 120);
    });
  }

  return {
    bindEvents,
    load,
    loadAudit,
    getSnapshot,
    setSubTab,
    renderAll,
    updateFromExternalSnapshot(snap) {
      if (!snap) return;
      localState.snapshot = snap;
      renderAll();
      if (!dirty) hydratePolicyForm();
    },
  };
}
