// Protection Control Center v2 ES Module
// Manages unified /api/protection/* views: 4-defense audit + optional CPA config.yaml writer,
// 3 decoupled schedulers (quota / 529 / deep health), quarantine queue, presets, flat policy form,
// per-model routing rules, live sandbox diff preview, complex SVG flowchart, and event timeline.

import { FLOW_SCENARIOS, LANE_META, renderFlowchartSvg } from './flowchart.js';

export function createProtectionController(ctx) {
  const {
    $, api, escapeHtml, showToast, openModal, closeModal,
    onReloadAccounts, onSwitchTab, getCodexModels, getAccountsMeta,
  } = ctx;
  let wfSimTimer = null;
  let wfActiveScenario = null;
  let sandboxMode = 'draft';
  let sandboxCollapsed = false;
  let simTimer = null;
  let lastSimResult = null;
  let draftModelRules = [];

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
    if (name === 'policy') {
      if (!dirty) hydratePolicyForm();
      renderSandbox();
      scheduleSimulate(60);
    }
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
        hb.textContent = `低优先: ${c.cooldown}`;
      } else if ((c.quota_brake ?? 0) > 0) {
        hb.className = 'pill pill-warn';
        hb.textContent = `额度休眠: ${c.quota_brake}`;
      } else {
        hb.className = 'pill pill-ok';
        hb.textContent = `健康 ${c.healthy ?? 0}`;
      }
    }
    if (ht) {
      ht.textContent = `单一裁决仲裁 · 529 降权 ${c.overload_529 ?? 0} · 低优先 ${c.cooldown ?? 0} · 真静置 ${c.true_idle ?? 0} · 额度休眠 ${c.quota_brake ?? 0} · 降智 ${c.health_degraded ?? 0}`;
    }
  }

  function renderKpis() {
    const c = localState.snapshot?.counts || {};
    const set = (id, val) => { const el = $(id); if (el) el.textContent = val; };
    set('pkProtHealthy', c.healthy ?? 0);
    set('pkProt529', c.overload_529 ?? 0);
    set('pkProtQuota', c.quota_brake ?? 0);
    set('pkProtCooldown', c.cooldown ?? 0);
    set('pkProtTrueIdle', c.true_idle ?? 0);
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

  function deriveFallbackFlow(snap) {
    const c = snap?.counts || {};
    const accts = Object.values(snap?.accounts || {});
    let warn5h = 0;
    for (const a of accts) {
      if (a.protection_label === '5h 预警分流') warn5h += 1;
    }
    const flagship = Math.max(0, (c.healthy || 0) - warn5h);
    const offline = (c.disabled || 0) + (c.requires_sign_in || 0);
    const fallback = (snap?.policy?.health_probe?.degrade_action || 'model_isolate') === 'model_isolate'
      ? (c.health_degraded || 0)
      : 0;
    const cd = (c.cooldown || 0) + ((snap?.policy?.health_probe?.degrade_action === 'full_isolate') ? (c.health_degraded || 0) : 0);
    return {
      lane_counts: {
        total: accts.length,
        flagship,
        standard: 0,
        fallback,
        warning_5h: warn5h,
        overload_529: c.overload_529 || 0,
        quota_brake: c.quota_brake || 0,
        cooldown: cd,
        offline,
      },
      lane_accounts: {},
      primary_rule: null,
    };
  }

  function openLaneAccountsModal(nodeKey, flow) {
    if (nodeKey === 'entry' || nodeKey === 'auth' || nodeKey === 'gate' || nodeKey === 'triage') {
      if (nodeKey === 'gate' || nodeKey === 'triage') setSubTab('policy');
      else if (onSwitchTab) onSwitchTab('accounts');
      return;
    }
    if (nodeKey === 'working') {
      if (onSwitchTab) onSwitchTab('accounts');
      return;
    }
    const laneNames = flow?.lane_accounts?.[nodeKey] || [];
    const meta = LANE_META[nodeKey] || { label: nodeKey };
    if (!laneNames.length) {
      showToast(`「${meta.label}」当前暂无账号`);
      return;
    }
    openModal(
      `${meta.label}（${laneNames.length} 个账号）`,
      `<div style="max-height:360px;overflow:auto;display:flex;flex-direction:column;gap:6px;">
        ${laneNames.map((n) => `<div class="migration-row"><strong class="cell-ellipsis">${escapeHtml(n)}</strong></div>`).join('')}
      </div>`
    );
  }

  function renderWorkflowStage() {
    const stage = $('protWorkflowStage');
    const snap = localState.snapshot;
    if (!stage || !snap) return;
    const meta = typeof getAccountsMeta === 'function' ? (getAccountsMeta() || {}) : {};
    const activeFlow = meta.routingFlow || deriveFallbackFlow(snap);
    const workingSummary = meta.liveWorkSummary || { working_accounts: 0, active_sessions: 0 };

    let host = stage.querySelector('#protFcCanvasHost');
    if (!host) {
      stage.innerHTML = `
        <div class="wf-header" style="flex-wrap:wrap;gap:8px;">
          <div class="wf-title">
            <span>全链路智能风控与模型分流流程图</span>
            <span class="wf-live-pill"><span class="ar-dot"></span>LIVE</span>
          </div>
          <div class="fc-sim-toolbar" id="protFcSimToolbar">
            <span class="muted" style="font-size:11.5px;">演练场景：</span>
            ${FLOW_SCENARIOS.map((sc) => `<button type="button" class="btn btn-secondary btn-sm fc-sim-btn ${wfActiveScenario === sc.id ? 'active' : ''}" data-sc-id="${sc.id}">▶ ${escapeHtml(sc.label)}</button>`).join('')}
          </div>
        </div>
        <div id="protFcCanvasHost"></div>
        <div id="protWfSimBar" class="wf-sim-bar">
          <span>💡 点击任意节点可查看对应分池账号或跳转策略配置；点击上方演练按钮观看请求沿分支路径实时流转。</span>
        </div>`;
      host = stage.querySelector('#protFcCanvasHost');
      stage.querySelectorAll('.fc-sim-btn[data-sc-id]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const sc = FLOW_SCENARIOS.find((x) => x.id === btn.dataset.scId);
          if (sc) runWorkflowSimulation(sc);
        });
      });
    }

    renderFlowchartSvg(host, {
      flow: activeFlow,
      policy: snap.policy || {},
      workingSummary,
      uid: 'overview',
      onNodeClick: (key) => openLaneAccountsModal(key, activeFlow),
    });
  }

  function runWorkflowSimulation(scenario) {
    const stage = $('protWorkflowStage');
    const bar = $('protWfSimBar');
    if (!stage || !bar || !scenario) return;
    if (wfSimTimer) {
      clearInterval(wfSimTimer);
      wfSimTimer = null;
    }
    wfActiveScenario = scenario.id;
    stage.querySelectorAll('.fc-sim-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.scId === scenario.id);
    });

    const clearHighlights = () => {
      stage.querySelectorAll('.fc-node').forEach((n) => n.classList.remove('fc-node-active-sim'));
      stage.querySelectorAll('[data-fc-edge]').forEach((l) => l.classList.remove('fc-edge-sim'));
    };

    let idx = 0;
    const tick = () => {
      clearHighlights();
      if (idx >= scenario.steps.length) {
        clearInterval(wfSimTimer);
        wfSimTimer = null;
        wfActiveScenario = null;
        bar.classList.remove('running');
        stage.querySelectorAll('.fc-sim-btn').forEach((b) => b.classList.remove('active'));
        return;
      }
      const cur = scenario.steps[idx];
      stage.querySelector(`.fc-node[data-fc-node="${cur.node}"]`)?.classList.add('fc-node-active-sim');
      if (cur.edge) {
        stage.querySelector(`[data-fc-edge="${cur.edge}"]`)?.classList.add('fc-edge-sim');
      }
      bar.classList.add('running');
      bar.textContent = cur.text;
      idx += 1;
    };
    tick();
    wfSimTimer = setInterval(tick, 1400);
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
    const db = $('protSandboxDirtyBadge');
    if (db) {
      db.className = dirty ? 'pill pill-warn pill-xs' : 'pill pill-muted pill-xs';
      db.textContent = dirty ? '草案未保存（实时预演中）' : '与生效态一致';
    }
    if (dirty) scheduleSimulate(250);
  }

  function getAvailableModels() {
    const list = typeof getCodexModels === 'function' ? getCodexModels() : [];
    return Array.isArray(list) && list.length
      ? list
      : ['gpt-6.3-astra', 'gpt-6.2', 'gpt-6.1', 'gpt-6.1-mini'];
  }

  function renderModelRules() {
    const host = $('protMrRulesList');
    const badge = $('protMrStatusBadge');
    const mrOn = Boolean($('ppMrEnabled')?.checked);
    if (badge) {
      const enabledCnt = draftModelRules.filter((r) => r.enabled).length;
      badge.className = mrOn && enabledCnt > 0 ? 'pill pill-ok pill-xs' : 'pill pill-muted pill-xs';
      badge.textContent = mrOn ? `已开启 · ${enabledCnt} 条规则` : '未启用';
    }
    if (!host) return;
    const models = getAvailableModels();
    if (!draftModelRules.length) {
      host.innerHTML = '<div class="muted" style="font-size:12.5px;padding:10px 4px;">暂无模型分流规则。可点击上方「一键场景模板」快速生成并在沙盒中对比效果，或点「+ 添加模型规则」。</div>';
      return;
    }

    host.innerHTML = draftModelRules.map((r, idx) => {
      const modelOpts = [...new Set([r.model, ...models])].filter(Boolean)
        .map((m) => `<option value="${escapeHtml(m)}" ${m === r.model ? 'selected' : ''}>${escapeHtml(m)}</option>`).join('');
      const blockChoices = models.filter((m) => m !== r.model);
      const selectedBlocks = new Set(r.exclusive_block_models || []);
      return `
        <div class="mr-rule-card" data-mri="${idx}">
          <div class="mr-rule-head">
            <div class="btn-row" style="gap:8px;align-items:center;">
              <input type="checkbox" data-mrk="enabled" data-mri="${idx}" ${r.enabled ? 'checked' : ''} style="width:auto;" title="启用此规则">
              <strong style="font-size:12.5px;">规则 #${idx + 1} · ${escapeHtml(r.model || '未选模型')}</strong>
              <span class="pill pill-info pill-xs">${r.isolation_mode === 'dedicated_exclusive' ? '专号双向隔离' : '阶梯共享'}</span>
            </div>
            <div class="btn-row" style="gap:4px;">
              <button type="button" class="btn btn-ghost btn-sm" data-mrmove="up" data-mri="${idx}" ${idx === 0 ? 'disabled' : ''}>↑</button>
              <button type="button" class="btn btn-ghost btn-sm" data-mrmove="down" data-mri="${idx}" ${idx === draftModelRules.length - 1 ? 'disabled' : ''}>↓</button>
              <button type="button" class="btn btn-ghost btn-sm" data-mrdel="${idx}" style="color:var(--danger);">删除</button>
            </div>
          </div>
          <div class="mr-rule-grid">
            <label><span>目标模型</span>
              <select data-mrk="model" data-mri="${idx}">${modelOpts}</select>
            </label>
            <label><span>开放规模模式</span>
              <select data-mrk="exposure_mode" data-mri="${idx}">
                <option value="percent" ${r.exposure_mode === 'percent' ? 'selected' : ''}>按比例 (%)</option>
                <option value="count" ${r.exposure_mode === 'count' ? 'selected' : ''}>按固定数量</option>
                <option value="all" ${r.exposure_mode === 'all' ? 'selected' : ''}>全量开放 (100%)</option>
              </select>
            </label>
            ${r.exposure_mode === 'percent' ? `
              <label><span>开放比例 (%)</span><input type="number" min="1" max="100" data-mrk="exposure_percent" data-mri="${idx}" value="${r.exposure_percent ?? 30}"></label>
            ` : r.exposure_mode === 'count' ? `
              <label><span>固定账号数</span><input type="number" min="1" max="1000" data-mrk="exposure_count" data-mri="${idx}" value="${r.exposure_count ?? 5}"></label>
            ` : `
              <label><span>开放比例</span><input type="text" value="100%（达标全开放）" disabled></label>
            `}
            <label><span>保底最少账号</span><input type="number" min="0" max="1000" data-mrk="min_accounts" data-mri="${idx}" value="${r.min_accounts ?? 1}"></label>
            <label><span>选号排序优先级</span>
              <select data-mrk="selection_strategy" data-mri="${idx}">
                <option value="balanced_health" ${r.selection_strategy === 'balanced_health' ? 'selected' : ''}>综合健康优先</option>
                <option value="cleanest_proxy" ${r.selection_strategy === 'cleanest_proxy' ? 'selected' : ''}>最干净节点优先</option>
                <option value="oldest_first" ${r.selection_strategy === 'oldest_first' ? 'selected' : ''}>老号优先</option>
                <option value="most_quota" ${r.selection_strategy === 'most_quota' ? 'selected' : ''}>余量最多优先</option>
                <option value="plan_tier" ${r.selection_strategy === 'plan_tier' ? 'selected' : ''}>套餐优先 (Pro/Team)</option>
              </select>
            </label>
            <label><span>隔离拓扑模式</span>
              <select data-mrk="isolation_mode" data-mri="${idx}">
                <option value="shared_spillover" ${r.isolation_mode === 'shared_spillover' ? 'selected' : ''}>阶梯共享（单向隔离）</option>
                <option value="dedicated_exclusive" ${r.isolation_mode === 'dedicated_exclusive' ? 'selected' : ''}>专号专用（双向隔离）</option>
              </select>
            </label>
            <label><span>入选 Priority（留空沿用）</span><input type="number" min="-1000" max="100000" data-mrk="tier_priority" data-mri="${idx}" value="${r.tier_priority ?? ''}"></label>
            <label><span>入选 Weight（留空沿用）</span><input type="number" min="0" max="1000000" data-mrk="tier_weight" data-mri="${idx}" value="${r.tier_weight ?? ''}"></label>
          </div>
          ${r.isolation_mode === 'dedicated_exclusive' ? `
            <div class="mr-block-models">
              <span class="muted">专号入选后自动屏蔽的低阶模型：</span>
              ${blockChoices.map((bm) => `
                <label class="inline-check" style="margin:0;">
                  <input type="checkbox" data-mrblock="${escapeHtml(bm)}" data-mri="${idx}" ${selectedBlocks.has(bm) ? 'checked' : ''}>
                  <span>${escapeHtml(bm)}</span>
                </label>`).join('')}
            </div>` : ''}
          <details class="adv-accordion" style="margin-top:8px;">
            <summary>准入门槛（音频 / 糖果 / 账龄 / 额度 / 节点纯净度）</summary>
            <div class="mr-rule-grid" style="margin-top:8px;">
              <label class="inline-check" style="flex-direction:row;align-items:center;"><input type="checkbox" data-mrk="require_audio_ok" data-mri="${idx}" ${r.require_audio_ok ? 'checked' : ''}><span>要求音频通过</span></label>
              <label class="inline-check" style="flex-direction:row;align-items:center;"><input type="checkbox" data-mrk="require_candy_ok" data-mri="${idx}" ${r.require_candy_ok ? 'checked' : ''}><span>要求糖果通过</span></label>
              <label><span>最低账龄 (天)</span><input type="number" min="0" max="3650" data-mrk="min_account_age_days" data-mri="${idx}" value="${r.min_account_age_days ?? 0}"></label>
              <label><span>最低节点纯净分</span><input type="number" min="0" max="100" data-mrk="min_proxy_cleanliness" data-mri="${idx}" value="${r.min_proxy_cleanliness ?? 0}"></label>
              <label><span>周额度已用上限 (%)</span><input type="number" min="10" max="100" data-mrk="max_weekly_used_pct" data-mri="${idx}" value="${r.max_weekly_used_pct ?? 100}"></label>
              <label><span>5h 额度已用上限 (%)</span><input type="number" min="10" max="100" data-mrk="max_five_hour_used_pct" data-mri="${idx}" value="${r.max_five_hour_used_pct ?? 100}"></label>
            </div>
          </details>
        </div>`;
    }).join('');

    host.querySelectorAll('[data-mrk]').forEach((el) => {
      const evName = el.type === 'checkbox' || el.tagName === 'SELECT' ? 'change' : 'input';
      el.addEventListener(evName, () => {
        const i = Number(el.dataset.mri);
        const k = el.dataset.mrk;
        const rule = draftModelRules[i];
        if (!rule) return;
        if (el.type === 'checkbox') {
          rule[k] = el.checked;
        } else if (['tier_priority', 'tier_weight'].includes(k)) {
          rule[k] = el.value.trim() === '' ? null : Number(el.value);
        } else if (['exposure_percent', 'exposure_count', 'min_accounts', 'min_account_age_days', 'min_proxy_cleanliness', 'max_weekly_used_pct', 'max_five_hour_used_pct'].includes(k)) {
          rule[k] = Number(el.value);
        } else {
          rule[k] = el.value;
        }
        if (['exposure_mode', 'isolation_mode', 'model', 'enabled'].includes(k)) {
          renderModelRules();
        }
        setDirty(true);
      });
    });

    host.querySelectorAll('[data-mrblock]').forEach((cb) => {
      cb.addEventListener('change', () => {
        const i = Number(cb.dataset.mri);
        const m = cb.dataset.mrblock;
        const rule = draftModelRules[i];
        if (!rule) return;
        const set = new Set(rule.exclusive_block_models || []);
        if (cb.checked) set.add(m);
        else set.delete(m);
        rule.exclusive_block_models = Array.from(set);
        setDirty(true);
      });
    });

    host.querySelectorAll('[data-mrmove]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const i = Number(btn.dataset.mri);
        const dir = btn.dataset.mrmove === 'up' ? -1 : 1;
        const j = i + dir;
        if (j < 0 || j >= draftModelRules.length) return;
        const tmp = draftModelRules[i];
        draftModelRules[i] = draftModelRules[j];
        draftModelRules[j] = tmp;
        renderModelRules();
        setDirty(true);
      });
    });

    host.querySelectorAll('[data-mrdel]').forEach((btn) => {
      btn.addEventListener('click', () => {
        draftModelRules.splice(Number(btn.dataset.mrdel), 1);
        renderModelRules();
        setDirty(true);
      });
    });
  }

  function buildPolicyPayload({ includeSecrets = false } = {}) {
    const payload = {
      preset: 'custom',
      quota_guard: {
        enabled: Boolean($('ppQuotaEnabled')?.checked),
        interval_minutes: Number($('ppQuotaInterval')?.value || 5),
        active_only_background: Boolean($('ppQuotaActiveOnly')?.checked),
        new_account_days: Number($('ppNewDays')?.value || 14),
        new_account_weekly_limit_pct: Number($('ppNewWeekly')?.value || 80),
        old_account_weekly_limit_pct: Number($('ppOldWeekly')?.value || 95),
        five_hour_warn_pct: Number($('ppFiveHourWarn')?.value ?? 65),
        five_hour_limit_pct: Number($('ppFiveHour')?.value || 80),
        five_hour_warn_priority: Number($('ppFiveHourWarnPrio')?.value ?? 50),
        five_hour_warn_weight: Number($('ppFiveHourWarnWeight')?.value ?? 3),
      },
      overload_529: {
        enabled: Boolean($('pp529Enabled')?.checked),
        poll_interval_sec: Number($('pp529Poll')?.value || 15),
        window_minutes: Number($('pp529Window')?.value || 60),
        dedup_seconds: Number($('pp529Dedup')?.value || 10),
        cooldown_on_hits: Number($('pp529CooldownHits')?.value ?? 4),
        tiers: draftTiers.map((t) => ({
          min_hits: Number(t.min_hits),
          priority: Number(t.priority),
          weight: Number(t.weight),
        })),
      },
      cooldown: {
        enabled: Boolean($('ppCooldownEnabled')?.checked),
        hours: Number($('ppCooldownHours')?.value || 48),
        skip_probes_in_cooldown: Boolean($('ppCooldownSkip')?.checked),
      },
      routing: {
        adjust_priority: Boolean($('ppAdjustPrio')?.checked),
        sync_weight: Boolean($('ppSyncWeight')?.checked),
        normal_priority: Number($('ppNormPrio')?.value ?? 100),
        normal_weight: Number($('ppNormWeight')?.value ?? 10),
        degraded_priority: Number($('ppDegPrio')?.value ?? 0),
        degraded_weight: Number($('ppDegWeight')?.value ?? 0),
        clear_affinity_on_degrade: Boolean($('ppClearAffinity')?.checked),
      },
      health_probe: {
        enabled: Boolean($('ppHealthEnabled')?.checked),
        interval_minutes: Number($('ppHealthInterval')?.value || 180),
        model: $('ppHealthModel')?.value.trim() || 'gpt-6.3-astra',
        degrade_action: $('ppDegradeAction')?.value || 'model_isolate',
        degrade_fallback_priority: Number($('ppDegradeFallbackPrio')?.value ?? 80),
        degrade_fallback_weight: Number($('ppDegradeFallbackWeight')?.value ?? 6),
        effort: $('ppHealthEffort')?.value || 'low',
        enable_audio_probe: Boolean($('ppHealthAudio')?.checked),
        enable_candy_eval: Boolean($('ppHealthCandy')?.checked),
        skip_free: Boolean($('ppHealthSkipFree')?.checked),
        audio_probe_concurrency: Number($('ppHealthConc')?.value || 3),
        candy_recovery_delay_sec: Number($('ppHealthDelay')?.value ?? 240),
        include_patterns: parseLines($('ppHealthInclude')?.value),
        exclude_patterns: parseLines($('ppHealthExclude')?.value),
      },
      model_routing: {
        enabled: Boolean($('ppMrEnabled')?.checked),
        sticky_hysteresis_bonus: Number($('ppMrHysteresis')?.value ?? 15),
        rules: draftModelRules.map((r) => ({ ...r })),
      },
    };
    if (includeSecrets) {
      payload.notifications = {
        ntfy_server: $('ppNtfyServer')?.value.trim() || 'https://ntfy.sh',
        ntfy_topic: $('ppNtfyTopic')?.value.trim() || '',
        ntfy_username: $('ppNtfyUser')?.value.trim() || '',
        ntfy_password: $('ppNtfyPass')?.value || undefined,
        bark_url: $('ppBarkUrl')?.value.trim() || undefined,
      };
    }
    return payload;
  }

  function scheduleSimulate(delayMs = 250) {
    if (subTab !== 'policy') return;
    clearTimeout(simTimer);
    simTimer = setTimeout(() => runSimulate(), delayMs);
  }

  async function runSimulate() {
    const loadEl = $('protSandboxLoading');
    if (loadEl) loadEl.textContent = '演练计算中…';
    try {
      const payload = buildPolicyPayload({ includeSecrets: false });
      const res = await api('/api/protection/simulate', { method: 'POST', body: payload });
      lastSimResult = res;
      renderSandbox();
    } catch (err) {
      if (loadEl) loadEl.textContent = `预览失败: ${err.message}`;
    } finally {
      if (loadEl && !loadEl.textContent.startsWith('预览失败')) loadEl.textContent = '';
    }
  }

  function renderSandbox() {
    const body = $('protSandboxBody');
    const canvases = $('protSandboxCanvases');
    const beforePane = $('protSandboxBeforePane');
    const afterLabel = $('protSandboxAfterLabel');
    const beforeSvg = $('protSandboxBeforeSvg');
    const afterSvg = $('protSandboxAfterSvg');
    const strip = $('protSandboxDiffStrip');
    const migWrap = $('protSandboxMigrationsWrap');
    const migSum = $('protSandboxMigrationsSummary');
    const migBody = $('protSandboxMigrationsBody');
    if (!body || !canvases) return;

    body.classList.toggle('hidden', sandboxCollapsed);
    if ($('protSandboxToggleBtn')) $('protSandboxToggleBtn').textContent = sandboxCollapsed ? '展开' : '收起';
    document.querySelectorAll('#protSandboxModeSwitch .seg-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.smode === sandboxMode);
    });
    const isCompare = sandboxMode === 'compare';
    canvases.classList.toggle('mode-compare', isCompare);
    beforePane?.classList.toggle('hidden', !isCompare);
    if (afterLabel) afterLabel.textContent = dirty ? '草案预览（未保存）' : '当前生效预览';

    const meta = typeof getAccountsMeta === 'function' ? (getAccountsMeta() || {}) : {};
    const workingSummary = meta.liveWorkSummary || { working_accounts: 0, active_sessions: 0 };
    const snap = localState.snapshot;
    const beforeFlow = lastSimResult?.before || meta.routingFlow || deriveFallbackFlow(snap);
    const afterFlow = lastSimResult?.after || beforeFlow;
    const afterPolicy = lastSimResult?.draft_policy || buildPolicyPayload({ includeSecrets: false });

    if (isCompare && beforeSvg) {
      renderFlowchartSvg(beforeSvg, {
        flow: beforeFlow,
        policy: snap?.policy || {},
        workingSummary,
        uid: 'sb_before',
        compact: true,
        onNodeClick: (key) => openLaneAccountsModal(key, beforeFlow),
      });
    }
    if (afterSvg) {
      renderFlowchartSvg(afterSvg, {
        flow: afterFlow,
        policy: afterPolicy,
        workingSummary,
        uid: 'sb_after',
        compact: isCompare,
        onNodeClick: (key) => openLaneAccountsModal(key, afterFlow),
      });
    }

    if (strip) {
      const deltas = lastSimResult?.deltas || {};
      const order = ['flagship', 'standard', 'fallback', 'warning_5h', 'overload_529', 'quota_brake', 'cooldown', 'offline'];
      const chips = order.map((lane) => {
        const d = deltas[lane];
        const lbl = LANE_META[lane]?.label || lane;
        if (!d) {
          const cnt = afterFlow?.lane_counts?.[lane] ?? 0;
          return `<span class="diff-chip">${escapeHtml(lbl)} <strong>${cnt}</strong></span>`;
        }
        const cls = d.delta > 0 ? 'up' : d.delta < 0 ? 'down' : '';
        const diffTxt = d.delta === 0 ? `${d.after}` : `${d.before}→${d.after} (${d.delta > 0 ? '+' : ''}${d.delta})`;
        return `<span class="diff-chip ${cls}">${escapeHtml(lbl)} <strong>${diffTxt}</strong></span>`;
      });
      strip.innerHTML = chips.join('');
    }

    const migrations = lastSimResult?.migrations || [];
    if (migWrap && migSum && migBody) {
      migWrap.classList.toggle('hidden', migrations.length === 0);
      migSum.textContent = `查看受影响账号迁移明细（${migrations.length} 个账号将发生分池/权重/屏蔽变更）`;
      migBody.innerHTML = migrations.slice(0, 60).map((m) => `
        <div class="migration-row">
          <strong class="cell-ellipsis" style="max-width:240px;">${escapeHtml(m.email || m.cpa_name)}</strong>
          <span class="pill pill-muted pill-xs">${escapeHtml(m.from_lane_label)}</span>
          <span class="muted">→</span>
          <span class="pill pill-info pill-xs">${escapeHtml(m.to_lane_label)}</span>
          <span class="muted" style="font-size:11.5px;">${escapeHtml(m.reason || '')}</span>
        </div>`).join('');
    }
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

    const mr = pol.model_routing || {};
    setChk('ppMrEnabled', mr.enabled);
    setVal('ppMrHysteresis', mr.sticky_hysteresis_bonus ?? 15);
    draftModelRules = (mr.rules || []).map((r) => ({
      ...r,
      exclusive_block_models: Array.isArray(r.exclusive_block_models) ? [...r.exclusive_block_models] : [],
    }));
    renderModelRules();

    setDirty(false);
    if (subTab === 'policy') scheduleSimulate(40);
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
      const payload = buildPolicyPayload({ includeSecrets: true });
      localState.snapshot = await api('/api/protection/policy', { method: 'PUT', body: payload });
      setDirty(false);
      showToast('全部风控策略与模型分流规则已保存并生效');
      if (onReloadAccounts) await onReloadAccounts();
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
      cooldown: ['pill-purple', '低优先'],
      true_idle: ['pill-danger', '真静置'],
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
    $('ppMrEnabled')?.addEventListener('change', () => {
      renderModelRules();
      setDirty(true);
    });
    $('protMrAddRuleBtn')?.addEventListener('click', () => {
      const models = getAvailableModels();
      draftModelRules.push({
        id: `mr_${Math.random().toString(36).slice(2, 10)}`,
        model: models[0] || 'gpt-6.3-astra',
        enabled: true,
        exposure_mode: 'percent',
        exposure_percent: 30,
        exposure_count: 5,
        min_accounts: 1,
        selection_strategy: 'balanced_health',
        isolation_mode: 'shared_spillover',
        exclusive_block_models: [],
        require_audio_ok: true,
        require_candy_ok: false,
        min_account_age_days: 0,
        max_weekly_used_pct: 85,
        max_five_hour_used_pct: 75,
        min_proxy_cleanliness: 0,
        tier_priority: null,
        tier_weight: null,
      });
      if ($('ppMrEnabled')) $('ppMrEnabled').checked = true;
      renderModelRules();
      setDirty(true);
    });
    document.querySelectorAll('[data-mr-tpl]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const tplName = btn.dataset.mrTpl;
        if (!tplName) return;
        try {
          const tpl = await api(`/api/protection/model-routing/template/${encodeURIComponent(tplName)}`);
          if ($('ppMrEnabled')) $('ppMrEnabled').checked = Boolean(tpl.enabled);
          if ($('ppMrHysteresis')) $('ppMrHysteresis').value = tpl.sticky_hysteresis_bonus ?? 15;
          draftModelRules = (tpl.rules || []).map((r) => ({
            ...r,
            exclusive_block_models: Array.isArray(r.exclusive_block_models) ? [...r.exclusive_block_models] : [],
          }));
          renderModelRules();
          setDirty(true);
          showToast('已载入模板到草案（未保存），请在上方沙盒查看改动前后对比');
        } catch (err) {
          showToast(`模板载入失败：${err.message}`, true);
        }
      });
    });

    // Live Policy Sandbox controls
    document.querySelectorAll('#protSandboxModeSwitch .seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        sandboxMode = btn.dataset.smode || 'draft';
        renderSandbox();
      });
    });
    $('protSandboxToggleBtn')?.addEventListener('click', () => {
      sandboxCollapsed = !sandboxCollapsed;
      renderSandbox();
    });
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
    refreshFlowchart() {
      renderWorkflowStage();
      if (subTab === 'policy') renderSandbox();
    },
    updateFromExternalSnapshot(snap) {
      if (!snap) return;
      localState.snapshot = snap;
      renderAll();
      if (!dirty) hydratePolicyForm();
    },
  };
}
