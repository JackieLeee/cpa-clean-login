// Complex Multi-Branch SVG Bezier Flowchart Renderer for CPA Cockpit
// Supports live ambient particle flows proportional to real pool counts,
// 4 interactive scenario simulators, and side-by-side Before/After sandbox rendering.

const LANE_META = {
  flagship: { label: '旗舰专池', color: '#10b981', soft: 'rgba(16,185,129,0.14)' },
  standard: { label: '常规主力池', color: '#38bdf8', soft: 'rgba(56,189,248,0.13)' },
  fallback: { label: '降级保底池', color: '#f59e0b', soft: 'rgba(245,158,11,0.14)' },
  warning_5h: { label: '5h 预警低优', color: '#fb923c', soft: 'rgba(251,146,60,0.14)' },
  overload_529: { label: '529 降权', color: '#f97316', soft: 'rgba(249,115,22,0.14)' },
  quota_brake: { label: '额度休眠', color: '#a78bfa', soft: 'rgba(167,139,250,0.14)' },
  cooldown: { label: '静置隔离', color: '#a855f7', soft: 'rgba(168,85,247,0.15)' },
  offline: { label: '需续登 / 禁用', color: '#f43f5e', soft: 'rgba(244,63,94,0.14)' },
};

function esc(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function buildParticles(pathId, count, color, durationSec) {
  if (!count || count <= 0) return '';
  const n = Math.min(3, count >= 10 ? 3 : count >= 3 ? 2 : 1);
  let out = '';
  for (let i = 0; i < n; i += 1) {
    const begin = (i * (durationSec / n)).toFixed(2);
    out += `<circle r="3.4" fill="${color}" opacity="0.95">
      <animateMotion dur="${durationSec}s" begin="-${begin}s" repeatCount="indefinite" rotate="auto">
        <mpath href="#${pathId}"/>
      </animateMotion>
    </circle>`;
  }
  return out;
}

function extractFlowMetrics(flow, policy, workingSummary) {
  const lc = flow?.lane_counts || {};
  const qg = policy?.quota_guard || {};
  const hp = policy?.health_probe || {};
  const mr = policy?.model_routing || {};
  const pr = flow?.primary_rule || null;
  const total = Number(lc.total ?? 0);
  const flagship = Number(lc.flagship ?? 0);
  const standard = Number(lc.standard ?? 0);
  const fallback = Number(lc.fallback ?? 0);
  const warn5h = Number(lc.warning_5h ?? 0) + Number(lc.overload_529 ?? 0);
  const quarantine = Number(lc.cooldown ?? 0) + Number(lc.quota_brake ?? 0);
  const offline = Number(lc.offline ?? 0);
  const working = Number(workingSummary?.working_accounts ?? 0);
  const activeSessions = Number(workingSummary?.active_sessions ?? 0);
  const modelName = pr?.model || hp.model || 'gpt-6.3-astra';
  const mrLabel = mr.enabled && pr
    ? `${pr.model} · ${pr.exposure_label}`
    : (hp.degrade_action === 'full_isolate' ? '整号摘流模式' : `全池共享 · 异常剥离 ${modelName}`);
  const isoBadge = mr.enabled && pr
    ? (pr.isolation_mode === 'dedicated_exclusive' ? '专号双向隔离' : '阶梯共享兜底')
    : '单向异常剥离';
  const gateText = `5h ${qg.five_hour_warn_pct ?? 65}%→${qg.five_hour_limit_pct ?? 80}% · 529×${policy?.overload_529?.cooldown_on_hits ?? 4}`;
  return {
    total,
    flagship,
    standard,
    fallback,
    warn5h,
    quarantine,
    offline,
    working,
    activeSessions,
    modelName,
    mrLabel,
    isoBadge,
    gateText,
    mrEnabled: Boolean(mr.enabled && pr),
    laneAccounts: flow?.lane_accounts || {},
  };
}

export function renderFlowchartSvg(container, { flow, policy, workingSummary, uid = 'main', onNodeClick = null, compact = false }) {
  if (!container) return null;
  const m = extractFlowMetrics(flow, policy, workingSummary);
  const p = (k) => `fc_${uid}_${k}`;
  const edgeCls = (cnt, dashed = false) =>
    `${cnt > 0 ? 'fc-edge-live' : 'fc-edge-idle'}${dashed ? ' fc-edge-dashed' : ''}`;

  const dEntryToAuth = 'M 152 170 L 210 170';
  const dAuthToOffline = 'M 278 228 C 278 282, 278 292, 278 320';
  const dAuthToGate = 'M 346 170 L 420 170';
  const dGateToWarn = 'M 498 228 C 498 268, 520 278, 520 318';
  const dGateToQuar = 'M 472 220 C 446 266, 392 318, 412 365';
  const dQuarLoop = 'M 472 404 C 310 434, 150 426, 92 212';
  const dGateToTriage = 'M 576 170 L 652 170';
  const dTriageToFlag = 'M 796 146 C 836 146, 842 82, 874 82';
  const dTriageToStd = 'M 806 170 L 874 170';
  const dTriageToFall = 'M 796 194 C 836 194, 842 258, 874 258';
  const dWarnToFall = 'M 632 356 C 745 356, 818 322, 874 282';

  const healthyMain = m.flagship + m.standard + m.fallback;
  const activePassAuth = Math.max(0, m.total - m.offline);

  const svgHtml = `
    <div class="fc-wrap">
      <svg class="fc-svg" viewBox="0 0 1100 440" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="CPA Cockpit 实时分流拓扑图">
        <defs>
          <marker id="${p('arrCyan')}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/>
          </marker>
          <marker id="${p('arrGreen')}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981"/>
          </marker>
          <marker id="${p('arrAmber')}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b"/>
          </marker>
          <marker id="${p('arrRed')}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e"/>
          </marker>
          <marker id="${p('arrPurple')}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#a855f7"/>
          </marker>
        </defs>

        <!-- Edges -->
        <path id="${p('e0')}" d="${dEntryToAuth}" fill="none" stroke="#38bdf8" stroke-width="2.2" class="${edgeCls(m.total)}" marker-end="url(#${p('arrCyan')})" data-fc-edge="entry_auth"/>
        <path id="${p('eAuthOff')}" d="${dAuthToOffline}" fill="none" stroke="#f43f5e" stroke-width="2" class="${edgeCls(m.offline)}" marker-end="url(#${p('arrRed')})" data-fc-edge="auth_offline"/>
        <path id="${p('eAuthGate')}" d="${dAuthToGate}" fill="none" stroke="#38bdf8" stroke-width="2.2" class="${edgeCls(activePassAuth)}" marker-end="url(#${p('arrCyan')})" data-fc-edge="auth_gate"/>
        <path id="${p('eGateWarn')}" d="${dGateToWarn}" fill="none" stroke="#fb923c" stroke-width="2" class="${edgeCls(m.warn5h)}" marker-end="url(#${p('arrAmber')})" data-fc-edge="gate_warn"/>
        <path id="${p('eGateQuar')}" d="${dGateToQuar}" fill="none" stroke="#a855f7" stroke-width="2" class="${edgeCls(m.quarantine)}" marker-end="url(#${p('arrPurple')})" data-fc-edge="gate_quar"/>
        <path id="${p('eQuarLoop')}" d="${dQuarLoop}" fill="none" stroke="#a855f7" stroke-width="1.6" class="${edgeCls(Math.max(1, m.quarantine), true)}" marker-end="url(#${p('arrPurple')})" data-fc-edge="quar_loop"/>
        <path id="${p('eGateTriage')}" d="${dGateToTriage}" fill="none" stroke="#10b981" stroke-width="2.4" class="${edgeCls(healthyMain)}" marker-end="url(#${p('arrGreen')})" data-fc-edge="gate_triage"/>
        <path id="${p('eFlag')}" d="${dTriageToFlag}" fill="none" stroke="#10b981" stroke-width="2.4" class="${edgeCls(m.flagship)}" marker-end="url(#${p('arrGreen')})" data-fc-edge="triage_flag"/>
        <path id="${p('eStd')}" d="${dTriageToStd}" fill="none" stroke="#38bdf8" stroke-width="2.2" class="${edgeCls(m.standard)}" marker-end="url(#${p('arrCyan')})" data-fc-edge="triage_std"/>
        <path id="${p('eFall')}" d="${dTriageToFall}" fill="none" stroke="#f59e0b" stroke-width="2.1" class="${edgeCls(m.fallback)}" marker-end="url(#${p('arrAmber')})" data-fc-edge="triage_fall"/>
        <path id="${p('eWarnFall')}" d="${dWarnToFall}" fill="none" stroke="#fb923c" stroke-width="1.6" class="${edgeCls(m.warn5h, true)}" marker-end="url(#${p('arrAmber')})" data-fc-edge="warn_fall"/>

        <!-- Ambient Animated Flow Particles -->
        ${buildParticles(p('e0'), m.total, '#38bdf8', 1.8)}
        ${buildParticles(p('eAuthOff'), m.offline, '#f43f5e', 2.4)}
        ${buildParticles(p('eAuthGate'), activePassAuth, '#38bdf8', 2.0)}
        ${buildParticles(p('eGateWarn'), m.warn5h, '#fb923c', 2.6)}
        ${buildParticles(p('eGateQuar'), m.quarantine, '#a855f7', 2.8)}
        ${buildParticles(p('eQuarLoop'), m.quarantine > 0 ? 1 : 0, '#c084fc', 5.2)}
        ${buildParticles(p('eGateTriage'), healthyMain, '#34d399', 1.9)}
        ${buildParticles(p('eFlag'), m.flagship, '#34d399', 2.1)}
        ${buildParticles(p('eStd'), m.standard, '#38bdf8', 2.3)}
        ${buildParticles(p('eFall'), m.fallback, '#f59e0b', 2.6)}

        <!-- Edge Captions -->
        <text x="278" y="294" text-anchor="middle" font-size="10.5" fill="#fb7185">失效/禁用</text>
        <text x="536" y="292" text-anchor="middle" font-size="10" fill="#fb923c">预警/过载</text>
        <text x="235" y="422" text-anchor="middle" font-size="10.5" fill="#c084fc">静置到期 / 额度重置自动回池 ↺</text>
        <text x="615" y="159" text-anchor="middle" font-size="10.5" fill="#34d399">健康</text>
        <text x="838" y="72" text-anchor="middle" font-size="10" fill="#34d399">${m.mrEnabled ? 'Top配额' : '直通'}</text>
        <text x="842" y="162" text-anchor="middle" font-size="10" fill="#38bdf8">常规</text>
        <text x="838" y="274" text-anchor="middle" font-size="10" fill="#fbbf24">剥离旗舰</text>

        <!-- Node 0: Entry -->
        <g class="fc-node" data-fc-node="entry">
          <rect x="20" y="124" width="132" height="92" rx="14" fill="rgba(56,189,248,0.12)" stroke="#38bdf8" stroke-width="1.8"/>
          <text x="86" y="149" text-anchor="middle" font-size="12.5" font-weight="700" fill="var(--text)">Codex 网关入口</text>
          <text x="86" y="176" text-anchor="middle" font-size="22" font-weight="800" fill="#38bdf8">${m.total}</text>
          <text x="86" y="195" text-anchor="middle" font-size="10.5" fill="var(--muted)">粘性锁定 · 活跃 ${m.working} 号</text>
          ${m.working > 0 ? '<circle cx="136" cy="138" r="4.5" fill="#34d399"><animate attributeName="opacity" values="1;0.3;1" dur="1.4s" repeatCount="indefinite"/></circle>' : ''}
        </g>

        <!-- Diamond 1: Auth & Disabled -->
        <g class="fc-node" data-fc-node="auth">
          <polygon points="278,112 346,170 278,228 210,170" fill="rgba(244,63,94,0.09)" stroke="#94a3b8" stroke-width="1.7"/>
          <text x="278" y="165" text-anchor="middle" font-size="11.5" font-weight="700" fill="var(--text)">◇ 鉴权体检</text>
          <text x="278" y="182" text-anchor="middle" font-size="10" fill="var(--muted)">续登 / 禁用?</text>
        </g>

        <!-- Node: Offline / Needs Sign-In -->
        <g class="fc-node" data-fc-node="offline">
          <rect x="208" y="320" width="140" height="72" rx="12" fill="${LANE_META.offline.soft}" stroke="${LANE_META.offline.color}" stroke-width="1.6"/>
          <text x="278" y="346" text-anchor="middle" font-size="11.5" font-weight="700" fill="#fda4af">需续登 / 禁用</text>
          <text x="278" y="370" text-anchor="middle" font-size="19" font-weight="800" fill="#f43f5e">${m.offline}</text>
          <text x="278" y="384" text-anchor="middle" font-size="9.5" fill="var(--muted)">摘流等待重登</text>
        </g>

        <!-- Diamond 2: Quota & 529 Gate -->
        <g class="fc-node" data-fc-node="gate">
          <polygon points="498,108 576,170 498,232 420,170" fill="rgba(251,146,60,0.11)" stroke="#fb923c" stroke-width="1.8"/>
          <text x="498" y="162" text-anchor="middle" font-size="11.5" font-weight="700" fill="var(--text)">◇ 额度 &amp; 529</text>
          <text x="498" y="179" text-anchor="middle" font-size="9.8" fill="var(--muted)">${esc(m.gateText)}</text>
        </g>

        <!-- Node: Quarantine / Cooldown -->
        <g class="fc-node" data-fc-node="cooldown">
          <rect x="372" y="348" width="136" height="68" rx="12" fill="${LANE_META.cooldown.soft}" stroke="${LANE_META.cooldown.color}" stroke-width="1.6"/>
          <text x="440" y="372" text-anchor="middle" font-size="11.5" font-weight="700" fill="#d8b4fe">静置 / 额度休眠</text>
          <text x="440" y="394" text-anchor="middle" font-size="18" font-weight="800" fill="#c084fc">${m.quarantine}</text>
          <text x="440" y="408" text-anchor="middle" font-size="9.5" fill="var(--muted)">P:0 W:0 保护养号</text>
        </g>

        <!-- Node: Warning 5h / 529 Tier -->
        <g class="fc-node" data-fc-node="warning_5h">
          <rect x="522" y="318" width="138" height="68" rx="12" fill="${LANE_META.warning_5h.soft}" stroke="${LANE_META.warning_5h.color}" stroke-width="1.6"/>
          <text x="591" y="342" text-anchor="middle" font-size="11.5" font-weight="700" fill="#fdba74">5h 预警 / 529 降权</text>
          <text x="591" y="364" text-anchor="middle" font-size="18" font-weight="800" fill="#fb923c">${m.warn5h}</text>
          <text x="591" y="378" text-anchor="middle" font-size="9.5" fill="var(--muted)">软降权降低新流</text>
        </g>

        <!-- Diamond 3 / Triage Box: Model Rule Router -->
        <g class="fc-node" data-fc-node="triage">
          <rect x="652" y="114" width="154" height="112" rx="14" fill="rgba(16,185,129,0.09)" stroke="#10b981" stroke-width="1.9"/>
          <text x="729" y="138" text-anchor="middle" font-size="12" font-weight="700" fill="#34d399">◇ 模型规则分诊器</text>
          <text x="729" y="158" text-anchor="middle" font-size="10.2" fill="var(--text)">${esc(m.mrLabel)}</text>
          <text x="729" y="177" text-anchor="middle" font-size="9.8" fill="var(--muted)">音频 · 糖果 · 账龄 · 纯净度</text>
          <rect x="678" y="191" width="102" height="21" rx="10" fill="rgba(56,189,248,0.16)" stroke="rgba(56,189,248,0.45)" stroke-width="1"/>
          <text x="729" y="205" text-anchor="middle" font-size="9.8" font-weight="600" fill="#7dd3fc">${esc(m.isoBadge)}</text>
        </g>

        <!-- Lane A: Flagship Pool -->
        <g class="fc-node" data-fc-node="flagship">
          <rect x="874" y="42" width="204" height="78" rx="13" fill="${LANE_META.flagship.soft}" stroke="${LANE_META.flagship.color}" stroke-width="2"/>
          <text x="892" y="68" font-size="12.5" font-weight="700" fill="#34d399">旗舰专池</text>
          <text x="1060" y="72" text-anchor="end" font-size="22" font-weight="800" fill="#10b981">${m.flagship}</text>
          <text x="892" y="90" font-size="10.2" fill="var(--muted)">${esc(m.modelName)} · 满血优先</text>
          <text x="892" y="106" font-size="9.8" fill="#6ee7b7">${m.total > 0 ? Math.round((m.flagship / m.total) * 100) : 0}% 账号占比</text>
        </g>

        <!-- Lane B: Standard Pool -->
        <g class="fc-node" data-fc-node="standard">
          <rect x="874" y="131" width="204" height="78" rx="13" fill="${LANE_META.standard.soft}" stroke="${LANE_META.standard.color}" stroke-width="1.8"/>
          <text x="892" y="157" font-size="12.5" font-weight="700" fill="#7dd3fc">常规主力池</text>
          <text x="1060" y="161" text-anchor="end" font-size="22" font-weight="800" fill="#38bdf8">${m.standard}</text>
          <text x="892" y="179" font-size="10.2" fill="var(--muted)">gpt-5.4 / codex 常规主力</text>
          <text x="892" y="195" font-size="9.8" fill="#7dd3fc">${m.total > 0 ? Math.round((m.standard / m.total) * 100) : 0}% 账号占比</text>
        </g>

        <!-- Lane C: Fallback / Isolated Pool -->
        <g class="fc-node" data-fc-node="fallback">
          <rect x="874" y="220" width="204" height="78" rx="13" fill="${LANE_META.fallback.soft}" stroke="${LANE_META.fallback.color}" stroke-width="1.8"/>
          <text x="892" y="246" font-size="12.5" font-weight="700" fill="#fcd34d">降级保底池</text>
          <text x="1060" y="250" text-anchor="end" font-size="22" font-weight="800" fill="#f59e0b">${m.fallback}</text>
          <text x="892" y="268" font-size="10.2" fill="var(--muted)">已屏蔽旗舰，保底服务轻量模型</text>
          <text x="892" y="284" font-size="9.8" fill="#fcd34d">${m.total > 0 ? Math.round((m.fallback / m.total) * 100) : 0}% 账号占比</text>
        </g>

        <!-- Active Working Summary Pill (bottom right) -->
        ${compact ? '' : `
        <g class="fc-node" data-fc-node="working">
          <rect x="874" y="330" width="204" height="58" rx="12" fill="rgba(16,185,129,0.08)" stroke="rgba(16,185,129,0.4)" stroke-width="1.4"/>
          <circle cx="894" cy="353" r="4.5" fill="${m.working > 0 ? '#34d399' : '#64748b'}">
            ${m.working > 0 ? '<animate attributeName="r" values="3.5;5.5;3.5" dur="1.5s" repeatCount="indefinite"/>' : ''}
          </circle>
          <text x="907" y="357" font-size="11.5" font-weight="700" fill="var(--text)">工作中账号：${m.working}</text>
          <text x="892" y="375" font-size="10" fill="var(--muted)">活跃会话 / 来源：${m.activeSessions} 个</text>
        </g>`}
      </svg>
    </div>`;

  container.innerHTML = svgHtml;
  if (typeof onNodeClick === 'function') {
    container.querySelectorAll('.fc-node[data-fc-node]').forEach((el) => {
      el.addEventListener('click', () => {
        const key = el.dataset.fcNode;
        onNodeClick(key, m);
      });
    });
  }
  return m;
}

export const FLOW_SCENARIOS = [
  {
    id: 'flagship',
    label: '旗舰直通',
    steps: [
      { node: 'entry', edge: null, text: '📥 收到旗舰请求，网关按会话粘性绑定健康账号。' },
      { node: 'auth', edge: 'entry_auth', text: '◇ 鉴权体检通过：凭证有效、未禁用、无需续登。' },
      { node: 'gate', edge: 'auth_gate', text: '◇ 额度与 529 闸门放行：5h/周额度充足，窗口内 529 = 0。' },
      { node: 'triage', edge: 'gate_triage', text: '◇ 模型规则分诊器：音频通过 + 账龄达标 + 入选 Top 配额（粘性加分保留）。' },
      { node: 'flagship', edge: 'triage_flag', text: '✅ 命中「旗舰专池」，高速响应并保持 Prompt Cache 复用。' },
    ],
  },
  {
    id: 'warn_5h',
    label: '5h 预警分流',
    steps: [
      { node: 'entry', edge: null, text: '📥 收到新会话请求，准备挑选低负载账号。' },
      { node: 'auth', edge: 'entry_auth', text: '◇ 鉴权体检通过。' },
      { node: 'gate', edge: 'auth_gate', text: '◇ 检测到账号 A 的 5h 已用 ≥ 预警阈值（如 65%）。' },
      { node: 'warning_5h', edge: 'gate_warn', text: '⚠️ 自动转入「5h 预警低优」软降权分流，保留原会话但减少新流量。' },
      { node: 'fallback', edge: 'warn_fall', text: '🔀 新轻量请求平滑承接，避免把 5h 窗口刷爆打断会话。' },
    ],
  },
  {
    id: 'audio_fallback',
    label: '音频降智保底',
    steps: [
      { node: 'entry', edge: null, text: '📥 收到账号池路由决策任务。' },
      { node: 'auth', edge: 'entry_auth', text: '◇ 鉴权体检通过。' },
      { node: 'gate', edge: 'auth_gate', text: '◇ 额度充足、529 正常。' },
      { node: 'triage', edge: 'gate_triage', text: '◇ 音频探针发现账号 B 拒收 input_audio，未能通过旗舰门禁。' },
      { node: 'fallback', edge: 'triage_fall', text: '🟡 自动写入 excluded_models 屏蔽旗舰，保留在「降级保底池」继续服务轻量模型。' },
    ],
  },
  {
    id: 'cooldown_loop',
    label: '529 静置恢复',
    steps: [
      { node: 'entry', edge: null, text: '📥 连续捕获上游 529 capacity/overload 告警。' },
      { node: 'auth', edge: 'entry_auth', text: '◇ 凭证本身有效，非登录失效。' },
      { node: 'gate', edge: 'auth_gate', text: '◇ 滑动窗口内 529 命中达到阈值，触发保护熔断！' },
      { node: 'cooldown', edge: 'gate_quar', text: '🟣 移入「静置 / 额度休眠」池（P:0 W:0），静置期跳过唤醒探测。' },
      { node: 'entry', edge: 'quar_loop', text: '↺ 静置到期或额度窗口重置后，自动满血回池参与路由！' },
    ],
  },
];

export { LANE_META };
