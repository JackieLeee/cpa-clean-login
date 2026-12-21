package main

import (
	"fmt"
	"html"
)

func renderEmbedHTML(cfg pluginConfig) []byte {
	title := html.EscapeString(cfg.MenuTitle)
	targetURL := html.EscapeString(cfg.SidecarURL)
	statusPath := html.EscapeString(managementStatusPath)

	page := fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s</title>
  <link rel="dns-prefetch" href="%s">
  <link rel="preconnect" href="%s" crossorigin>
  <style>
    :root {
      color-scheme: dark light;
      --bg: #0b1120;
      --bar: #111827;
      --border: #283548;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --danger: #ef4444;
    }
    @media (prefers-color-scheme: light) {
      :root {
        --bg: #f1f5f9;
        --bar: #ffffff;
        --border: #cbd5e1;
        --text: #0f172a;
        --muted: #475569;
        --accent: #0284c7;
      }
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      width: 100%%;
      height: 100%%;
      overflow: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", sans-serif;
    }
    .shell {
      display: flex;
      flex-direction: column;
      width: 100%%;
      height: 100%%;
    }
    .bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      height: 36px;
      padding: 0 12px;
      background: var(--bar);
      border-bottom: 1px solid var(--border);
      flex-shrink: 0;
    }
    .bar-left {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }
    .title {
      font-size: 13px;
      font-weight: 600;
      white-space: nowrap;
    }
    .badge {
      font-size: 11px;
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid var(--border);
      color: var(--muted);
      white-space: nowrap;
    }
    .badge.ok { color: var(--ok); border-color: rgba(34,197,94,.4); background: rgba(34,197,94,.12); }
    .badge.warn { color: var(--warn); border-color: rgba(245,158,11,.4); background: rgba(245,158,11,.12); }
    .badge.err { color: var(--danger); border-color: rgba(239,68,68,.4); background: rgba(239,68,68,.12); }
    .url-text {
      font-size: 12px;
      color: var(--muted);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .bar-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-shrink: 0;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      padding: 5px 10px;
      border-radius: 7px;
      border: 1px solid var(--border);
      background: transparent;
      color: var(--text);
      text-decoration: none;
      font-size: 12px;
      cursor: pointer;
    }
    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #0b1120;
      font-weight: 600;
    }
    .frame-wrap {
      position: relative;
      flex: 1;
      min-height: 0;
      width: 100%%;
      display: flex;
    }
    .frame {
      flex: 1;
      width: 100%%;
      height: 100%%;
      border: 0;
      background: var(--bg);
    }
    .frame-fallback {
      position: absolute;
      inset: 0;
      display: none;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: rgba(11, 17, 32, 0.88);
      backdrop-filter: blur(4px);
      color: var(--text);
    }
    .frame-fallback.show { display: flex; }
    .frame-loading {
      position: absolute;
      inset: 0;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      gap: 12px;
      background: var(--bg);
      color: var(--muted);
      font-size: 13px;
      pointer-events: none;
      transition: opacity .2s ease;
    }
    .frame-loading.hidden { opacity: 0; display: none; }
    .spinner {
      width: 28px;
      height: 28px;
      border-radius: 50%%;
      border: 2.5px solid var(--border);
      border-top-color: var(--accent);
      animation: spin .8s linear infinite;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
    .fallback-card {
      max-width: 440px;
      width: 100%%;
      background: var(--bar);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
      text-align: center;
    }
    .fallback-card h3 { margin: 0 0 8px; font-size: 15px; }
    .fallback-card p { margin: 0 0 14px; font-size: 13px; color: var(--muted); line-height: 1.55; }
    .fallback-actions { display: flex; gap: 8px; justify-content: center; flex-wrap: wrap; }
    .notice {
      display: none;
      padding: 8px 14px;
      font-size: 12px;
      background: rgba(245,158,11,.12);
      border-bottom: 1px solid rgba(245,158,11,.35);
      color: var(--text);
    }
    .notice.show { display: block; }
  </style>
</head>
<body>
  <div class="shell">
    <div class="bar">
      <div class="bar-left">
        <span class="title">%s</span>
        <span id="statusBadge" class="badge">检测中…</span>
        <span class="url-text" title="%s">%s</span>
      </div>
      <div class="bar-actions">
        <button id="reloadBtn" class="btn" type="button">刷新画面</button>
        <a class="btn btn-primary" href="%s" target="_blank" rel="noopener noreferrer">新窗口打开</a>
      </div>
    </div>
    <div id="mixedNotice" class="notice">
      当前管理面板使用 HTTPS，而 sidecar 地址为 HTTP。若 iframe 被浏览器拦截，请点击右上角「新窗口打开」，或在 Caddy 为 <code>sidecar_url</code> 配置 HTTPS。
    </div>
    <div class="frame-wrap">
      <iframe id="sidecarFrame" class="frame" src="%s" referrerpolicy="no-referrer" allow="clipboard-read; clipboard-write; fullscreen"></iframe>
      <div id="frameLoading" class="frame-loading">
        <div class="spinner"></div>
        <span>正在加载 CPA Cockpit 控制台…</span>
      </div>
      <div id="frameFallback" class="frame-fallback">
        <div class="fallback-card">
          <h3 id="fallbackTitle">加载时间比预期长</h3>
          <p id="fallbackDesc">控制台 <code>%s</code> 仍在连接或渲染中。你可以继续等待，或直接在新窗口中打开。</p>
          <div class="fallback-actions">
            <button id="continueWaitBtn" class="btn" type="button">继续等待</button>
            <a class="btn btn-primary" href="%s" target="_blank" rel="noopener noreferrer">在新窗口打开 %s</a>
          </div>
        </div>
      </div>
    </div>
  </div>
  <script>
    (function () {
      var sidecarUrl = %q;
      var statusUrl = '/v8/management%s';
      var frame = document.getElementById('sidecarFrame');
      var loading = document.getElementById('frameLoading');
      var fallback = document.getElementById('frameFallback');
      var fallbackTitle = document.getElementById('fallbackTitle');
      var fallbackDesc = document.getElementById('fallbackDesc');
      var badge = document.getElementById('statusBadge');
      var notice = document.getElementById('mixedNotice');
      var loaded = false;
      function escapeCode(s) {
        return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      }
      function scheduleSlowHint() {
        clearTimeout(loadTimer);
        loadTimer = setTimeout(function () {
          if (!loaded) {
            loading.classList.add('hidden');
            fallbackTitle.textContent = '加载时间比预期长';
            fallbackDesc.innerHTML = '控制台 <code>' + escapeCode(sidecarUrl) + '</code> 仍在连接或渲染中。你可以继续等待，或直接在新窗口中打开。';
            fallback.classList.add('show');
          }
        }, 10000);
      }
      var loadTimer;
      scheduleSlowHint();
      frame.addEventListener('load', function () {
        loaded = true;
        clearTimeout(loadTimer);
        loading.classList.add('hidden');
        fallback.classList.remove('show');
      });
      frame.addEventListener('error', function () {
        clearTimeout(loadTimer);
        loading.classList.add('hidden');
        fallbackTitle.textContent = '内嵌页面加载异常';
        fallbackDesc.innerHTML = '未能内嵌加载 <code>' + escapeCode(sidecarUrl) + '</code>，请检查网络或点击下方在新窗口打开。';
        fallback.classList.add('show');
      });
      document.getElementById('continueWaitBtn').addEventListener('click', function () {
        fallback.classList.remove('show');
      });
      if (location.protocol === 'https:' && sidecarUrl.indexOf('http://') === 0) {
        notice.classList.add('show');
      }
      document.getElementById('reloadBtn').addEventListener('click', function () {
        loaded = false;
        fallback.classList.remove('show');
        loading.classList.remove('hidden');
        scheduleSlowHint();
        frame.src = sidecarUrl;
        checkStatus();
      });
      function checkStatus() {
        fetch(statusUrl, { credentials: 'same-origin' })
          .then(function (r) {
            if (r.status === 401 || r.status === 403) {
              badge.className = 'badge ok';
              badge.textContent = '已挂载';
              return null;
            }
            return r.json();
          })
          .then(function (d) {
            if (!d) return;
            if (d && d.reachable) {
              badge.className = 'badge ok';
              badge.textContent = '在线';
            } else {
              badge.className = 'badge err';
              badge.textContent = '离线';
              if (d && d.error) badge.title = d.error;
            }
          })
          .catch(function () {
            badge.className = 'badge warn';
            badge.textContent = '独立嵌入';
          });
      }
      checkStatus();
    })();
  </script>
</body>
</html>`, title, targetURL, targetURL, title, targetURL, targetURL, targetURL, targetURL, targetURL, targetURL, targetURL, cfg.SidecarURL, statusPath)

	return []byte(page)
}
