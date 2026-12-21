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
      gap: 12px;
      height: 44px;
      padding: 0 14px;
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
    .frame {
      flex: 1;
      width: 100%%;
      border: 0;
      background: var(--bg);
    }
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
    <iframe id="sidecarFrame" class="frame" src="%s" allow="clipboard-read; clipboard-write; fullscreen"></iframe>
  </div>
  <script>
    (function () {
      var sidecarUrl = %q;
      var statusUrl = '/v8/management%s';
      var frame = document.getElementById('sidecarFrame');
      var badge = document.getElementById('statusBadge');
      var notice = document.getElementById('mixedNotice');
      if (location.protocol === 'https:' && sidecarUrl.indexOf('http://') === 0) {
        notice.classList.add('show');
      }
      document.getElementById('reloadBtn').addEventListener('click', function () {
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
</html>`, title, title, targetURL, targetURL, targetURL, targetURL, cfg.SidecarURL, statusPath)

	return []byte(page)
}
