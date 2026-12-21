# CPA Cockpit

> 原名 `cpa-clean-login`。面向 **无桌面 Ubuntu + CLIProxyAPI (CPA v8) + Clash 多端口多 IP** 的 **Codex 账号隔离、健康巡检与路由调度中台**（数据目录 `~/.config/cpa-clean-login`、服务名 `cpa-clean-login.service` 与插件 ID `cpa-clean-login` 均保持向后兼容）。

> **核心边界**：**一个 Codex 账号 = 一套固定 Camoucat/Camoufox 硬件指纹（`identity.json`）+ 一个独立持久浏览器目录（`profile/`）+ 一个专属 Clash 出口端口**。浏览器登录、CPA 换取 OAuth Token、以及后续日常 API 请求与刷新，三腿强制走同一个 Clash 出口。

## 功能概览（Phase 1 · Codex）

- **Clash 50 端口代理池**
  - 一键批量生成端口段（如 `127.0.0.1:7890` 起连续 50 个端口）
  - 支持直接粘贴 Clash / Mihomo YAML `listeners:` 配置导入
  - 并发测活（出口 IP、国家/地区、ASN、延迟、`auth.openai.com` 连通性）
  - **IP 纯净度评分**：串行拉起无头 Camoucat 访问检测页（默认 `https://ip.net.coffee/claude/`）获取真实评分
  - **端口占用防撞车**：直观显示每个端口已绑定的账号，防止误把多个账号绑到同一 IP
- **单端口内嵌 noVNC 干净登录 & 定向续登**
  - 服务单端口（默认 `:8320`）同时提供 Web UI、REST API 与 `/ws/vnc/{session_id}` RFB WebSocket 桥接
  - 每次登录在独立 `Xvfb + openbox + x11vnc + Camoucat` 子进程组中运行，支持网页内直接发送账号密码/OTP 到浏览器光标处
  - 自动拦截 `http://localhost:1455/auth/callback?...` 并提交至 CPA `POST /v8/management/oauth/callback`，完成后自动写入/校验 `proxy_url`
- **已有账号管理与指纹自检**
  - 自动拉取 CPA Codex 凭据并检测 **代理漂移（CPA `proxy_url` 与本地绑定不一致）**
  - 修改代理配置后自动批量 `PATCH /v8/management/credentials/fields` 同步到 CPA
  - **无头指纹自检**：在临时隔离目录用账号真实指纹与绑定出口检测 `navigator.webdriver`、WebGL、时区、WebRTC 泄漏及外部站判定，绝不污染账号 Cookie
  - **安全换指纹**：前置检查通过并确认后才替换 `identity.json` 并清空旧 `profile/`

## Ubuntu 一键安装与启动

在 Ubuntu 服务器上执行：

```bash
chmod +x scripts/install-ubuntu.sh
./scripts/install-ubuntu.sh
```

首次启动（建议先在前台启动一次获取初始 `Admin Token`）：

```bash
~/.local/share/cpa-clean-login/venv/bin/cpa-clean-login
```

打开浏览器访问 `http://<你的Ubuntu-IP>:8320`，输入终端打印的 Admin Token，并在「环境与设置」页填入你的 CPA 地址（如 `http://127.0.0.1:8317`）与 CPA Management Key。

### Nginx 反向代理示例（支持 noVNC WebSocket）

```nginx
location / {
    proxy_pass http://127.0.0.1:8320;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_read_timeout 3600s;
}
```

## 环境变量

- `CPA_CLEAN_LOGIN_DATA_DIR`：数据目录（默认 `~/.config/cpa-clean-login`）
- `CPA_CLEAN_LOGIN_ADMIN_TOKEN`：固定管理员 Token（未设置则首次启动自动生成写入 `config.json`）
- `CPA_BASE_URL` / `CPA_MANAGEMENT_KEY`：覆盖 CPA 地址与 Management Key
- `CPA_CLEAN_LOGIN_HOST` / `CPA_CLEAN_LOGIN_PORT`：覆盖监听地址与端口（默认 `0.0.0.0:8320`）
