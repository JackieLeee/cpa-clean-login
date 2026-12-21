# cpa-clean-login CPA/CPAMP 桥接插件

这是一个零外部依赖的 **CLIProxyAPI C ABI v1** 动态库桥接插件（`buildmode=c-shared`），用于在 **CPA Management Center / CPAMP** 侧边栏直接嵌入 `cpa-clean-login` 控制台，同时保留独立 Python sidecar（隔离浏览器 / Xvfb / noVNC / 凭据库 / 健康巡检）的进程隔离与稳定性。

## 1. 在 Ubuntu 上编译 `.so`

确保已安装 Go 和 C 编译器（`gcc` / `build-essential`）：

```bash
cd ~/cpa-clean-login/cpa-plugin
chmod +x build.sh
go test ./...
./build.sh
```

产物位于：`cpa-plugin/dist/cpa-clean-login.so`（脚本已按 CPA 官方建议锁定 `GOAMD64=v1 -march=x86-64` / `GOARM64=v8.0 -march=armv8-a`，避免 `SIGILL`）。

## 2. 安装到 CLIProxyAPI

将 `.so` 复制到 CPA 插件目录（按你的 `config.yaml` 中 `plugins.dir` 调整）：

```bash
mkdir -p ~/cliproxyapi/plugins
cp ~/cpa-clean-login/cpa-plugin/dist/cpa-clean-login.so ~/cliproxyapi/plugins/
```

## 3. 在 `/home/ubuntu/cliproxyapi/config.yaml` 启用插件

```yaml
plugins:
  enabled: true
  dir: "./plugins"
  configs:
    cpa-clean-login:
      enabled: true
      sidecar_url: "http://login.lan"
      health_check_url: "http://127.0.0.1:8320"
      menu_title: "Clean Login"
```

重启 CPA：

```bash
systemctl --user restart cliproxyapi.service
```

重启后，在 CPAMP / CPA Management Center 侧边栏会出现 **Clean Login** 菜单项，点击即可在面板内直接访问 `cpa-clean-login`。

## 接口说明

- 菜单资源：`GET /v0/resource/plugins/cpa-clean-login/ui`（返回内嵌 `iframe` 页面）
- 在线状态探针：`GET /v8/management/plugins/cpa-clean-login/status`（由 CPA 探测 `health_check_url/api/auth/status`）

> 若 CPAMP 通过 HTTPS 访问而 `sidecar_url` 为 HTTP，浏览器可能拦截混合内容 iframe；此时点击工具栏右上角「新窗口打开」或为 `login.lan` 配置 HTTPS 即可。
