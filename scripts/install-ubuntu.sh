#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${CPA_CLEAN_LOGIN_VENV:-$HOME/.local/share/cpa-clean-login/venv}"
SYSTEMD_USER_DIR="$HOME/.config/systemd/user"

echo "[1/4] 检查并安装 Ubuntu 系统依赖 (Xvfb / x11vnc / openbox / 浏览器动态库)..."
if command -v apt-get >/dev/null 2>&1; then
  SUDO=""
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  fi
  $SUDO apt-get update
  $SUDO apt-get install -y \
    xvfb \
    x11vnc \
    openbox \
    python3-venv \
    python3-pip \
    libgtk-3-0 \
    libdbus-glib-1-2 \
    libxt6 \
    libx11-xcb1 \
    libnss3 \
    ca-certificates

  # Ubuntu 24.04 renamed libasound2 to libasound2t64
  if apt-cache show libasound2t64 >/dev/null 2>&1; then
    $SUDO apt-get install -y libasound2t64
  elif apt-cache show libasound2 >/dev/null 2>&1; then
    $SUDO apt-get install -y libasound2
  fi
else
  echo "警告：未检测到 apt-get，请自行确认已安装 Xvfb、x11vnc、openbox 与 Firefox 运行依赖。"
fi

echo "[2/4] 创建独立 Python 虚拟环境: $VENV_DIR"
mkdir -p "$(dirname "$VENV_DIR")"
python3 -m venv "$VENV_DIR"
"$VENV_DIR/bin/pip" install --upgrade pip wheel
"$VENV_DIR/bin/pip" install -e "$PROJECT_DIR[browser]"

echo "[3/4] 下载 Camoucat 反检测浏览器与 GeoIP 数据库..."
if [ -x "$VENV_DIR/bin/camoucat" ]; then
  "$VENV_DIR/bin/camoucat" fetch
elif [ -x "$VENV_DIR/bin/camoufox" ]; then
  "$VENV_DIR/bin/camoufox" fetch
else
  "$VENV_DIR/bin/python" -m camoucat fetch
fi

if [ -x "$VENV_DIR/bin/fpgen" ]; then
  "$VENV_DIR/bin/fpgen" fetch
fi

echo "[4/4] 生成用户级 systemd 服务文件模板..."
mkdir -p "$SYSTEMD_USER_DIR"
sed \
  -e "s|__VENV_DIR__|$VENV_DIR|g" \
  -e "s|__WORK_DIR__|$PROJECT_DIR|g" \
  "$PROJECT_DIR/scripts/cpa-clean-login.service.template" \
  > "$SYSTEMD_USER_DIR/cpa-clean-login.service"

echo ""
echo "安装完成！你可以选择以下方式启动："
echo "  1) 前台测试启动（首次运行会打印 Admin Token）："
echo "     $VENV_DIR/bin/cpa-clean-login"
echo "  2) systemd 后台常驻："
echo "     systemctl --user daemon-reload"
echo "     systemctl --user enable --now cpa-clean-login"
echo "     journalctl --user -u cpa-clean-login -n 50 --no-pager"
