#!/usr/bin/env bash
set -euo pipefail

DOT_DIR="${DOT_DIR:-$HOME/chatgpt-dot-bridge}"
REPO_URL="https://github.com/DaBinBinah/chatgpt-dot-bridge.git"
PROXY_OPT=()
if [[ -n "${GIT_HTTP_PROXY:-}" ]]; then
  PROXY_OPT=(-c "http.proxy=${GIT_HTTP_PROXY}")
fi

NODE_BIN="$(command -v node || true)"
if [[ -z "$NODE_BIN" ]]; then
  echo "ERROR: node is not installed (Node >= 22 required)." >&2
  exit 1
fi
NODE_MAJOR="$("$NODE_BIN" -p 'process.versions.node.split(".")[0]')"
if (( NODE_MAJOR < 22 )); then
  echo "ERROR: Node >= 22 required, found $("$NODE_BIN" -v)." >&2
  exit 1
fi

if [[ -d "$DOT_DIR/.git" ]]; then
  git "${PROXY_OPT[@]}" -C "$DOT_DIR" pull --ff-only
else
  git "${PROXY_OPT[@]}" clone "$REPO_URL" "$DOT_DIR"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_DIR="$HOME/.config/systemd/user"
mkdir -p "$UNIT_DIR"
sed \
  -e "s|__DOT_DIR__|$DOT_DIR|g" \
  -e "s|__NODE_BIN__|$NODE_BIN|g" \
  "$SCRIPT_DIR/chatgpt-dot-bridge.service.template" \
  > "$UNIT_DIR/chatgpt-dot-bridge.service"

systemctl --user daemon-reload
systemctl --user enable --now chatgpt-dot-bridge.service
systemctl --user status --no-pager chatgpt-dot-bridge.service | head -n 12
echo "Done. ChatGPT Dot bridge listening on http://127.0.0.1:14326 (disabled by default in Cockpit until you opt in per account)."
