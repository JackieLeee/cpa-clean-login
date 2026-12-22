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

DOT_PROXY_URL="${DOT_PROXY_URL:-${HTTPS_PROXY:-${HTTP_PROXY:-${GIT_HTTP_PROXY:-}}}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_DIR="$HOME/.config/systemd/user"
mkdir -p "$UNIT_DIR"
UNIT_FILE="$UNIT_DIR/chatgpt-dot-bridge.service"
{
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      "__PROXY_ENV_LINES__")
        if [[ -n "$DOT_PROXY_URL" ]]; then
          printf 'Environment=NODE_USE_ENV_PROXY=1\n'
          printf 'Environment=HTTP_PROXY=%s\n' "$DOT_PROXY_URL"
          printf 'Environment=HTTPS_PROXY=%s\n' "$DOT_PROXY_URL"
          printf 'Environment=NO_PROXY=127.0.0.1,localhost,::1\n'
        fi
        ;;
      *)
        line="${line//__DOT_DIR__/$DOT_DIR}"
        line="${line//__NODE_BIN__/$NODE_BIN}"
        printf '%s\n' "$line"
        ;;
    esac
  done < "$SCRIPT_DIR/chatgpt-dot-bridge.service.template"
} > "$UNIT_FILE"

systemctl --user daemon-reload
systemctl --user enable chatgpt-dot-bridge.service
systemctl --user restart chatgpt-dot-bridge.service
systemctl --user status --no-pager chatgpt-dot-bridge.service | head -n 12
echo "Node version: $("$NODE_BIN" -v)"
if [[ -n "$DOT_PROXY_URL" ]]; then
  echo "Configured outbound proxy (NODE_USE_ENV_PROXY=1): $DOT_PROXY_URL"
else
  echo "No outbound proxy configured. On mainland hosts, rerun with DOT_PROXY_URL=http://127.0.0.1:10004"
fi
echo "Done. ChatGPT Dot bridge listening on http://127.0.0.1:14326 (disabled by default in Cockpit until you opt in per account)."
