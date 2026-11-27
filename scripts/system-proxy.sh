#!/bin/bash
# Point macOS system proxy at ClaudeLock (used by Claude Desktop / Electron apps).
#
#   ./scripts/system-proxy.sh status
#   ./scripts/system-proxy.sh on --apply     (requires sudo)
#   ./scripts/system-proxy.sh off --apply    (requires sudo)
#
# Without --apply the script only prints the exact commands.
# NOTE: the system proxy is global: every app that honours it will be routed
# through ClaudeLock, not only Claude.
set -euo pipefail

HOST="${CLAUDELOCK_PROXY_HOST:-127.0.0.1}"
PORT="${CLAUDELOCK_PROXY_PORT:-8787}"
ACTION="${1:-status}"
MODE="${2:-}"

services() {
  networksetup -listallnetworkservices | tail -n +2 | sed 's/^\*//' | sed '/^$/d'
}

run() {
  if [ "$MODE" = "--apply" ]; then
    echo "+ $*"
    eval "$@"
  else
    echo "  $*"
  fi
}

case "$ACTION" in
  status)
    echo "Current macOS proxy configuration:"
    scutil --proxy
    echo
    while IFS= read -r svc; do
      echo "== $svc =="
      networksetup -getwebproxy "$svc" || true
      networksetup -getsecurewebproxy "$svc" || true
    done < <(services)
    ;;
  on)
    echo "Enabling system HTTP/HTTPS proxy -> $HOST:$PORT"
    echo "Make sure the guard is running first (Claude Code: start command; desktop-only: python3 -I plugins/claudelock/entry.py start)"
    while IFS= read -r svc; do
      run sudo networksetup -setwebproxy "\"$svc\"" "$HOST" "$PORT"
      run sudo networksetup -setsecurewebproxy "\"$svc\"" "$HOST" "$PORT"
      run sudo networksetup -setproxybypassdomains "\"$svc\"" 127.0.0.1 localhost "*.local"
    done < <(services)
    ;;
  off)
    echo "Disabling system HTTP/HTTPS proxy"
    while IFS= read -r svc; do
      run sudo networksetup -setwebproxystate "\"$svc\"" off
      run sudo networksetup -setsecurewebproxystate "\"$svc\"" off
    done < <(services)
    ;;
  *)
    echo "usage: $0 {status|on|off} [--apply]" >&2
    exit 2
    ;;
esac

if [ "$MODE" != "--apply" ] && [ "$ACTION" != "status" ]; then
  echo
  echo "Dry run. Add --apply to execute."
fi
