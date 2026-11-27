#!/bin/sh
# One-shot installer. Works from a clone or directly:
#   curl -fsSL https://raw.githubusercontent.com/fengziadmin/x-claude-block/main/install.sh | sh
#
# Pass --no-desktop to skip the system proxy, or --dry-run to preview.
set -eu

REPO_URL=${CLAUDELOCK_REPO:-https://github.com/fengziadmin/x-claude-block.git}
REPO_BASE=${REPO_URL%.git}
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TMP=""

cleanup() {
  if [ -n "$TMP" ]; then
    rm -rf "$TMP"
  fi
}
trap cleanup EXIT

if [ ! -d "$ROOT/plugins/claudelock" ]; then
  TMP=$(mktemp -d)
  if command -v git >/dev/null 2>&1; then
    git clone --depth 1 "$REPO_URL" "$TMP/repo"
    ROOT="$TMP/repo"
  else
    curl -fsSL "$REPO_BASE/archive/refs/heads/main.tar.gz" | tar -xz -C "$TMP"
    set -- "$TMP"/*
    ROOT=$1
  fi
fi

DEST="$HOME/.claudelock/app"
BIN="$HOME/.local/bin"
PYTHON=${PYTHON:-python3}

if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "找不到 $PYTHON，请先安装 Python 3.9+（或设置 PYTHON=/path/to/python3）" >&2
  exit 1
fi
PYTHON=$(command -v "$PYTHON")

mkdir -p "$DEST" "$BIN"
rm -rf "$DEST/claudelock"
cp -R "$ROOT/plugins/claudelock/claudelock" "$DEST/claudelock"
cp "$ROOT/plugins/claudelock/entry.py" "$DEST/entry.py"

cat > "$BIN/claudelock" <<EOF
#!/bin/sh
exec "$PYTHON" -I "$DEST/entry.py" "\$@"
EOF
chmod 0755 "$BIN/claudelock"

case ":$PATH:" in
  *":$BIN:"*) ;;
  *) echo "注意: $BIN 不在 PATH 中；新终端可能找不到 claudelock，请把它加入 PATH。" ;;
esac

"$BIN/claudelock" install "$@"
