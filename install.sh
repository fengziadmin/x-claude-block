#!/bin/sh
# One-shot installer: copies the app to ~/.claudelock/app, creates the
# `claudelock` command in ~/.local/bin, then runs `claudelock install`.
#
#   git clone https://github.com/fengziadmin/x-claude-block.git
#   cd x-claude-block
#   ./install.sh
#
# Pass --no-desktop to skip the system proxy, or --dry-run to preview.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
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

exec "$BIN/claudelock" install "$@"
