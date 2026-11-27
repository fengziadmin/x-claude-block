#!/bin/bash
# Thin wrapper around `python3 -m claudelock install`.
# Defaults to a dry run; pass --apply to write.
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 -m claudelock install "$@"
