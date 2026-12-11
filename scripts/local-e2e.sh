#!/usr/bin/env bash
# Run the full scenario natively (no Docker) by spawning the same Python
# modules as independent processes and driving the real HTTP lifecycle.
# Useful on hosts without a container runtime.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
exec python3 tools/local_e2e.py "$@"
