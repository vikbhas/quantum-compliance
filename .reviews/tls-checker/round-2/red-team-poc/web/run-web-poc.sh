#!/usr/bin/env bash
# Round-2 red-team web PoCs (Vitest). A FAILING test means the attack worked. No network.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../../../../../apps/web"
npx vitest run --config "$here/vitest.config.mts" --reporter=verbose
