#!/usr/bin/env bash
# Red-team web PoCs for checker-ui round 2 (Vitest, unit level). A FAILING test means the attack worked.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../../../../../apps/web"
npx vitest run --config "$here/vitest.config.mts" --reporter=verbose
