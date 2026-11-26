#!/usr/bin/env bash
set -euo pipefail

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
repo_dir="$(CDPATH= cd -- "$script_dir/.." && pwd)"

cd "$repo_dir"
go test ./...
go vet ./...

cd "$repo_dir/typescript"
pnpm install --frozen-lockfile
pnpm run check
pnpm run pack:check

cd "$repo_dir"
node scripts/interop-check.mjs
