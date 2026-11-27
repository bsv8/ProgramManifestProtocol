#!/usr/bin/env bash
set -euo pipefail

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
repo_dir="$(CDPATH= cd -- "$script_dir/.." && pwd)"

cd "$repo_dir"
go build ./...
go vet ./...

cd "$repo_dir/typescript"
pnpm install --frozen-lockfile
pnpm run build
pnpm run pack:check
