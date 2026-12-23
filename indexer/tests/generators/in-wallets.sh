#!/usr/bin/env bash
# Runs one generator as a test of a darkpool checkout's wallet package, in a private copy of that package:
#   in-wallets.sh <darkpool checkout> <generator.test.ts> <output file>
# The generator reads OUT (where to write) and DARKPOOL_REV (the checkout's commit). The checkout needs its
# dependencies installed and is left untouched.
set -euo pipefail

usage="usage: in-wallets.sh <darkpool checkout> <generator.test.ts> <output file>"
darkpool=$(cd -- "${1:?$usage}" && pwd)
generator=$(realpath -- "${2:?$usage}")
out=$(realpath -- "${3:?$usage}")
wallets="$darkpool/packages/wallets"
[[ -d "$wallets/node_modules" ]] || { printf '%s has no node_modules: install the checkout first\n' "$wallets" >&2; exit 1; }

copy=$(mktemp -d "${TMPDIR:-/tmp}/howl-wallet-generator.XXXXXX")
trap 'rm -rf -- "$copy"' EXIT
mkdir -p "$copy/packages/wallets"
cp "$darkpool"/tsconfig*.json "$copy/"
cp -R "$wallets/src" "$wallets/package.json" "$wallets/tsconfig.json" "$wallets/vitest.config.ts" "$copy/packages/wallets/"
ln -s "$wallets/node_modules" "$copy/packages/wallets/node_modules"
cp "$generator" "$copy/packages/wallets/src/__tests__/"

cd "$copy/packages/wallets"
# node_modules is the checkout's own: the run's cache stays in the copy
cat >generator.config.ts <<'CONFIG'
import { mergeConfig } from "vitest/config";
import base from "./vitest.config";

export default mergeConfig(base, { cacheDir: ".vite" });
CONFIG
DARKPOOL_REV=$(git -C "$darkpool" rev-parse HEAD) OUT=$out \
  node_modules/.bin/vitest run --config generator.config.ts "src/__tests__/$(basename -- "$generator")"
