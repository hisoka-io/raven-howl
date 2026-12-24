#!/usr/bin/env bash
# Remakes every test vector that comes from Howl's own code, from a darkpool checkout with its dependencies installed:
#   regenerate-vectors.sh <darkpool checkout> [<rpc url> <pool> <keystore>]
# Without an endpoint: the Poseidon2 constants and corpora, the recorded history and the chain of 160 leaves. With the
# endpoint of a chain that holds a full run of that checkout's contracts (scripts/rehearse-local.sh on anvil), the
# logs of that run too. Both SHA256SUMS are rewritten; a changed generator still needs its hash approved in
# poseidon2/check-provenance.sh. Needs node 20 and, for the run, cast and jq.
set -euo pipefail

usage="usage: regenerate-vectors.sh <darkpool checkout> [<rpc url> <pool> <keystore>]"
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
darkpool=$(cd -- "${1:?$usage}" && pwd)
wallets="$darkpool/packages/wallets"
tsx="$darkpool/packages/evm-contracts/node_modules/.bin/tsx"
[[ -x "$tsx" ]] || { printf '%s is missing: install the checkout first\n' "$tsx" >&2; exit 1; }

hash="$here/poseidon2/tests/generators"
node "$hash/extract-constants.mjs" "$wallets/src/crypto/Poseidon.ts" >"$hash/wallet-constants.json"
node "$hash/extract-constants.mjs" "$wallets/src/crypto/Poseidon.ts" --rust >"$here/poseidon2/src/constants.rs"
HOWL_WALLETS_ROOT=$wallets "$tsx" "$hash/gen-kats.mjs" >"$hash/../vectors/sponge.json"
HOWL_WALLETS_ROOT=$wallets "$tsx" "$hash/gen-perm-kats.mjs" >"$hash/../vectors/permutation.json"
node "$hash/gen-circuit-kats.mjs" "$darkpool/packages/circuits-circom/test/vectors/hash.json" >"$hash/../vectors/circuits.json"
(cd "$hash" && sha256sum extract-constants.mjs gen-circuit-kats.mjs gen-kats.mjs gen-perm-kats.mjs howl-wallets.mjs \
  reference-oracle.mjs reference.py wallet-constants.json ../vectors/sponge.json ../vectors/permutation.json \
  ../vectors/circuits.json >SHA256SUMS)

chain="$here/indexer/tests/generators"
for name in recorded-history chain; do
  "$chain/in-wallets.sh" "$darkpool" "$chain/$name.test.ts" "$chain/../vectors/$name.json"
done
if (($# > 1)); then
  "$chain/live-run.sh" "${2:?$usage}" "${3:?$usage}" "${4:?$usage}" "$(git -C "$darkpool" rev-parse HEAD)" \
    >"$chain/../vectors/live-run.json"
fi
(cd "$chain" && sha256sum chain.test.ts in-wallets.sh live-run.sh recorded-history.test.ts ../vectors/chain.json \
  ../vectors/live-run.json ../vectors/recorded-history.json >SHA256SUMS)
