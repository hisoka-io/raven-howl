#!/usr/bin/env bash
set -euo pipefail

poseidon_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
generator_dir="$poseidon_root/tests/generators"
vector_dir="$poseidon_root/tests/vectors"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/howl-poseidon2-provenance.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT

expected_inventory=$'SHA256SUMS\nextract-constants.mjs\ngen-circuit-kats.mjs\ngen-kats.mjs\ngen-perm-kats.mjs\nhowl-wallets.mjs\nreference-oracle.mjs\nreference.py\nwallet-constants.json'
actual_inventory=$(find "$generator_dir" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)
if [[ "$actual_inventory" != "$expected_inventory" ]]; then
  printf 'Poseidon2 provenance packet inventory mismatch\n' >&2
  diff -u <(printf '%s\n' "$expected_inventory") <(printf '%s\n' "$actual_inventory") >&2 || true
  exit 1
fi

if /usr/bin/grep -Eq '/(home|Users)/' "$generator_dir"/*.mjs; then
  printf 'Poseidon2 generator contains a non-portable absolute home path\n' >&2
  exit 1
fi

mapfile -t manifest_paths < <(awk '{ print $2 }' "$generator_dir/SHA256SUMS")
expected_paths=(
  extract-constants.mjs
  gen-circuit-kats.mjs
  gen-kats.mjs
  gen-perm-kats.mjs
  howl-wallets.mjs
  reference-oracle.mjs
  reference.py
  wallet-constants.json
  ../vectors/sponge.json
  ../vectors/permutation.json
  ../vectors/circuits.json
)
if [[ "${manifest_paths[*]}" != "${expected_paths[*]}" ]]; then
  printf 'Poseidon2 SHA256SUMS path set or order mismatch\n' >&2
  exit 1
fi

declare -A approved_hashes=(
  [extract-constants.mjs]=0ae1194a7892f31d4b8b8d4fe2bcf8763342ad34333df83cdf48f1a63c762a15
  [gen-circuit-kats.mjs]=8c50e53721051682e527c762618bf40c8136efa00e3f0847c9793237ce14a484
  [gen-kats.mjs]=d385a8b48d1990502f9bc63a0b6972b706c20c621461d45c75a04d7a43d56b22
  [gen-perm-kats.mjs]=a2d76ef8f01c4fe4eb2f384dcfa82001718af6f9e892dbf27fe3fe70fed9a452
  [howl-wallets.mjs]=c4edc21483de60d6174f5ac1bec417e10d3eabc5e39e9415533e9a2ea96e7862
  [reference-oracle.mjs]=918f2dff477ec829c8a0ec58ab683c06ad33581a726eb8ed738470bb8aa9bb59
  [reference.py]=292b9772c6117889e97d1b31bcb57114d8ef907dbb67d09b35dc9efdef0ac9d0
  [wallet-constants.json]=a861b4cdcf43e6488bbb3b99292e30ad35ed7a16d2c69b272bd6c4f49513b8ae
)
for asset in "${!approved_hashes[@]}"; do
  recorded=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$generator_dir/SHA256SUMS")
  if [[ "$recorded" != "${approved_hashes[$asset]}" ]]; then
    printf 'approved provenance hash mismatch: %s\n' "$asset" >&2
    exit 1
  fi
done

(
  cd "$generator_dir"
  sha256sum -c SHA256SUMS
)

cp "$generator_dir/reference-oracle.mjs" "$generator_dir/wallet-constants.json" "$scratch/"
sed \
  -e '3c\import { poseidon2Hash, Fr } from "./reference-oracle.mjs";' \
  -e '4d' \
  "$generator_dir/gen-kats.mjs" > "$scratch/gen-kats.mjs"
sed \
  -e '3c\import { poseidon2Permutation, Fr } from "./reference-oracle.mjs";' \
  -e '4d' \
  "$generator_dir/gen-perm-kats.mjs" > "$scratch/gen-perm-kats.mjs"

node "$scratch/gen-kats.mjs" > "$scratch/sponge.json"
node "$scratch/gen-perm-kats.mjs" > "$scratch/permutation.json"

if ! cmp -s "$scratch/sponge.json" "$vector_dir/sponge.json"; then
  printf 'regenerated sponge vectors differ from committed corpus\n' >&2
  exit 1
fi
if ! cmp -s "$scratch/permutation.json" "$vector_dir/permutation.json"; then
  printf 'regenerated permutation vectors differ from committed corpus\n' >&2
  exit 1
fi

node - "$scratch/sponge.json" "$scratch/permutation.json" <<'NODE'
const fs = require("node:fs");
const expected = [[process.argv[2], 76, "sponge"], [process.argv[3], 54, "permutation"]];
for (const [path, count, name] of expected) {
  const corpus = JSON.parse(fs.readFileSync(path, "utf8"));
  if (!Array.isArray(corpus.vectors) || corpus.vectors.length !== count) {
    throw new Error(`${name} vector count ${corpus.vectors?.length} != ${count}`);
  }
}
NODE

node --input-type=module - "$scratch/reference-oracle.mjs" "$vector_dir/circuits.json" <<'NODE'
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
const { poseidon2Hash, poseidon2Permutation, Fr } = await import(pathToFileURL(process.argv[2]).href);
const corpus = JSON.parse(readFileSync(process.argv[3], "utf8"));
const words = (list) => list.map((word) => new Fr(word));
if (corpus.permutation.length !== 5 || corpus.sponge.length !== 19) {
  throw new Error(`circuit vector counts ${corpus.permutation.length} and ${corpus.sponge.length} != 5 and 19`);
}
for (const [index, state] of corpus.permutation.entries()) {
  const out = (await poseidon2Permutation(words(state.input))).map(String);
  if (out.join() !== state.output.join()) throw new Error(`circuit permutation vector ${index} differs from the reference`);
}
for (const [index, input] of corpus.sponge.entries()) {
  if (String(await poseidon2Hash(words(input.inputs))) !== input.output) {
    throw new Error(`circuit sponge vector ${index} differs from the reference`);
  }
}
NODE

printf 'Poseidon2 provenance: 8 packet assets and 3 corpora hashed; 76 sponge and 54 permutation vectors regenerated byte-identically; 24 circuit vectors recomputed\n'
