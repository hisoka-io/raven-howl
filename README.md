# howl

Rust crates for serving Howl notes to wallets over private information retrieval. This
repository is part of the [Raven](https://github.com/hisoka-io/raven) PIR framework, which
includes it as a git submodule at `adapters/howl`.

- `howl-poseidon2` (`poseidon2/`): Poseidon2 over the BN254 scalar field, byte-identical to
  Aztec's `poseidon2Hash`. It is not Poseidon-BN254.
- `howl-record` (`record/`): a note's private row, 246 payload bytes inside a 256-byte PIR cell:
  the sealed words as the pool logged them, with the leaf index and the first bytes of the leaf.
  Unused bytes are zero, and decoders refuse a row that uses them.
- `howl-indexer` (`indexer/`): turns the pool's logs into the ordered leaf stream. Leaves come
  from the events that describe them, in order, and every root the pool saves
  (`CheckpointSaved`) is checked against the tree at its count, so the stream is the tree, leaf
  for leaf. It reads blocks a configured depth below the head. It also names the contracts a
  pool's logs refer to and the words a public list of those logs leaves to the row.
- `howl-prefix-feed` (`prefix-feed/`): the public tag index, six bytes per leaf in tree order,
  cut into resumable segments, with the wallet-side index that finds a wallet's positions
  from the tags it derives. A full segment is the same bytes and cursors on every read.

The durable table these crates feed, `howl-store`, is built on Raven's storage crate and lives
in the Raven repository at `adapters/howl-node`, where it is tested against this repository as
a submodule.

Status: pre-release (`0.1.0-alpha.0`), not published to crates.io. Every crate is pinned by
test vectors produced by the counterpart implementations.

## Build and test

Every crate depends on crates.io alone, so a plain clone builds and tests:

```bash
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo test --doc --locked
```

Minimum Rust version: 1.89.

## Poseidon2 test vectors

`poseidon2/tests/generators/` holds the vector generators, a Python and a JavaScript reference
implementation, and the round constants they read. `SHA256SUMS` pins the other files there along
with both corpora in `poseidon2/tests/vectors/`. The provenance check verifies those hashes and
regenerates both corpora byte for byte from the JavaScript reference; it needs Node.js 20:

```bash
poseidon2/check-provenance.sh
poseidon2/check-provenance-selftest.sh
```

To regenerate against Aztec itself, install `@aztec/foundation@2.1.11`, point
`AZTEC_FOUNDATION_ROOT` at that package's root, and run `gen-kats.mjs` or `gen-perm-kats.mjs`
with Node. The generators refuse a missing or different version of the package.

## Chain fixtures

`indexer/tests/generators/SHA256SUMS` pins the three chains of logs the tests replay, and the
generator of the second:

- `chain.json`: 160 leaves with a root saved after each. Leaves, tags, wallet keys and roots are
  the ones Howl's own code gives, and each leaf carries its expected row and its entry in the
  public tag index (`prefix`; `prefix_rule` states the derivation). The feed tests here and the
  store and node tests in Raven replay it too.
- `recorded-history.json`: the recorded history of Howl's wallet tests, written back as logs by
  the wallet's own log writer. `recorded-history.test.ts` says how to run it.
- `live-run.json`: the logs of the pool, its keystore and every contract they name, from a full
  run of Howl's contracts on anvil (`rehearse-local.sh`), with the pool's own last saved root.
  It holds every kind of note, a module settlement and a keystore failover.

## License

[Apache-2.0](./LICENSE)
