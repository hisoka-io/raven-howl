// A chain of pool logs from a real run of a lazily rooted pool on anvil, with the pool's own reads at
// the final block. Input: the eth_getLogs answer over the whole chain (every address), then the pool
// address, the final block, getNextLeafIndex() and latestCheckpoint() read at that block.
//
//   node gen-lazy-anvil-fixture.mjs <logs.json> <pool> <head> <nextLeafIndex> <root> <leafCount> <source>
import { readFileSync } from "node:fs";

const [file, pool, head, next, root, saved, source] = process.argv.slice(2);
if (source === undefined) throw new Error("usage: see the header of this file");
const logs = JSON.parse(readFileSync(file, "utf8")).result;
const genesis = "0x707c829c9689eb6b774ddf7479ad4c494581c7b5b36237f80738895c016166d9";
const seeded = logs.find((l) => l.address.toLowerCase() === pool.toLowerCase() && l.topics[0] === genesis);
if (seeded === undefined) throw new Error("no GenesisSeeded from the pool");
const out = {
  source,
  chain_id: 31337,
  pool: pool.toLowerCase(),
  deployment_block: Number(BigInt(seeded.blockNumber)),
  head: Number(head),
  next_leaf_index: Number(next),
  latest_checkpoint: { root: root.toLowerCase(), leaf_count: Number(saved) },
  logs: logs.map((l) => ({
    block_number: Number(BigInt(l.blockNumber)),
    log_index: Number(BigInt(l.logIndex)),
    address: l.address.toLowerCase(),
    topics: l.topics,
    data: l.data,
  })),
};
process.stdout.write(JSON.stringify(out, null, 1) + "\n");
