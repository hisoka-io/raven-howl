// Writes the recorded history of Howl's wallet tests back as chain logs, with the wallet's own log
// writer. Run inside a darkpool checkout, as a test of packages/wallets:
//   cp recorded-history.test.ts <darkpool>/packages/wallets/src/__tests__/
//   cd <darkpool>/packages/wallets && OUT=<this crate>/tests/vectors/recorded-history.json \
//     npx vitest run src/__tests__/recorded-history.test.ts
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { it } from "vitest";
import { poolHistoryFromJson } from "../state";
import { historyLogs, KEYSTORE_BLOCK, POOL, POOL_BLOCK } from "./helpers/chainLogs";

const hex = (v: bigint) => `0x${v.toString(16).padStart(64, "0")}`;

it("writes the vector", async () => {
  const history = poolHistoryFromJson(
    readFileSync(join(__dirname, "vectors", "restore-history.json"), "utf8"),
  );
  const logs = await historyLogs(history);
  const rev = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  const doc = {
    source: `darkpool ${rev}: restore-history.json through helpers/chainLogs.ts`,
    chain_id: Number(history.chainId),
    pool: POOL.toLowerCase(),
    keystore: history.keystore.address.toLowerCase(),
    keystore_block: KEYSTORE_BLOCK,
    deployment_block: POOL_BLOCK,
    head: Math.max(...logs.map((l) => l.blockNumber)),
    logs: logs.map((l) => ({
      block_number: l.blockNumber,
      log_index: l.index,
      address: l.address.toLowerCase(),
      topics: l.topics,
      data: l.data,
    })),
    notes: history.actions.flatMap((a) =>
      a.outputs.map((o) => ({
        kind: o.kind,
        leaf_index: Number(o.leafIndex),
        leaf: hex(o.leaf),
        sealed: o.ciphertext.map(hex),
      })),
    ),
  };
  writeFileSync(process.env.OUT!, `${JSON.stringify(doc, null, 1)}\n`);
});
