// Writes a chain of 160 leaves minted by Howl's wallet code, as pool logs with a root saved after every leaf and the
// pool's other events where the pool emits them, and the tags each test wallet derives from its seed and its own spends.
// Run by regenerate-vectors.sh at the root of this repository.
import { writeFileSync } from "node:fs";
import { getAddress } from "ethers";
import { expect, it } from "vitest";
import { Fr } from "../crypto/fields";
import { addressTag, changeEphemeral, depositEphemeral, SCAN_GAP, SeedRoot, transactionSecrets } from "../keys";
import { deriveAddress } from "../keys/account";
import { newSeededTree } from "../merkle/genesis";
import { fixedBase } from "../note";
import { type OutputRow, POOL_EVENTS, POOL_PASSIVE_EVENTS } from "../state";
import { type LiveNote, LiveWallet, SimulatedPool, TEST_POOL } from "./helpers/pool";

// Per block, the leaf events in order: g the genesis leaf, n a NewNote, m a NewPrivateMemo; D and R are a NewNote and
// a CheckpointSaved of another contract. A block with no letter holds no log.
const LAYOUT =
  "100:g 101:n 102:n 103:mn 104:n 105:nn 106:nnnn 107: 108:n 109:DR 111:nnnnnmn 112: 114:n 115:nnn 116: 119: 121: " +
  "124: 126:mnn 129:n 130:nmnn 132: 135:nnnnnnn 137:mn 139: 141: 143:n 145:n 148: 149:DRnmn 152: 154:mnnnnnnn " +
  "156:DR 159:nnnnmnnn 161:n 162: 163:nn 164: 167:nmn 168:nn 169:nnnnmn 171:nDR 173: 174:DRDR 176:nmn 178:n " +
  "179:nnDRn 181: 183:nn 186:nnnnn 188: 189:nnnnmn 190:mn 191:nn 192:mnn 195: 196:mnn 199:nnnnnn 200:nn 202:nnn " +
  "203: 206:nn 209: 211:nn 212: 215:DR 216: 218:DRnn 219: 222: 224:nnmn 225: 226:n 227:mnn 229:nmn 230:nn 232:n " +
  "235:nn 238:nnnnnn 240:nnnnnn 241: 244: 247:nnn 249:nn 250: 251:n 253:n 254:n 259:";

const hex = (v: bigint) => `0x${v.toString(16).padStart(64, "0")}`;
const CHAIN = 31337n;
const ASSET = 0xa11cen + CHAIN * (1n << 160n);
const COMPLIANCE_SECRET = 0xc0ffeen;
const OTHER_CONTRACT = getAddress("0x00000000000000000000000000000000000000d0");
const TOKEN = getAddress(`0x${(ASSET & ((1n << 160n) - 1n)).toString(16).padStart(40, "0")}`);
const ADMIN = getAddress("0x00000000000000000000000000000000000000a0");
const KEY_VERIFIER = getAddress("0x00000000000000000000000000000000000000c0");
const SUBMITTER = getAddress("0x00000000000000000000000000000000000000e0");
const RECIPIENT = getAddress("0x00000000000000000000000000000000000000f0");
const DEFAULT_ADMIN_ROLE = hex(0n);
const INITIALIZED_VERSION = 1n;
const MNEMONICS = {
  alice: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  bob: "legal winner thank year wave sausage worth useful legal winner thank yellow",
  carol: "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
  dave: "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
  stranger: "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
};
const LISTED = ["alice", "bob"] as const;
const ACTOR_WEIGHTS: [keyof typeof MNEMONICS, bigint][] = [
  ["alice", 21n],
  ["bob", 25n],
  ["carol", 30n],
  ["dave", 24n],
];
const LANE = 0n;
const ADDRESSES = 3n;
const PAID_ADDRESSES = 2n;
const LEAF_BLOCK_SIZE = 1024;
const PREFIX_BYTES = 6;
const CELL_BYTES = 256;
const ROW_LAYOUT = 2;
const ROW_KIND = { own: 0, payment: 1 };
const LEAF_PREFIX_BYTES = 16;
const DECOY_BITS = 248n;

const MASK = (1n << 64n) - 1n;
let seed = 0x9e3779b97f4a7c15n;
const next = (): bigint => {
  seed = (seed + 0x9e3779b97f4a7c15n) & MASK;
  let z = seed;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK;
  return z ^ (z >> 31n);
};
const below = (bound: bigint) => next() % bound;
const decoyWord = () => ((next() << 192n) | (next() << 128n) | (next() << 64n) | next()) & ((1n << DECOY_BITS) - 1n);

interface Log {
  log_index: number;
  address: string;
  topics: string[];
  data: string;
}

function cell(kind: number, leafIndex: bigint, leaf: bigint, sealed: readonly bigint[]): string {
  const row = Buffer.alloc(CELL_BYTES);
  row[0] = ROW_LAYOUT;
  row[1] = kind;
  row.writeUInt32BE(Number(leafIndex), 2);
  Buffer.from(hex(leaf).slice(2), "hex").copy(row, 6, 0, LEAF_PREFIX_BYTES);
  sealed.forEach((word, i) => Buffer.from(hex(word).slice(2), "hex").copy(row, 6 + LEAF_PREFIX_BYTES + i * 32));
  return row.toString("hex");
}

it("writes the vector", async () => {
  const pool = await SimulatedPool.create(CHAIN, COMPLIANCE_SECRET);
  const wallets = new Map<string, LiveWallet>();
  for (const [label, mnemonic] of Object.entries(MNEMONICS))
    wallets.set(label, await LiveWallet.of(await (await SeedRoot.fromMnemonic(mnemonic)).account(0n, null)));
  const wallet = (label: string) => wallets.get(label)!;
  const address = (w: LiveWallet, d: bigint) => deriveAddress(w.gen, w.spending.recovery(TEST_POOL), CHAIN, d);
  const actor = (can: (w: LiveWallet) => boolean): LiveWallet | null => {
    const total = ACTOR_WEIGHTS.reduce((sum, [, weight]) => sum + weight, 0n);
    let pick = below(total);
    const first = ACTOR_WEIGHTS.findIndex(([, weight]) => (pick -= weight) < 0n);
    for (const [label] of [...ACTOR_WEIGHTS.slice(first), ...ACTOR_WEIGHTS.slice(0, first)])
      if (can(wallet(label))) return wallet(label);
    return null;
  };
  const deposited = new Map<number, bigint>();
  const deposit = async () => {
    const w = actor(() => true)!;
    const to = await address(w, below(ADDRESSES));
    const value = 1_000n + below(1_000n);
    deposited.set(pool.actions.length, value);
    await pool.deposit(w, to, LANE, value, ASSET);
  };
  const spendable = (w: LiveWallet) => w.unspent().filter((n) => n.note.value >= 2n);
  const joinable = (w: LiveWallet): [LiveNote, LiveNote] | null => {
    const notes = w.unspent();
    for (const a of notes) for (const b of notes) if (a.leafIndex < b.leafIndex && a.d === b.d) return [a, b];
    return null;
  };

  const tree = await newSeededTree(CHAIN);
  const genesis = tree.levels[0][0];
  const blocks: { number: number; logs: Log[] }[] = [];
  const leaves: Record<string, unknown>[] = [
    { leaf_index: 0, kind: "genesis", commitment: genesis.toString(), tag: null, prefix: `0x${"00".repeat(PREFIX_BYTES)}`, cell: null },
  ];
  let landed = 0;

  for (const entry of LAYOUT.split(" ")) {
    const [number, kinds] = entry.split(":");
    const logs: Log[] = [];
    const push = (at: string, encoded: { topics: string[]; data: string }) =>
      logs.push({ log_index: logs.length, address: at.toLowerCase(), topics: encoded.topics, data: encoded.data });
    const saved = (at: string, root: bigint, count: bigint) =>
      push(at, POOL_PASSIVE_EVENTS.encodeEventLog("CheckpointSaved", [hex(root), count]));
    const land = async () => {
      for (const [at, action] of [...pool.actions.entries()].slice(landed)) {
        if (action.record !== null) push(TEST_POOL, POOL_EVENTS.encodeEventLog("SenderRecord", [...action.record]));
        if (action.circuit === "deposit")
          push(TEST_POOL, POOL_PASSIVE_EVENTS.encodeEventLog("Deposited", [SUBMITTER, TOKEN, deposited.get(at)!]));
        for (const nf of action.nullifiers) push(TEST_POOL, POOL_EVENTS.encodeEventLog("NullifierSpent", [hex(nf)]));
        for (const o of action.outputs as OutputRow[]) {
          const tag = o.kind === "payment" ? o.tag : o.ephX;
          if (o.kind === "payment")
            push(TEST_POOL, POOL_EVENTS.encodeEventLog("NewPrivateMemo", [o.leafIndex, hex(o.leaf), o.tag, o.ephX, o.cekWrap, o.ciphertext.map(hex)]));
          else push(TEST_POOL, POOL_EVENTS.encodeEventLog("NewNote", [o.leafIndex, hex(o.leaf), o.ephX, o.ciphertext.map(hex)]));
          if (action.circuit === "withdraw")
            push(TEST_POOL, POOL_PASSIVE_EVENTS.encodeEventLog("Withdrawal", [hex(action.nullifiers[0]), RECIPIENT, SUBMITTER]));
          saved(TEST_POOL, (await tree.insert(new Fr(o.leaf))).toBigInt(), o.leafIndex + 1n);
          leaves.push({
            leaf_index: Number(o.leafIndex),
            kind: o.kind === "payment" ? "memo" : "note",
            commitment: hex(o.leaf),
            tag: hex(tag),
            prefix: `0x${hex(tag).slice(-2 * PREFIX_BYTES)}`,
            cell: cell(o.kind === "payment" ? ROW_KIND.payment : ROW_KIND.own, o.leafIndex, o.leaf, o.ciphertext),
          });
        }
      }
      landed = pool.actions.length;
    };

    for (let at = 0; at < kinds.length; at++) {
      const kind = kinds[at];
      if (kind === "g") {
        push(TEST_POOL, POOL_PASSIVE_EVENTS.encodeEventLog("RoleGranted", [DEFAULT_ADMIN_ROLE, ADMIN, ADMIN]));
        push(TEST_POOL, POOL_PASSIVE_EVENTS.encodeEventLog("ComplianceKeyVerifierSet", [KEY_VERIFIER]));
        for (const k of pool.history().complianceKeys)
          push(TEST_POOL, POOL_EVENTS.encodeEventLog("ComplianceKeyRotated", [k.version - 1n, k.version, k.key.x, k.key.y]));
        saved(TEST_POOL, genesis.toBigInt(), 1n);
        push(TEST_POOL, POOL_EVENTS.encodeEventLog("GenesisSeeded", [CHAIN, genesis.toString()]));
        push(TEST_POOL, POOL_EVENTS.encodeEventLog("Initialized", [INITIALIZED_VERSION]));
      } else if (kind === "D") {
        const words = [decoyWord(), decoyWord(), decoyWord(), decoyWord(), decoyWord()];
        push(OTHER_CONTRACT, POOL_EVENTS.encodeEventLog("NewNote", [BigInt(tree.nextLeafIndex), hex(decoyWord()), decoyWord(), words.map(hex)]));
      } else if (kind === "R") {
        saved(OTHER_CONTRACT, decoyWord(), BigInt(tree.nextLeafIndex) + 1n);
      } else if (kind === "m") {
        expect(kinds[at + 1], `block ${number}: a payment is followed by its change`).toBe("n");
        const w = actor((c) => spendable(c).length > 0);
        if (w === null) throw new Error(`block ${number}: no wallet holds a note to pay from`);
        const others = [...wallets.entries()].filter(([label, o]) => o !== w && label !== "stranger");
        const payee = others[Number(below(BigInt(others.length)))][1];
        const to = await address(payee, below(PAID_ADDRESSES));
        await pool.transfer(w, spendable(w)[0], { wallet: payee, to }, 1n, [next(), next()]);
        at++;
      } else if (kind === "n") {
        const roll = below(10n);
        const pair = kinds[at + 1] === "n" && kinds[at + 2] !== "n";
        const spender = actor((c) => spendable(c).length > 0);
        const joiner = actor((c) => joinable(c) !== null);
        if (pair && roll < 5n && spender !== null) {
          const input = spendable(spender)[0];
          await pool.split(spender, input, input.note.value / 2n);
          at++;
        } else if (roll < 2n && joiner !== null) await pool.join(joiner, ...joinable(joiner)!);
        else if (roll < 4n && spender !== null) await pool.withdraw(spender, spendable(spender)[0], 1n);
        else await deposit();
      } else throw new Error(`block ${number}: unknown layout letter ${kind}`);
      await land();
    }
    blocks.push({ number: Number(number), logs });
  }

  const listed = [];
  const candidates = new Map<string, Set<string>>();
  for (const label of [...LISTED, "stranger"]) {
    const w = wallet(label);
    const own = [...w.notes.keys()].sort((a, b) => Number(a - b));
    const counters = BigInt(own.length) + SCAN_GAP.depositCounter;
    const self = new Set<bigint>();
    for (let counter = 0n; counter < counters; counter++)
      self.add((await fixedBase(await depositEphemeral(w.fvk, CHAIN, LANE, counter))).x);
    const spends = [...new Set([...w.notes.values()].flatMap((n) => (n.spentIn === null ? [] : [n.spentIn])))].sort((a, b) => a - b);
    for (const at of spends) {
      const tx = await transactionSecrets(w.fvk, pool.actions[at].nullifiers[0]);
      for (const o of pool.actions[at].outputs)
        if (o.kind === "self") self.add((await fixedBase(await changeEphemeral(tx, o.position))).x);
    }
    const incoming: bigint[] = [];
    for (let d = 0n; d < ADDRESSES + SCAN_GAP.address; d++) incoming.push(addressTag((await address(w, d)).address));
    candidates.set(label, new Set([...self, ...incoming].map(hex)));
    listed.push({ label, self_tags: [...self].map(hex), incoming_tags: incoming.map(hex), owned_leaves: own.map(Number) });
  }
  for (const w of listed) {
    const tags = candidates.get(w.label)!;
    const found = leaves.filter((l) => tags.has(l.tag as string)).map((l) => l.leaf_index);
    expect(found, `${w.label} finds exactly its notes by its tags`).toEqual(w.owned_leaves);
  }
  const stranger = listed.pop()!;
  expect(stranger.owned_leaves).toEqual([]);
  for (const w of listed) {
    const perTag = new Map<string, number>();
    for (const l of leaves.filter((l) => w.owned_leaves.includes(l.leaf_index as number)))
      perTag.set(l.tag as string, (perTag.get(l.tag as string) ?? 0) + 1);
    expect(Math.max(...perTag.values()), `${w.label} has an address paid twice`).toBeGreaterThan(1);
    expect(w.owned_leaves.some((l) => l < 90) && w.owned_leaves.some((l) => l >= 90)).toBe(true);
  }
  expect(leaves.length).toBe(160);

  const topic = (name: string) => (POOL_EVENTS.getEvent(name) ?? POOL_PASSIVE_EVENTS.getEvent(name))!.topicHash;
  const doc = {
    source: `darkpool ${process.env.DARKPOOL_REV}: leaves, tags and roots from the wallet's own minting code, in the pool's event shapes, a root saved after every leaf, beside the events of the pool that carry no leaf`,
    chain_id: Number(CHAIN),
    pool: TEST_POOL.toLowerCase(),
    topics: Object.fromEntries(["CheckpointSaved", "NewNote", "NewPrivateMemo", "GenesisSeeded"].map((n) => [n, topic(n)])),
    head: blocks[blocks.length - 1].number,
    leaf_block_size: LEAF_BLOCK_SIZE,
    prefix_rule: "bytes 26..32 of the 32-byte big-endian tag; six zero bytes for the genesis leaf",
    tag_rule: "a NewNote is filed under its ephemeralPK_x, a NewPrivateMemo under its tag",
    leaf_count: leaves.length,
    root: (await tree.getRootAt(tree.nextLeafIndex)).toString(),
    blocks,
    leaves,
    wallets: listed,
    stranger_tags: [...stranger.self_tags, ...stranger.incoming_tags],
  };
  writeFileSync(process.env.OUT!, `${JSON.stringify(doc, null, 1)}\n`);
}, 600_000);
