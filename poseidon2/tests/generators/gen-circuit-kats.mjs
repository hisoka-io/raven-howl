// The untagged cases of the hash vectors Howl's circuits are tested against, which its Python model wrote.
//   node gen-circuit-kats.mjs <darkpool>/packages/circuits-circom/test/vectors/hash.json > ../vectors/circuits.json
import { readFileSync } from "node:fs";

const [path] = process.argv.slice(2);
if (!path) throw new Error("usage: gen-circuit-kats.mjs <hash.json>");
const doc = JSON.parse(readFileSync(path, "utf8"));
const word = (text) => `0x${BigInt(text).toString(16).padStart(64, "0")}`;
const distinct = (cases) => [...new Map(cases.map((c) => [JSON.stringify(c), c])).values()];

const permutation = distinct(doc.perm.map((c) => ({ input: c.in.map(word), output: c.out.map(word) })));
const sponge = distinct(
  doc.hash.filter((c) => BigInt(c.tag) === 0n).map((c) => ({ inputs: c.in.map(word), output: word(c.out) })),
);
if (permutation.length === 0 || sponge.length === 0) {
  throw new Error(`${path} holds ${permutation.length} permutation and ${sponge.length} untagged hash cases`);
}
console.log(JSON.stringify({
  source: "Howl packages/circuits-circom/test/vectors/hash.json: perm, and hash with tag 0",
  permutation, sponge }, null, 2));
