#!/usr/bin/env bash
# Writes the logs of a pool, its keystore and every contract the pool names, with the pool's own leaf count and last
# saved root, as read from a chain that holds a full run of Howl's contracts (scripts/rehearse-local.sh on anvil):
#   live-run.sh <rpc url> <pool> <keystore> <darkpool commit> > ../vectors/live-run.json
# Needs cast and jq.
set -euo pipefail

rpc=${1:?usage: live-run.sh <rpc url> <pool> <keystore> <darkpool commit>}
pool=$(tr '[:upper:]' '[:lower:]' <<<"${2:?pool}")
keystore=$(tr '[:upper:]' '[:lower:]' <<<"${3:?keystore}")
rev=${4:?darkpool commit}

head=$(cast block-number --rpc-url "$rpc")
logs_of() { # addresses as a JSON array
  cast rpc --rpc-url "$rpc" eth_getLogs "$(jq -nc --argjson a "$1" --arg to "$(printf '0x%x' "$head")" \
    '{address: $a, fromBlock: "0x0", toBlock: $to}')"
}
topic() { cast sig-event "$1"; }

pool_logs=$(logs_of "[\"$pool\"]")
# The contracts whose logs belong beside the pool's: a module it registered, a keystore it failed over to or adopted.
named=$(jq -c --arg module "$(topic 'ModuleRegistered(address,address,uint8,uint8,uint8,uint32,uint32)')" \
  --arg failover "$(topic 'KeystoreFailover(address,uint256)')" --arg adopted "$(topic 'KeystoreAdopted(address)')" '
  [.[] | if .topics[0] == $module then "0x" + .topics[1][26:]
         elif .topics[0] == $failover or .topics[0] == $adopted then "0x" + .data[26:66]
         else empty end] | unique' <<<"$pool_logs")
genesis=$(jq -r --arg seeded "$(topic 'GenesisSeeded(uint256,bytes32)')" \
  '[.[] | select(.topics[0] == $seeded) | .blockNumber] | if length == 1 then .[0] else error("the pool seeded \(length) genesis leaves") end' \
  <<<"$pool_logs")
next_leaf=$(cast call --rpc-url "$rpc" "$pool" 'getNextLeafIndex()(uint256)' | awk '{ print $1 }')
mapfile -t saved < <(cast call --rpc-url "$rpc" "$pool" 'latestCheckpoint()(bytes32,uint256,uint256)' | awk '{ print $1 }')

logs_of "$(jq -c --arg pool "$pool" --arg keystore "$keystore" '[$pool, $keystore] + .' <<<"$named")" |
  jq --indent 1 --arg rev "$rev" --arg pool "$pool" --arg keystore "$keystore" --argjson named "$named" \
    --argjson head "$head" --arg genesis "$genesis" --argjson next "$next_leaf" --arg root "${saved[0]}" \
    --argjson count "${saved[1]}" --argjson chain "$(cast chain-id --rpc-url "$rpc")" '
  def number: ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c > 96 then $c - 87 else $c - 48 end));
  {
    source: "darkpool \($rev): scripts/rehearse-local.sh on anvil",
    chain_id: $chain,
    pool: $pool,
    keystore: $keystore,
    named: $named,
    deployment_block: ($genesis | number),
    head: $head,
    next_leaf_index: $next,
    latest_checkpoint: {root: $root, leaf_count: $count},
    logs: (map({block_number: (.blockNumber | number), log_index: (.logIndex | number), address, topics, data})
      | sort_by(.block_number, .log_index))
  }'
