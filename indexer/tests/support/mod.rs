//! The chain fixture, parsed. Shared by the test suites of the crates that consume the
//! indexer, so each one starts from the same logs and the same expected answers.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use howl_indexer::{IndexerConfig, RawLog, TOPIC_CHECKPOINT_SAVED};

pub fn unhex(text: &str) -> Vec<u8> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    assert!(digits.len().is_multiple_of(2), "odd hex length: {text}");
    (0..digits.len() / 2)
        .map(|i| u8::from_str_radix(&digits[i * 2..i * 2 + 2], 16).expect("hex"))
        .collect()
}

pub fn word(text: &str) -> [u8; 32] {
    unhex(text).try_into().expect("32 bytes")
}

pub fn address(text: &str) -> [u8; 20] {
    unhex(text).try_into().expect("20 bytes")
}

/// A chain some of Howl's own code wrote: its logs, the pool and the final block, with the rest of
/// the document for what else it states.
pub struct Run {
    pub config: IndexerConfig,
    pub head: u64,
    pub logs: Vec<RawLog>,
    pub doc: serde_json::Value,
}

impl Run {
    /// The recorded history of the wallet's own tests.
    pub fn recorded() -> Self {
        Self::parse(include_str!("../vectors/recorded-history.json"))
    }

    /// A full run of the contracts on anvil: every note event, a settlement module and a keystore
    /// failover.
    pub fn live() -> Self {
        Self::parse(include_str!("../vectors/live-run.json"))
    }

    fn parse(text: &str) -> Self {
        let doc: serde_json::Value = serde_json::from_str(text).expect("vector parses");
        let logs = doc["logs"]
            .as_array()
            .expect("logs")
            .iter()
            .map(|log| RawLog {
                block_number: log["block_number"].as_u64().expect("block"),
                log_index: log["log_index"].as_u64().expect("index"),
                address: address(log["address"].as_str().expect("address")),
                topics: log["topics"]
                    .as_array()
                    .expect("topics")
                    .iter()
                    .map(|t| word(t.as_str().expect("topic")))
                    .collect(),
                data: unhex(log["data"].as_str().expect("data")),
            })
            .collect();
        Self {
            config: IndexerConfig {
                chain_id: doc["chain_id"].as_u64().expect("chain"),
                pool: address(doc["pool"].as_str().expect("pool")),
                deployment_block: doc["deployment_block"].as_u64().expect("deployment"),
                finality_depth: 0,
            },
            head: doc["head"].as_u64().expect("head"),
            logs,
            doc,
        }
    }
}

pub struct ExpectedLeaf {
    pub leaf_index: u32,
    pub commitment: [u8; 32],
    pub tag: Option<[u8; 32]>,
    /// The row the public tag index holds for this leaf, as the generator wrote it.
    pub prefix: [u8; 6],
    pub cell: Option<Vec<u8>>,
}

/// A wallet of the fixture, by the tags its seed derives: the generator listed them with Howl's own
/// key derivation, so a test finds notes the way a wallet does and derives nothing itself.
pub struct FixtureWallet {
    pub label: String,
    /// Ephemeral keys of its own notes, each derived from its seed: its deposit lane to the scan
    /// gap, and the self outputs of its spends from the first nullifier each spend published.
    pub self_tags: Vec<[u8; 32]>,
    /// The static tags of its receiving addresses, to the scan gap.
    pub incoming_tags: Vec<[u8; 32]>,
    pub owned_leaves: Vec<u32>,
}

impl FixtureWallet {
    /// Every tag the wallet scans for.
    pub fn candidate_tags(&self) -> Vec<[u8; 32]> {
        [self.self_tags.as_slice(), self.incoming_tags.as_slice()].concat()
    }
}

pub struct Fixture {
    pub chain_id: u64,
    pub pool: [u8; 20],
    pub first_block: u64,
    pub head: u64,
    pub leaf_block_size: u64,
    pub leaf_count: u64,
    pub root: [u8; 32],
    pub topics: serde_json::Value,
    pub logs: Vec<RawLog>,
    pub leaves: Vec<ExpectedLeaf>,
    pub wallets: Vec<FixtureWallet>,
    /// The tags of a seed that owns no note of the chain.
    pub stranger_tags: Vec<[u8; 32]>,
}

fn tags(list: &serde_json::Value) -> Vec<[u8; 32]> {
    list.as_array()
        .expect("tags")
        .iter()
        .map(|tag| word(tag.as_str().expect("tag")))
        .collect()
}

impl Fixture {
    pub fn load() -> Self {
        // Relative to this file, so a crate in another workspace that mounts this module reads
        // the same fixture.
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../vectors/chain.json")).expect("fixture parses");

        let mut logs = Vec::new();
        for block in doc["blocks"].as_array().expect("blocks") {
            let block_number = block["number"].as_u64().expect("number");
            for log in block["logs"].as_array().expect("logs") {
                logs.push(RawLog {
                    block_number,
                    log_index: log["log_index"].as_u64().expect("log_index"),
                    address: unhex(log["address"].as_str().expect("address"))
                        .try_into()
                        .expect("20 bytes"),
                    topics: log["topics"]
                        .as_array()
                        .expect("topics")
                        .iter()
                        .map(|t| word(t.as_str().expect("topic")))
                        .collect(),
                    data: unhex(log["data"].as_str().expect("data")),
                });
            }
        }
        let leaves = doc["leaves"]
            .as_array()
            .expect("leaves")
            .iter()
            .map(|leaf| ExpectedLeaf {
                leaf_index: u32::try_from(leaf["leaf_index"].as_u64().expect("leaf_index"))
                    .expect("u32"),
                commitment: word(leaf["commitment"].as_str().expect("commitment")),
                tag: leaf["tag"].as_str().map(word),
                prefix: unhex(leaf["prefix"].as_str().expect("prefix"))
                    .try_into()
                    .expect("6 bytes"),
                cell: leaf["cell"].as_str().map(unhex),
            })
            .collect();
        let wallets = doc["wallets"]
            .as_array()
            .expect("wallets")
            .iter()
            .map(|wallet| FixtureWallet {
                label: wallet["label"].as_str().expect("label").to_owned(),
                self_tags: tags(&wallet["self_tags"]),
                incoming_tags: tags(&wallet["incoming_tags"]),
                owned_leaves: wallet["owned_leaves"]
                    .as_array()
                    .expect("owned")
                    .iter()
                    .map(|i| u32::try_from(i.as_u64().expect("leaf")).expect("u32"))
                    .collect(),
            })
            .collect();

        Self {
            chain_id: doc["chain_id"].as_u64().expect("chain_id"),
            pool: unhex(doc["pool"].as_str().expect("pool"))
                .try_into()
                .expect("20 bytes"),
            first_block: doc["blocks"][0]["number"].as_u64().expect("first block"),
            head: doc["head"].as_u64().expect("head"),
            leaf_block_size: doc["leaf_block_size"].as_u64().expect("leaf_block_size"),
            leaf_count: doc["leaf_count"].as_u64().expect("leaf_count"),
            root: word(doc["root"].as_str().expect("root")),
            topics: doc["topics"].clone(),
            logs,
            leaves,
            wallets,
            stranger_tags: tags(&doc["stranger_tags"]),
        }
    }

    /// The public tag index of the whole chain: every leaf's expected row, in leaf order.
    pub fn prefix_feed(&self) -> Vec<u8> {
        self.leaves.iter().flat_map(|leaf| leaf.prefix).collect()
    }

    /// The same chain with roots saved as rarely as the live pool saves them: over leaf 0 before
    /// the genesis leaf, then at the end of a block once at least `every` leaves wait. The
    /// leaves after the newest root wait unsaved.
    pub fn lazy_logs(&self, every: u64) -> Vec<RawLog> {
        let mut sorted = self.logs.clone();
        sorted.sort_by_key(|log| (log.block_number, log.log_index));
        let mut out: Vec<RawLog> = Vec::new();
        let mut saved = 0u64;
        let mut held: Option<RawLog> = None;
        for (at, log) in sorted.iter().enumerate() {
            let root =
                log.address == self.pool && log.topics.first() == Some(&TOPIC_CHECKPOINT_SAVED);
            if root && saved == 0 {
                saved = 1;
                out.push(log.clone());
            } else if root {
                held = Some(log.clone());
            } else {
                out.push(log.clone());
            }
            let block_ends = sorted
                .get(at + 1)
                .is_none_or(|next| next.block_number != log.block_number);
            if block_ends {
                if let Some(newest) = held.take_if(|root| saved_count(root) >= saved + every.max(1))
                {
                    saved = saved_count(&newest);
                    out.push(RawLog {
                        block_number: log.block_number,
                        log_index: log.log_index + 1,
                        ..newest
                    });
                }
            }
        }
        out
    }

    pub fn config(&self, finality_depth: u64) -> IndexerConfig {
        IndexerConfig {
            chain_id: self.chain_id,
            pool: self.pool,
            deployment_block: self.first_block,
            finality_depth,
        }
    }
}

/// Leaves the root in `log`, a `CheckpointSaved`, covers.
pub fn saved_count(log: &RawLog) -> u64 {
    u64::from_be_bytes(log.data[24..32].try_into().expect("8"))
}

/// `CheckpointSaved(root, count)` from `like`'s address and block.
pub fn checkpoint_saved(like: &RawLog, root: [u8; 32], count: u64) -> RawLog {
    let mut data = vec![0u8; 32];
    data[24..].copy_from_slice(&count.to_be_bytes());
    RawLog {
        block_number: like.block_number,
        log_index: like.log_index,
        address: like.address,
        topics: vec![TOPIC_CHECKPOINT_SAVED, root],
        data,
    }
}

/// splitmix64. Its output bytes are uniform enough to measure a collision rate with.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}
