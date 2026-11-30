//! A pool that saves roots lazily: leaves from the note and genesis events alone, roots from
//! `CheckpointSaved`, each checked once as many leaves are in.
//!
//! Two sources, neither computed by this crate: a real run of a lazily rooted pool on anvil
//! (`vectors/lazy-anvil.json`, with the pool's own reads at the final block), and the fixture
//! chain re-emitted in the lazy shape with the roots its pool logged.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

mod support;

use howl_indexer::{
    IndexError, Indexer, IndexerConfig, RawLog, TOPIC_CHECKPOINT_SAVED, TOPIC_GENESIS_SEEDED,
};
use support::{unhex, word, Fixture, Rng};

/// The anvil run: its logs, the pool, and what the pool reported at the final block.
struct Anvil {
    config: IndexerConfig,
    head: u64,
    next_leaf_index: u64,
    saved_root: [u8; 32],
    saved_leaf_count: u64,
    logs: Vec<RawLog>,
}

fn anvil() -> Anvil {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("vectors/lazy-anvil.json")).expect("vector parses");
    let logs = doc["logs"]
        .as_array()
        .expect("logs")
        .iter()
        .map(|log| RawLog {
            block_number: log["block_number"].as_u64().expect("block"),
            log_index: log["log_index"].as_u64().expect("index"),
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
        })
        .collect();
    Anvil {
        config: IndexerConfig {
            chain_id: doc["chain_id"].as_u64().expect("chain"),
            pool: unhex(doc["pool"].as_str().expect("pool"))
                .try_into()
                .expect("20 bytes"),
            deployment_block: doc["deployment_block"].as_u64().expect("deployment"),
            finality_depth: 0,
        },
        head: doc["head"].as_u64().expect("head"),
        next_leaf_index: doc["next_leaf_index"].as_u64().expect("next"),
        saved_root: word(doc["latest_checkpoint"]["root"].as_str().expect("root")),
        saved_leaf_count: doc["latest_checkpoint"]["leaf_count"]
            .as_u64()
            .expect("count"),
        logs,
    }
}

fn pool_roots(run: &Anvil) -> Vec<usize> {
    run.logs
        .iter()
        .enumerate()
        .filter(|(_, log)| {
            log.address == run.config.pool && log.topics.first() == Some(&TOPIC_CHECKPOINT_SAVED)
        })
        .map(|(at, _)| at)
        .collect()
}

#[test]
fn a_real_lazily_rooted_pool_indexes_to_the_count_and_saved_root_it_reports() {
    let run = anvil();
    let batch = Indexer::new(run.config)
        .ingest(run.head, &run.logs, Some(run.next_leaf_index))
        .expect("the anvil run indexes");
    assert_eq!(batch.checkpoint.leaf_count, run.next_leaf_index);
    assert_eq!(batch.checkpoint.saved_leaf_count, run.saved_leaf_count);
    assert!(
        run.saved_leaf_count < run.next_leaf_index,
        "no leaf waits unsaved"
    );
    for leaf in &batch.leaves[1..] {
        howl_record::decode(&leaf.cell).expect("every note cell decodes");
    }

    // The pool's initialisation saves the root over leaf 0 before it seeds the leaf.
    let roots = pool_roots(&run);
    assert!(roots.len() >= 3);
    let first = &run.logs[roots[0]];
    assert_eq!(count_of(first), 1);
    assert!(run.logs.iter().any(|log| log.address == run.config.pool
        && log.topics.first() == Some(&TOPIC_GENESIS_SEEDED)
        && (log.block_number, log.log_index) > (first.block_number, first.log_index)));

    // Up to the block of the newest saved root, the tree's root is the one the pool reports.
    let newest = &run.logs[*roots.last().expect("a root")];
    let mut at_newest = Indexer::new(run.config);
    at_newest
        .ingest(newest.block_number, &run.logs, None)
        .expect("up to the newest root");
    let checkpoint = at_newest.checkpoint();
    assert_eq!(checkpoint.leaf_count, run.saved_leaf_count);
    assert_eq!(checkpoint.saved_leaf_count, run.saved_leaf_count);
    assert_eq!(checkpoint.root, run.saved_root);

    // One block at a time, resumed each time, gives the same table.
    let mut indexer = Indexer::new(run.config);
    let mut leaves = Vec::new();
    for head in run.config.deployment_block..=run.head {
        let step = indexer
            .ingest(head, &run.logs, None)
            .expect("block by block");
        leaves.extend(step.leaves);
        indexer = Indexer::resume(run.config, &step.checkpoint).expect("resume");
    }
    assert_eq!(leaves, batch.leaves);
    assert_eq!(indexer.checkpoint(), batch.checkpoint);
}

#[test]
fn a_forged_root_in_the_real_run_is_refused() {
    let run = anvil();
    for at in pool_roots(&run) {
        let mut forged = run.logs.clone();
        forged[at].topics[1][31] ^= 1;
        assert!(
            matches!(
                Indexer::new(run.config).ingest(run.head, &forged, None),
                Err(IndexError::RootMismatch { .. })
            ),
            "root over {} leaves",
            count_of(&forged[at])
        );
    }
}

const EVERY: u64 = 16;

fn saved(fixture: &Fixture, logs: &[RawLog]) -> Vec<usize> {
    logs.iter()
        .enumerate()
        .filter(|(_, log)| {
            log.address == fixture.pool && log.topics.first() == Some(&TOPIC_CHECKPOINT_SAVED)
        })
        .map(|(at, _)| at)
        .collect()
}

fn count_of(log: &RawLog) -> u64 {
    u64::from_be_bytes(log.data[24..32].try_into().expect("8"))
}

fn refused(fixture: &Fixture, logs: &[RawLog]) -> IndexError {
    Indexer::new(fixture.config(0))
        .ingest(fixture.head, logs, None)
        .expect_err("the altered chain must be refused")
}

#[test]
fn a_lazy_pool_indexes_to_the_table_of_the_same_chain_with_a_root_per_leaf() {
    let fixture = Fixture::load();
    let whole = Indexer::new(fixture.config(0))
        .ingest(fixture.head, &fixture.logs, Some(fixture.leaf_count))
        .expect("old shape");
    let logs = fixture.lazy_logs(EVERY);
    let roots = saved(&fixture, &logs);
    assert!(roots.len() > 2, "the stream saves few roots");
    let newest = count_of(&logs[*roots.last().expect("a root")]);
    assert!(
        newest < fixture.leaf_count,
        "no leaf waits past the newest root"
    );

    let batch = Indexer::new(fixture.config(0))
        .ingest(fixture.head, &logs, Some(fixture.leaf_count))
        .expect("lazy shape");
    assert_eq!(batch.leaves, whole.leaves);
    assert_eq!(batch.checkpoint.root, fixture.root);
    assert_eq!(batch.checkpoint.leaf_count, fixture.leaf_count);
    assert_eq!(batch.checkpoint.saved_leaf_count, newest);
}

#[test]
fn a_forged_saved_root_is_refused() {
    let fixture = Fixture::load();
    let logs = fixture.lazy_logs(EVERY);
    for at in saved(&fixture, &logs) {
        let mut forged = logs.clone();
        forged[at].topics[1][31] ^= 1;
        let count = count_of(&forged[at]);
        assert_eq!(
            refused(&fixture, &forged),
            IndexError::RootMismatch {
                block: forged[at].block_number,
                log_index: forged[at].log_index,
                leaf_index: count - 1,
            },
            "root over {count} leaves"
        );
    }
}

#[test]
fn a_root_saved_before_its_leaves_waits_for_them_within_the_batch() {
    let fixture = Fixture::load();
    let logs = fixture.lazy_logs(EVERY);
    let reference = Indexer::new(fixture.config(0))
        .ingest(fixture.head, &logs, None)
        .expect("lazy shape");

    // The pool's own initialisation: the root over leaf 0 comes before leaf 0.
    let first = saved(&fixture, &logs)[0];
    assert_eq!(count_of(&logs[first]), 1);
    assert_eq!(logs[first + 1].topics[0], TOPIC_GENESIS_SEEDED);
    let mut up_to_genesis = Indexer::new(fixture.config(0));
    let batch = up_to_genesis
        .ingest(logs[first].block_number, &logs, None)
        .expect("the genesis block indexes");
    assert!(batch.checkpoint.saved_leaf_count >= 1);

    // Any root moved to the front of its block still indexes.
    for at in saved(&fixture, &logs).into_iter().skip(1) {
        let mut early = logs.clone();
        let block = early[at].block_number;
        let front = early
            .iter()
            .filter(|log| log.block_number == block)
            .map(|log| log.log_index)
            .min()
            .expect("the block");
        let moved = early[at].clone();
        for log in early.iter_mut().filter(|log| log.block_number == block) {
            log.log_index += 1;
        }
        early[at] = RawLog {
            log_index: front,
            ..moved
        };
        let batch = Indexer::new(fixture.config(0))
            .ingest(fixture.head, &early, None)
            .expect("an early root waits for its leaves");
        assert_eq!(batch, reference);
    }
}

#[test]
fn a_root_over_leaves_the_batch_does_not_give_is_refused_and_changes_nothing() {
    let fixture = Fixture::load();
    let logs = fixture.lazy_logs(EVERY);
    let at = saved(&fixture, &logs)[3];
    let block = logs[at].block_number;
    let count = count_of(&logs[at]);
    let mut indexer = Indexer::new(fixture.config(0));
    indexer.ingest(block - 1, &logs, None).expect("before");
    let before = indexer.checkpoint();

    // The note logs of the root's block are lost; the root is not.
    let mut lost: Vec<RawLog> = logs.clone();
    lost.retain(|log| {
        log.block_number != block || log.topics.first() == Some(&TOPIC_CHECKPOINT_SAVED)
    });
    assert_eq!(
        indexer.ingest(block, &lost, None),
        Err(IndexError::CheckpointAhead {
            block,
            log_index: logs[at].log_index,
            leaf_count: count,
            indexed: before.leaf_count,
        })
    );
    assert_eq!(indexer.checkpoint(), before);
    indexer
        .ingest(fixture.head, &logs, None)
        .expect("the full range");
}

#[test]
fn a_root_over_fewer_leaves_than_were_inserted_is_refused() {
    let fixture = Fixture::load();
    let mut logs = fixture.lazy_logs(EVERY);
    let at = saved(&fixture, &logs)[2];
    let count = count_of(&logs[at]);
    logs[at].data[31] = logs[at].data[31].wrapping_sub(1);
    assert_eq!(
        refused(&fixture, &logs),
        IndexError::CheckpointBehind {
            block: logs[at].block_number,
            log_index: logs[at].log_index,
            leaf_count: count - 1,
            indexed: count,
        }
    );
}

#[test]
fn a_gap_in_the_leaves_is_refused() {
    let fixture = Fixture::load();
    let mut logs = fixture.lazy_logs(EVERY);
    let note = logs
        .iter()
        .position(|log| {
            log.address == fixture.pool
                && log.topics.len() > 2
                && u64::from_be_bytes(log.topics[1][24..].try_into().expect("8")) == 30
        })
        .expect("leaf 30");
    logs.remove(note);
    assert!(matches!(
        refused(&fixture, &logs),
        IndexError::LeafOutOfOrder {
            found: 31,
            expected: 30,
            ..
        }
    ));
}

#[test]
fn a_lazy_replay_is_the_same_however_the_logs_are_split_and_resumed() {
    let fixture = Fixture::load();
    let logs = fixture.lazy_logs(EVERY);
    let whole = Indexer::new(fixture.config(0))
        .ingest(fixture.head, &logs, None)
        .expect("whole");
    let mut rng = Rng(0x1a2b_3c4d_5e6f_7081);
    for round in 0..16 {
        let mut shuffled = logs.clone();
        for i in (1..shuffled.len()).rev() {
            shuffled.swap(i, rng.below(i as u64 + 1) as usize);
        }
        let mut indexer = Indexer::new(fixture.config(0));
        let mut leaves = Vec::new();
        let mut head = fixture.first_block.saturating_sub(2);
        while head < fixture.head {
            head = (head + 1 + rng.below(9)).min(fixture.head);
            let batch = indexer.ingest(head, &shuffled, None).expect("split replay");
            leaves.extend(batch.leaves);
            indexer = Indexer::resume(fixture.config(0), &batch.checkpoint).expect("resume");
        }
        assert_eq!(leaves, whole.leaves, "round {round}");
        assert_eq!(indexer.checkpoint(), whole.checkpoint, "round {round}");
    }
}

/// An older pool switched to lazy roots: per-insertion roots up to a point, then the pool
/// saves the root over every leaf so far and continues lazily.
#[test]
fn a_pool_that_moved_to_lazy_roots_indexes_across_the_switch() {
    let fixture = Fixture::load();
    let lazy = fixture.lazy_logs(EVERY);
    let switch = fixture.first_block + (fixture.head - fixture.first_block) / 2;
    let mut logs: Vec<RawLog> = fixture
        .logs
        .iter()
        .filter(|log| log.block_number <= switch)
        .cloned()
        .collect();
    logs.extend(lazy.iter().filter(|log| log.block_number > switch).cloned());
    let batch = Indexer::new(fixture.config(0))
        .ingest(fixture.head, &logs, Some(fixture.leaf_count))
        .expect("mixed");
    let whole = Indexer::new(fixture.config(0))
        .ingest(fixture.head, &lazy, None)
        .expect("lazy");
    assert_eq!(batch.leaves, whole.leaves);
    assert_eq!(
        batch.checkpoint.saved_leaf_count,
        whole.checkpoint.saved_leaf_count
    );
}

#[test]
fn a_resume_point_saved_past_its_leaves_is_refused() {
    let fixture = Fixture::load();
    let batch = Indexer::new(fixture.config(0))
        .ingest(fixture.head, &fixture.lazy_logs(EVERY), None)
        .expect("lazy");
    let mut damaged = batch.checkpoint;
    damaged.saved_leaf_count = damaged.leaf_count + 1;
    assert_eq!(
        Indexer::resume(fixture.config(0), &damaged).err(),
        Some(IndexError::BadCheckpoint)
    );
}
