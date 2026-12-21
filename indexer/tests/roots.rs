//! Roots the pool saves over its leaves (`CheckpointSaved`), each checked once as many leaves are
//! in.
//!
//! Two sources, neither computed by this crate: a full run of Howl's own contracts on anvil
//! (`vectors/live-run.json`, with the pool's own reads at the final block), and the fixture chain
//! with most of its roots left out.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

mod support;

use howl_indexer::{
    IndexError, Indexer, IndexerConfig, RawLog, TOPIC_CHECKPOINT_SAVED, TOPIC_GENESIS_SEEDED,
};
use support::{saved_count as count_of, word, Fixture, Rng, Run};

/// The anvil run, and what the pool reported at the final block.
struct Anvil {
    config: IndexerConfig,
    head: u64,
    next_leaf_index: u64,
    saved_root: [u8; 32],
    saved_leaf_count: u64,
    logs: Vec<RawLog>,
}

fn anvil() -> Anvil {
    let run = Run::live();
    let saved = &run.doc["latest_checkpoint"];
    Anvil {
        config: run.config,
        head: run.head,
        next_leaf_index: run.doc["next_leaf_index"].as_u64().expect("next"),
        saved_root: word(saved["root"].as_str().expect("root")),
        saved_leaf_count: saved["leaf_count"].as_u64().expect("count"),
        logs: run.logs,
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
fn a_full_run_indexes_to_the_count_and_saved_root_the_pool_reports() {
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

fn refused(fixture: &Fixture, logs: &[RawLog]) -> IndexError {
    Indexer::new(fixture.config(0))
        .ingest(fixture.head, logs, None)
        .expect_err("the altered chain must be refused")
}

#[test]
fn few_saved_roots_give_the_table_a_root_per_leaf_gives() {
    let fixture = Fixture::load();
    let whole = Indexer::new(fixture.config(0))
        .ingest(fixture.head, &fixture.logs, Some(fixture.leaf_count))
        .expect("a root per leaf");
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
        .expect("few roots");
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
        .expect("few roots");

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
fn a_replay_with_few_roots_is_the_same_however_the_logs_are_split_and_resumed() {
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
