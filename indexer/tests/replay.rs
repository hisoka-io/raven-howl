//! Replays a chain of pool logs and compares every leaf with what Howl's own code produces.
//!
//! The leaves, tags and roots come from Howl's wallet code and tree, in the event shapes the
//! pool declares; the expected rows were cut from the logged words by the fixture's generator.
//! Nothing on the expected side was computed by this crate.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

mod support;

use howl_indexer::{
    genesis_leaf, Batch, IndexError, Indexer, Leaf, RawLog, TOPIC_CHECKPOINT_SAVED,
    TOPIC_GENESIS_SEEDED, TOPIC_NEW_NOTE, TOPIC_NEW_PRIVATE_MEMO, TOPIC_NOTE_COMPLETED,
};
use sha3::{Digest, Keccak256};
use support::{Fixture, Rng};

fn replay_once(fixture: &Fixture) -> Batch {
    Indexer::new(fixture.config(0))
        .ingest(fixture.head, &fixture.logs, Some(fixture.leaf_count))
        .expect("the fixture chain indexes")
}

fn is(log: &RawLog, topic: [u8; 32], pool: [u8; 20]) -> bool {
    log.address == pool && log.topics.first() == Some(&topic)
}

/// Position, in `logs`, of the `nth` pool log with `topic`.
fn find(fixture: &Fixture, topic: [u8; 32], nth: usize) -> usize {
    fixture
        .logs
        .iter()
        .enumerate()
        .filter(|(_, log)| is(log, topic, fixture.pool))
        .nth(nth)
        .expect("fixture holds enough of that event")
        .0
}

fn refused(fixture: &Fixture, logs: &[RawLog]) -> IndexError {
    Indexer::new(fixture.config(0))
        .ingest(fixture.head, logs, None)
        .expect_err("the altered chain must be refused")
}

#[test]
fn the_genesis_leaf_is_howls() {
    let fixture = Fixture::load();
    assert_eq!(genesis_leaf(fixture.chain_id), fixture.leaves[0].commitment);
}

#[test]
fn the_chain_replays_to_the_table_howl_computes() {
    let fixture = Fixture::load();
    let batch = replay_once(&fixture);

    assert_eq!(batch.leaves.len(), fixture.leaves.len());
    assert_eq!(batch.leaves.len() as u64, fixture.leaf_count);
    for (position, (leaf, expected)) in batch.leaves.iter().zip(&fixture.leaves).enumerate() {
        assert_eq!(
            leaf.leaf_index as usize, position,
            "row is the tree position"
        );
        assert_eq!(leaf.leaf_index, expected.leaf_index);
        assert_eq!(leaf.commitment, expected.commitment, "leaf {position}");
        assert_eq!(leaf.tag, expected.tag, "leaf {position}");
        match &expected.cell {
            Some(cell) => assert_eq!(leaf.cell.as_slice(), cell.as_slice(), "leaf {position}"),
            None => assert!(leaf.cell.iter().all(|byte| *byte == 0), "genesis cell"),
        }
    }
    // The root commits to every leaf and its order, and the pool computed it.
    assert_eq!(batch.checkpoint.root, fixture.root);
    assert_eq!(batch.checkpoint.leaf_count, fixture.leaf_count);
    assert_eq!(batch.checkpoint.final_block, Some(fixture.head));
    // Every leaf of this pool came with its root.
    assert_eq!(batch.checkpoint.saved_leaf_count, fixture.leaf_count);
    assert_eq!(batch.held_back, 0);
}

#[test]
fn every_note_cell_decodes_and_the_genesis_cell_does_not() {
    let fixture = Fixture::load();
    let batch = replay_once(&fixture);
    let (genesis, notes) = batch.leaves.split_first().expect("leaves");
    assert!(howl_record::decode(&genesis.cell).is_err());
    for leaf in notes {
        let record = howl_record::decode(&leaf.cell).expect("note cell decodes");
        assert_eq!(record.leaf_index, leaf.leaf_index);
        assert_eq!(record.leaf_prefix, leaf.commitment[..16]);
    }
}

#[test]
fn a_replay_is_the_same_table_however_the_logs_are_split() {
    let fixture = Fixture::load();
    let whole = replay_once(&fixture);
    assert_eq!(replay_once(&fixture), whole, "a second replay differs");

    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..24 {
        let mut logs = fixture.logs.clone();
        // Shuffled, and with a third of the logs supplied twice.
        for i in (1..logs.len()).rev() {
            logs.swap(i, rng.below(i as u64 + 1) as usize);
        }
        let repeats: Vec<RawLog> = logs.iter().step_by(3).cloned().collect();
        logs.extend(repeats);

        let mut indexer = Indexer::new(fixture.config(0));
        let mut leaves: Vec<Leaf> = Vec::new();
        let mut head = fixture.first_block.saturating_sub(2);
        while head < fixture.head {
            head = (head + 1 + rng.below(9)).min(fixture.head);
            // Every call sees every log: the indexer takes only its own range.
            let batch = indexer.ingest(head, &logs, None).expect("split replay");
            assert_eq!(
                batch.leaves.first().map(|leaf| leaf.leaf_index as usize),
                (!batch.leaves.is_empty()).then_some(leaves.len()),
                "a batch starts where the last one ended"
            );
            leaves.extend(batch.leaves);
        }
        assert_eq!(leaves, whole.leaves, "round {round}");
        assert_eq!(indexer.checkpoint(), whole.checkpoint, "round {round}");
    }
}

#[test]
fn only_blocks_below_the_finality_line_are_read() {
    let fixture = Fixture::load();
    let whole = replay_once(&fixture);
    let depth = 12;

    // What sits above the line is another fork's: unreadable, and never read.
    let fork = |final_block: u64| -> Vec<RawLog> {
        fixture
            .logs
            .iter()
            .cloned()
            .map(|mut log| {
                if log.block_number > final_block {
                    log.data.iter_mut().for_each(|byte| *byte ^= 0x5a);
                }
                log
            })
            .collect()
    };

    let mut indexer = Indexer::new(fixture.config(depth));
    let mut leaves: Vec<Leaf> = Vec::new();
    let mut held_back = 0;
    for head in (fixture.first_block..=fixture.head + depth).step_by(7) {
        let final_block = head.saturating_sub(depth);
        let batch = indexer
            .ingest(head, &fork(final_block), None)
            .expect("blocks under the line index");
        held_back += batch.held_back;
        leaves.extend(batch.leaves);

        let expected = (final_block >= fixture.first_block).then_some(final_block);
        assert_eq!(indexer.checkpoint().final_block, expected);
        let read_through = fixture
            .logs
            .iter()
            .filter(|log| {
                is(log, TOPIC_CHECKPOINT_SAVED, fixture.pool) && log.block_number <= final_block
            })
            .count();
        assert_eq!(
            leaves.len(),
            read_through,
            "head {head}: leaves from blocks above the line"
        );
    }
    assert!(held_back > 0, "the walk never met a held-back log");

    let batch = indexer
        .ingest(fixture.head + depth, &fixture.logs, None)
        .expect("the rest");
    leaves.extend(batch.leaves);
    assert_eq!(leaves, whole.leaves);
    assert_eq!(indexer.checkpoint().root, fixture.root);
}

#[test]
fn an_indexer_resumed_from_a_checkpoint_continues_identically() {
    let fixture = Fixture::load();
    let whole = replay_once(&fixture);
    let middle = fixture.first_block + (fixture.head - fixture.first_block) / 2;

    let mut first = Indexer::new(fixture.config(0));
    let mut leaves = first
        .ingest(middle, &fixture.logs, None)
        .expect("first half")
        .leaves;
    let checkpoint = first.checkpoint();
    assert!(checkpoint.leaf_count > 1 && checkpoint.leaf_count < fixture.leaf_count);

    let mut second = Indexer::resume(fixture.config(0), &checkpoint).expect("resume");
    assert_eq!(second.next_block(), middle + 1);
    leaves.extend(
        second
            .ingest(fixture.head, &fixture.logs, Some(fixture.leaf_count))
            .expect("second half")
            .leaves,
    );
    assert_eq!(leaves, whole.leaves);
    assert_eq!(second.checkpoint(), whole.checkpoint);

    let mut damaged = checkpoint;
    damaged.leaf_count += 1;
    assert_eq!(
        Indexer::resume(fixture.config(0), &damaged).err(),
        Some(IndexError::BadCheckpoint)
    );
}

/// The root over `count` leaves of the whole chain, which every test below expects to be met or
/// missed.
fn ahead(fixture: &Fixture, leaf: u64) -> impl Fn(IndexError) -> bool + '_ {
    let at = find(fixture, TOPIC_CHECKPOINT_SAVED, leaf as usize);
    let root = &fixture.logs[at];
    move |e| {
        e == IndexError::LeafOutOfOrder {
            block: fixture.logs[note_of(fixture, leaf + 1)].block_number,
            log_index: fixture.logs[note_of(fixture, leaf + 1)].log_index,
            found: leaf + 1,
            expected: leaf,
        } || e
            == IndexError::CheckpointAhead {
                block: root.block_number,
                log_index: root.log_index,
                leaf_count: leaf + 1,
                indexed: leaf,
            }
    }
}

/// Position, in the fixture's logs, of the note event of leaf `leaf`.
fn note_of(fixture: &Fixture, leaf: u64) -> usize {
    fixture
        .logs
        .iter()
        .position(|log| {
            (is(log, TOPIC_NEW_NOTE, fixture.pool) || is(log, TOPIC_NEW_PRIVATE_MEMO, fixture.pool))
                && log.topics[1][24..] == leaf.to_be_bytes()
        })
        .expect("a note")
}

#[test]
fn a_leaf_with_no_readable_event_stops_the_indexer() {
    let fixture = Fixture::load();

    // The event is missing.
    let mut logs = fixture.logs.clone();
    logs.remove(note_of(&fixture, 6));
    assert!(ahead(&fixture, 6)(refused(&fixture, &logs)));

    // It seals another count of words: a new signature, which this build does not read.
    for (abi, words) in [("bytes32[7]", 7), ("bytes32[4]", 4)] {
        let mut logs = fixture.logs.clone();
        let at = find(&fixture, TOPIC_NEW_NOTE, 5);
        let leaf = u64::from_be_bytes(logs[at].topics[1][24..].try_into().expect("8"));
        logs[at].topics[0] =
            Keccak256::digest(format!("NewNote(uint256,bytes32,uint256,{abi})")).into();
        logs[at].data.resize(32 + words * 32, 0);
        assert!(ahead(&fixture, leaf)(refused(&fixture, &logs)), "{abi}");
    }

    // On the last leaf of the range, the root over it is what tells.
    let mut logs = fixture.logs.clone();
    let last = fixture.leaf_count - 1;
    logs.remove(note_of(&fixture, last));
    assert!(matches!(
        refused(&fixture, &logs),
        IndexError::CheckpointAhead { indexed, .. } if indexed == last
    ));
}

#[test]
fn a_completion_marks_the_note_right_before_it_and_no_other() {
    let fixture = Fixture::load();
    // A chain with no roots leaves room for a log between any two.
    let spread: Vec<RawLog> = fixture
        .logs
        .iter()
        .filter(|log| !is(log, TOPIC_CHECKPOINT_SAVED, fixture.pool))
        .map(|log| RawLog {
            log_index: log.log_index * 3,
            ..log.clone()
        })
        .collect();
    let completion = |note: &RawLog, gap: u64| RawLog {
        log_index: note.log_index + gap,
        topics: vec![TOPIC_NOTE_COMPLETED, note.topics[1], [7; 32]],
        data: Vec::new(),
        ..note.clone()
    };
    let note = |topic| {
        spread
            .iter()
            .find(|log| is(log, topic, fixture.pool))
            .expect("a note")
    };
    let own = note(TOPIC_NEW_NOTE);
    let run = |extra: RawLog| {
        let mut logs = spread.clone();
        logs.push(extra);
        Indexer::new(fixture.config(0)).ingest(fixture.head, &logs, Some(fixture.leaf_count))
    };

    let plain = Indexer::new(fixture.config(0))
        .ingest(fixture.head, &spread, None)
        .expect("indexes");
    let done = run(completion(own, 1)).expect("a completed note");
    let completed = own.topics[1][31] as usize;
    for (at, (was, now)) in plain.leaves.iter().zip(&done.leaves).enumerate() {
        if at == completed {
            let mut cell = was.cell;
            assert_eq!(cell[1], 0);
            cell[1] = 2;
            assert_eq!(now.cell, cell);
            assert_eq!(now.commitment, was.commitment);
        } else {
            assert_eq!(was, now);
        }
    }

    // Not the next log, not an own note, or another leaf.
    let mut other = completion(own, 1);
    other.topics[1][31] ^= 1;
    for stray in [
        completion(own, 2),
        completion(note(TOPIC_NEW_PRIVATE_MEMO), 1),
        other,
    ] {
        assert!(matches!(
            run(stray),
            Err(IndexError::StrayCompletion { .. })
        ));
    }
}

#[test]
fn a_recognised_event_of_another_width_is_refused() {
    let fixture = Fixture::load();
    for (topic, expected) in [(TOPIC_NEW_NOTE, 192), (TOPIC_NEW_PRIVATE_MEMO, 288)] {
        for delta in [-32i64, 32] {
            let mut logs = fixture.logs.clone();
            let at = find(&fixture, topic, 2);
            let len = (logs[at].data.len() as i64 + delta) as usize;
            logs[at].data.resize(len, 0);
            assert_eq!(
                refused(&fixture, &logs),
                IndexError::MalformedEvent {
                    block: logs[at].block_number,
                    log_index: logs[at].log_index,
                    event: if topic == TOPIC_NEW_NOTE {
                        "NewNote"
                    } else {
                        "NewPrivateMemo"
                    },
                    what: "data bytes",
                    found: len,
                    expected,
                }
            );
        }
    }

    let mut logs = fixture.logs.clone();
    let at = find(&fixture, TOPIC_NEW_PRIVATE_MEMO, 0);
    logs[at].topics.pop();
    assert!(matches!(
        refused(&fixture, &logs),
        IndexError::MalformedEvent {
            what: "topics",
            found: 3,
            expected: 4,
            ..
        }
    ));
}

#[test]
fn missing_reordered_or_altered_leaves_are_refused() {
    let fixture = Fixture::load();

    // A leaf is missing with its root.
    let mut logs = fixture.logs.clone();
    let at = note_of(&fixture, 40);
    logs.drain(at..=at + 1);
    assert!(matches!(
        refused(&fixture, &logs),
        IndexError::LeafOutOfOrder {
            found: 41,
            expected: 40,
            ..
        }
    ));

    // A root differs from the one the leaves hash to, or a leaf from the one the root covers.
    let root = find(&fixture, TOPIC_CHECKPOINT_SAVED, 40);
    let note = note_of(&fixture, 40);
    for (at, topic) in [(root, 1), (note, 2)] {
        let mut logs = fixture.logs.clone();
        logs[at].topics[topic][31] ^= 1;
        assert!(matches!(
            refused(&fixture, &logs),
            IndexError::RootMismatch { leaf_index: 40, .. }
        ));
    }

    // Two notes trade places.
    let mut logs = fixture.logs.clone();
    let (a, b) = (
        find(&fixture, TOPIC_NEW_NOTE, 7),
        find(&fixture, TOPIC_NEW_NOTE, 8),
    );
    let (topics, data) = (logs[a].topics.clone(), logs[a].data.clone());
    logs[a].topics = logs[b].topics.clone();
    logs[a].data = logs[b].data.clone();
    logs[b].topics = topics;
    logs[b].data = data;
    assert!(matches!(
        refused(&fixture, &logs),
        IndexError::LeafOutOfOrder { .. }
    ));
}

#[test]
fn a_field_at_or_above_the_modulus_is_refused() {
    let fixture = Fixture::load();
    let modulus =
        support::word("0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001");

    let mut logs = fixture.logs.clone();
    let at = find(&fixture, TOPIC_NEW_PRIVATE_MEMO, 1);
    logs[at].topics[3] = modulus;
    assert!(matches!(
        refused(&fixture, &logs),
        IndexError::NonCanonicalField {
            event: "NewPrivateMemo",
            field: "tag",
            ..
        }
    ));

    // A sealed word is carried as logged, whatever it holds.
    let mut logs = fixture.logs.clone();
    let at = find(&fixture, TOPIC_NEW_NOTE, 1);
    logs[at].data[64..96].copy_from_slice(&[0xff; 32]);
    let leaf = usize::from(logs[at].topics[1][31]);
    let batch = Indexer::new(fixture.config(0))
        .ingest(fixture.head, &logs, None)
        .expect("indexes");
    let row = howl_record::decode(&batch.leaves[leaf].cell).expect("decodes");
    assert_eq!(row.sealed[1], [0xff; 32]);
}

#[test]
fn logs_of_another_deployment_are_ignored_and_would_not_pass_as_the_pools() {
    let fixture = Fixture::load();
    let foreign = fixture
        .logs
        .iter()
        .filter(|log| log.address != fixture.pool)
        .count();
    assert!(foreign > 0, "the fixture holds no foreign logs");
    replay_once(&fixture);

    let mut logs = fixture.logs.clone();
    for log in &mut logs {
        log.address = fixture.pool;
    }
    assert!(matches!(
        refused(&fixture, &logs),
        IndexError::RootMismatch { .. } | IndexError::LeafOutOfOrder { .. }
    ));
}

#[test]
fn the_pools_other_events_are_passed_over_wherever_the_pool_emits_them() {
    let fixture = Fixture::load();
    let read = [
        TOPIC_CHECKPOINT_SAVED,
        TOPIC_GENESIS_SEEDED,
        TOPIC_NEW_NOTE,
        TOPIC_NEW_PRIVATE_MEMO,
        TOPIC_NOTE_COMPLETED,
    ];
    let other = |log: &RawLog| {
        log.address == fixture.pool && log.topics.first().is_some_and(|t| !read.contains(t))
    };
    let leaf = |log: &RawLog| {
        is(log, TOPIC_NEW_NOTE, fixture.pool) || is(log, TOPIC_NEW_PRIVATE_MEMO, fixture.pool)
    };
    let seeded = |log: &RawLog| is(log, TOPIC_GENESIS_SEEDED, fixture.pool);
    let saved = |log: &RawLog| is(log, TOPIC_CHECKPOINT_SAVED, fixture.pool);
    let follows = |first: &dyn Fn(&RawLog) -> bool, then: &dyn Fn(&RawLog) -> bool| {
        fixture.logs.windows(2).any(|pair| {
            pair[0].block_number == pair[1].block_number && first(&pair[0]) && then(&pair[1])
        })
    };
    assert!(follows(&other, &leaf), "none right before a leaf");
    assert!(
        follows(&leaf, &other),
        "none between a leaf and the root saved over it"
    );
    assert!(follows(&seeded, &other), "none after the genesis leaf");
    assert!(follows(&other, &saved), "none right before a saved root");

    let batch = replay_once(&fixture);
    assert_eq!(batch.leaves.len() as u64, fixture.leaf_count);
    assert_eq!(batch.checkpoint.root, fixture.root);
}

#[test]
fn the_genesis_leaf_binds_the_configured_chain() {
    let fixture = Fixture::load();
    let mut config = fixture.config(0);
    config.chain_id += 1;
    assert!(matches!(
        Indexer::new(config).ingest(fixture.head, &fixture.logs, None),
        Err(IndexError::GenesisMismatch {
            reason: "another chain id",
            ..
        })
    ));

    // A pool seeded with another genesis leaf under this chain id, the root over it agreeing.
    let foreign = genesis_leaf(fixture.chain_id + 1);
    assert_ne!(foreign, fixture.leaves[0].commitment);
    let mut logs = fixture.logs.clone();
    logs[find(&fixture, TOPIC_CHECKPOINT_SAVED, 0)].topics[1] = foreign;
    logs[find(&fixture, TOPIC_GENESIS_SEEDED, 0)].data = foreign.to_vec();
    assert!(matches!(
        refused(&fixture, &logs),
        IndexError::GenesisMismatch {
            reason: "another genesis leaf",
            ..
        }
    ));

    // A note where the genesis leaf belongs.
    let mut logs = fixture.logs.clone();
    let genesis = find(&fixture, TOPIC_GENESIS_SEEDED, 0);
    let note = find(&fixture, TOPIC_NEW_NOTE, 0);
    logs[genesis].topics = logs[note].topics.clone();
    logs[genesis].data = logs[note].data.clone();
    assert!(matches!(
        refused(&fixture, &logs),
        IndexError::GenesisMismatch {
            reason: "leaf 0 is a note",
            ..
        }
    ));
}

#[test]
fn a_refused_batch_changes_nothing() {
    let fixture = Fixture::load();
    let whole = replay_once(&fixture);
    let middle = fixture.first_block + 40;

    let mut indexer = Indexer::new(fixture.config(0));
    let first = indexer.ingest(middle, &fixture.logs, None).expect("first");
    let before = indexer.checkpoint();

    // The log source lost the tail of the range, cut cleanly between two leaves. Only
    // the pool's own count can tell.
    let cut = fixture
        .logs
        .iter()
        .rposition(|log| {
            is(log, TOPIC_NEW_NOTE, fixture.pool) || is(log, TOPIC_NEW_PRIVATE_MEMO, fixture.pool)
        })
        .expect("a note");
    let truncated = &fixture.logs[..cut];
    let lost = indexer.ingest(fixture.head, truncated, Some(fixture.leaf_count));
    assert_eq!(
        lost,
        Err(IndexError::LeafCountMismatch {
            indexed: fixture.leaf_count - 1,
            chain: fixture.leaf_count,
        })
    );
    assert_eq!(indexer.checkpoint(), before);

    // Two different logs claim one position.
    let mut conflicting = fixture.logs.clone();
    let mut twin = conflicting[find(&fixture, TOPIC_NEW_NOTE, 60)].clone();
    twin.data[40] ^= 1;
    conflicting.push(twin);
    assert!(matches!(
        indexer.ingest(fixture.head, &conflicting, None),
        Err(IndexError::ConflictingLogs { .. })
    ));
    assert_eq!(indexer.checkpoint(), before);

    let rest = indexer
        .ingest(fixture.head, &fixture.logs, Some(fixture.leaf_count))
        .expect("the full range");
    let leaves: Vec<Leaf> = first.leaves.into_iter().chain(rest.leaves).collect();
    assert_eq!(leaves, whole.leaves);
}
