//! The events the live pool declares, on logs Howl's own code wrote: the recorded history of its
//! wallet tests, and a full run of its contracts on anvil.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

mod support;

use howl_indexer::{
    decode, inserts_leaf, named_contract, sealed_words, IndexError, Indexer, PoolEvent, RawLog,
    TOPIC_CHECKPOINT_SAVED, TOPIC_GENESIS_SEEDED, TOPIC_KEYSTORE_ADOPTED, TOPIC_KEYSTORE_FAILOVER,
    TOPIC_MODULE_REGISTERED, TOPIC_NEW_NOTE, TOPIC_NEW_PRIVATE_MEMO, TOPIC_NOTE_COMPLETED,
};
use howl_record::{decode as decode_row, Kind};
use sha3::{Digest, Keccak256};
use support::{word, Run};

fn keccak(text: &str) -> [u8; 32] {
    Keccak256::digest(text.as_bytes()).into()
}

/// Logs of `logs` with the signature `abi`.
fn count(logs: &[RawLog], abi: &str) -> usize {
    let topic = keccak(abi);
    logs.iter().filter(|log| log.topics[0] == topic).count()
}

#[test]
fn topics_are_the_keccak_of_the_abi_signatures() {
    for (topic, abi) in [
        (TOPIC_CHECKPOINT_SAVED, "CheckpointSaved(bytes32,uint256)"),
        (TOPIC_GENESIS_SEEDED, "GenesisSeeded(uint256,bytes32)"),
        (
            TOPIC_NEW_NOTE,
            "NewNote(uint256,bytes32,uint256,bytes32[5])",
        ),
        (
            TOPIC_NEW_PRIVATE_MEMO,
            "NewPrivateMemo(uint256,bytes32,uint256,uint256,uint256,bytes32[7])",
        ),
        (TOPIC_NOTE_COMPLETED, "NoteCompleted(uint256,bytes32)"),
        (
            TOPIC_MODULE_REGISTERED,
            "ModuleRegistered(address,address,uint8,uint8,uint8,uint32,uint32)",
        ),
        (TOPIC_KEYSTORE_FAILOVER, "KeystoreFailover(address,uint256)"),
        (TOPIC_KEYSTORE_ADOPTED, "KeystoreAdopted(address)"),
    ] {
        assert_eq!(topic, keccak(abi), "{abi}");
    }
}

#[test]
fn the_recorded_history_decodes_to_its_notes_and_rows() {
    let run = Run::recorded();
    let batch = Indexer::new(run.config)
        .ingest(run.head, &run.logs, None)
        .expect("the recorded history indexes");
    let notes = run.doc["notes"].as_array().expect("notes");
    assert_eq!(notes.len(), 19);
    assert_eq!(batch.leaves.len(), 20, "the genesis leaf and 19 notes");
    assert_eq!(count(&run.logs, "SenderRecord(uint256,uint256)"), 14);
    assert_eq!(count(&run.logs, "NullifierSpent(bytes32)"), 9);

    for (leaf, note) in batch.leaves[1..].iter().zip(notes) {
        assert_eq!(u64::from(leaf.leaf_index), note["leaf_index"]);
        assert_eq!(leaf.commitment, word(note["leaf"].as_str().expect("leaf")));
        let row = decode_row(&leaf.cell).expect("a note's row decodes");
        assert_eq!(row.leaf_index, leaf.leaf_index);
        assert_eq!(row.leaf_prefix, leaf.commitment[..16]);
        assert_eq!(
            row.kind,
            if note["kind"] == "payment" {
                Kind::Payment
            } else {
                Kind::Own
            }
        );
        let sealed: Vec<[u8; 32]> = note["sealed"]
            .as_array()
            .expect("sealed")
            .iter()
            .map(|w| word(w.as_str().expect("word")))
            .collect();
        assert_eq!(row.sealed[..row.kind.words()], sealed);
    }
}

#[test]
fn a_log_and_its_row_hold_every_word_once() {
    for run in [Run::recorded(), Run::live()] {
        let batch = Indexer::new(run.config)
            .ingest(run.head, &run.logs, None)
            .expect("indexes");
        let mut leaves = batch.leaves.iter();
        for log in run.logs.iter().filter(|log| log.address == run.config.pool) {
            let sealed = sealed_words(log) * 32;
            assert_eq!(
                sealed > 0,
                inserts_leaf(log) && log.topics[0] != TOPIC_GENESIS_SEEDED
            );
            if inserts_leaf(log) {
                let leaf = leaves.next().expect("a leaf per inserting log");
                if sealed > 0 {
                    let row = decode_row(&leaf.cell).expect("decodes");
                    let public = &log.data[..log.data.len() - sealed];
                    let whole = [public, &row.sealed.concat()[..sealed]].concat();
                    assert_eq!(whole, log.data);
                }
            }
        }
        assert!(leaves.next().is_none());
    }
}

#[test]
fn the_full_run_holds_every_kind_of_row_and_names_its_contracts() {
    let run = Run::live();
    let batch = Indexer::new(run.config)
        .ingest(run.head, &run.logs, None)
        .expect("indexes");
    let mut kinds = [0usize; 3];
    for leaf in &batch.leaves[1..] {
        kinds[decode_row(&leaf.cell).expect("decodes").kind as usize] += 1;
    }
    let completed = run
        .logs
        .iter()
        .filter(|log| matches!(decode(log), Ok(Some(PoolEvent::NoteCompleted { .. }))))
        .count();
    assert_eq!(kinds[Kind::Completed as usize], completed);
    assert!(kinds.iter().all(|n| *n > 0), "a kind is missing: {kinds:?}");

    let named: std::collections::BTreeSet<[u8; 20]> = run
        .logs
        .iter()
        .filter(|log| log.address == run.config.pool)
        .filter_map(|log| named_contract(log).expect("well formed"))
        .collect();
    let expected = run.doc["named"]
        .as_array()
        .expect("named")
        .iter()
        .map(|a| support::address(a.as_str().expect("address")))
        .collect();
    assert_eq!(named, expected);
}

#[test]
fn a_naming_event_of_another_shape_is_refused() {
    let run = Run::live();
    let at = run
        .logs
        .iter()
        .position(|log| log.topics[0] == TOPIC_MODULE_REGISTERED)
        .expect("a module");
    let mut log = run.logs[at].clone();
    log.topics[1][0] = 1;
    assert!(matches!(
        named_contract(&log),
        Err(IndexError::ValueOutOfRange {
            field: "controller",
            ..
        })
    ));
    log.topics.pop();
    assert!(matches!(
        named_contract(&log),
        Err(IndexError::MalformedEvent { .. })
    ));
}
