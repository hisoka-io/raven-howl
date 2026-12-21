//! The pool events this node acts on: the tree's leaves, the roots the pool saved over them, and
//! the contracts the pool names whose logs a wallet reads too.

use howl_record::{Word, OWN_WORDS, PAYMENT_WORDS};

use crate::IndexError;

/// `keccak256("CheckpointSaved(bytes32,uint256)")`.
pub const TOPIC_CHECKPOINT_SAVED: [u8; 32] = [
    0x77, 0x7f, 0xd4, 0x05, 0xc8, 0x16, 0xe7, 0x3a, 0xb0, 0x56, 0xdb, 0x99, 0x27, 0x58, 0x0e, 0xc9,
    0x1c, 0x5d, 0xcf, 0x3f, 0x8b, 0x18, 0xff, 0x4b, 0x12, 0xaf, 0x25, 0xaf, 0x19, 0xed, 0xe6, 0x31,
];

/// `keccak256("NewNote(uint256,bytes32,uint256,bytes32[5])")`.
pub const TOPIC_NEW_NOTE: [u8; 32] = [
    0xd8, 0x4b, 0x08, 0xa4, 0xbe, 0x26, 0xa8, 0x22, 0x91, 0xe8, 0x7d, 0x49, 0x7b, 0x29, 0xaf, 0x6f,
    0xdf, 0xd4, 0x0b, 0x83, 0x50, 0x5e, 0x99, 0x09, 0x25, 0xad, 0x8f, 0xb7, 0x8e, 0xe6, 0x76, 0x0b,
];

/// `keccak256("NewPrivateMemo(uint256,bytes32,uint256,uint256,uint256,bytes32[7])")`.
pub const TOPIC_NEW_PRIVATE_MEMO: [u8; 32] = [
    0x7a, 0x20, 0x2c, 0x1f, 0x60, 0x29, 0xa8, 0xf7, 0x36, 0xab, 0x7b, 0xb5, 0xda, 0x53, 0xa4, 0x93,
    0x0c, 0x10, 0xcc, 0xb3, 0x5e, 0xff, 0xa9, 0x88, 0x1e, 0xce, 0x38, 0x9a, 0xd9, 0xbd, 0x25, 0x44,
];

/// `keccak256("NoteCompleted(uint256,bytes32)")`.
pub const TOPIC_NOTE_COMPLETED: [u8; 32] = [
    0xb3, 0xf5, 0x72, 0x42, 0x38, 0xd4, 0xd6, 0xed, 0x6e, 0xb4, 0xe5, 0xf5, 0x77, 0xe4, 0xc0, 0xf7,
    0xc9, 0xb4, 0x76, 0x8f, 0x25, 0xec, 0xd3, 0xc6, 0xd6, 0xd7, 0x18, 0x32, 0xbe, 0x66, 0x98, 0x03,
];

/// `keccak256("GenesisSeeded(uint256,bytes32)")`.
pub const TOPIC_GENESIS_SEEDED: [u8; 32] = [
    0x70, 0x7c, 0x82, 0x9c, 0x96, 0x89, 0xeb, 0x6b, 0x77, 0x4d, 0xdf, 0x74, 0x79, 0xad, 0x4c, 0x49,
    0x45, 0x81, 0xc7, 0xb5, 0xb3, 0x62, 0x37, 0xf8, 0x07, 0x38, 0x89, 0x5c, 0x01, 0x61, 0x66, 0xd9,
];

/// `keccak256("ModuleRegistered(address,address,uint8,uint8,uint8,uint32,uint32)")`.
pub const TOPIC_MODULE_REGISTERED: [u8; 32] = [
    0x5c, 0x47, 0xf5, 0x80, 0x19, 0xb9, 0x09, 0x8d, 0x4c, 0x20, 0xd8, 0x9e, 0x98, 0x0c, 0x53, 0x22,
    0x65, 0x28, 0xfa, 0x93, 0x21, 0x13, 0x67, 0x76, 0x0b, 0x9f, 0x96, 0xe8, 0x8a, 0x56, 0x67, 0x16,
];

/// `keccak256("KeystoreFailover(address,uint256)")`.
pub const TOPIC_KEYSTORE_FAILOVER: [u8; 32] = [
    0x98, 0x56, 0xb7, 0x20, 0xd7, 0x62, 0x45, 0x84, 0x62, 0x02, 0x53, 0xd5, 0xdb, 0xee, 0x23, 0x7b,
    0xee, 0xc1, 0xb9, 0x2d, 0x02, 0xc7, 0x32, 0x98, 0x2b, 0xce, 0xe7, 0xc3, 0x81, 0xdb, 0x26, 0x0f,
];

/// `keccak256("KeystoreAdopted(address)")`.
pub const TOPIC_KEYSTORE_ADOPTED: [u8; 32] = [
    0x1e, 0x9f, 0xce, 0x2f, 0x67, 0x3e, 0x7e, 0x65, 0x62, 0x7f, 0x37, 0x24, 0x8e, 0xd3, 0x5a, 0x8d,
    0x9f, 0x0c, 0xd0, 0x98, 0xf2, 0x13, 0x17, 0x24, 0xec, 0x79, 0x8a, 0x83, 0xe7, 0xfb, 0xb4, 0xcf,
];

const WORD: usize = 32;

/// One EVM log, as `eth_getLogs` returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawLog {
    /// Block the log was emitted in.
    pub block_number: u64,
    /// Position of the log inside that block.
    pub log_index: u64,
    /// Emitting contract.
    pub address: [u8; 20],
    /// Indexed arguments, signature hash first.
    pub topics: Vec<[u8; 32]>,
    /// ABI-encoded unindexed arguments.
    pub data: Vec<u8>,
}

/// A pool event that inserts a leaf, says more about the last one, or saves a root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolEvent {
    /// The root over the first `leaf_count` leaves. At initialisation it precedes the genesis
    /// leaf it covers.
    CheckpointSaved {
        /// The saved root.
        root: [u8; 32],
        /// Leaves the root covers.
        leaf_count: u64,
    },
    /// Leaf 0, seeded when the pool was initialised.
    GenesisSeeded {
        /// Chain the pool is deployed on.
        chain_id: u64,
        /// The genesis leaf.
        genesis_leaf: [u8; 32],
    },
    /// A note its owner files under an ephemeral key of its own.
    NewNote {
        /// Position the tree assigned.
        leaf_index: u64,
        /// The tree leaf.
        leaf: [u8; 32],
        /// The ephemeral key the owner finds the note by.
        ephemeral_pk_x: [u8; 32],
        /// The sealed words as posted.
        sealed: [Word; OWN_WORDS],
    },
    /// A payment filed under its recipient's tag.
    NewPrivateMemo {
        /// Position the tree assigned.
        leaf_index: u64,
        /// The tree leaf.
        leaf: [u8; 32],
        /// The recipient's tag.
        tag: [u8; 32],
        /// The sealed words as posted.
        sealed: [Word; PAYMENT_WORDS],
    },
    /// The note just logged was a partial note an adaptor spend completed.
    NoteCompleted {
        /// Position of that note.
        leaf_index: u64,
    },
}

impl PoolEvent {
    /// Solidity name of the event.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::CheckpointSaved { .. } => "CheckpointSaved",
            Self::GenesisSeeded { .. } => "GenesisSeeded",
            Self::NewNote { .. } => "NewNote",
            Self::NewPrivateMemo { .. } => "NewPrivateMemo",
            Self::NoteCompleted { .. } => "NoteCompleted",
        }
    }
}

/// Whether `log` inserts a leaf.
#[must_use]
pub fn inserts_leaf(log: &RawLog) -> bool {
    log.topics.first().is_some_and(|topic| {
        [TOPIC_GENESIS_SEEDED, TOPIC_NEW_NOTE, TOPIC_NEW_PRIVATE_MEMO].contains(topic)
    })
}

/// Sealed words at the end of `log`'s data, which the public list leaves out and the private row
/// carries. Zero for every other log.
#[must_use]
pub fn sealed_words(log: &RawLog) -> usize {
    match log.topics.first() {
        Some(&TOPIC_NEW_NOTE) => OWN_WORDS,
        Some(&TOPIC_NEW_PRIVATE_MEMO) => PAYMENT_WORDS,
        _ => 0,
    }
}

/// The contract a pool log names whose logs belong in the public list: a settlement module it
/// registered, or a keystore it failed over to or adopted.
///
/// # Errors
/// [`IndexError::MalformedEvent`] and [`IndexError::ValueOutOfRange`], as for [`decode`].
pub fn named_contract(log: &RawLog) -> Result<Option<[u8; 20]>, IndexError> {
    let shape = |event| Shape { log, event };
    match log.topics.first() {
        Some(&TOPIC_MODULE_REGISTERED) => {
            let s = shape("ModuleRegistered");
            s.check(2, 6)?;
            s.address(s.topic(1), "controller").map(Some)
        }
        Some(&TOPIC_KEYSTORE_FAILOVER) => {
            let s = shape("KeystoreFailover");
            s.check(1, 2)?;
            s.address(s.word(0), "successor").map(Some)
        }
        Some(&TOPIC_KEYSTORE_ADOPTED) => {
            let s = shape("KeystoreAdopted");
            s.check(1, 1)?;
            s.address(s.word(0), "keystore").map(Some)
        }
        _ => Ok(None),
    }
}

struct Shape<'a> {
    log: &'a RawLog,
    event: &'static str,
}

impl Shape<'_> {
    /// A recognised signature with any other shape means the ABI moved under this build, so
    /// it stops the indexer instead of yielding a cell cut at the wrong offsets.
    fn check(&self, topics: usize, data_words: usize) -> Result<(), IndexError> {
        let malformed = |what, found, expected| IndexError::MalformedEvent {
            block: self.log.block_number,
            log_index: self.log.log_index,
            event: self.event,
            what,
            found,
            expected,
        };
        if self.log.topics.len() != topics {
            return Err(malformed("topics", self.log.topics.len(), topics));
        }
        if self.log.data.len() != data_words * WORD {
            return Err(malformed(
                "data bytes",
                self.log.data.len(),
                data_words * WORD,
            ));
        }
        Ok(())
    }

    fn topic(&self, index: usize) -> [u8; 32] {
        self.log.topics.get(index).copied().unwrap_or_default()
    }

    fn word(&self, index: usize) -> [u8; 32] {
        let mut out = [0u8; WORD];
        if let Some(src) = self.log.data.get(index * WORD..(index + 1) * WORD) {
            out.copy_from_slice(src);
        }
        out
    }

    fn words<const N: usize>(&self, first_word: usize) -> [Word; N] {
        std::array::from_fn(|i| self.word(first_word + i))
    }

    fn address(&self, word: [u8; 32], field: &'static str) -> Result<[u8; 20], IndexError> {
        let (high, low) = word.split_at(WORD - 20);
        let mut out = [0u8; 20];
        out.copy_from_slice(low);
        if high.iter().any(|byte| *byte != 0) {
            return Err(self.out_of_range(field));
        }
        Ok(out)
    }

    const fn out_of_range(&self, field: &'static str) -> IndexError {
        IndexError::ValueOutOfRange {
            block: self.log.block_number,
            log_index: self.log.log_index,
            event: self.event,
            field,
        }
    }

    fn uint64(&self, word: [u8; 32], field: &'static str) -> Result<u64, IndexError> {
        let (high, low) = word.split_at(WORD - 8);
        let mut tail = [0u8; 8];
        tail.copy_from_slice(low);
        if high.iter().any(|byte| *byte != 0) {
            return Err(self.out_of_range(field));
        }
        Ok(u64::from_be_bytes(tail))
    }
}

/// Decode one log. `Ok(None)` is a log with any other signature.
///
/// # Errors
/// [`IndexError::MalformedEvent`] when a recognised signature carries a different number of
/// topics or data bytes, and [`IndexError::ValueOutOfRange`] when an integer argument
/// exceeds 64 bits.
///
/// # Examples
/// ```
/// use howl_indexer::{decode, RawLog};
/// let other = RawLog {
///     block_number: 1,
///     log_index: 0,
///     address: [0u8; 20],
///     topics: vec![[0xaa; 32]],
///     data: Vec::new(),
/// };
/// assert_eq!(decode(&other), Ok(None));
/// ```
pub fn decode(log: &RawLog) -> Result<Option<PoolEvent>, IndexError> {
    let Some(signature) = log.topics.first() else {
        return Ok(None);
    };
    let shape = |event| Shape { log, event };
    let event = match *signature {
        TOPIC_CHECKPOINT_SAVED => {
            let s = shape("CheckpointSaved");
            s.check(2, 1)?;
            PoolEvent::CheckpointSaved {
                root: s.topic(1),
                leaf_count: s.uint64(s.word(0), "leafCount")?,
            }
        }
        TOPIC_GENESIS_SEEDED => {
            let s = shape("GenesisSeeded");
            s.check(2, 1)?;
            PoolEvent::GenesisSeeded {
                chain_id: s.uint64(s.topic(1), "chainId")?,
                genesis_leaf: s.word(0),
            }
        }
        TOPIC_NEW_NOTE => {
            let s = shape("NewNote");
            s.check(3, 1 + OWN_WORDS)?;
            PoolEvent::NewNote {
                leaf_index: s.uint64(s.topic(1), "leafIndex")?,
                leaf: s.topic(2),
                ephemeral_pk_x: s.word(0),
                sealed: s.words(1),
            }
        }
        TOPIC_NEW_PRIVATE_MEMO => {
            let s = shape("NewPrivateMemo");
            s.check(4, 2 + PAYMENT_WORDS)?;
            PoolEvent::NewPrivateMemo {
                leaf_index: s.uint64(s.topic(1), "leafIndex")?,
                leaf: s.topic(2),
                tag: s.topic(3),
                sealed: s.words(2),
            }
        }
        TOPIC_NOTE_COMPLETED => {
            let s = shape("NoteCompleted");
            s.check(3, 0)?;
            PoolEvent::NoteCompleted {
                leaf_index: s.uint64(s.topic(1), "leafIndex")?,
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(event))
}
