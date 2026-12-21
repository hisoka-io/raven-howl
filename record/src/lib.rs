//! The private row of a note: its sealed words, 246 payload bytes inside a 256-byte PIR cell.
//!
//! A wallet reads everything else about a note from the public log list; the row carries only what
//! that list leaves out. Layout:
//!
//! | Bytes | Field |
//! |---|---|
//! | 0 | layout version, 2 |
//! | 1 | kind: 0 own, 1 payment, 2 completed |
//! | 2..6 | leaf index, big-endian |
//! | 6..22 | the first 16 bytes of the tree leaf |
//! | 22..246 | seven 32-byte words: sealed words 0 to 6 as the pool logged them |
//! | 246..256 | zero |
//!
//! An own or a completed note seals five words, and its last two slots are zero. The words are
//! carried byte for byte and never interpreted, so the row outlives a change of field.
//!
//! **Unused bytes are part of the contract and must be zero.** They are where a later layout would
//! put new fields, so [`decode`] refuses a row that uses them.

#![deny(missing_docs)]

/// Payload bytes of a row.
pub const RECORD_BYTES: usize = 246;

/// Full PIR cell width. The gap to [`RECORD_BYTES`] is zero padding, not payload.
pub const CELL_BYTES: usize = 256;

const _: () = assert!(CELL_BYTES.div_ceil(2).is_power_of_two() && CELL_BYTES.div_ceil(2) <= 1024);
const _: () = assert!(OFF_SEALED + SEALED_SLOTS * WORD_BYTES == RECORD_BYTES);

/// Bytes of the tree leaf a row carries, enough to tell it from any other leaf's.
pub const LEAF_PREFIX_BYTES: usize = 16;

/// Bytes of one sealed word.
pub const WORD_BYTES: usize = 32;

/// Word slots of a row.
pub const SEALED_SLOTS: usize = 7;

/// Words an own or a completed note seals.
pub const OWN_WORDS: usize = 5;

/// Words a payment seals.
pub const PAYMENT_WORDS: usize = 7;

/// Layout version this build encodes and is willing to decode.
pub const LAYOUT_VERSION: u8 = 2;

const OFF_LAYOUT: usize = 0;
const OFF_KIND: usize = 1;
const OFF_LEAF_INDEX: usize = 2;
const OFF_LEAF_PREFIX: usize = 6;
const OFF_SEALED: usize = 22;

/// One sealed word as logged, 32 bytes big-endian.
pub type Word = [u8; WORD_BYTES];

/// Which event a row's words come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// `NewNote`: a note its owner minted.
    Own = 0,
    /// `NewPrivateMemo`: a payment.
    Payment = 1,
    /// `NewNote` followed by the `NoteCompleted` that names its core.
    Completed = 2,
}

impl Kind {
    /// Sealed words a row of this kind carries.
    #[must_use]
    pub const fn words(self) -> usize {
        match self {
            Self::Own | Self::Completed => OWN_WORDS,
            Self::Payment => PAYMENT_WORDS,
        }
    }

    const fn of(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Own),
            1 => Some(Self::Payment),
            2 => Some(Self::Completed),
            _ => None,
        }
    }
}

/// One decoded row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteRow {
    /// Which event the words come from.
    pub kind: Kind,
    /// Position in the tree.
    pub leaf_index: u32,
    /// The first bytes of the tree leaf at that position.
    pub leaf_prefix: [u8; LEAF_PREFIX_BYTES],
    /// The sealed words, in logged order. Slots past [`Kind::words`] are zero.
    pub sealed: [Word; SEALED_SLOTS],
}

/// Why a cell could not be decoded.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecordError {
    /// The buffer was not exactly one cell.
    #[error("cell is {len} bytes, expected {CELL_BYTES}")]
    WrongLength {
        /// Length supplied.
        len: usize,
    },
    /// Layout version is not the one this build reads.
    #[error("layout version {found} is not the supported {LAYOUT_VERSION}")]
    UnsupportedLayout {
        /// Version byte found.
        found: u8,
    },
    /// A kind byte this layout does not define.
    #[error("row kind {found} is unknown")]
    UnknownKind {
        /// Kind byte found.
        found: u8,
    },
    /// A byte the layout leaves unused was not zero.
    #[error("unused cell byte {index} is not zero")]
    NonZeroPadding {
        /// First offending offset.
        index: usize,
    },
}

/// Encode a row into a full 256-byte cell.
///
/// # Examples
/// ```
/// use howl_record::{decode, encode, Kind, NoteRow};
/// let row = NoteRow {
///     kind: Kind::Payment,
///     leaf_index: 7,
///     leaf_prefix: [1; 16],
///     sealed: [[2; 32]; 7],
/// };
/// assert_eq!(decode(&encode(&row)), Ok(row));
/// ```
#[must_use]
pub fn encode(row: &NoteRow) -> [u8; CELL_BYTES] {
    let mut out = [0u8; CELL_BYTES];
    let mut put = |offset: usize, bytes: &[u8]| {
        if let Some(slot) = out.get_mut(offset..offset + bytes.len()) {
            slot.copy_from_slice(bytes);
        }
    };
    put(OFF_LAYOUT, &[LAYOUT_VERSION]);
    put(OFF_KIND, &[row.kind as u8]);
    put(OFF_LEAF_INDEX, &row.leaf_index.to_be_bytes());
    put(OFF_LEAF_PREFIX, &row.leaf_prefix);
    for (i, word) in row.sealed.iter().take(row.kind.words()).enumerate() {
        put(OFF_SEALED + i * WORD_BYTES, word);
    }
    out
}

/// Decode a full 256-byte cell.
///
/// # Errors
/// See [`RecordError`]. Every check is fatal: a row that decodes in part would look complete.
///
/// # Examples
/// ```
/// use howl_record::{decode, CELL_BYTES, RecordError};
/// let err = decode(&[0u8; CELL_BYTES]).unwrap_err();
/// assert_eq!(err, RecordError::UnsupportedLayout { found: 0 });
/// ```
pub fn decode(cell: &[u8]) -> Result<NoteRow, RecordError> {
    let cell: &[u8; CELL_BYTES] = cell
        .try_into()
        .map_err(|_| RecordError::WrongLength { len: cell.len() })?;
    let [version, kind, ..] = *cell;
    if version != LAYOUT_VERSION {
        return Err(RecordError::UnsupportedLayout { found: version });
    }
    let kind = Kind::of(kind).ok_or(RecordError::UnknownKind { found: kind })?;
    let used = OFF_SEALED + kind.words() * WORD_BYTES;
    if let Some(index) = (used..CELL_BYTES).find(|&i| cell.get(i).is_some_and(|b| *b != 0)) {
        return Err(RecordError::NonZeroPadding { index });
    }
    let mut row = NoteRow {
        kind,
        leaf_index: 0,
        leaf_prefix: fixed(cell, OFF_LEAF_PREFIX),
        sealed: [[0; WORD_BYTES]; SEALED_SLOTS],
    };
    row.leaf_index = u32::from_be_bytes(fixed(cell, OFF_LEAF_INDEX));
    for (i, slot) in row.sealed.iter_mut().enumerate() {
        *slot = fixed(cell, OFF_SEALED + i * WORD_BYTES);
    }
    Ok(row)
}

/// `N` bytes of `cell` at `offset`; every offset above lies inside the cell.
fn fixed<const N: usize>(cell: &[u8; CELL_BYTES], offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(bytes) = cell.get(offset..offset + N) {
        out.copy_from_slice(bytes);
    }
    out
}
