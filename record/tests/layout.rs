//! The row's bytes, written out by hand: a reader on the other side of the network decodes by these
//! offsets.

#![allow(clippy::expect_used, clippy::indexing_slicing)]

use howl_record::{decode, encode, Kind, NoteRow, RecordError, CELL_BYTES, RECORD_BYTES};

fn row(kind: Kind) -> NoteRow {
    let mut sealed = [[0u8; 32]; 7];
    for (i, word) in sealed.iter_mut().take(kind.words()).enumerate() {
        // The top byte is past any 254-bit field: words are carried, never reduced.
        *word = std::array::from_fn(|j| 0xff - (i * 32 + j) as u8);
    }
    NoteRow {
        kind,
        leaf_index: 0x0102_0304,
        leaf_prefix: std::array::from_fn(|i| 0xa0 + i as u8),
        sealed,
    }
}

const KINDS: [Kind; 3] = [Kind::Own, Kind::Payment, Kind::Completed];

#[test]
fn every_field_sits_at_its_offset() {
    for (byte, kind) in KINDS.into_iter().enumerate() {
        let row = row(kind);
        let cell = encode(&row);
        assert_eq!(cell[..2], [2, byte as u8]);
        assert_eq!(cell[2..6], [1, 2, 3, 4]);
        assert_eq!(cell[6..22], row.leaf_prefix);
        assert_eq!(cell[22..RECORD_BYTES], *row.sealed.concat());
        assert_eq!(cell[RECORD_BYTES..], [0; CELL_BYTES - RECORD_BYTES]);
        assert_eq!(decode(&cell), Ok(row));
    }
}

#[test]
fn a_five_word_row_never_carries_a_sixth() {
    for kind in [Kind::Own, Kind::Completed] {
        let mut stray = row(kind);
        stray.sealed[5] = [9; 32];
        assert_eq!(decode(&encode(&stray)), Ok(row(kind)));
    }
}

#[test]
fn another_layout_kind_or_length_is_refused() {
    let cell = encode(&row(Kind::Payment));
    for found in [0, 1, 3] {
        let mut other = cell;
        other[0] = found;
        assert_eq!(
            decode(&other),
            Err(RecordError::UnsupportedLayout { found })
        );
    }
    let mut other = cell;
    other[1] = 3;
    assert_eq!(decode(&other), Err(RecordError::UnknownKind { found: 3 }));
    for len in [0, CELL_BYTES - 1, CELL_BYTES + 1] {
        assert_eq!(decode(&vec![2; len]), Err(RecordError::WrongLength { len }));
    }
}

#[test]
fn a_used_padding_byte_is_refused() {
    for kind in KINDS {
        for index in 22 + kind.words() * 32..CELL_BYTES {
            let mut cell = encode(&row(kind));
            cell[index] = 1;
            assert_eq!(decode(&cell), Err(RecordError::NonZeroPadding { index }));
        }
    }
}
