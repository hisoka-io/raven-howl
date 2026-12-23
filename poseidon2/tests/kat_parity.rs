//! Cross-language parity against Howl's own hash and the instance it is built from.
//!
//! The vectors in `tests/vectors/` were produced by Howl's wallet (`permutation.json`,
//! `sponge.json`) and by the Python model behind its circuit tests (`circuits.json`), using the
//! generators in `tests/generators/`. Two literals pin what a regenerated corpus could not: the
//! known answer of the reference instance and the hash Howl's wallet vectors hold.
//!
//! Two levels: the permutation vectors localise a failure to the constants or the linear
//! layers; the sponge vectors localise it to the padding, the capacity seed or the rate
//! boundary.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use ark_ff::{BigInteger, PrimeField};
use howl_poseidon2::{hash, hash_be_bytes, permutation, Fr, Poseidon2Error, STATE_WIDTH};

fn fr_from_dec(s: &str) -> Fr {
    let mut acc = Fr::from(0u64);
    let ten = Fr::from(10u64);
    for b in s.bytes() {
        assert!(b.is_ascii_digit(), "vector input is not decimal: {s}");
        acc = acc * ten + Fr::from(u64::from(b - b'0'));
    }
    acc
}

fn fr_to_hex(v: Fr) -> String {
    let be = v.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - be.len()..].copy_from_slice(&be);
    format!(
        "0x{}",
        out.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn vectors(name: &str) -> serde_json::Value {
    let raw = std::fs::read_to_string(format!(
        "{}/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("vector file present");
    serde_json::from_str(&raw).expect("vector file parses")
}

#[test]
fn the_permutation_matches_howls_wallet_on_every_vector() {
    let doc = vectors("permutation.json");
    let cases = doc["vectors"].as_array().expect("vectors array");
    assert!(cases.len() >= 54, "corpus shrank: {} vectors", cases.len());
    for (n, case) in cases.iter().enumerate() {
        let input: Vec<Fr> = case["input"]
            .as_array()
            .expect("input array")
            .iter()
            .map(|v| fr_from_dec(v.as_str().expect("decimal string")))
            .collect();
        let mut state = [Fr::from(0u64); STATE_WIDTH];
        state.copy_from_slice(&input);
        let got = permutation(state);
        let want = case["output"].as_array().expect("output array");
        for lane in 0..STATE_WIDTH {
            assert_eq!(
                fr_to_hex(got[lane]),
                want[lane].as_str().expect("hex string"),
                "permutation vector {n}, lane {lane}"
            );
        }
    }
}

#[test]
fn the_sponge_matches_howls_wallet_on_every_vector() {
    let doc = vectors("sponge.json");
    let cases = doc["vectors"].as_array().expect("vectors array");
    assert!(cases.len() >= 76, "corpus shrank: {} vectors", cases.len());
    for case in cases {
        let inputs: Vec<Fr> = case["inputs"]
            .as_array()
            .expect("inputs array")
            .iter()
            .map(|v| fr_from_dec(v.as_str().expect("decimal string")))
            .collect();
        assert_eq!(
            fr_to_hex(hash(&inputs)),
            case["output"].as_str().expect("hex string"),
            "sponge vector {}",
            case["label"].as_str().unwrap_or("?")
        );
    }
}

fn fr_from_hex(text: &str) -> Fr {
    let bytes = hex_bytes(text.strip_prefix("0x").expect("0x-prefixed word"));
    let value = Fr::from_be_bytes_mod_order(&bytes);
    assert_eq!(fr_to_hex(value), text, "vector word is not canonical");
    value
}

/// The vectors Howl's circuits are tested against come from a Python model, a third
/// implementation beside the wallet and this crate.
#[test]
fn the_permutation_and_the_sponge_match_the_vectors_of_howls_circuits() {
    let doc = vectors("circuits.json");
    let perms = doc["permutation"].as_array().expect("permutation array");
    let sponges = doc["sponge"].as_array().expect("sponge array");
    assert!(perms.len() >= 5, "corpus shrank: {} states", perms.len());
    assert!(
        sponges.len() >= 19,
        "corpus shrank: {} inputs",
        sponges.len()
    );
    for (n, case) in perms.iter().enumerate() {
        let words = |key: &str| -> Vec<Fr> {
            case[key]
                .as_array()
                .expect("word array")
                .iter()
                .map(|v| fr_from_hex(v.as_str().expect("hex string")))
                .collect()
        };
        let mut state = [Fr::from(0u64); STATE_WIDTH];
        state.copy_from_slice(&words("input"));
        assert_eq!(permutation(state).to_vec(), words("output"), "state {n}");
    }
    let mut lengths = std::collections::BTreeSet::new();
    for (n, case) in sponges.iter().enumerate() {
        let inputs: Vec<Fr> = case["inputs"]
            .as_array()
            .expect("inputs array")
            .iter()
            .map(|v| fr_from_hex(v.as_str().expect("hex string")))
            .collect();
        lengths.insert(inputs.len());
        assert_eq!(
            fr_to_hex(hash(&inputs)),
            case["output"].as_str().expect("hex string"),
            "input {n}"
        );
    }
    assert!(
        (0..=7).all(|n| lengths.contains(&n)),
        "the corpus lost a length across two rate boundaries: {lengths:?}"
    );
}

/// The known answer HorizenLabs/poseidon2 tests `POSEIDON2_BLS_4_PARAMS` with: the permutation
/// of `[0, 1, 2, 3]` (`plain_implementations/src/poseidon2/poseidon2.rs`, `kats`).
///
/// Pinned as a literal rather than read from a corpus: if the corpora were ever regenerated
/// against the wrong function, every vector would move together and every other test here
/// would still pass. This one cannot move.
#[test]
fn the_permutation_matches_the_known_answer_of_the_reference_instance() {
    let state = [0u64, 1, 2, 3].map(Fr::from);
    assert_eq!(
        permutation(state).map(fr_to_hex),
        [
            "0x28ff6c4edf9768c08ae26290487e93449cc8bc155fc2fad92a344adceb3ada6d",
            "0x0e56f2b6fad25075aa93560185b70e2b180ed7e269159c507c288b6747a0db2d",
            "0x6d8196f28da6006bb89b3df94600acdc03d0ba7c2b0f3f4409a54c1db6bf30d0",
            "0x07cfb49540ee456cce38b8a7d1a930a57ffc6660737f6589ef184c5e15334e36",
        ]
    );
}

/// The untagged hash of `[1, 2]` in the base vectors of Howl's wallet, which an independent model
/// computed. A literal for the same reason as the known answer above.
#[test]
fn hash_of_one_and_two_matches_the_value_howls_wallet_vectors_hold() {
    assert_eq!(
        fr_to_hex(hash(&[Fr::from(1u64), Fr::from(2u64)])),
        "0x36f15456730b29e21716878440f9c9abaacd6e52930aac437d214b060b3956aa"
    );
}

/// Corpus guard, not Poseidon2 coverage: it reads the JSON corpora and never calls the crate.
/// It keeps (1) the sponge corpus covering the rate boundaries (rate is 3; a boundary bug
/// passes lengths 1-2 and fails at 3, hence 3, 4, 6, 7); (2) every sponge IV state for lengths
/// 0..=8 in the permutation corpus, so the two levels meet; (3) the chained vectors, which
/// catch a constant applied in the wrong round; (4) no two DIFFERENT inputs sharing an output,
/// keyed by inputs rather than labels because `seq_3` and `rate_boundary_3` are both [1,2,3].
#[test]
fn the_corpus_is_intact() {
    let sponge = vectors("sponge.json");
    let sponge_cases = sponge["vectors"].as_array().expect("vectors");
    let labels: Vec<&str> = sponge_cases
        .iter()
        .filter_map(|c| c["label"].as_str())
        .collect();
    for needed in [
        "rate_boundary_3",
        "rate_boundary_4",
        "rate_boundary_6",
        "rate_boundary_7",
    ] {
        assert!(labels.contains(&needed), "corpus lost {needed}");
    }

    let mut by_output: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for case in sponge_cases {
        let out = case["output"].as_str().expect("hex").to_owned();
        let inputs = case["inputs"].to_string();
        if let Some(prev) = by_output.insert(out.clone(), inputs.clone()) {
            assert_eq!(
                prev, inputs,
                "two DIFFERENT inputs share output {out}: {prev} and {inputs}"
            );
        }
    }

    let perm = vectors("permutation.json");
    let perm_cases = perm["vectors"].as_array().expect("vectors");
    let perm_inputs: Vec<Vec<String>> = perm_cases
        .iter()
        .map(|c| {
            c["input"]
                .as_array()
                .expect("input")
                .iter()
                .map(|v| v.as_str().expect("dec").to_owned())
                .collect()
        })
        .collect();
    for n in 0u64..=8 {
        let iv = (u128::from(n) * (1u128 << 64)).to_string();
        let want = vec!["0".to_owned(), "0".to_owned(), "0".to_owned(), iv];
        assert!(
            perm_inputs.contains(&want),
            "no permutation vector for the length-{n} capacity seed"
        );
    }
    let chained = perm_cases
        .iter()
        .filter(|c| c.get("chained").is_some())
        .count();
    assert!(chained >= 8, "chained vectors dropped to {chained}");
}

/// Length is bound into the capacity, so these must not collide even though one is a prefix.
#[test]
fn length_is_domain_separated() {
    let a = hash(&[Fr::from(0u64)]);
    let b = hash(&[Fr::from(0u64), Fr::from(0u64)]);
    assert_ne!(a, b, "length must change the capacity seed");
    assert_ne!(hash(&[]), a, "the empty input must not equal a single zero");
}

#[test]
fn byte_input_is_refused_rather_than_reinterpreted() {
    let mut one = [0u8; 32];
    one[31] = 1;
    assert_eq!(
        hash_be_bytes(&one).expect("canonical element"),
        {
            let mut want = [0u8; 32];
            let be = hash(&[Fr::from(1u64)]).into_bigint().to_bytes_be();
            want[32 - be.len()..].copy_from_slice(&be);
            want
        },
        "the byte entry point must agree with the field entry point"
    );
    assert_eq!(
        hash_be_bytes(&one[..31]),
        Err(Poseidon2Error::NotFieldAligned { len: 31 })
    );
    // The modulus itself is the smallest non-canonical encoding; reducing it silently would
    // make two distinct wire values hash alike.
    let modulus_be = hex_bytes("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001");
    assert_eq!(
        hash_be_bytes(&modulus_be),
        Err(Poseidon2Error::NotCanonical { index: 0 })
    );
}

fn hex_bytes(h: &str) -> [u8; 32] {
    let padded = format!("{h:0>64}");
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&padded[i * 2..i * 2 + 2], 16).expect("hex");
    }
    out
}

/// Order and repetition. A sponge that lost the cache index would collide all of these.
#[test]
fn permuting_the_input_changes_the_digest() {
    let a = hash(&[Fr::from(7u64), Fr::from(9u64)]);
    let b = hash(&[Fr::from(9u64), Fr::from(7u64)]);
    assert_ne!(a, b, "order must matter");
    let three = hash(&[Fr::from(5u64); 3]);
    let four = hash(&[Fr::from(5u64); 4]);
    assert_ne!(three, four, "repetition count must matter");
}

/// The byte entry point chunks by 32 and the field entry point does not, so they can disagree
/// at the rate boundary specifically: three elements is 96 bytes and is where the duplex first
/// fires. `n == 0` checks that an empty byte slice agrees with `hash(&[])`.
#[test]
fn the_byte_and_field_entry_points_agree_at_every_length_through_two_rate_boundaries() {
    for n in 0..=8usize {
        let fields: Vec<Fr> = (1..=n as u64).map(Fr::from).collect();
        let mut bytes = Vec::with_capacity(n * 32);
        for f in &fields {
            let be = f.into_bigint().to_bytes_be();
            let mut slot = [0u8; 32];
            slot[32 - be.len()..].copy_from_slice(&be);
            bytes.extend_from_slice(&slot);
        }
        let via_bytes = hash_be_bytes(&bytes).expect("canonical");
        let mut via_fields = [0u8; 32];
        let be = hash(&fields).into_bigint().to_bytes_be();
        via_fields[32 - be.len()..].copy_from_slice(&be);
        assert_eq!(via_bytes, via_fields, "entry points disagree at length {n}");
    }
}

/// Every length through 48 yields a distinct digest. This corpus is `1..=n`, whose content
/// already differs per length; `length_is_domain_separated` isolates the capacity binding on
/// all-zero inputs.
#[test]
fn lengths_zero_through_forty_eight_all_yield_distinct_digests() {
    let mut seen = std::collections::BTreeMap::new();
    for n in 0..=48usize {
        let inputs: Vec<Fr> = (1..=n as u64).map(Fr::from).collect();
        let digest = fr_to_hex(hash(&inputs));
        if let Some(prev) = seen.insert(digest.clone(), n) {
            panic!("length {n} collided with length {prev}");
        }
    }
    assert_eq!(seen.len(), 49);
}

/// Domain separation is between the CAPACITY and the RATE. Feeding the capacity's own seed
/// value in as ordinary content must not reproduce another length's digest - if it did, an
/// attacker could forge a short record's digest from a longer input.
#[test]
fn capacity_seed_values_are_not_confusable_with_rate_content() {
    let two_pow_64 = Fr::from(1u128 << 64);
    let mut digests = std::collections::BTreeSet::new();
    for n in 0..=6u64 {
        // The seed a length-n sponge uses, presented as ordinary input instead.
        digests.insert(fr_to_hex(hash(&[Fr::from(n) * two_pow_64])));
    }
    // Content starts at 1, not 0: a length-1 input of [0] IS the n=0 seed presented as content,
    // so including it would report a coincidence of the fixture as a collision.
    for n in 0..=6usize {
        let inputs: Vec<Fr> = (1..=n as u64).map(Fr::from).collect();
        assert!(
            digests.insert(fr_to_hex(hash(&inputs))),
            "a length-{n} digest collided with a seed-as-content digest"
        );
    }
}
