//! Project Wycheproof vectors for `commonware-cryptography`.
//!
//! The tests run the vectors through Commonware's public decoders and hashing and verify
//! functions. The secp256r1 verify half and the BLS aggregate pairing check are
//! primitive-level backend checks, not Commonware's own verify path.
//!
//! The JSON files in `tests/wycheproof/` are copied unmodified from
//! <https://github.com/C2SP/wycheproof>, directory `testvectors_v1/`, at commit
//! `5722833ca004983abd1a91bcb6c24596d50ac0f9`. Project Wycheproof is licensed under the
//! Apache License, Version 2.0.
//!
//! Each test computes the result of every vector, records the result of every `acceptable`
//! vector, and fails on any `valid` or `invalid` vector whose result differs from the
//! vector's `result`, unless the vector is listed in that test's table of known differences
//! with its reason.
//!
//! # Scope
//!
//! - secp256r1: the public key and the signature go through Commonware's decoders
//!   (`secp256r1::standard::PublicKey` and `secp256r1::standard::Signature`). The verify half
//!   is a primitive-level backend check: the public `Verifier::verify` always hashes a
//!   namespaced message, and the raw-message verify is private, so the test calls the backend
//!   that Commonware uses on this target (`aws-lc-rs` on x86_64 and aarch64, `p256`
//!   elsewhere) with the decoded key and signature. Signatures are parsed with
//!   `p256::ecdsa::Signature::from_der` or `from_slice`; a parse failure counts as a
//!   rejection. A `valid` vector is excused only when its key and signature parse, the raw
//!   signature verifies with the backend, and Commonware's decoder rejects it because `s` is
//!   high; the excused vectors are pinned by `tcId`.
//! - BLS12-381: the vectors use the min-pk variant, which is `MinPk`. The POP-scheme file
//!   uses Commonware's message tag `MinPk::MESSAGE`; the basic-scheme and hash-to-G2 files use
//!   their own tags through `ops::verify` and `ops::hash`. Commonware has no aggregate verify
//!   over distinct signers and distinct messages, so the aggregate file decodes every point
//!   with Commonware's decoders and checks the pairing product with `blst`, a primitive-level
//!   backend check.
//! - ChaCha20-Poly1305: not covered. `ChaCha20Poly1305` takes its key only from an RNG and
//!   derives each nonce from an internal counter that starts at zero, and no vector in
//!   `chacha20_poly1305_test.json` uses a small counter nonce.

use commonware_codec::{Copying, DecodeExt, Encode, Error as CodecError};
use commonware_cryptography::{
    bls12381::primitives::{
        group::{DST, G1, G2},
        ops,
        variant::{MinPk, Variant},
    },
    secp256r1::standard::{PublicKey as Secp256r1PublicKey, Signature as Secp256r1Signature},
};
use p256::{ecdsa::VerifyingKey, elliptic_curve::scalar::IsHigh as _};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Basic-scheme signature tag of the `bls_sig_g2_basic_verify` and
/// `bls_sig_g2_aggregate_verify` files.
const BLS_NUL_DST: DST = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

/// Tag of the `bls_hash_to_g2` file (the hash-to-curve draft's test suite tag).
const HASH_TO_G2_DST: DST = b"QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_";

/// The outcome Commonware gives for one vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Accept,
    Reject,
}

impl Outcome {
    const fn from_bool(accepted: bool) -> Self {
        if accepted { Self::Accept } else { Self::Reject }
    }
}

fn load(name: &str) -> Value {
    let path = format!("{}/tests/wycheproof/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn field<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing string field {key}"))
}

fn groups(file: &Value) -> &Vec<Value> {
    file["testGroups"].as_array().expect("testGroups")
}

fn tests(group: &Value) -> &Vec<Value> {
    group["tests"].as_array().expect("tests")
}

/// Compares every outcome with the vector's `result`.
///
/// `known` maps a `tcId` to the reason Commonware differs on it. A listed vector must still
/// differ, so the table cannot go stale.
fn check(file: &str, outcomes: &[(u64, String, Outcome)], known: &BTreeMap<u64, &str>) {
    let mut unexpected = Vec::new();
    let mut fixed = BTreeSet::new();
    let mut acceptable = Vec::new();
    for (tc_id, result, outcome) in outcomes {
        let expected = match result.as_str() {
            "valid" => Outcome::Accept,
            "invalid" => Outcome::Reject,
            "acceptable" => {
                acceptable.push(format!("{tc_id}={outcome:?}"));
                continue;
            }
            other => panic!("{file} tcId {tc_id}: unknown result {other}"),
        };
        let differs = *outcome != expected;
        match (differs, known.contains_key(tc_id)) {
            (true, false) => unexpected.push(format!("{tc_id} ({result}): {outcome:?}")),
            (false, true) => {
                fixed.insert(*tc_id);
            }
            _ => {}
        }
    }
    println!(
        "{file}: {} vectors, acceptable: [{}]",
        outcomes.len(),
        acceptable.join(", ")
    );
    for reason in known.values().collect::<BTreeSet<_>>() {
        let ids: Vec<_> = known
            .iter()
            .filter(|(_, r)| *r == reason)
            .map(|(id, _)| id.to_string())
            .collect();
        println!("{file}: known difference ({reason}): [{}]", ids.join(", "));
    }
    assert!(
        outcomes.iter().any(|(_, _, o)| *o == Outcome::Accept),
        "{file}: no vector was accepted"
    );
    assert!(
        unexpected.is_empty(),
        "{file}: result differs from the vector: {unexpected:?}"
    );
    assert!(
        fixed.is_empty(),
        "{file}: listed as a known difference but now matches: {fixed:?}"
    );
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn secp256r1_backend_verify(uncompressed: &[u8], msg: &[u8], raw_signature: &[u8]) -> bool {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, uncompressed)
        .verify(msg, raw_signature)
        .is_ok()
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn secp256r1_backend_verify(uncompressed: &[u8], msg: &[u8], raw_signature: &[u8]) -> bool {
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};
    let Ok(key) = VerifyingKey::from_sec1_bytes(uncompressed) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(raw_signature) else {
        return false;
    };
    key.verify(msg, &signature).is_ok()
}

/// Valid DER vectors whose high `s` Commonware's signature decoder rejects.
const DER_HIGH_S: &[u64] = &[
    2, 3, 7, 299, 301, 302, 303, 306, 312, 313, 315, 316, 320, 321, 322, 329, 330, 331, 335, 337,
    339, 340, 342, 345, 346, 349, 350, 352, 353, 365, 366, 367, 368, 369, 394, 395, 398, 399, 400,
    403, 406, 412, 413, 414, 415, 418, 419, 420, 422, 423, 427, 433, 434, 439, 440, 448, 452, 453,
    456, 459, 461, 462, 463, 465, 467, 468, 469, 471, 475, 479, 484,
];

/// Valid P1363 vectors whose high `s` Commonware's signature decoder rejects.
const P1363_HIGH_S: &[u64] = &[
    64, 66, 67, 68, 71, 77, 78, 80, 81, 85, 86, 87, 94, 95, 96, 100, 102, 104, 105, 107, 110, 111,
    114, 115, 117, 118, 138, 139, 140, 141, 142, 171, 172, 175, 176, 177, 180, 183, 189, 190, 191,
    192, 195, 196, 197, 199, 200, 204, 210, 211, 216, 217, 226, 227, 229, 233, 234, 237, 240, 242,
    243, 244, 246, 248, 249, 250, 252, 253, 257, 262,
];

/// The stage at which a secp256r1 vector ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The public key is not a SEC1 point, or Commonware's key decoder rejects it.
    KeyRejected,
    /// The DER or P1363 signature does not parse as an ECDSA signature.
    SignatureUnparsed,
    /// The signature parses, verifies with the backend, has a high `s`, and Commonware's
    /// signature decoder rejects it with its high-`s` error.
    HighSRejected,
    /// Commonware's signature decoder rejects the signature for any other reason.
    SignatureRejected,
    /// The backend rejects the decoded key and signature.
    VerifyRejected,
    /// Every stage accepts.
    Accepted,
}

/// Decodes the public key with Commonware's codec and returns its SEC1 uncompressed form, or
/// `None` if Commonware rejects it.
fn secp256r1_public_key(group: &Value) -> Option<Vec<u8>> {
    let uncompressed = hex(field(&group["publicKey"], "uncompressed"));
    let point = VerifyingKey::from_sec1_bytes(&uncompressed).ok()?;
    let compressed = point.to_sec1_point(true);
    let key = Secp256r1PublicKey::decode(Copying(compressed.as_bytes())).ok()?;
    let decoded =
        VerifyingKey::from_sec1_bytes(&key.encode()).expect("Commonware accepted the key");
    Some(decoded.to_sec1_point(false).as_bytes().to_vec())
}

/// Runs one signature through the parser, Commonware's decoder and the backend.
fn secp256r1_stage(uncompressed: &[u8], msg: &[u8], sig: &[u8], der: bool) -> Stage {
    let parsed = if der {
        p256::ecdsa::Signature::from_der(sig)
    } else {
        p256::ecdsa::Signature::from_slice(sig)
    };
    let Ok(parsed) = parsed else {
        return Stage::SignatureUnparsed;
    };
    let raw = parsed.to_bytes();
    match Secp256r1Signature::decode(Copying(&raw)) {
        Ok(signature) => {
            if secp256r1_backend_verify(uncompressed, msg, &signature.encode()) {
                Stage::Accepted
            } else {
                Stage::VerifyRejected
            }
        }
        Err(CodecError::Invalid(_, "Signature S is high"))
            if bool::from(parsed.s().is_high())
                && secp256r1_backend_verify(uncompressed, msg, &raw) =>
        {
            Stage::HighSRejected
        }
        Err(_) => Stage::SignatureRejected,
    }
}

fn secp256r1_outcomes(file: &str, der: bool) -> Vec<(u64, String, Stage)> {
    let vectors = load(file);
    let mut outcomes = Vec::new();
    for group in groups(&vectors) {
        assert_eq!(field(group, "sha"), "SHA-256");
        let key = secp256r1_public_key(group);
        for test in tests(group) {
            let tc_id = test["tcId"].as_u64().expect("tcId");
            let msg = hex(field(test, "msg"));
            let sig = hex(field(test, "sig"));
            let stage = key.as_ref().map_or(Stage::KeyRejected, |uncompressed| {
                secp256r1_stage(uncompressed, &msg, &sig, der)
            });
            outcomes.push((tc_id, field(test, "result").to_string(), stage));
        }
    }
    outcomes
}

/// Checks a secp256r1 file. A `valid` vector is excused only when it is listed in
/// `high_s` and ends at [`Stage::HighSRejected`]; every vector that ends there is listed.
fn check_secp256r1(file: &str, der: bool, high_s: &[u64]) {
    let staged = secp256r1_outcomes(file, der);
    let listed: BTreeSet<u64> = high_s.iter().copied().collect();
    assert_eq!(
        listed.len(),
        high_s.len(),
        "{file}: duplicate tcId in the list"
    );
    let observed: BTreeSet<u64> = staged
        .iter()
        .filter(|(_, result, stage)| result == "valid" && *stage == Stage::HighSRejected)
        .map(|(tc_id, _, _)| *tc_id)
        .collect();
    let wrong_stage: Vec<String> = staged
        .iter()
        .filter(|(tc_id, _, stage)| listed.contains(tc_id) && *stage != Stage::HighSRejected)
        .map(|(tc_id, _, stage)| format!("{tc_id}: {stage:?}"))
        .collect();
    assert!(
        wrong_stage.is_empty(),
        "{file}: listed high-s vectors end at another stage: {wrong_stage:?}"
    );
    assert_eq!(
        observed, listed,
        "{file}: the high-s vectors differ from the list"
    );
    let outcomes: Vec<(u64, String, Outcome)> = staged
        .into_iter()
        .map(|(tc_id, result, stage)| (tc_id, result, Outcome::from_bool(stage == Stage::Accepted)))
        .collect();
    let known: BTreeMap<u64, &str> = listed
        .iter()
        .map(|tc_id| (*tc_id, "high s: rejected by the low-s rule"))
        .collect();
    check(file, &outcomes, &known);
}

#[test]
fn wycheproof_ecdsa_secp256r1_sha256_der() {
    check_secp256r1("ecdsa_secp256r1_sha256_test.json", true, DER_HIGH_S);
}

#[test]
fn wycheproof_ecdsa_secp256r1_sha256_p1363() {
    check_secp256r1(
        "ecdsa_secp256r1_sha256_p1363_test.json",
        false,
        P1363_HIGH_S,
    );
}

fn bls_verify_outcomes(file: &str, dst: DST) -> Vec<(u64, String, Outcome)> {
    let vectors = load(file);
    let mut outcomes = Vec::new();
    for group in groups(&vectors) {
        assert_eq!(field(&group["publicKey"], "group"), "G1");
        let public = G1::decode(Copying(&hex(field(&group["publicKey"], "pk")))).ok();
        for test in tests(group) {
            let tc_id = test["tcId"].as_u64().expect("tcId");
            let msg = hex(field(test, "msg"));
            let signature = G2::decode(Copying(&hex(field(test, "sig")))).ok();
            let accepted = match (&public, signature) {
                (Some(public), Some(signature)) => {
                    ops::verify::<MinPk>(public, dst, &msg, &signature).is_ok()
                }
                _ => false,
            };
            outcomes.push((
                tc_id,
                field(test, "result").to_string(),
                Outcome::from_bool(accepted),
            ));
        }
    }
    outcomes
}

#[test]
fn wycheproof_bls_sig_g2_basic_verify() {
    let file = "bls_sig_g2_basic_verify_test.json";
    let vectors = load(file);
    for group in groups(&vectors) {
        assert_eq!(
            field(group, "ciphersuite").as_bytes(),
            BLS_NUL_DST,
            "basic-scheme tag"
        );
    }
    let outcomes = bls_verify_outcomes(file, BLS_NUL_DST);
    check(file, &outcomes, &BTreeMap::new());
}

#[test]
fn wycheproof_bls_sig_g2_pop_verify() {
    let file = "bls_sig_g2_pop_verify_test.json";
    let vectors = load(file);
    for group in groups(&vectors) {
        assert_eq!(
            field(group, "ciphersuite").as_bytes(),
            MinPk::MESSAGE,
            "POP-scheme tag equals Commonware's message tag"
        );
    }
    let outcomes = bls_verify_outcomes(file, MinPk::MESSAGE);
    check(file, &outcomes, &BTreeMap::new());
}

#[test]
fn wycheproof_bls_sig_g2_aggregate_verify() {
    use blst::{BLST_ERROR, min_pk};

    let file = "bls_sig_g2_aggregate_verify_test.json";
    let vectors = load(file);
    let mut outcomes = Vec::new();
    for group in groups(&vectors) {
        assert_eq!(field(group, "ciphersuite").as_bytes(), BLS_NUL_DST);
        for test in tests(group) {
            let tc_id = test["tcId"].as_u64().expect("tcId");
            let strings = |key: &str| -> Vec<Vec<u8>> {
                test[key]
                    .as_array()
                    .expect("array")
                    .iter()
                    .map(|v| hex(v.as_str().expect("hex string")))
                    .collect()
            };
            let pubkeys = strings("pubkeys");
            let messages = strings("messages");
            let distinct = messages.iter().collect::<BTreeSet<_>>().len() == messages.len();
            let publics: Option<Vec<G1>> = pubkeys
                .iter()
                .map(|pk| G1::decode(Copying(pk)).ok())
                .collect();
            let signature = G2::decode(Copying(&hex(field(test, "sig")))).ok();
            let accepted = match (publics, signature) {
                (Some(publics), Some(signature))
                    if !publics.is_empty() && publics.len() == messages.len() && distinct =>
                {
                    // Points were decoded, subgroup-checked and identity-checked by Commonware;
                    // blst only evaluates the pairing product over their encodings.
                    let publics: Vec<min_pk::PublicKey> = publics
                        .iter()
                        .map(|pk| {
                            min_pk::PublicKey::from_bytes(&pk.encode()).expect("valid G1 point")
                        })
                        .collect();
                    let publics: Vec<&min_pk::PublicKey> = publics.iter().collect();
                    let messages: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
                    let signature =
                        min_pk::Signature::from_bytes(&signature.encode()).expect("valid G2 point");
                    signature.aggregate_verify(false, &messages, BLS_NUL_DST, &publics, false)
                        == BLST_ERROR::BLST_SUCCESS
                }
                _ => false,
            };
            outcomes.push((
                tc_id,
                field(test, "result").to_string(),
                Outcome::from_bool(accepted),
            ));
        }
    }
    check(file, &outcomes, &BTreeMap::new());
}

#[test]
fn wycheproof_bls_hash_to_g2() {
    let file = "bls_hash_to_g2_test.json";
    let vectors = load(file);
    let mut outcomes = Vec::new();
    for group in groups(&vectors) {
        assert_eq!(
            field(group, "dst").as_bytes(),
            HASH_TO_G2_DST,
            "hash-to-G2 tag"
        );
        for test in tests(group) {
            let tc_id = test["tcId"].as_u64().expect("tcId");
            let msg = hex(field(test, "msg"));
            let expected = hex(field(test, "expected"));
            let hashed = ops::hash::<MinPk>(HASH_TO_G2_DST, &msg);
            outcomes.push((
                tc_id,
                field(test, "result").to_string(),
                Outcome::from_bool(hashed.encode()[..] == expected[..]),
            ));
        }
    }
    check(file, &outcomes, &BTreeMap::new());
}
