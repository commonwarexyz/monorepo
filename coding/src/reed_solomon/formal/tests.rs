//! Runs the claims on production's hash (SHA-256), commitment (the BMT) and codec (tables of
//! Reed-Solomon codewords) through [`fuzz::check`], and compares the model's decode with
//! production's.

use super::{
    super::Chunk as ProductionChunk,
    claims::{
        inputs,
        terms::{collide, collide_with},
    },
    environment::{
        harness::check_all,
        model::{
            Commitment, Digest, Model,
            code::{mds, systematic},
        },
        rules::{self, Chunk},
    },
    fuzz::{
        self, Bmt, CONFIGS, Claim, Sha, check, checked, codeword, commit, decode_claims,
        decode_with_production, honest_claims, params, select, subsets, table, tamper,
    },
};
use crate::formal_hash::Hash as _;
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_invariants::minifuzz;
use commonware_parallel::Sequential;

const LENGTHS: [usize; 5] = [0, 1, 5, 33, 100];

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed)
        .collect()
}

#[test]
fn the_model_commits_like_production() {
    for (total, min) in CONFIGS {
        for len in LENGTHS {
            let data = payload(len, 7);
            let model = table(&[codeword(total, min, &data)], usize::from(min));
            let (root, chunks) = rules::encode(&model, total, min, &data[..]).ok().unwrap();
            let config = crate::Config {
                minimum_shards: min.try_into().unwrap(),
                extra_shards: (total - min).try_into().unwrap(),
            };
            let (expected, shards) =
                super::super::encode::<Sha256, _>(&config, &data[..], &Sequential).unwrap();
            assert_eq!(root, expected.0);
            for (chunk, shard) in chunks.iter().zip(shards) {
                assert_eq!(
                    ProductionChunk::new(
                        chunk.shard.clone().into(),
                        chunk.index,
                        chunk.proof.clone()
                    ),
                    shard
                );
            }
        }
    }
}

#[test]
fn claims_hold_on_honest_encodings() {
    for (total, min) in CONFIGS {
        let (n, k) = (usize::from(total), usize::from(min));
        let data = payload(LENGTHS[3], 1);
        let other = payload(LENGTHS[2], 2);
        let honest = codeword(total, min, &data);
        let model = table(&[honest.clone(), codeword(total, min, &other)], k);
        assert!(mds(&model.words, n, k));

        let (root, chunks) = rules::encode(&model, total, min, &data[..]).ok().unwrap();
        let sets = (k..=n)
            .flat_map(|size| subsets(n, size))
            .collect::<Vec<_>>();
        for set in &sets {
            for claim in honest_claims(&model, total, min, &data, &honest, set) {
                assert!(check(&model, &claim));
            }
            let reversed = set.iter().rev().map(|&i| i as u16).collect::<Vec<_>>();
            assert!(check(
                &model,
                &Claim::EncodedShardsDecode(inputs::EncodedShardsDecode {
                    params: params(total, min),
                    data: data.clone(),
                    indices: reversed,
                })
            ));
            let selected = select(&chunks, set);
            let checked = checked(&model, total, &root, &selected);
            assert_eq!(
                rules::decode(&model, total, min, &root, &checked).ok(),
                Some(data.clone())
            );
            for other_set in &sets {
                assert!(check(
                    &model,
                    &Claim::TwoDecodes(inputs::TwoDecodes {
                        params: params(total, min),
                        root,
                        a: select(&chunks, set),
                        b: select(&chunks, other_set),
                    })
                ));
            }

            // A repeated shard.
            let mut repeated = checked.clone();
            repeated.push(checked[0].clone());
            assert!(rules::decode(&model, total, min, &root, &repeated).is_err());
        }
        for i in 0..n {
            for j in 0..n {
                assert!(check(
                    &model,
                    &Claim::CheckBinds(inputs::CheckBinds {
                        total,
                        root,
                        index: i as u16,
                        a: select(&chunks, &[i]).remove(0),
                        b: select(&chunks, &[j]).remove(0),
                    })
                ));
            }
        }
    }
}

#[test]
fn forged_codewords_fail() {
    for (total, min) in CONFIGS {
        let (n, k) = (usize::from(total), usize::from(min));
        let honest = codeword(total, min, &payload(LENGTHS[3], 3));
        for position in 0..n {
            let forged = tamper(&honest, position);
            let model = table(&[honest.clone(), forged.clone()], k);
            assert!(mds(&model.words, n, k));
            let (root, chunks) = commit(&forged);
            for size in k..=n {
                for set in subsets(n, size) {
                    let indices = set.iter().map(|&i| i as u16).collect::<Vec<_>>();
                    assert!(check(
                        &model,
                        &Claim::ForgedCodewordFails(inputs::ForgedCodewordFails {
                            params: params(total, min),
                            values: forged.clone(),
                            indices,
                        })
                    ));
                    let checked = checked(&model, total, &root, &select(&chunks, &set));
                    let decoded = rules::decode(&model, total, min, &root, &checked).ok();
                    assert_eq!(decoded, None, "a forged codeword decodes");
                    assert_eq!(decode_with_production(total, min, &forged, &set), None);
                }
            }
        }
    }
}

#[test]
fn claims_hold_on_a_systematic_code_that_is_not_mds() {
    // Two codewords of different data with the same recovery shards.
    let (total, min) = (4, 2);
    let honest = codeword(total, min, &payload(LENGTHS[2], 1));
    let mut other = codeword(total, min, &payload(LENGTHS[2], 2));
    other[2..].clone_from_slice(&honest[2..]);
    let model = Model {
        words: vec![honest, other],
        hasher: Sha,
        commitment: Bmt,
    };
    assert!(!mds(&model.words, 4, 2));
    assert!(systematic(&model.words, 4, 2));
    for values in &model.words {
        for size in 2..=4 {
            for set in subsets(4, size) {
                for claim in decode_claims(total, min, values, &set) {
                    assert!(check(&model, &claim));
                }
            }
        }
    }

    // The claims are not vacuous here: both words decode when an original is missing.
    let decodes = |values: &[Vec<u8>], set: &[usize]| {
        let (root, chunks) = commit(values);
        let checked = checked(&model, total, &root, &select(&chunks, set));
        rules::decode(&model, total, min, &root, &checked).is_ok()
    };
    assert!(decodes(&model.words[0], &[0, 2]));
    assert!(decodes(&model.words[1], &[0, 2]));
}

/// A commitment that accepts every opening and has one collision, between its two vectors.
struct Colliding([Vec<Digest>; 2]);

impl Commitment for Colliding {
    type Tree = Digest;
    type Proof = ();

    fn build(&self, digests: &[Digest]) -> Digest {
        let digests = if digests == self.0[1] {
            &self.0[0]
        } else {
            digests
        };
        Sha256::hash(&[digests.concat().as_slice()]).0
    }

    fn root(&self, tree: &Digest) -> Digest {
        *tree
    }

    fn prove(&self, _: &Digest, _: u32) -> Option<()> {
        Some(())
    }

    fn leaves(&self, _: &()) -> u32 {
        2
    }

    fn verify(&self, _: &(), _: u32, _: &Digest, _: &Digest) -> bool {
        true
    }
}

/// Why the claims assume a systematic code: with two codewords of the same data, decoding the one
/// that encoding does not return succeeds when an original is missing.
#[test]
fn a_code_that_is_not_systematic_breaks_the_claims() {
    let (total, min) = (2, 1);
    let (x, y) = (payload(LENGTHS[1], 1), payload(LENGTHS[1], 2));
    let (first_x, first_y) = (codeword(total, min, &x), codeword(total, min, &y));
    let (second_x, second_y) = (tamper(&first_x, 1), tamper(&first_y, 1));
    let digests = |word: &[Vec<u8>]| word.iter().map(|s| Sha.hash(s)).collect::<Vec<_>>();
    let model = Model {
        words: vec![first_x, first_y, second_x.clone(), second_y.clone()],
        hasher: Sha,
        commitment: Colliding([digests(&second_x), digests(&second_y)]),
    };
    assert!(!systematic(&model.words, 2, 1));

    // Both decode under one commitment, each from its recovery shard alone.
    let root = model.commitment.build(&digests(&second_x));
    for (word, data) in [(&second_x, &x), (&second_y, &y)] {
        let chunk = Chunk {
            shard: word[1].clone(),
            index: 1,
            proof: (),
        };
        let checked = check_all(&model, total, &root, &[chunk]).unwrap();
        let decoded = rules::decode(&model, total, min, &root, &checked).ok();
        assert_eq!(decoded.as_ref(), Some(data));

        // The commitment is not that of the data, and the word is not its encoding.
        let (canonical, _) = rules::encode(&model, total, min, &data[..]).ok().unwrap();
        assert_ne!(canonical, root);
        assert!(!collide_with(&model, total, min, data, word));
    }

    // The encodings of the two do not collide, so the decodes disagree without an excuse.
    assert!(!collide(&model, total, min, &x, &y));
}

#[test]
fn model_decodes_like_production() {
    for (total, min) in CONFIGS {
        let (n, k) = (usize::from(total), usize::from(min));
        for len in LENGTHS {
            let honest = codeword(total, min, &payload(len, 5));
            let mut cases = vec![honest.clone()];
            cases.extend((0..n).map(|position| tamper(&honest, position)));
            for values in cases {
                let model = table(std::slice::from_ref(&values), k);
                let (root, chunks) = commit(&values);
                for size in k..=n {
                    for set in subsets(n, size) {
                        let checked = checked(&model, total, &root, &select(&chunks, &set));
                        assert_eq!(
                            rules::decode(&model, total, min, &root, &checked).ok(),
                            decode_with_production(total, min, &values, &set),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn minifuzz_claims() {
    minifuzz::Builder::default()
        .with_search_limit(512)
        .test(fuzz::fuzz);
}
