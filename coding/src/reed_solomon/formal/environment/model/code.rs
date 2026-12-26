//! The erasure code as a table of codewords, and the two assumptions about it the claims about
//! decoding rest on: maximum distance separable ([`mds`]) and the weaker [`systematic`].

/// The number of the first `n` positions at which `a` and `b` hold the same shard.
pub(crate) fn agreements(a: &[Vec<u8>], b: &[Vec<u8>], n: usize) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i < n {
        if a[i] == b[i] {
            count += 1;
        }
        i += 1;
    }
    count
}

/// Whether every codeword of `n` shards in `words` that agrees with `word` on `k` of its `n`
/// positions agrees with it on all.
fn determined(words: &[Vec<Vec<u8>>], word: &[Vec<u8>], n: usize, k: usize) -> bool {
    let mut b = 0;
    while b < words.len() {
        if words[b].len() == n {
            let count = agreements(word, &words[b], n);
            if count >= k && count != n {
                return false;
            }
        }
        b += 1;
    }
    true
}

/// Whether any two codewords of `n` shards that agree on `k` positions agree on all.
pub(crate) fn mds(words: &[Vec<Vec<u8>>], n: usize, k: usize) -> bool {
    let mut a = 0;
    while a < words.len() {
        if words[a].len() == n && !determined(words, &words[a], n, k) {
            return false;
        }
        a += 1;
    }
    true
}

/// Whether every codeword of `n` shards in `words` whose first `k` shards are those of `word` is
/// `word`.
fn extended(words: &[Vec<Vec<u8>>], word: &[Vec<u8>], n: usize, k: usize) -> bool {
    let mut b = 0;
    while b < words.len() {
        if words[b].len() == n
            && agreements(word, &words[b], k) == k
            && agreements(word, &words[b], n) != n
        {
            return false;
        }
        b += 1;
    }
    true
}

/// Whether any two codewords of `n` shards with the same first `k` shards agree on all, so the
/// originals determine the recovery shards. [`mds`] implies it.
///
/// Requires `k <= n`.
pub(crate) fn systematic(words: &[Vec<Vec<u8>>], n: usize, k: usize) -> bool {
    let mut a = 0;
    while a < words.len() {
        if words[a].len() == n && !extended(words, &words[a], n, k) {
            return false;
        }
        a += 1;
    }
    true
}

/// Whether `word` has `originals` as its first shards.
pub(crate) fn starts_with(word: &[Vec<u8>], originals: &[Vec<u8>]) -> bool {
    let mut i = 0;
    while i < originals.len() {
        if word[i] != originals[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `word` holds `shards` at the positions they name, offset by `offset`.
pub(crate) fn passes_through(word: &[Vec<u8>], offset: usize, shards: &[(usize, Vec<u8>)]) -> bool {
    let mut i = 0;
    while i < shards.len() {
        let position = offset + shards[i].0;
        if position >= word.len() || word[position] != shards[i].1 {
            return false;
        }
        i += 1;
    }
    true
}
