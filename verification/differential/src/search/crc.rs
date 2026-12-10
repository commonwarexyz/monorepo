//! The adversary of the crash search: a free `u64` of a script, chosen after the fact.
//!
//! A copy in the format of `Metadata` verifies when its last four bytes are the CRC-32C of the
//! bytes before them. A reset of a copy that fails validation (a resize to zero) may stop at any
//! length L, so the question is whether some value of the free parameter p makes the first L bytes
//! of the copy verify. Every byte of the copy is a constant, a byte of p, or neither: the search
//! runs the script twice, with p_a and with p_b, and compares the two copies byte by byte
//! ([taint]). CRC-32C is affine over GF(2), so for a fixed L the condition is 32 linear equations
//! in the 64 bits of p ([solve]):
//!
//! ```text
//!  f(p) = crc32c(c_p[0..L-4]) xor be32(c_p[L-4..L])       c_p: the copy with p in its tainted bytes
//!  f(p) = f(0) xor sum over bits j of p: p_j (f(e_j) xor f(0))
//!  solve f(p) = 0, the free bits taken from p_a, optionally some bits pinned to p_a
//! ```
//!
//! A solution is only a candidate: the search substitutes it, runs the script again on the real
//! code with the same crash points, and checks the documented promise there.

use commonware_cryptography::Crc32;

/// Where a byte of a copy comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Taint {
    /// The same byte for both values of p.
    Const(u8),
    /// Byte i of p, big endian.
    Param(usize),
    /// Changes with p in another way.
    Other,
}

/// The source of each byte of a copy, from the copy under p_a and under p_b. None when the
/// lengths differ.
pub(crate) fn taint(a: &[u8], b: &[u8], pa: u64, pb: u64) -> Option<Vec<Taint>> {
    if a.len() != b.len() {
        return None;
    }
    let (ba, bb) = (pa.to_be_bytes(), pb.to_be_bytes());
    Some(
        a.iter()
            .zip(b)
            .map(|(&x, &y)| {
                if x == y {
                    return Taint::Const(x);
                }
                match (0..8).find(|&i| ba[i] == x && bb[i] == y) {
                    Some(i) => Taint::Param(i),
                    None => Taint::Other,
                }
            })
            .collect(),
    )
}

/// The bytes of a tainted copy with the parameter set to p. None when a byte is [Taint::Other].
pub(crate) fn instantiate(t: &[Taint], p: u64) -> Option<Vec<u8>> {
    let bp = p.to_be_bytes();
    t.iter()
        .map(|x| match x {
            Taint::Const(c) => Some(*c),
            Taint::Param(i) => Some(bp[*i]),
            Taint::Other => None,
        })
        .collect()
}

/// Whether bytes in the format of a `Metadata` copy pass its checksum: eight bytes of version,
/// then the entries, then the CRC-32C of everything before it.
pub(crate) fn verifies(c: &[u8]) -> bool {
    c.len() >= 12
        && Crc32::checksum(&c[..c.len() - 4])
            == u32::from_be_bytes(c[c.len() - 4..].try_into().unwrap())
}

/// A value of p that makes the first `len` bytes of the tainted copy verify, with the bits of
/// `base` wherever the equations leave a choice and on every bit of `pinned`. None when no
/// such value exists, or a byte of the prefix is [Taint::Other].
pub(crate) fn solve(t: &[Taint], len: usize, base: u64, pinned: u64) -> Option<u64> {
    if len < 12 || len > t.len() {
        return None;
    }
    let t = &t[..len];
    if t.iter().any(|x| *x == Taint::Other) {
        return None;
    }
    let f = |p: u64| -> u32 {
        let c = instantiate(t, p).expect("no other byte");
        Crc32::checksum(&c[..len - 4]) ^ u32::from_be_bytes(c[len - 4..].try_into().unwrap())
    };
    let f0 = f(0);
    let cols: Vec<u32> = (0..64).map(|j| f(1u64 << j) ^ f0).collect();
    let mut rows: Vec<(u64, bool)> = (0..32)
        .map(|r| {
            let m = (0..64).fold(
                0u64,
                |m, j| if cols[j] >> r & 1 == 1 { m | 1 << j } else { m },
            );
            (m, f0 >> r & 1 == 1)
        })
        .collect();
    for j in 0..64 {
        if pinned >> j & 1 == 1 {
            rows.push((1 << j, base >> j & 1 == 1));
        }
    }
    // Gaussian elimination into reduced rows: each pivot row holds no other pivot bit.
    let mut pivots: Vec<(u32, u64, bool)> = Vec::new();
    for (mut m, mut r) in rows {
        for &(b, pm, pr) in &pivots {
            if m >> b & 1 == 1 {
                m ^= pm;
                r ^= pr;
            }
        }
        if m == 0 {
            if r {
                return None;
            }
            continue;
        }
        let b = m.trailing_zeros();
        for pv in pivots.iter_mut() {
            if pv.1 >> b & 1 == 1 {
                pv.1 ^= m;
                pv.2 ^= r;
            }
        }
        pivots.push((b, m, r));
    }
    let mut p = base;
    for &(b, m, r) in &pivots {
        let others = m & !(1u64 << b);
        let v = r ^ ((others & base).count_ones() % 2 == 1);
        if v {
            p |= 1 << b;
        } else {
            p &= !(1 << b);
        }
    }
    (f(p) == 0).then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The copy of the metadata cut case: version 3, entry (1, 5), then a key whose first four
    /// bytes the adversary picks. The solve finds the key of the finding.
    #[test]
    fn solve_finds_the_cut_key() {
        let mut c: Vec<Taint> = Vec::new();
        for b in 3u64.to_be_bytes() {
            c.push(Taint::Const(b));
        }
        for b in 1u64.to_be_bytes() {
            c.push(Taint::Const(b));
        }
        c.push(Taint::Const(8));
        for b in 5u64.to_be_bytes() {
            c.push(Taint::Const(b));
        }
        for i in 0..8 {
            c.push(Taint::Param(i));
        }
        let p = solve(&c, 29, 0, 0xFFFF_FFFF).expect("solvable");
        assert_eq!(p, 0x4ADE_24D3_0000_0000);
    }
}
