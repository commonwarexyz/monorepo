//! A hash as any function from inputs to digests, and what a collision of it is.
//!
//! Digests are compared by their bytes, so nothing is assumed about their `==`. A function that
//! takes a hash and needs the bytes of its digests states `H::Digest: AsRef<[u8]>` in its own
//! `where` clause, so that a Lean claim gets the hypothesis that `as_ref` returns.

/// A hash of inputs of type `I`: any function from an input to a digest.
pub trait Hash<I> {
    /// A digest.
    type Digest;

    /// The digest of `input`.
    fn hash(&self, input: &I) -> Self::Digest;
}

/// Two inputs, for a claim to check that they collide.
pub struct Collision<I> {
    /// The first input.
    pub a: I,
    /// The second input.
    pub b: I,
}

/// Whether `a` and `b` hold the same bytes.
pub fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    a == b
}

/// Whether digests `a` and `b` have the same bytes.
pub fn same<D: AsRef<[u8]>>(a: &D, b: &D) -> bool {
    a.as_ref() == b.as_ref()
}

/// Whether the digests of `a` and `b` under `hash` have the same bytes.
pub fn collides<I, H: Hash<I>>(hash: &H, a: &I, b: &I) -> bool
where
    H::Digest: AsRef<[u8]>,
{
    same(&hash.hash(a), &hash.hash(b))
}

/// Whether `collision` is a collision of `hash`: two different inputs whose digests have the
/// same bytes. Inputs that are bytes compare with [`bytes_eq`] and [`collides`] instead.
pub fn is_collision<I: PartialEq, H: Hash<I>>(hash: &H, collision: &Collision<I>) -> bool
where
    H::Digest: AsRef<[u8]>,
{
    !(collision.a == collision.b) && collides(hash, &collision.a, &collision.b)
}
