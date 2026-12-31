//! Feeds a namespaced message to a hasher.

use commonware_codec::{EncodeSize as _, Write as _, varint::MAX_U32_VARINT_SIZE};

/// Calls `f` with the parts of [`commonware_utils::union_unique`], or with `message` alone if there is
/// no namespace.
///
/// A message can be secret, so a hasher takes the parts one by one instead of a copy that joins them.
///
/// # Panics
///
/// Panics if `namespace` is longer than `u32::MAX` bytes.
#[inline]
pub(crate) fn with_parts<R>(
    namespace: Option<&[u8]>,
    message: &[u8],
    f: impl FnOnce(&[&[u8]]) -> R,
) -> R {
    let Some(namespace) = namespace else {
        return f(&[message]);
    };
    let mut length = [0; MAX_U32_VARINT_SIZE];
    namespace.len().write(&mut &mut length[..]);
    let length = &length[..namespace.len().encode_size()];
    f(&[length, namespace, message])
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::union_unique;

    #[test]
    fn parts_match_the_joined_message() {
        for length in [0, 1, 127, 128, 1 << 14] {
            let namespace = vec![7; length];
            let joined = with_parts(Some(&namespace), b"message", |parts| parts.concat());
            assert_eq!(joined, union_unique(&namespace, b"message"));
        }
        assert_eq!(
            with_parts(None, b"message", |parts| parts.concat()),
            b"message"
        );
    }
}
