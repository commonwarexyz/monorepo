//! Borrow messages once and group adjacent inputs that share a padding layout.

pub(crate) fn for_each_group<const LANES: usize, T>(
    inputs: &[impl AsRef<[u8]>],
    out: &mut [T],
    mut run: impl FnMut(&[&[u8]], &mut [T]),
) {
    assert_eq!(inputs.len(), out.len(), "each message requires one digest");
    if let [input] = inputs {
        run(&[input.as_ref()], out);
        return;
    }
    for (chunk, dst) in inputs.chunks(LANES).zip(out.chunks_mut(LANES)) {
        // Keep each borrow until compression so the length check covers the bytes hashed.
        let mut messages: [&[u8]; LANES] = [&[]; LANES];
        for (slot, input) in messages.iter_mut().zip(chunk) {
            *slot = input.as_ref();
        }

        // Preserve input order even when lengths change within the group.
        let mut offset = 0;
        for group in messages[..chunk.len()].chunk_by(|a, b| a.len() == b.len()) {
            let end = offset + group.len();
            run(group, &mut dst[offset..end]);
            offset = end;
        }
    }
}
