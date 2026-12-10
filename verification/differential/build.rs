//! Copy production items into the test crate without editing the production sources.
//!
//! Each item is cut from its source file by its first line and its rustfmt layout: the item
//! ends at the first later line that closes it at the same indentation. Attributes and docs
//! directly above it come along. A missing or changed item fails the build.

use std::{env, fs, path::Path};

/// Cut one item. `head` is the start of its first line, without indentation.
fn item(src: &str, file: &str, indent: &str, head: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.starts_with(&format!("{indent}{head}")))
        .unwrap_or_else(|| panic!("{file}: no item starting with {head:?}"));
    let mut first = start;
    while first > 0 {
        let above = lines[first - 1].trim_start();
        let same = lines[first - 1].starts_with(indent);
        if same && (above.starts_with("#[") || above.starts_with("///")) {
            first -= 1;
        } else {
            break;
        }
    }
    let opener = lines[start];
    let end = if opener.trim_end().ends_with(';') {
        start
    } else {
        let close = [format!("{indent}}}"), format!("{indent}}};")];
        start
            + lines[start..]
                .iter()
                .position(|l| close.iter().any(|c| l.trim_end() == c))
                .unwrap_or_else(|| panic!("{file}: unterminated item {head:?}"))
    };
    let mut out = lines[first..=end].join("\n");
    out.push('\n');
    out
}

/// Cut the listed items of one file into `out`, between `open` and `close`.
fn cut(root: &Path, file: &str, items: &[(&str, &str)], (open, close): (&str, &str), out: &Path) {
    let path = root.join(file);
    println!("cargo:rerun-if-changed={}", path.display());
    let src = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{file}: {e}"));
    let mut text = format!("// Cut from {file} by build.rs. Do not edit.\n{open}");
    for (indent, head) in items {
        text.push_str(&item(&src, file, indent, head));
    }
    text.push_str(close);
    fs::write(out, text).expect("write cut items");
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out = Path::new(&env::var("OUT_DIR").expect("OUT_DIR")).to_path_buf();
    cut(
        &root,
        "runtime/src/utils/buffer/paged/mod.rs",
        &[
            ("", "pub const CHECKSUM_SIZE"),
            ("", "const CHECKSUM_SLOT_LEN_SIZE"),
            ("", "const CHECKSUM_SLOT_SIZE"),
            ("", "pub const fn page_size("),
            ("", "fn physical_page("),
            ("", "enum Slot {"),
            ("", "impl Slot {"),
            ("", "struct ActiveChecksum {"),
            ("", "impl ActiveChecksum {"),
            ("", "struct Checksum {"),
            ("", "impl Checksum {"),
            ("", "impl Write for Checksum {"),
            ("", "impl CodecRead for Checksum {"),
            ("", "impl FixedSize for Checksum {"),
            ("", "fn validate_physical_page("),
        ],
        ("", ""),
        &out.join("paged.rs"),
    );
    cut(
        &root,
        "runtime/src/utils/buffer/paged/tip.rs",
        &[("", "pub(super) struct Buffer {"), ("", "impl Buffer {")],
        ("", ""),
        &out.join("tip.rs"),
    );
    cut(
        &root,
        "storage/src/journal/contiguous/mod.rs",
        &[
            ("", "const fn position_to_blob("),
            ("", "fn blob_first_position("),
        ],
        ("", ""),
        &out.join("contiguous.rs"),
    );
    cut(
        &root,
        "storage/src/journal/contiguous/fixed.rs",
        &[("", "fn first_in_blob(")],
        ("", ""),
        &out.join("fixed.rs"),
    );
    cut(
        &root,
        "storage/src/journal/contiguous/fixed.rs",
        &[
            ("    ", "pub const CHUNK_SIZE: NonZeroUsize"),
            ("    ", "pub const CHUNK_SIZE_U64"),
            ("    ", "fn items_to_bytes("),
            ("    ", "fn recover_pruning_boundary("),
        ],
        // The associated items of the journal's `Inner` use only `A::SIZE`.
        ("impl<E, A: FixedSize> Inner<E, A> {\n", "}\n"),
        &out.join("inner.rs"),
    );
    cut(
        &root,
        "runtime/src/utils/buffer/paged/view.rs",
        &[
            ("", "pub(super) enum Tail<'a> {"),
            ("", "impl<'a> Tail<'a> {"),
            ("", "struct Cursor<'a, I> {"),
            ("", "impl<'a, I: Iterator<Item = &'a [u8]>> Cursor<'a, I> {"),
        ],
        ("", ""),
        &out.join("view.rs"),
    );
    cut(
        &root,
        "runtime/src/utils/buffer/paged/read.rs",
        &[
            ("", "pub(super) struct BufferState {"),
            ("", "struct ReplayBuf {"),
            ("", "impl ReplayBuf {"),
        ],
        ("", ""),
        &out.join("replay.rs"),
    );
    cut(
        &root,
        "runtime/src/utils/buffer/paged/read.rs",
        // The first methods of these names in the file are those of the impl for ReplayBuf.
        // copy_to_bytes is left out: the provided body stands in for it.
        &[
            ("    ", "fn remaining(&self)"),
            ("    ", "fn try_copy_to_slice("),
            ("    ", "fn chunk(&self)"),
            ("    ", "fn advance(&mut self"),
        ],
        (
            "impl bytes::Buf for ReplayBuf {
",
            "}
",
        ),
        &out.join("replay_buf.rs"),
    );
    cut(
        &root,
        "runtime/src/utils/buffer/paged/view.rs",
        &[("    ", "fn copy_tail_overlap(")],
        // The method uses only the tail fields of the view.
        ("impl View<'_> {\n", "}\n"),
        &out.join("view_overlap.rs"),
    );
    cut(
        &root,
        "runtime/src/utils/buffer/paged/writer.rs",
        &[
            ("", "fn adjusted_capacity("),
            ("", "const fn too_big_for_buffer("),
        ],
        ("", ""),
        &out.join("writer.rs"),
    );
    cut(
        &root,
        "storage/src/journal/contiguous/checkpoint.rs",
        &[
            ("", "const PRUNING_BOUNDARY_KEY"),
            ("", "const CLEAR_TARGET_KEY"),
            ("", "const RECOVERY_WATERMARK_KEY"),
            ("", "pub(super) struct Checkpoint<E: Context> {"),
        ],
        ("", ""),
        &out.join("checkpoint.rs"),
    );
    cut(
        &root,
        "storage/src/journal/contiguous/checkpoint.rs",
        // Every method but wait_for_sync, which calls the crate-private Metadata::wait_for_sync.
        &[
            ("    ", "pub(super) async fn open("),
            ("    ", "fn get("),
            ("    ", "pub(super) fn watermark("),
            ("    ", "pub(super) fn boundary_hint("),
            ("    ", "pub(super) fn clear_target("),
            ("    ", "pub(super) async fn persist("),
            ("    ", "pub(super) async fn start_watermark_sync("),
            ("    ", "pub(super) fn lower_watermark("),
            ("    ", "pub(super) async fn stage_clear("),
            ("    ", "pub(super) async fn finish_clear("),
            ("    ", "pub(super) async fn sync("),
            ("    ", "pub(super) async fn destroy("),
        ],
        ("impl<E: Context> Checkpoint<E> {\n", "}\n"),
        &out.join("checkpoint_open.rs"),
    );
}
