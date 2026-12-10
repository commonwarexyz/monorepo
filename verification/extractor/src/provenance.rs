//! The provenance line at the top of every generated file.
//!
//! It names what the output depends on besides the Rust sources, so that a diff of the
//! generated tree shows when one of them changed:
//!
//! ```text
//!  -- Provenance: extractor 0.0.1, rustc 1.93.0-nightly (<commit> <date>), targets.toml sip128 <hex>
//! ```
//!
//! The revision of the extracted sources is not part of it, so a commit that does not change
//! the generated text does not change the files either.

use rustc_data_structures::stable_hash::StableHasher;
use std::hash::Hash;

/// The marker that starts the provenance text. Readers of generated lists skip the line.
pub const MARK: &str = "Provenance: ";

/// The provenance text, without comment syntax.
pub fn text() -> String {
    let rustc = rustc_interface::util::rustc_version_str().unwrap_or("unknown");
    let targets = match std::env::var_os("COMMONWARE_EXTRACT_TARGETS") {
        Some(path) => {
            let path = std::path::PathBuf::from(path);
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            match std::fs::read(&path) {
                Ok(bytes) => {
                    let mut hasher = StableHasher::new();
                    bytes.hash(&mut hasher);
                    let hash: rustc_hashes::Hash128 = hasher.finish();
                    format!("{name} sip128 {:032x}", hash.as_u128())
                }
                Err(_) => format!("{name} unreadable"),
            }
        }
        None => "no targets file".to_string(),
    };
    format!(
        "{MARK}extractor {}, rustc {rustc}, {targets}",
        env!("CARGO_PKG_VERSION")
    )
}

/// The provenance line in Lean comment syntax.
pub fn lean() -> String {
    format!(
        "-- {}
",
        text()
    )
}

/// The provenance line of a generated list, which its readers skip.
pub fn list() -> String {
    format!(
        "# {}
",
        text()
    )
}

/// The provenance line of a generated Markdown table.
pub fn markdown() -> String {
    format!(
        "<!-- {} -->
",
        text()
    )
}

/// The lines of a generated list without its provenance line.
pub fn list_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter(|l| !l.strip_prefix("# ").is_some_and(|r| r.starts_with(MARK)))
}
