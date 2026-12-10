//! Source locations written without the paths of this machine.
//!
//! Generated files and the coverage table quote source locations. rustc writes a file of the
//! standard library or of a registry crate with its absolute path, which names the toolchain
//! directory, CARGO_HOME and the registry index. Those parts are replaced by a fixed word:
//!
//! ```text
//!  /x/rustup/toolchains/<tc>/lib/rustlib/src/rust/library/core/src/cmp.rs -> <rust>/library/core/src/cmp.rs
//!  /rustc/<commit>/library/core/src/cmp.rs                                -> <rust>/library/core/src/cmp.rs
//!  /x/.cargo/registry/src/<index>/bytes-1.12.1/src/lib.rs                 -> <cargo>/bytes-1.12.1/src/lib.rs
//!  /x/.cargo/git/checkouts/<repo>/<rev>/src/lib.rs                        -> <cargo-git>/<rev>/src/lib.rs
//!  <working directory>/runtime/src/lib.rs                                 -> runtime/src/lib.rs
//! ```
//!
//! Workspace files are already relative, because cargo passes them so. A path that matches
//! none of the rules is left as it is, and tests/run.sh rejects absolute paths in the output.

/// Rewrites every absolute path in text that one of the rules above covers.
pub fn portable(text: &str, working_dir: Option<&str>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = next_path(rest) {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| c.is_whitespace() || c == ':' || c == ')' || c == ',')
            .unwrap_or(tail.len());
        out.push_str(&rewrite(&tail[..end], working_dir));
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// The byte offset of the next absolute path: a slash at the start or after a space, a tab,
/// an opening bracket, a backquote, a double quote, an equals sign or an at sign
/// (closure@/path, "/path", key=/path).
fn next_path(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    (0..bytes.len()).find(|&i| {
        bytes[i] == b'/'
            && (i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'(' | b'\t' | b'`' | b'"' | b'=' | b'@'
                ))
    })
}

fn rewrite(path: &str, working_dir: Option<&str>) -> String {
    if let Some(i) = path.find("/lib/rustlib/src/rust/") {
        return format!("<rust>/{}", &path[i + "/lib/rustlib/src/rust/".len()..]);
    }
    if let Some(rest) = path.strip_prefix("/rustc/") {
        if let Some((_, p)) = rest.split_once('/') {
            return format!("<rust>/{p}");
        }
    }
    for (marker, word) in [
        ("/registry/src/", "<cargo>"),
        ("/git/checkouts/", "<cargo-git>"),
    ] {
        if let Some(i) = path.find(marker) {
            if let Some((_, p)) = path[i + marker.len()..].split_once('/') {
                return format!("{word}/{p}");
            }
        }
    }
    if let Some(dir) = working_dir.filter(|d| d.starts_with('/')) {
        if let Some(p) = path.strip_prefix(dir).and_then(|p| p.strip_prefix('/')) {
            return p.to_string();
        }
    }
    path.to_string()
}

#[cfg(test)]
mod tests {
    use super::portable;

    #[test]
    fn rewrites_toolchain_registry_and_workspace() {
        let tc = "/usr/local/rustup/toolchains/nightly-x86_64-unknown-linux-gnu/lib/rustlib/src/rust/library/core/src/cmp.rs:2440:5: 2442:34: msg";
        assert_eq!(
            portable(tc, None),
            "<rust>/library/core/src/cmp.rs:2440:5: 2442:34: msg"
        );
        let reg = "impl X: /kache/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/bytes-1.12.1/src/buf/buf_mut.rs:1485:1: e";
        assert_eq!(
            portable(reg, None),
            "impl X: <cargo>/bytes-1.12.1/src/buf/buf_mut.rs:1485:1: e"
        );
        assert_eq!(
            portable("/rustc/0123abc/library/alloc/src/vec.rs:3:4", None),
            "<rust>/library/alloc/src/vec.rs:3:4"
        );
        assert_eq!(
            portable("/w/x/runtime/src/lib.rs:1:1", Some("/w/x")),
            "runtime/src/lib.rs:1:1"
        );
        assert_eq!(
            portable("runtime/src/lib.rs:1:1: a/b", Some("/w/x")),
            "runtime/src/lib.rs:1:1: a/b"
        );
    }

    #[test]
    fn leaves_unknown_paths() {
        assert_eq!(
            portable("/other/place.rs:1:1", Some("/w")),
            "/other/place.rs:1:1"
        );
    }
}
