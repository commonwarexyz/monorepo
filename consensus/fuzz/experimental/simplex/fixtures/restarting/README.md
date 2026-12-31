# Simplex restart fixtures

Each `<release>/simplex_chaos/` directory holds the voter journals of a
four-validator committee as the code of `<release>` wrote them, with the
facts the restart checks them against (`src/release.rs`, `capture`): each
journal's durable votes and certificates, the number and digest of its
records, each validator's key and the frontier. The test
`src/integration/restarting_release.rs` restarts the committee of every
fixture here on the current code. The format of a fixture is that of
`consensus/fuzz/experimental/core/src/storage_fixture.rs`.

| Release | Captured from | Command |
|---|---|---|
| `v2026.12.0` | `fuzzing` at `455502555e` | `cargo run -p commonware-consensus-fuzz-simplex --example capture_restart_fixture -- v2026.12.0` |

The `v2026.12.0` fixture comes from a commit of the `fuzzing` branch, with
the capture command added, rather than from the release tag. The code that writes a
voter journal there is the code of the tag: `git diff v2026.12.0 455502555e`
is empty over `storage/src`, `consensus/src/simplex/actors`,
`consensus/src/simplex/types.rs`, `runtime/src/deterministic.rs` and the
deterministic runtime's storage (`runtime/src/storage/memory`, `audited.rs`,
`faulty.rs`, `header.rs`, `shared.rs` and `tracker.rs`).

To add the fixture of a later release, run the command on a commit whose
storage code is that release's, with the release's tag as its argument. A
capture refuses to write over an existing fixture. Two captures on one commit
write the same bytes.
