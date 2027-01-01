# Marshal restart fixtures

Each `<release>/marshal_standard_deferred/` directory holds every partition
of a four-validator Marshal cluster as the code of `<release>` wrote them:
the voter journals and each marshal's archives, epoch caches and metadata.
With them are the facts the restart checks them against
(`src/marshal/end_to_end/release.rs`, `capture`): each validator's key, the
number and digest of its voter journal's records, the block it delivered at
each height, the round and block of each finalization its marshal returned,
its recovery bracket, and the frontier. The test
`src/integration/restarting_release.rs` restarts the cluster of every
fixture here on the current code, and the fuzz target
`exp_marshal_e2e_standard_deferred_ed25519_release_restart` restarts the
`v2026.12.0` fixture, which the crate compiles in (`release::embedded`). The
format of a fixture is that of
`consensus/fuzz/experimental/core/src/storage_fixture.rs`.

| Release | Captured from | Command | Size |
|---|---|---|---|
| `v2026.12.0` | tag `v2026.12.0` (`b8acd63bf9`) with the fuzz crates added | `cargo run -p commonware-consensus-fuzz-marshal --example marshal_capture_restart_fixture -- v2026.12.0 <root>` | 142 blobs in 98 partitions, 104284 bytes |

The `v2026.12.0` fixture comes from a tree of the release tag
(`git archive v2026.12.0`) with these changes, and no other:

- the crates `consensus/fuzz/experimental/core` and
  `consensus/fuzz/experimental/marshal`, with the capture command, are
  copied in and listed as workspace members;
- `Cargo.lock` adds the packages of those crates and changes the version of
  no package the tag locks;
- five test-support files of `consensus/src` are those the fuzz crates build
  against: the recursion limit of `consensus/src/lib.rs`, the `cfg` of the
  Marshal mocks module (`consensus/src/simplex/marshal/mod.rs`) and of the
  mailbox message re-export (`consensus/src/simplex/marshal/core/mod.rs`),
  the delivery log of the mock application
  (`consensus/src/simplex/marshal/mocks/application.rs`) and `cfg(test)` on
  test cases of the mock harness
  (`consensus/src/simplex/marshal/mocks/harness.rs`).

The code that writes and encodes the cluster's storage there is the code of
the tag.

To add the fixture of a later release, run the command on a tree whose
storage code is that release's, with the release's tag as its argument. A
capture refuses to write over an existing fixture. Two captures on one tree
write the same bytes. A capture fails unless every marshal delivered up to
the frontier, returned a finalization and made durable and acknowledged
every height it delivered, unless its fixture passes the fact checks of a
restart, and unless, once every engine stopped, its finalized-store writes
hold no block and no finalization above the frontier.
