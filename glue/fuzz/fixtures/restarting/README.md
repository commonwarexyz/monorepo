# Glue restart fixtures

Each `<release>/<scenario>/` directory holds the partitions of a four-node
Glue cluster as the code of `<release>` wrote them, with the facts the
restart checks them against (`src/stateful/release.rs`, `capture`): every
node's identity, database root, recovered marshal and state-sync heights,
end-of-run records and the number and digest of its voter journal's records,
and the signatures and certificates of the certificate mock its voter
journals hold. There is one scenario per database adapter
(`SCENARIOS`): `glue_db_restarts_any` and `glue_db_restarts_current`. The
test `src/integration/restarting_release.rs` restarts the cluster of every
fixture here on the current code. The format of a fixture is that of
`consensus/fuzz/experimental/core/src/storage_fixture.rs`.

| Release | Captured from | Command |
|---|---|---|
| `v2026.12.0` | `fuzzing` at `455502555e` | `cargo run -p commonware-glue-fuzz --example capture_restart_fixture -- v2026.12.0` |

The `v2026.12.0` fixtures come from a commit of the `fuzzing` branch, with
the capture command added, rather than from the release tag. The code that
writes and encodes the cluster's storage there is the code of the tag:
`git diff v2026.12.0 455502555e` is empty over `glue/src`, `storage/src`,
`cryptography/src`, `codec/src`, `resolver/src`, `broadcast/src`,
`p2p/src/simulated`, `consensus/src/types.rs`, `runtime/src/deterministic.rs`,
`runtime/src/utils` and the deterministic runtime's storage
(`runtime/src/storage/memory`, `audited.rs`, `faulty.rs`, `header.rs`,
`shared.rs` and `tracker.rs`). Over `consensus/src/simplex` it changes only
the marshal mocks and the `cfg` of two marshal module items. The other
changes it makes outside the fuzz crates encode nothing a fixture holds: the
tokio and io_uring runtimes and their storage, the removal counter of
`runtime/src/storage/metered.rs`, a deferred-removal test mock of
`runtime/src/mocks.rs`, doc comments, test and `fuzz` modules of `math/src`,
`parallel/src` and `consensus/src/fuzz`, the recursion limit of
`consensus/src/lib.rs`, the multimmit mocks and tests, and
`utils/src/futures/shared.rs`, which the runtime's task handles use, so a
capture at the tag may schedule its tasks differently.

To add the fixtures of a later release, run the command on a commit whose
storage code is that release's, with the release's tag as its argument. A
capture refuses to write over an existing fixture. Two captures on one commit
write the same bytes.
