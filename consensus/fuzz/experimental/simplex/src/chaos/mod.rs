//! Chaos mode: an all-honest committee under a fuzzer-driven crash/network
//! fault schedule, adapted from the zksync-os-server chaos rig
//! (`tools/chaos`) for the in-process libfuzzer harness.
//!
//! Where byzzfuzz owns bounded protocol-round Byzantine faults and mallory owns
//! the adaptive Byzantine adversary, chaos owns the CRASH-FAULT axis. It checks
//! SAFETY over the whole episode, and LIVENESS once every heal has restored a
//! fully connected all-honest committee: every node must then finalize again
//! within a bounded window. Its firsts relative to every existing mode:
//!
//! - lifecycle faults on ANY node (mallory pins lifecycle to node 0);
//! - multiple concurrently broken nodes (a killed node beside a disconnected
//!   one), composed by the schedule's per-node conditions;
//! - the `crate::invariants` suite asserted across the episode, not just at
//!   its end: the checks that read overwritable summary maps at every step
//!   boundary, and at episode end the audit-history invariants over the
//!   recording reporters' lossless, generation-stamped event logs (each
//!   restart stamps a new incarnation), plus a finalized-payload-uniqueness
//!   oracle over the reporters' append-only finalize-vote maps. These read
//!   only append-only data, so they still see every event of the episode; the
//!   audit checks a later event can reverse are also judged on the log
//!   prefixes recorded at each step boundary.
//!
//! The `SimplexCertificateMock` targets run the finalized-payload-uniqueness
//! check. The harness reports individual finalize votes to the reporter directly
//! (no `AttributableReporter` wrapper), so the append-only `finalizes` map is
//! populated regardless of scheme attributability, and a conflicting
//! finalization landing between two polls is never lost (unlike the
//! overwrite-only certificate map).
//!
//! Vocabulary, mapped onto the mechanisms it reuses:
//!
//! | chaos action | mechanism |
//! |---|---|
//! | `Kill` | `mallory::lifecycle::crash_stop` (abort both task handles), then a single-node tear of the partition |
//! | `Start` | durable restart: re-register + rebuild on the same partition |
//! | `Reload` | abort, single-node tear, fixed downtime, then the same durable rebuild |
//! | `Disconnect` / `Reconnect` | surgical per-edge oracle link changes |
//!
//! The reference rig's doctrine "a seed replays the experiment, not the
//! execution" INVERTS here: the deterministic runtime is seeded from
//! the input's runtime tape and chaos keeps no cross-input state, so a
//! saved input replays the execution exactly; findings panic (libfuzzer keeps
//! the input) and the decision log is dumped when `CONSENSUS_FUZZ_LOG` is set.
//!
//! Out of scope, deliberately: liveness while faults are active (a step that
//! the schedule stalls ends at its timeout, a normal outcome; only the terminal
//! gate after the last heal judges progress);
//! a graceful per-node stop (the engine only honors a runtime-wide stop signal,
//! so "stop" would be kill with extra steps); degraded-but-live network weather
//! (the netem analog; mallory's packet-fault pump is the natural future home);
//! indefinite-run bug classes such as slow leaks (an episode is bounded by its
//! finalization budget); and the reference's unexpected-death check (the
//! deterministic runtime already propagates any engine task panic into the
//! run; under a storage plan it catches only the victim's stop on an injected
//! failure, see [`storage`]).
//!
//! The same episode also runs with every validator on a simulated machine of
//! its own ([`hosts`]): there Kill and Reload crash the validator's host, and
//! the runtime tears the writes the crash finds unsynced.

pub(crate) mod hosts;
pub(crate) mod log;
pub(crate) mod runner;
pub(crate) mod schedule;
pub(crate) mod storage;
pub(crate) mod twins;
pub(crate) mod watch;

/// Serializes the chaos episodes of a test binary: every episode writes the
/// process-global [`log`], so a test that compares trails reads only its own
/// while it holds this.
#[cfg(test)]
static EPISODE: commonware_utils::sync::Mutex<()> = commonware_utils::sync::Mutex::new(());

/// Holds [`EPISODE`] until the guard drops. Not reentrant: a holder must not
/// start an episode through `fuzz` or `fuzz_chaos_hosts`.
#[cfg(test)]
pub(crate) fn episode_held() -> commonware_utils::sync::MutexGuard<'static, ()> {
    EPISODE.lock()
}
