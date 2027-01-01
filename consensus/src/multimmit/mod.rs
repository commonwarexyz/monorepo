//! Order blocks from concurrent producers with [Multimmit](https://arxiv.org/abs/2607.21021v7).
//!
//! Each producer builds and broadcasts blocks on its own chain. A validator votes for data
//! availability (DA) once it has checked a block and can recover it after a crash. The producer
//! collects `n - 2f` votes to certify the block.
//!
//! In each view, a leader proposes a position on every chain. Voters can add blocks the leader
//! missed. One quorum can finalize blocks from several producers without routing their payloads
//! through the leader.
//!
//! ```text
//!                     leader proposes    voter extends
//!                            |                 |
//! producer A     A1 ------> A2 -------------> A3
//! producer B                B1 -------------> B2
//!                            |                 |
//!                         (A2, B1)          (A3, B2)
//! ```
//!
//! A view quorum certificate (V-QC) lets validators leave the view and determines which tips the
//! next leader can safely extend. A leader quorum certificate (L-QC) proves that `n - f`
//! validators voted for one leader block. Those votes determine a finalized tip on each chain.
//! [Marshal](marshal) uses the proofs and their history to deliver complete blocks in one order.
//!
//! # Running an engine
//!
//! An [engine](Engine) runs one epoch. The [multilog example] connects the engine to an application
//! and Marshal.
//!
//! ```text
//! open(context, config) --> start(planes) --> ready().await
//!                                                  |
//!                                            serve one epoch
//!                                                  |
//!                                                  v
//!                              join().await <-- abort()
//! ```
//!
//! [`Engine::open`] checks the static [`Config`] before opening storage, restores consensus state,
//! and builds the actors. [`Engine::start`] starts them on the four network [`Planes`]. Marshal
//! uses two more channels to broadcast blocks and fetch missing data. Wait for [`Running::ready`]
//! before relying on startup or recovery. [`Running::abort`] requests shutdown. [`Running::join`]
//! waits for it to finish.
//!
//! [multilog example]: https://github.com/commonwarexyz/monorepo/tree/main/examples/multilog
//!
//! # Application contract
//!
//! - [`Automaton::propose`](crate::Automaton::propose) returns the commitment to a local payload.
//!
//! - [`Automaton::verify`](crate::Automaton::verify) returns `true` only if the payload is valid,
//!   available locally, and recoverable with its parent after a crash. Keep the request pending
//!   while data is missing. Return `false` only for permanent invalidity. This check precedes each
//!   DA vote. The [specification comparison](docs::properties#deviations-from-the-specification)
//!   explains how this affects receipts.
//!
//! - Both calls receive a [history](crate::History) of producer header digests ending at the
//!   context's parent. An anchored history starts with the exact epoch genesis tip, which can
//!   be a synthetic digest with no block. The payload argument and proposal result identify
//!   the body.
//!
//! - [`Relay`](crate::Relay) receives the digest of the complete header. [`marshal::Relay`] uses
//!   it to broadcast the corresponding block.
//!
//! - [`Reporter`](crate::Reporter) receives [`types::Activity`], including signed headers, proofs,
//!   and history records. [`crate::Reporters`] can forward the same activity to Marshal and the
//!   application. Use [`marshal::Update`] for ordered delivery and [`Inspection`] for diagnostics.
//!
//! The engine verifies leader blocks and certificates and fetches missing view proofs through
//! its resolver. The application checks producer payloads through [`crate::Automaton`]. There is
//! no separate [certification step](crate::CertifiableAutomaton).
//!
//! Each chain's [`types::PathLimits`] bound production, proposal paths, and vote extensions.
//! With [payments enabled](config::Parameters::with_payments), a chain with zero proposal depth
//! and zero extension bound is a payment chain. Its producer can collect `n - f` DA votes for a
//! receipt.
//!
//! # Faults and recovery
//!
//! A committee of `n` validators tolerates at most `f = floor((n - 1) / 5)` Byzantine validators.
//! Beyond this bound, resource limits still apply but safety, liveness, and recovery can fail.
//!
//! Preserve each validator's signing history. Restarting with an empty store can let it sign
//! conflicting messages. Restore the consensus checkpoint, journal suffix, signing authority
//! record, and matching application state together. A public [epoch checkpoint](epoch::Checkpoint)
//! authenticates the boundary. Even after rotating keys, a returning validator needs its private
//! choices from the last epoch it participated in.
//!
//! # Deployment
//!
//! Size each channel's per-peer quota so the node can decode and verify traffic from all faulty
//! peers combined. Allow enough backlog for bursts. Channels can drop messages under pressure,
//! so senders retry. As in [`crate::simplex`], these delays count toward the synchrony bound.
//! Set [`config::Tuning::view_timeout`] to cover twice the network delay bound plus admission,
//! scheduling, and verification time.
//!
//! To run a finite epoch, set [`config::Parameters::with_closing_view`]. The application
//! authenticates the next committee, connects its network, and transfers the log. [`epoch`]
//! derives candidate endings and verifies the successor's choice. Stop and seal the old signing
//! partition before the successor signs data. The successor must persist the imported choices
//! first. After sealing, keep the seal and any blocks the application must still serve. The old
//! signing key and journal can then be retired.
//!
//! # Further reading
//!
//! - [State machine](docs::state_machine) covers terminology, transitions, and resource bounds.
//! - [Properties](docs::properties) maps the specification to the implementation and tests.
//! - [`scheme`] describes the signing roles and certificate formats.
//! - [`marshal`] describes block custody, ordering, and delivery.

pub mod config;
pub mod epoch;
pub mod faults;
#[cfg(any(test, feature = "mocks"))]
pub(crate) mod fuzz;
pub mod scheme;
pub mod types;

pub use types::{Artifact, ArtifactId, FinalityFact, FinalityId, PoolSummary, ViewProof};

/// Protocol rules and the tests that exercise them.
pub mod docs {
    pub mod state_machine {
        #![doc = include_str!("docs/STATE_MACHINE.md")]
    }
    pub mod properties {
        #![doc = include_str!("docs/PROPERTIES.md")]
    }
}

cfg_if::cfg_if! {
    if #[cfg(not(target_arch = "wasm32"))] {
        mod actors;
        pub(crate) mod algebra;
        mod engine;
        pub(crate) mod machine;
        pub mod marshal;
        #[cfg(any(test, feature = "mocks"))]
        pub mod mocks;
        pub(crate) mod order;
        pub(crate) mod storage;
        #[cfg(test)]
        mod tests;
        #[cfg(test)]
        pub(crate) mod testing;
        #[cfg(feature = "mocks")]
        #[doc(hidden)]
        pub mod test_utils;
        #[cfg(any(test, feature = "mocks"))]
        mod twins;
        mod wire;

        pub use actors::WAN_LATENCY;
        pub use engine::{Config, Engine, Inspector, Planes, Running, Stopped, critical_threads};
        pub use machine::{
            ChainProgress, Inspection, ProducerProgress, ReplayError, SnapshotReason,
            TransitionReason,
        };
        pub use storage::{CoreInitializationError, JournalError, OpenError, SnapshotError};
    }
}
