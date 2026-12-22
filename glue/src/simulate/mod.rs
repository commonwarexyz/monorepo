//! Simulation harness for testing commonware primitive compositions.
//!
//! Provides a configurable test framework that composes the core consensus
//! stack (e.g. p2p, simplex, marshal, broadcast, application) with action injection,
//! progress tracking, and property checking.
//!
//! # Components
//!
//! - [`EngineDefinition`](engine::EngineDefinition) builds and starts one validator.
//! - [`Plan`](plan::Plan) specifies which failures to simulate, when to stop,
//!   and which properties to check.
//! - [`Team`](team::Team) starts, crashes, and restarts validators.
//! - [`ProgressTracker`](tracker::ProgressTracker) tracks finalization and agreement.

pub mod action;
pub mod engine;
pub mod exit;
pub mod plan;
pub mod processed;
pub mod property;
pub mod reporter;
pub mod team;
pub mod tracker;
