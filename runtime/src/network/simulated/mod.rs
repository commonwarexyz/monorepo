//! Simulate message delivery and socket traffic.
//!
//! Drive [delivery::Network] with your own clock and random source, or use [socket::Network]
//! for byte streams. Both use [scheduler::Scheduler] to order traffic and [bandwidth::allocate]
//! to share capacity across active links.

pub mod bandwidth;
pub mod delivery;
pub mod scheduler;
pub mod socket;
