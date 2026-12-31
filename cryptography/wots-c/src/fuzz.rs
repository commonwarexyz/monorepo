//! Entry points for tests outside this crate.

/// The secret operations without their scrub, which show what a call leaves behind without one.
pub mod bare {
    pub use crate::scheme::bare::*;

    /// The operations of [crate::consensus].
    pub mod consensus {
        pub use crate::consensus::bare::*;
    }
}
