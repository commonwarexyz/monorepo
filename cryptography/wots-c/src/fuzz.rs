//! Entry points for tests outside this crate.

/// The secret operations without their scrub, which show how much stack a scrub has to cover.
pub mod bare {
    pub use crate::{consensus::bare as consensus, scheme::bare::*};
}
