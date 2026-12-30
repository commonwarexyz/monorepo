//! Execute signed envelopes against a staged parent.

mod block;

pub use block::{BlockExecution, execute_parallel, execute_sequential};
pub(crate) use block::{InputTx, execute_groups, execute_ordered};
