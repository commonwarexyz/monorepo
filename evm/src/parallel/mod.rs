//! Execute signed envelopes against a staged parent.

mod block;
pub(crate) mod trie;

pub use block::{BlockExecution, execute_parallel, execute_sequential};
pub(crate) use block::{InputTx, Prepared, Refill, execute_staged};
