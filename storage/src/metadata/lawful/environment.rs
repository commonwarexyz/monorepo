#[path = "environment/harness.rs"]
pub(crate) mod harness;

#[cfg(any(test, lawful))]
#[path = "environment/model.rs"]
pub(crate) mod model;
