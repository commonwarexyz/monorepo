//! Collection of mocks used to test `simplex`.

pub mod application;
pub mod conflicter;
#[cfg(test)]
pub(crate) mod digest;
pub mod equivocator;
pub mod impersonator;
pub mod nuller;
pub mod nullify_only;
pub mod outdated;
pub mod reconfigurer;
pub mod relay;
pub mod reporter;
pub mod scheme;

commonware_macros::stability_scope!(ALPHA {
    pub mod twins;
    pub mod wrapped;
});
