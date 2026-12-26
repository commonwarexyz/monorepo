//! The textbook definitions of the field and the codewords, and a model of the codec on shards of one
//! field element each. Production does not run it: the claims link it to production's encoders.
//!
//! - [`reference`](mod@reference): multiplication of polynomials over GF(2) modulo `GF_POLYNOMIAL`, the change
//!   from Cantor-basis coordinates to polynomial coefficients, the polynomials vanishing on the
//!   spans of the first basis elements, and what makes a list of values a codeword. An auditor
//!   reads all of it.
//! - [`tables`]: the builders of the tables, and the multiplication of a chunk by them.
//! - [`fwht`]: the convolution that the erasure locators run and the builder of its kernels.
//! - [`transform`]: the schedules of the FFT, the IFFT and the formal derivative.
//! - [`schedule`]: the schedules of the encoders and decoders of both rates.
//! - [`elements`]: shards of one field element each, on which the schedules of [`transform`] run.
//! - [`rate`]: the same shards as the work buffer of the schedules of [`schedule`].

#[path = "model/elements.rs"]
pub(crate) mod elements;
#[path = "model/fwht.rs"]
pub(crate) mod fwht;
#[path = "model/rate.rs"]
pub(crate) mod rate;
#[path = "model/reference.rs"]
pub(crate) mod reference;
#[path = "model/schedule.rs"]
pub(crate) mod schedule;
#[path = "model/tables.rs"]
pub(crate) mod tables;
#[path = "model/transform.rs"]
pub(crate) mod transform;
