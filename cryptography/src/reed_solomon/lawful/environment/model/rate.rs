//! The work buffer of the rate schedules on shards of one field element each.
//!
//! [`ElementWork`] implements [`Work`] with the transform schedules of [`transform`] and production's
//! `mul`, and [`Flags`] implements [`Received`]. `high_rate_encoder_matches_schedule` and
//! `low_rate_encoder_matches_schedule` state that the public encoders with the `Scalar` engine do to
//! every element of their shards what the schedules do to these.

use super::{
    super::super::super::engine::{
        GfElement,
        tables::{ExpLog, Skew, mul},
    },
    elements::Elements,
    schedule::{Received, Work},
    transform::{self, ShardXor},
};

/// Shards of one element each, with the skew table that the transforms read.
pub struct ElementWork<'a> {
    /// The shards and the multiplication tables.
    pub elements: Elements<'a>,
    /// Logarithms of the butterfly coefficients.
    pub skew: &'a Skew,
}

impl<'a> ElementWork<'a> {
    /// The shards `data` with production's tables.
    pub fn new(data: Vec<GfElement>, tables: &'a ExpLog, skew: &'a Skew) -> Self {
        Self {
            elements: Elements {
                data,
                exp: &tables.exp,
                log: &tables.log,
            },
            skew,
        }
    }
}

impl Work for ElementWork<'_> {
    fn shard_count(&self) -> usize {
        self.elements.data.len()
    }

    fn zero(&mut self, start: usize, end: usize) {
        self.elements.data[start..end].fill(0);
    }

    fn clear(&mut self, i: usize) {
        self.elements.data[i] = 0;
    }

    fn mul(&mut self, i: usize, log_m: GfElement) {
        let value = self.elements.data[i];
        self.elements.data[i] = mul(value, log_m, self.elements.exp, self.elements.log);
    }

    fn xor_within(&mut self, x: usize, y: usize, count: usize) {
        ShardXor::xor_within(&mut self.elements, x, y, count);
    }

    fn copy_within(&mut self, src: usize, dest: usize, count: usize) {
        self.elements.data.copy_within(src..src + count, dest);
    }

    fn fft(&mut self, pos: usize, size: usize, truncated_size: usize, skew_delta: usize) {
        transform::fft(
            &mut self.elements,
            self.skew,
            pos,
            size,
            truncated_size,
            skew_delta,
        );
    }

    fn ifft(&mut self, pos: usize, size: usize, truncated_size: usize, skew_delta: usize) {
        transform::ifft(
            &mut self.elements,
            self.skew,
            pos,
            size,
            truncated_size,
            skew_delta,
        );
    }

    fn formal_derivative(&mut self) {
        transform::formal_derivative(&mut self.elements, 0);
    }
}

/// Received flags by work position.
pub struct Flags {
    /// Whether each position holds a received shard.
    pub data: Vec<bool>,
}

impl Received for Flags {
    fn received(&self, i: usize) -> bool {
        i < self.data.len() && self.data[i]
    }
}
