//! What the cases of every scheme share.

use crate::{
    cases::{Case, Scrub},
    scan::{Public, Secret, Setup, below},
};
use commonware_codec::{Copying, DecodeExt as _, FixedSize};
use commonware_cryptography::secret::Stack;
use std::{
    hint::black_box,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

pub const NAMESPACE: &[u8] = b"wiping";
pub const MESSAGE: &[u8] = b"message";

/// A call without a counterpart that skips the scrub.
pub struct Call {
    pub name: &'static str,
    pub setup: Setup,
    pub public: Arc<Public>,
}

/// Runs an operation that may unwind.
pub fn catches<S: 'static, T: 'static>(
    unwinds: bool,
    setup: fn(&Secret) -> S,
    operation: impl Fn(&mut S) -> T + Copy + Sync + 'static,
) -> Setup {
    Box::new(move |secret| {
        let mut state = Box::new(setup(secret));
        Box::new(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                // The frames that run after the unwind reuse this room first.
                below::<{ 4 << 10 }, _>(|| {
                    black_box(&mut operation(&mut state));
                });
            }));
            assert_eq!(result.is_err(), unwinds);
        })
    })
}

/// A secret that every run shares.
pub const FIXED: Secret = [7; 64];

/// Decodes a value of zeros.
pub fn zeros<T: FixedSize + commonware_codec::Read<Cfg = ()>>() -> T {
    T::decode(Copying(&vec![0; T::SIZE])).unwrap()
}

/// Returns the 32 bytes of a seed.
pub const fn seed(secret: &Secret) -> &[u8; 32] {
    secret.first_chunk().unwrap()
}

/// The list of a call that makes nothing public.
pub fn nothing() -> Arc<Public> {
    Public::new(|_| Vec::new())
}

/// Names the constant that sizes a scrub.
fn scrub((method, stack): (&str, Stack)) -> Scrub {
    Scrub {
        method: method.into(),
        size: stack.size(),
    }
}

/// One operation of a scheme on a state of type `T`.
pub struct Operation<T, O> {
    pub call: &'static str,
    /// The constant that sizes the scrub, and its value.
    pub scrub: (&'static str, Stack),
    pub setup: fn(&Secret) -> T,
    pub scrubbed: fn(&mut T) -> O,
    /// The secret work of the same operation, without the scrub.
    pub bare: fn(&mut T) -> O,
    pub public: Arc<Public>,
}

impl<T: 'static, O: 'static> Operation<T, O> {
    pub fn case(self, subject: &'static str) -> Case {
        let setup = self.setup;
        let run = move |operation: fn(&mut T) -> O| -> Setup {
            Box::new(move |secret| {
                let mut state = Box::new(setup(secret));
                Box::new(move || {
                    black_box(&mut operation(&mut state));
                })
            })
        };
        Case {
            subject,
            call: self.call.into(),
            scrubs: vec![scrub(self.scrub)],
            scrubbed: run(self.scrubbed),
            bare: run(self.bare),
            public: self.public,
            leaves_nothing: None,
        }
    }

    /// Returns a case that runs another scrub before the one of the operation.
    pub fn case_after(self, subject: &'static str, first: (&'static str, Stack)) -> Case {
        let mut case = self.case(subject);
        case.scrubs.insert(0, scrub(first));
        case
    }

    /// Returns a case that may leave nothing without its scrub.
    pub fn case_that_leaves_nothing(self, subject: &'static str, reason: &'static str) -> Case {
        Case {
            leaves_nothing: Some(reason),
            ..self.case(subject)
        }
    }
}
