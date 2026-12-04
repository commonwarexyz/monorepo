//! Control SQEs: entries that reference no userspace memory or descriptor.
//!
//! An operation SQE comes from a request through `Waiters::stage`, and its
//! slot keeps everything it references until that SQE's own CQE. A control
//! SQE carries nothing the kernel could access after the push, so it needs
//! no owner and its CQE retires nothing. [`Control`] is closed. Its only
//! production constructor is [`Control::cancel`], an async cancel that acts
//! on a request by its tag and posts no CQE when it succeeds. A failed one
//! posts a CQE with the reserved tag [`CANCEL`], which the driver matches
//! before it looks up a waiter.
//!
//! The ring's futex wait is not a [`Control`] SQE. It names the worker's
//! futex word, so the driver stages it itself, under a keepalive of that
//! word.

use crate::iouring::engine::{
    sys::{SqueueEntry, SqueueFlags, SubmissionQueue},
    waiter::{CANCEL, WaiterId},
};

/// An entry that references no userspace memory or descriptors.
pub(super) struct Control(SqueueEntry);

impl Control {
    /// Cancel an operation by its tag. Only the target's CQE can retire it,
    /// so a successful cancellation posts no CQE of its own, and a failed
    /// one posts a CQE with the [`CANCEL`] tag.
    #[inline]
    pub(super) const fn cancel(id: WaiterId) -> Self {
        Self(
            SqueueEntry::async_cancel(id.user_data())
                .with_flags(SqueueFlags::SKIP_SUCCESS)
                .with_user_data(CANCEL),
        )
    }

    /// Build a control entry that posts a CQE without issuing I/O.
    #[cfg(test)]
    pub(super) const fn nop() -> Self {
        Self(SqueueEntry::nop().with_user_data(CANCEL))
    }

    /// Stage the entry. The underlying push panics if the queue is full.
    #[inline]
    pub(super) fn push(self, submission: &mut SubmissionQueue<'_>) {
        // SAFETY: AsyncCancel matches operations by their user_data value.
        // Neither it nor NOP references userspace memory or a descriptor.
        unsafe { submission.push(&self.0) };
    }
}
