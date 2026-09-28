//! Consumer of marshal's total order.

use super::{Block, Mailbox};
use crate::gui::OrderedReporter;
use commonware_actor::Feedback;
use commonware_consensus::{
    Reporter,
    multimmit::{marshal::Update, types::BlockRef},
};
use commonware_cryptography::Digestible as _;
use commonware_runtime::Clock;
use commonware_utils::Acknowledgement as _;

/// Tells the application about each ordered block, then hands the block to the terminal UI or
/// acknowledges it directly.
pub struct OutputReporter<C> {
    application: Mailbox<C>,
    sink: Option<OrderedReporter>,
}

impl<C> Clone for OutputReporter<C> {
    fn clone(&self) -> Self {
        Self {
            application: self.application.clone(),
            sink: self.sink.clone(),
        }
    }
}

impl<C: Clock> OutputReporter<C> {
    /// Creates a reporter that feeds `application` and, when set, the terminal UI's `sink`.
    pub const fn new(application: Mailbox<C>, sink: Option<OrderedReporter>) -> Self {
        Self { application, sink }
    }
}

impl<C: Clock> Reporter for OutputReporter<C> {
    type Activity = Update<Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let activity = match activity {
            // The log has no batches to seal, so record boundaries carry nothing for it.
            Update::Boundary {
                acknowledgement, ..
            } => {
                acknowledgement.acknowledge();
                return Feedback::Ok;
            }
            block => block,
        };
        if let Update::Block { block, .. } = &activity {
            let header = block.inner().header();
            self.application.ordered(BlockRef::new(
                header.chain(),
                header.height(),
                block.digest(),
            ));
        }
        match &mut self.sink {
            Some(sink) => sink.report(activity),
            None => {
                if let Update::Block {
                    acknowledgement, ..
                } = activity
                {
                    acknowledgement.acknowledge();
                }
                Feedback::Ok
            }
        }
    }
}
