//! Trace context of inputs the core has admitted but not yet consumed.

use super::{
    TraceContext,
    metrics::{ViewProofKind, ViewProofSource},
};
use crate::multimmit::machine::{CoreError, InputTicket};
use std::collections::BTreeMap;
use tracing::Span;

/// Per-ticket trace context for inputs staged in the core.
#[derive(Default)]
pub(crate) struct Correlation {
    /// Trace context of each staged input, retained until the core consumes its ticket.
    inputs: BTreeMap<InputTicket, TraceContext>,
}

impl Correlation {
    /// Binds the trace context of a newly staged input to its ticket.
    pub(crate) fn track(
        &mut self,
        ticket: InputTicket,
        context: TraceContext,
    ) -> Result<(), CoreError> {
        if self.inputs.insert(ticket, context).is_some() {
            return Err(CoreError::SchedulerInvariant);
        }
        Ok(())
    }

    /// Labels a staged resolution input with the view proof it carries.
    pub(crate) fn resolved(
        &mut self,
        ticket: InputTicket,
        kind: ViewProofKind,
    ) -> Result<(), CoreError> {
        self.inputs
            .get_mut(&ticket)
            .ok_or(CoreError::SchedulerInvariant)?
            .view_proof = Some((ViewProofSource::Resolver, kind));
        Ok(())
    }

    /// Returns the trace context of a staged input.
    pub(crate) fn context(&self, ticket: InputTicket) -> Result<TraceContext, CoreError> {
        self.inputs
            .get(&ticket)
            .cloned()
            .ok_or(CoreError::SchedulerInvariant)
    }

    /// Replaces the processing span of a staged input.
    pub(crate) fn respan(&mut self, ticket: InputTicket, span: Span) -> Result<(), CoreError> {
        self.inputs
            .get_mut(&ticket)
            .ok_or(CoreError::SchedulerInvariant)?
            .span = span;
        Ok(())
    }

    /// Forgets an input whose final chunk the core consumed.
    pub(crate) fn consumed(&mut self, ticket: InputTicket) -> Result<(), CoreError> {
        self.inputs
            .remove(&ticket)
            .map(drop)
            .ok_or(CoreError::SchedulerInvariant)
    }
}
