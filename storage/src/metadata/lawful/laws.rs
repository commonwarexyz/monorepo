#[path = "laws/inputs.rs"]
pub(crate) mod inputs;
// The Lean bridge also calls these predicates on observations from the model.
#[cfg_attr(feature = "fuzzing", allow(dead_code))]
#[path = "laws/terms.rs"]
pub(crate) mod terms;

use super::environment::harness;
#[cfg(any(test, lawful))]
use super::environment::model::Completion;

/// **A fresh store is empty.** (Safety and liveness.) Enumeration, lookup,
/// mutable lookup and removal all witness absence.
pub(crate) fn metadata_created(input: &inputs::MetadataCreated) -> bool {
    matches!(harness::create(input.key), Some((0, false, false, false)))
}

/// **Completion preserves crash states.** Every candidate disk possible after
/// completion was already possible while the request was pending. This lets
/// a crash invariant survive completion without inspecting the reply.
#[cfg(any(test, lawful))]
pub(crate) fn completion_preserves_crash_states<Disk, Request: Completion<Disk>>(
    input: &inputs::Crash<Disk, Request>,
) -> bool {
    let request = &input.request;
    if !request.well_formed(&input.disk) || !request.stays_within(&input.disk) {
        return true;
    }
    let after = request.complete(&input.disk);
    !request.crash_state(&after, false, &input.candidate)
        || request.crash_state(&input.disk, true, &input.candidate)
}
