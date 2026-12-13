#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{clog::Clogged, ingress};
    use commonware_consensus_fuzz_marshal::marshal::{
        MarshalTwinsInput, fuzz_marshal_standard_twins,
    };
    use libfuzzer_sys::fuzz_target;

    // RD-2 is checked ([ingress::checked]): no honest node drops a decoded
    // message at a full ingress mailbox. Its precondition holds here. The only
    // such mailbox is the buffered broadcast engine's, which handles each block
    // without waiting on the network. Blocks come only from leaders, about one
    // per view through the simulated network's quota, far below the mailbox's
    // capacity.
    // The twin secondary sends no blocks, and the clog layer releases what it
    // holds paced, one message per poll.
    fuzz_target!(|input: Clogged<MarshalTwinsInput>| {
        ingress::checked(|| input.run(fuzz_marshal_standard_twins));
    });
}
