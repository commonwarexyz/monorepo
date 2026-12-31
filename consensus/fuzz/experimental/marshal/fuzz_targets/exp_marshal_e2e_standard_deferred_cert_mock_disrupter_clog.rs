#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_core::{SimplexCertificateMock, ingress};
    use commonware_consensus_fuzz_marshal::marshal::{
        FramedCloggedDisrupter, fuzz_marshal_standard_disrupter,
    };
    use libfuzzer_sys::fuzz_target;

    // RD-2 is checked ([ingress::checked]): no honest node drops a decoded
    // message at a full ingress mailbox. Its precondition holds here. The only
    // such mailbox is the buffered broadcast engine's, which handles each block
    // without waiting on the network. Blocks come only from leaders, about one
    // per view through the simulated network's quota, far below the mailbox's
    // capacity.
    // The disrupter sends no blocks, and the clog layer releases what it holds
    // paced, at most four messages at one instant.
    fuzz_target!(|input: FramedCloggedDisrupter| {
        ingress::checked(|| {
            input
                .into_inner()
                .run(fuzz_marshal_standard_disrupter::<SimplexCertificateMock>)
        });
    });
}
