//! Marshal storage conformance tests.

use super::{
    core::Processed,
    mocks::{
        application::Application,
        harness::{
            self, CodingHarness, NAMESPACE, NUM_VALIDATORS, QUORUM, StandardHarness, TestHarness,
            V, ValidatorHandle, ValidatorSetup,
        },
    },
};
use crate::{
    simplex::{scheme::bls12381_threshold::vrf as bls12381_threshold_vrf, types::Proposal},
    types::{Epoch, Height, Round, View},
};
use commonware_conformance::{Conformance, conformance_tests};
use commonware_cryptography::certificate::{ConstantProvider, mocks::Fixture};
use commonware_runtime::{Clock, Runner, Supervisor as _, deterministic};
use commonware_utils::NZUsize;
use rand::{Rng as _, SeedableRng as _};
use rand_chacha::ChaCha12Rng;
use std::time::Duration;

const CASES: usize = 32;

// Each storage fixture fixes the block count and the timestamp of each block.
// A row lists the starting 32-bit word of each timestamp in that seed's ChaCha12
// stream. Seeking directly keeps the fixture independent of scheduler draws.
const STANDARD: [&[u8]; CASES] = [
    &[100, 107, 114, 120],
    &[101, 111],
    &[101, 107, 114, 121],
    &[102, 109, 117, 123],
    &[102, 108, 115, 121],
    &[102, 109, 117],
    &[105],
    &[101],
    &[100],
    &[101],
    &[102, 109],
    &[100, 110, 117],
    &[102, 110],
    &[101, 109, 116, 124],
    &[101, 108, 116],
    &[102, 109, 115, 122],
    &[105],
    &[100, 106],
    &[103, 112, 119],
    &[101, 109],
    &[100],
    &[103, 110, 116, 123],
    &[101, 110, 116, 125],
    &[102, 108, 114],
    &[102, 110, 117],
    &[103, 109],
    &[102],
    &[101],
    &[102],
    &[100, 106],
    &[102],
    &[101, 107, 114, 121],
];

const CODING: [&[u8]; CASES] = {
    let mut words = STANDARD;
    words[2] = &[101, 108, 114, 121];
    words[14] = &[101, 109, 116];
    words[21] = &[103, 109, 116, 123];
    words[29] = &[100, 105];
    words
};

struct StandardStorageConformance;
struct CodingStorageConformance;

impl Conformance for StandardStorageConformance {
    async fn commit(seed: u64) -> Vec<u8> {
        marshal_commit::<StandardHarness>(seed, STANDARD[seed as usize])
    }
}

impl Conformance for CodingStorageConformance {
    async fn commit(seed: u64) -> Vec<u8> {
        marshal_commit::<CodingHarness>(seed, CODING[seed as usize])
    }
}

fn marshal_commit<H: TestHarness>(seed: u64, timestamp_words: &[u8]) -> Vec<u8> {
    // Storage mutations take effect in call order, so the audit pins the storage format rather
    // than one of the orders in which pending mutations may land.
    let runner = deterministic::Runner::new(
        deterministic::Config::default()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(30)))
            .with_storage_fault_config(deterministic::FaultConfig::in_call_order()),
    );
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = harness::setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let validator = participants[0].clone();
        let provider = ConstantProvider::new(schemes[0].clone());
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let setup = H::setup_validator_with(
            context.child("validator"),
            &mut oracle,
            validator,
            provider,
            NZUsize!(1),
            application,
        )
        .await;

        assert_eq!(setup.application.acknowledged().await, Height::zero());
        wait_processed(&mut context, &setup, Height::zero()).await;

        let mut handle = ValidatorHandle::<H> {
            mailbox: setup.mailbox.clone(),
            extra: setup.extra.clone(),
        };
        let mut peers = Vec::<ValidatorHandle<H>>::new();
        let mut parent = H::genesis_block(NUM_VALIDATORS as u16);

        // Generate the fixture's blocks without consuming the runtime RNG.
        let mut rng = ChaCha12Rng::seed_from_u64(seed);
        for (i, &word) in timestamp_words.iter().enumerate() {
            rng.set_word_pos(word.into());
            let timestamp = rng.next_u64();
            let height = Height::new(i as u64 + 1);
            let round = Round::new(Epoch::zero(), View::new(height.get()));
            let parent_view = height
                .previous()
                .map_or(View::zero(), |h| View::new(h.get()));
            let block = H::make_test_block(
                H::digest(&parent),
                H::commitment(&parent),
                height,
                timestamp,
                NUM_VALIDATORS as u16,
            );
            H::verify(&mut handle, round, &block, &mut peers).await;

            let proposal = Proposal::new(round, parent_view, H::commitment(&block));
            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            let mut mailbox = setup.mailbox.clone();
            H::report_finalization(&mut mailbox, finalization).await;

            assert_eq!(setup.application.acknowledged().await, height);
            wait_processed(&mut context, &setup, height).await;
            parent = block;
        }

        setup.actor_handle.abort();
        let _ = setup.actor_handle.await;
        context.storage_audit().to_vec()
    })
}

async fn wait_processed<H: TestHarness>(
    context: &mut deterministic::Context,
    setup: &ValidatorSetup<H>,
    height: Height,
) {
    loop {
        if setup.mailbox.get_processed().await.map(Processed::height) == Some(height) {
            break;
        }
        context.sleep(Duration::from_millis(1)).await;
    }
}

conformance_tests! {
    StandardStorageConformance => CASES,
    CodingStorageConformance => CASES,
}
