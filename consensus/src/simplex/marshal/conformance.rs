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
use std::time::Duration;

// The network and task scheduler draw from the runtime RNG. Pin the block timestamps
// independently so scheduling decisions cannot change the data written to storage.
struct Workload {
    standard: &'static [u64],
    coding: &'static [u64],
}

const fn shared(timestamps: &'static [u64]) -> Workload {
    Workload {
        standard: timestamps,
        coding: timestamps,
    }
}

const WORKLOADS: [Workload; 32] = [
    shared(&[
        4866586054261033474,
        1792382613889995765,
        11703901243574474657,
        3570480779374616615,
    ]),
    shared(&[3684546456337077810, 2516504390529686139]),
    Workload {
        standard: &[
            9568973623483703728,
            2223450216172123252,
            16017181646275658288,
            5000637491026707054,
        ],
        coding: &[
            9568973623483703728,
            12403435367441319984,
            16017181646275658288,
            5000637491026707054,
        ],
    },
    shared(&[
        16025861896371424792,
        17896582960421631593,
        6672566174904137224,
        17430874730650160209,
    ]),
    shared(&[
        18025741081365226854,
        18387976567611269066,
        11770660520065503121,
        4344081998815309582,
    ]),
    shared(&[
        2028747088201933355,
        14411220658620924201,
        16696612733923751434,
    ]),
    shared(&[3523343316260003476]),
    shared(&[14934684127871756454]),
    shared(&[7996786807033338279]),
    shared(&[11460252363632370267]),
    shared(&[1779530926052699552, 9902454153785978949]),
    shared(&[
        7565365902967179446,
        3330446828866382543,
        14891303292382151914,
    ]),
    shared(&[4816349068821925369, 12839026793322296943]),
    shared(&[
        15017585938986429160,
        12349800859220605935,
        1982918978303041584,
        6592123813947871920,
    ]),
    Workload {
        standard: &[
            7990134390917687330,
            2950824688744004915,
            16965757652309910600,
        ],
        coding: &[
            7990134390917687330,
            17854197862115798891,
            16965757652309910600,
        ],
    },
    shared(&[
        893369310186624910,
        8580187694601561956,
        10910595901322377745,
        12233780653145576856,
    ]),
    shared(&[10408866684167998776]),
    shared(&[13550324620076878466, 17495161336408279646]),
    shared(&[
        17965467483025900110,
        8936676961175405490,
        16337210356254456170,
    ]),
    shared(&[10088447220966305615, 7276994287221870803]),
    shared(&[9265587588357127634]),
    Workload {
        standard: &[
            12764494672382279885,
            17878734048305361569,
            17059803971059632986,
            8719567269451819786,
        ],
        coding: &[
            12764494672382279885,
            3381133087647773925,
            17059803971059632986,
            8719567269451819786,
        ],
    },
    shared(&[
        7671482423119108312,
        6282123115720965560,
        5184044320437153481,
        1478717926521864846,
    ]),
    shared(&[
        7906164991271061676,
        7167120803707311119,
        12921242741780241542,
    ]),
    shared(&[
        14366555677135703646,
        1484475386659445836,
        9953749097068767962,
    ]),
    shared(&[15437780132826586556, 8653735211714002082]),
    shared(&[18041372147574190520]),
    shared(&[16836538591646083384]),
    shared(&[12701412678134575529]),
    Workload {
        standard: &[8791202732271251807, 6420550966937601079],
        coding: &[8791202732271251807, 4511274457452484216],
    },
    shared(&[3808989251762106760]),
    shared(&[
        2413336541885301574,
        18255247771327173566,
        1279737676081645914,
        4584046499185396174,
    ]),
];
const CASES: usize = WORKLOADS.len();

struct StandardStorageConformance;
struct CodingStorageConformance;

impl Conformance for StandardStorageConformance {
    async fn commit(seed: u64) -> Vec<u8> {
        marshal_commit::<StandardHarness>(seed, WORKLOADS[seed as usize].standard)
    }
}

impl Conformance for CodingStorageConformance {
    async fn commit(seed: u64) -> Vec<u8> {
        marshal_commit::<CodingHarness>(seed, WORKLOADS[seed as usize].coding)
    }
}

fn marshal_commit<H: TestHarness>(seed: u64, timestamps: &[u64]) -> Vec<u8> {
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
        for (i, &timestamp) in timestamps.iter().enumerate() {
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
