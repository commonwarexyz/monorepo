//! Machine construction under extreme profile bounds.

use crate::multimmit::{
    config::{Error as ConfigError, Profile, Role, Tuning},
    machine::{CoreState, reducer::machine::Machine, testing::fixtures::TestConfig},
    mocks::FnDsa,
};
use commonware_cryptography::Sha256;
use std::num::NonZeroUsize;

#[test]
fn extreme_accepted_artifact_ceiling_does_not_preallocate_scratch() {
    let protocol = TestConfig::new(6).depth(1).extensions(0).build();
    let tuning = |limit| Tuning {
        max_artifact_bytes: NonZeroUsize::new(limit),
        ..Tuning::default()
    };
    let Err(ConfigError::ArtifactByteLimitTooLarge { max, .. }) =
        Profile::new::<FnDsa>(protocol.clone(), Role::Observer, tuning(usize::MAX))
    else {
        panic!("a profile must reject an overflowing artifact ceiling");
    };
    let profile = Profile::new::<FnDsa>(protocol, Role::Observer, tuning(max))
        .expect("a profile must accept the largest artifact ceiling as a bound");

    // The core derives its lane byte budgets from the largest accepted ceiling without overflow.
    CoreState::<Sha256, FnDsa>::fresh(profile.clone()).expect("core lane budgets must fit");
    let machine = Machine::<Sha256, FnDsa>::new(profile);
    assert!(machine.store.id_scratch.is_empty());
    assert_eq!(machine.store.id_scratch.capacity(), 0);
}
