//! Bind both key families to the same authenticated roster before signing.

use super::{Context, Scheme, label, profile, valid_profile};
use crate::{
    simplex::scheme::wots_c::fallback::{self, Policy},
    types::Epoch,
};
use bytes::BufMut;
use commonware_codec::{Buf, Error, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{PublicKey, Signer, certificate::Roster};
use commonware_cryptography_slh_dsa::{PrivateKey, SlhDsaSha2_128s};
use commonware_cryptography_wots_c::{
    SEED_LEN, Variant,
    consensus::{
        EpochConfig, EpochRoots, EpochTree,
        quasi::{DecisionRows, DecisionTree, VoteRows},
    },
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Participant,
    ordered::{BiMap, Map},
};
use std::{fmt::Debug, marker::PhantomData, num::NonZeroU32, sync::Arc};

const REGISTRATION: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_REGISTRATION";

/// Identity signature over both arrays in their canonical subtree order.
/// The verifying [Config] supplies the epoch, layouts and ordered roster.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Registration<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig> {
    wots: EpochRoots<V, E>,
    decisions: EpochRoots<V, Q>,
    signature: P::Signature,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig> Registration<P, V, E, Q> {
    fn message(
        profile: &[u8; 32],
        identity: &P,
        wots: &EpochRoots<V, E>,
        decisions: &EpochRoots<V, Q>,
    ) -> Vec<u8> {
        let mut bytes =
            Vec::with_capacity(32 + P::SIZE + EpochRoots::<V, E>::SIZE + EpochRoots::<V, Q>::SIZE);
        bytes.extend_from_slice(profile);
        identity.write(&mut bytes);
        wots.write(&mut bytes);
        decisions.write(&mut bytes);
        bytes
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig> Write for Registration<P, V, E, Q> {
    fn write(&self, buf: &mut impl BufMut) {
        self.wots.write(buf);
        self.decisions.write(buf);
        self.signature.write(buf);
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig> FixedSize
    for Registration<P, V, E, Q>
{
    const SIZE: usize = EpochRoots::<V, E>::SIZE + EpochRoots::<V, Q>::SIZE + P::Signature::SIZE;
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig> Read for Registration<P, V, E, Q> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        Ok(Self {
            wots: EpochRoots::read(buf)?,
            decisions: EpochRoots::read(buf)?,
            signature: P::Signature::read(buf)?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig> arbitrary::Arbitrary<'a>
    for Registration<P, V, E, Q>
where
    P::Signature: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            wots: u.arbitrary()?,
            decisions: u.arbitrary()?,
            signature: u.arbitrary()?,
        })
    }
}

/// One validator's private trees. Install them in a single voter per epoch.
pub struct SigningKeys<V: Variant, E: EpochConfig, Q: EpochConfig> {
    wots: EpochTree<V, E>,
    decisions: DecisionTree<V, Q>,
}

/// The immutable inputs to epoch key generation and registration.
#[derive(Clone)]
pub struct Config<
    P: PublicKey,
    V: Variant,
    E: EpochConfig,
    Q: EpochConfig,
    K: Signer + Debug = PrivateKey<SlhDsaSha2_128s>,
> {
    epoch: Epoch,
    keys: BiMap<P, K::PublicKey>,
    profile: [u8; 32],
    _marker: PhantomData<(V, E, Q)>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, K: Signer + Debug>
    Config<P, V, E, Q, K>
{
    /// Fixes the ordered identities and fallback keys. Use a distinct base
    /// namespace for each network and fallback suite.
    pub fn new(base: &[u8], epoch: Epoch, keys: BiMap<P, K::PublicKey>) -> Option<Self> {
        let participants = NonZeroU32::new(keys.len().try_into().ok()?)?;
        if !valid_profile::<E, Q>(participants) {
            return None;
        }
        let profile = profile::<V, E, Q>(base, epoch, &fallback::key_commitment(&keys));
        Some(Self {
            epoch,
            keys,
            profile,
            _marker: PhantomData,
        })
    }

    /// Derives two independent trees from a fresh secret epoch seed. Keep the
    /// seed for recovery and never reuse it with a different configuration.
    pub fn prepare(
        &self,
        identity: &P,
        seed: [u8; SEED_LEN],
        strategy: &impl Strategy,
    ) -> Option<SigningKeys<V, E, Q>> {
        let index = Participant::from_usize(self.keys.position(identity)?);
        Some(SigningKeys {
            wots: EpochTree::build_parallel(seed, label(&self.profile, index, 0), strategy),
            decisions: DecisionTree::build(seed, label(&self.profile, index, 1), strategy),
        })
    }

    /// Signs both root arrays for the identity that owns the prepared trees.
    pub fn register<S: Signer<PublicKey = P, Signature = P::Signature>>(
        &self,
        signer: &S,
        keys: &SigningKeys<V, E, Q>,
    ) -> Option<Registration<P, V, E, Q>> {
        let identity = signer.public_key();
        let wots = keys.wots.roots();
        let decisions = keys.decisions.roots();
        if !self.matches(&identity, &wots, decisions) {
            return None;
        }
        let message =
            Registration::<P, V, E, Q>::message(&self.profile, &identity, &wots, decisions);
        Some(Registration {
            wots,
            decisions: decisions.clone(),
            signature: signer.sign(REGISTRATION, &message),
        })
    }

    fn matches(&self, identity: &P, wots: &EpochRoots<V, E>, decisions: &EpochRoots<V, Q>) -> bool {
        self.keys.position(identity).is_some_and(|i| {
            let index = Participant::from_usize(i);
            wots.label == label(&self.profile, index, 0)
                && decisions.label == label(&self.profile, index, 1)
        })
    }

    /// Checks the registration signature and both assigned signer labels.
    pub fn verify(&self, identity: &P, registration: &Registration<P, V, E, Q>) -> bool {
        let Registration {
            wots,
            decisions,
            signature,
        } = registration;
        self.matches(identity, wots, decisions)
            && identity.verify(
                REGISTRATION,
                &Registration::<P, V, E, Q>::message(&self.profile, identity, wots, decisions),
                signature,
            )
    }

    /// Validates the complete registry and commits to its two tables in roster order.
    pub fn committee(
        self,
        registrations: Map<P, Registration<P, V, E, Q>>,
        strategy: &impl Strategy,
    ) -> Option<Committee<P, V, E, Q, K>> {
        // Every assigned index must denote the same identity for all three schemes.
        if registrations.keys() != self.keys.keys() {
            return None;
        }
        let mut wots = Vec::with_capacity(registrations.len());
        let mut decisions = Vec::with_capacity(registrations.len());
        for (identity, registration) in registrations {
            if !self.verify(&identity, &registration) {
                return None;
            }
            wots.push((identity, registration.wots));
            decisions.push(registration.decisions);
        }

        // The same row commitments authenticate full votes and standalone light proofs.
        let wots = BiMap::try_from(wots).ok()?;
        let votes = VoteRows::new(&wots, strategy)?;
        let decisions = DecisionRows::new(decisions, strategy)?;
        let checkpoint = (
            votes.commitment(),
            decisions.root(),
            fallback::key_commitment(&self.keys),
        );
        let context = Context::new(self.epoch, self.profile, checkpoint);
        Some(Committee {
            registry: Arc::new(Registry {
                context,
                votes,
                decisions,
            }),
            wots,
            keys: self.keys,
        })
    }
}

#[derive(Debug)]
pub(super) struct Registry<V: Variant, E: EpochConfig, Q: EpochConfig> {
    pub(super) context: Context,
    pub(super) votes: VoteRows<V, E>,
    pub(super) decisions: DecisionRows<V, Q>,
}

/// A validated epoch registry ready to install in a signer or full verifier.
#[derive(Clone)]
pub struct Committee<
    P: PublicKey,
    V: Variant,
    E: EpochConfig,
    Q: EpochConfig,
    K: Signer + Debug = PrivateKey<SlhDsaSha2_128s>,
> {
    registry: Arc<Registry<V, E, Q>>,
    wots: BiMap<P, EpochRoots<V, E>>,
    keys: BiMap<P, K::PublicKey>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, K: Signer + Debug>
    Committee<P, V, E, Q, K>
{
    /// Opens a signer only when all three private keys match one registered identity.
    pub fn signer(self, local: SigningKeys<V, E, Q>, fallback: K) -> Option<Scheme<P, V, E, Q, K>> {
        let ctx = &self.registry.context;
        let inner = fallback::Scheme::signer(
            &ctx.namespace,
            ctx.epoch,
            Policy::Assigned,
            self.wots,
            self.keys,
            local.wots,
            fallback,
        )?;
        let signer = inner.me()?.signer()?;
        if self.registry.decisions.registration(signer.into())? != local.decisions.roots() {
            return None;
        }
        Some(Scheme {
            inner,
            registry: self.registry,
            local: Some(Arc::new(local.decisions)),
        })
    }

    /// Opens a full verifier without retaining signing material.
    pub fn verifier(self) -> Scheme<P, V, E, Q, K> {
        let ctx = &self.registry.context;
        let inner = fallback::Scheme::verifier(
            &ctx.namespace,
            ctx.epoch,
            Policy::Assigned,
            self.wots,
            self.keys,
        )
        .expect("validated roster and assigned layout");
        Scheme {
            inner,
            registry: self.registry,
            local: None,
        }
    }
}
