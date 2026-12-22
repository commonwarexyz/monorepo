//! Per-epoch WOTS+C committees for the local demo.
//!
//! Each node can derive every tree from public inputs. Use this only for a demo.
//! A deployed network must keep seeds private and authenticate each validator's roots.

use crate::{
    config::{Era, Plan},
    keys::{SlhPrivateKey, SlhPublicKey},
    types::PublicKey,
};
use commonware_consensus::{
    simplex::scheme::wots_c::fallback::{self, Policy},
    types::Epoch,
};
use commonware_cryptography::{
    Blake3, Hasher as _,
    certificate::{Provider, Scoped, UnboundedCodec as _},
};
use commonware_cryptography_wots_c::{
    LABEL_LEN, TreeLayout, WotsCBlake3W256Balanced, consensus::EpochTree,
};
use commonware_utils::{TryFromIterator as _, ordered::BiMap, sync::Mutex};
use std::sync::Arc;

const NAMESPACE: &[u8] = b"_COMMONWARE_EXAMPLES_UPGRADE_WOTS_C_BLAKE3_SLH_DSA_SHA2_128F";

// Two one-time keys per view. After view 64, SLH-DSA lets the epoch finish
// even if repeated timeouts have advanced the view without producing blocks.
type Layout = TreeLayout<4, 5>;
type Tree = EpochTree<WotsCBlake3W256Balanced, Layout>;

/// Simplex signs with WOTS+C under the roots registered for this epoch.
pub type Scheme = fallback::Scheme<PublicKey, WotsCBlake3W256Balanced, Layout, SlhPrivateKey>;

/// Supplies the current engine and marshal with the same committee. Historical
/// verification reconstructs the roots from the run, validator and epoch.
#[derive(Clone)]
pub struct Committees(Arc<State>);

struct State {
    plan: Plan,
    roster: BiMap<PublicKey, SlhPublicKey>,
    local: Option<(PublicKey, SlhPrivateKey)>,
    latest: Mutex<Option<(Epoch, Arc<Scheme>)>>,
}

impl Committees {
    pub(crate) fn new(
        plan: Plan,
        roster: BiMap<PublicKey, SlhPublicKey>,
        name: PublicKey,
        key: SlhPrivateKey,
    ) -> Self {
        let local = roster.get_value(&name).map(|_| (name, key));
        Self(Arc::new(State {
            plan,
            roster,
            local,
            latest: Mutex::new(None),
        }))
    }

    /// The orchestrator starts one voter per epoch. Only that voter signs, and it
    /// recovers its spent slots from the epoch's journal before releasing a vote.
    pub(crate) fn scheme(&self, epoch: Epoch) -> Arc<Scheme> {
        let state = &self.0;
        let mut latest = state.latest.lock();
        if let Some((cached, scheme)) = latest.as_ref()
            && *cached == epoch
        {
            return scheme.clone();
        }

        // Register a distinct tree per validator. Keep only the local signing tree.
        let run = state.plan.wots_c_run().expect("WOTS+C requires a run id");
        let mut local = None;
        let roots = BiMap::try_from_iter(state.roster.keys().iter().map(|name| {
            let seed = Blake3::hash(&[
                NAMESPACE,
                &run.to_be_bytes(),
                name.as_ref(),
                &epoch.get().to_be_bytes(),
            ]);
            let mut label = [0; LABEL_LEN];
            label.copy_from_slice(&Blake3::hash(&[seed.as_ref()])[..LABEL_LEN]);
            let tree = Tree::build(seed.0, label);
            let roots = tree.roots();
            if let Some((me, key)) = &state.local
                && me == name
            {
                local = Some((tree, key.clone()));
            }
            (name.clone(), roots)
        }))
        .expect("validator roots must be distinct");

        // Observers verify votes under the same roots without a signing tree.
        let roster = state.roster.clone();
        let scheme = match local {
            Some((tree, key)) => {
                Scheme::signer(NAMESPACE, epoch, Policy::Assigned, roots, roster, tree, key)
            }
            None => Scheme::verifier(NAMESPACE, epoch, Policy::Assigned, roots, roster),
        }
        .expect("the signing tree and SLH-DSA key must name the same validator");

        // A historical read must not displace the active epoch.
        let scheme = Arc::new(scheme);
        if latest.as_ref().is_none_or(|(cached, _)| *cached < epoch) {
            *latest = Some((epoch, scheme.clone()));
        }
        scheme
    }
}

impl Provider for Committees {
    type Scope = Epoch;
    type Verifier = Scheme;

    fn scoped(&self, epoch: Epoch) -> Option<Scoped<Scheme>> {
        (self.0.plan.era(epoch) == Era::WotsC).then(|| Scoped::full(self.scheme(epoch)))
    }

    fn certificate_codec_config_unbounded(&self) -> usize {
        Scheme::certificate_codec_config_unbounded()
    }
}
