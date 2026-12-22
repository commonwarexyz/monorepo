//! Property checks for consensus simulations.
//!
//! The generated scenario is private so new checks can be added behind the same entry point.

use arbitrary::{Arbitrary, Unstructured};
use simplex::{ConnectedPlan, Scheme};

pub mod multimmit;
pub mod simplex;

/// A generated scenario for exercising consensus invariants.
#[derive(Arbitrary, Debug)]
pub struct Plan(Scenario);

#[derive(Arbitrary, Debug)]
enum Scenario {
    Connected {
        #[arbitrary(with = connected_scheme)]
        scheme: Scheme,
        plan: ConnectedPlan,
    },
}

/// The schemes a generated connected scenario uses, in the order inputs select them. Schemes
/// added to [`Scheme`] later are not listed, so an input keeps selecting the same scheme.
#[derive(Arbitrary, Debug)]
enum ConnectedScheme {
    Ed25519,
    Secp256r1,
    MultisigMinPk,
    MultisigMinSig,
    ThresholdMinPk,
    ThresholdMinSig,
}

fn connected_scheme(u: &mut Unstructured<'_>) -> arbitrary::Result<Scheme> {
    Ok(match u.arbitrary()? {
        ConnectedScheme::Ed25519 => Scheme::Ed25519,
        ConnectedScheme::Secp256r1 => Scheme::Secp256r1,
        ConnectedScheme::MultisigMinPk => Scheme::MultisigMinPk,
        ConnectedScheme::MultisigMinSig => Scheme::MultisigMinSig,
        ConnectedScheme::ThresholdMinPk => Scheme::ThresholdMinPk,
        ConnectedScheme::ThresholdMinSig => Scheme::ThresholdMinSig,
    })
}

impl Plan {
    #[cfg(test)]
    const fn connected(scheme: Scheme, plan: ConnectedPlan) -> Self {
        Self(Scenario::Connected { scheme, plan })
    }

    /// Runs the generated scenario and asserts its invariants.
    pub fn run(self, _u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
        match self.0 {
            Scenario::Connected { scheme, plan } => plan.run(scheme),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Plan, Scenario};
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_invariants::minifuzz;
    use commonware_utils::test_rng;
    use rand_core::Rng as _;

    /// The scheme selector as it was when [`super::simplex::Scheme`] had these six schemes and
    /// the scenario drew it with its derived `Arbitrary`.
    #[derive(Arbitrary, Debug)]
    enum SixSchemes {
        Ed25519,
        Secp256r1,
        MultisigMinPk,
        MultisigMinSig,
        ThresholdMinPk,
        ThresholdMinSig,
    }

    #[derive(Arbitrary, Debug)]
    enum SixSchemeScenario {
        Connected {
            scheme: SixSchemes,
            plan: super::ConnectedPlan,
        },
    }

    /// An input selects the same scheme and plan, and consumes the same bytes, as with the
    /// six-scheme selector.
    #[test]
    fn test_connected_scheme_selection_unchanged() {
        const INPUTS: usize = 4096;
        const MAX_LEN: u64 = 64;
        let mut rng = test_rng();
        let mut inputs: Vec<Vec<u8>> = (0..INPUTS)
            .map(|_| {
                let mut bytes = vec![0u8; (rng.next_u64() % MAX_LEN) as usize];
                rng.fill_bytes(&mut bytes);
                bytes
            })
            .collect();
        // Selector bytes at each boundary between two schemes
        for boundary in 0..=6u64 {
            let selector = ((boundary << 32) / 6).min(u64::from(u32::MAX)) as u32;
            for selector in [
                selector.saturating_sub(1),
                selector,
                selector.saturating_add(1),
            ] {
                let mut bytes = vec![0u8; 4];
                bytes.extend(selector.to_le_bytes());
                bytes.extend([0u8; 16]);
                inputs.push(bytes);
            }
        }

        for bytes in inputs {
            let mut new = Unstructured::new(&bytes);
            let mut old = Unstructured::new(&bytes);
            let plan = Plan::arbitrary(&mut new);
            let scenario = SixSchemeScenario::arbitrary(&mut old);
            assert_eq!(new.len(), old.len(), "{bytes:?}");
            match (plan, scenario) {
                (
                    Ok(Plan(Scenario::Connected { scheme, plan })),
                    Ok(SixSchemeScenario::Connected {
                        scheme: old_scheme,
                        plan: old_plan,
                    }),
                ) => {
                    assert_eq!(
                        format!("{scheme:?}"),
                        format!("{old_scheme:?}"),
                        "{bytes:?}"
                    );
                    assert_eq!(format!("{plan:?}"), format!("{old_plan:?}"), "{bytes:?}");
                }
                (Err(_), Err(_)) => {}
                (new, old) => panic!("{bytes:?}: {new:?} != {old:?}"),
            }
        }
    }

    #[test]
    fn test_fuzz_plan() {
        minifuzz::Builder::default()
            .with_search_limit(8)
            .test(|u| u.arbitrary::<Plan>()?.run(u));
    }
}
