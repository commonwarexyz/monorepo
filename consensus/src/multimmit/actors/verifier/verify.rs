//! Check one verification job and return a verdict for each item in order.
//!
//! DA votes first pass a structural check. A conflict requires two valid signatures before
//! the verifier can report equivocation. The verifier authenticates the other artifacts in a
//! batch and checks the ancestry of the votes in each V-QC and L-QC. The machine rejects a
//! completion if its generation, item count, or ticket order differs from the job.

use crate::{
    multimmit::{
        algebra::{ValidatedLqc, ValidatedVqc, validate_lqc, validate_vqc_with_votes},
        machine::{Verdict, VerificationCompletion, VerificationItem, VerifyJob},
        scheme::{CertificateVotes, Generic, Scheme, Verified},
        types::{Artifact, CodecConfig, DaVote},
    },
    types::{Attributable as _, Participant},
};
use commonware_cryptography::{Digest, Hasher};
use commonware_parallel::Strategy;
use commonware_utils::Array;
use rand_core::CryptoRng;
use std::sync::Arc;

/// An invalid item yields `Err`. Only an authenticated V-QC or L-QC returns expanded votes.
type Authentication<H> = Result<Option<CertificateVotes<<H as Hasher>::Digest>>, ()>;

/// Derivations a job returns with its verdicts, each keyed by item index.
struct Derivations<S: Scheme, H: Hasher> {
    vqcs: Vec<(usize, ValidatedVqc<H::Digest>)>,
    lqcs: Vec<(usize, ValidatedLqc<S, H::Digest>)>,
    da_equivocators: Vec<(usize, Participant)>,
}

/// Executes `job` and returns its completion.
///
/// V-QC and L-QC verdicts also require a coherent application-block ancestry transcript.
pub(crate) fn verify<H, P, S>(
    job: &VerifyJob<S, H::Digest>,
    rng: &mut impl CryptoRng,
    scheme: &Generic<S>,
    strategy: &impl Strategy,
) -> VerificationCompletion<S, H::Digest>
where
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
{
    let verdicts = batch_verdicts::<H, P, S>(core::slice::from_ref(job), rng, scheme, strategy);
    complete::<H, P, S>(job, verdicts.into_iter(), rng, scheme, strategy)
}

/// Pools cryptographic checks across jobs. Ticket indices, derivations and DA conflicts
/// belong to the originating job and are evaluated only against that job's inputs.
pub(super) fn verify_many<H, P, S>(
    jobs: &[VerifyJob<S, H::Digest>],
    rng: &mut impl CryptoRng,
    scheme: &Generic<S>,
    strategy: &impl Strategy,
) -> Vec<VerificationCompletion<S, H::Digest>>
where
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
{
    let mut verdicts = batch_verdicts::<H, P, S>(jobs, rng, scheme, strategy).into_iter();
    jobs.iter()
        .map(|job| {
            let results = verdicts.by_ref().take(job.items().len());
            complete::<H, P, S>(job, results, rng, scheme, strategy)
        })
        .collect()
}

fn complete<H, P, S>(
    job: &VerifyJob<S, H::Digest>,
    authentications: impl Iterator<Item = Authentication<H>>,
    rng: &mut impl CryptoRng,
    scheme: &Generic<S>,
    strategy: &impl Strategy,
) -> VerificationCompletion<S, H::Digest>
where
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
{
    let items = job.items();
    let mut derivations = Derivations::<S, H> {
        vqcs: Vec::new(),
        lqcs: Vec::new(),
        da_equivocators: Vec::new(),
    };
    let verdicts = authentications
        .zip(items)
        .enumerate()
        .map(|(index, (authentication, item))| {
            let Ok(votes) = authentication else {
                return Verdict::new(item.ticket(), false);
            };
            let valid = match item.artifact() {
                Artifact::DaVote(vote) => {
                    if let Some(signer) = da_equivocator(
                        &mut *rng,
                        scheme,
                        vote,
                        item.known(),
                        &items[..index],
                        strategy,
                    ) {
                        derivations.da_equivocators.push((index, signer));
                    }
                    true
                }
                artifact => validate_certificate(
                    scheme.codec_config(),
                    index,
                    artifact,
                    votes,
                    &mut derivations,
                ),
            };
            Verdict::new(item.ticket(), valid)
        })
        .collect();
    VerificationCompletion::with_validated(
        job.issued(),
        verdicts,
        derivations.vqcs,
        derivations.lqcs,
        derivations.da_equivocators,
    )
}

/// Checks all items in job order.
///
/// The producer verifies the assembled DA certificate. If that signature check fails, it
/// verifies the votes individually to identify invalid shares. Checking just the structure
/// here avoids verifying each share twice on the successful path.
fn batch_verdicts<H, P, S>(
    jobs: &[VerifyJob<S, H::Digest>],
    rng: &mut impl CryptoRng,
    scheme: &Generic<S>,
    strategy: &impl Strategy,
) -> Vec<Authentication<H>>
where
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
{
    let count = jobs.iter().map(|job| job.items().len()).sum();
    let mut valid = Vec::with_capacity(count);
    let mut batched = Vec::with_capacity(count);
    let mut artifacts = Vec::with_capacity(count);
    let mut known = Vec::with_capacity(count);
    for (index, item) in jobs.iter().flat_map(VerifyJob::items).enumerate() {
        if let Artifact::DaVote(vote) = item.artifact() {
            valid.push(scheme.precheck_da_vote(vote).then_some(None).ok_or(()));
            continue;
        }

        // The batch verdict replaces this placeholder.
        valid.push(Err(()));
        batched.push(index);
        artifacts.push(item.artifact());
        known.push(
            item.known()
                .iter()
                .filter_map(|artifact| match artifact.as_ref() {
                    Artifact::Vote(vote) => Some(Verified::Vote(vote)),
                    Artifact::NoVote(vote) => Some(Verified::NoVote(vote)),
                    Artifact::DaCertificate(certificate) => {
                        Some(Verified::DaCertificate(certificate))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>(),
        );
    }
    let known = known.iter().map(Vec::as_slice).collect::<Vec<_>>();
    if !artifacts.is_empty() {
        for (position, verdict) in scheme
            .verify_artifacts_expanded::<_, H, H::Digest>(rng, &artifacts, &known, strategy)
            .into_iter()
            .enumerate()
        {
            valid[batched[position]] = verdict;
        }
    }
    valid
}

/// DA votes can complete inline when there is no evidence to authenticate.
pub(super) fn structural_da_votes<S: Scheme, D: Digest>(job: &VerifyJob<S, D>) -> bool {
    let items = job.items();
    for (index, item) in items.iter().enumerate() {
        let Artifact::DaVote(vote) = item.artifact() else {
            return false;
        };
        if !item.known().is_empty() {
            return false;
        }
        for previous in &items[..index] {
            if let Artifact::DaVote(other) = previous.artifact()
                && conflicting(vote, other)
            {
                return false;
            }
        }
    }
    !items.is_empty()
}

/// Complete a job classified by [structural_da_votes] on the ingress task.
pub(super) fn precheck_da_votes<S: Scheme, D: Digest>(
    scheme: &Generic<S>,
    job: &VerifyJob<S, D>,
) -> VerificationCompletion<S, D> {
    let verdicts = job
        .items()
        .iter()
        .map(|item| {
            let Artifact::DaVote(vote) = item.artifact() else {
                unreachable!("only structural DA votes can complete inline")
            };
            Verdict::new(item.ticket(), scheme.precheck_da_vote(vote))
        })
        .collect();
    VerificationCompletion::new(job.issued(), verdicts)
}

fn conflicting<S: Scheme, D: Digest>(vote: &DaVote<S, D>, other: &DaVote<S, D>) -> bool {
    other.signer() == vote.signer()
        && other.header().chain() == vote.header().chain()
        && other.header().height() == vote.header().height()
        && other.header() != vote.header()
}

/// Returns the signer of `vote` if a conflicting share proves it equivocated.
///
/// A conflicting share has the same signer, chain, and height but another header. Candidates are
/// the shares `vote`'s item already knew, then the shares of `earlier` items in job order.
fn da_equivocator<P, S, D>(
    rng: &mut impl CryptoRng,
    scheme: &Generic<S>,
    vote: &DaVote<S, D>,
    known: &[Arc<Artifact<S, D>>],
    earlier: &[VerificationItem<S, D>],
    strategy: &impl Strategy,
) -> Option<Participant>
where
    P: Array,
    S: Scheme<Name = P>,
    D: Digest,
{
    let prior = known
        .iter()
        .chain(earlier.iter().map(VerificationItem::shared_artifact))
        .filter_map(|candidate| match candidate.as_ref() {
            Artifact::DaVote(candidate) if conflicting(vote, candidate) => Some(candidate),
            _ => None,
        });
    proves_da_equivocation(vote, prior, |vote| {
        scheme.verify_da_vote(&mut *rng, vote, strategy)
    })
    .then_some(vote.signer())
}

/// Returns whether `vote` and a conflicting share in `prior` are both authentic, proving the
/// signer equivocated.
///
/// Check signatures only once a conflict exists. A forged vote cannot implicate its signer.
fn proves_da_equivocation<'a, S: Scheme, D: Digest>(
    vote: &DaVote<S, D>,
    prior: impl IntoIterator<Item = &'a DaVote<S, D>>,
    mut verify: impl FnMut(&DaVote<S, D>) -> bool,
) -> bool {
    let mut prior = prior.into_iter().peekable();
    prior.peek().is_some() && verify(vote) && prior.any(verify)
}

/// Validates the ancestry transcript of the authenticated certificate at `index` and keeps its
/// derivation, returning whether the item is valid.
///
/// Items other than certificates carry no transcript and stay valid.
fn validate_certificate<S: Scheme, H: Hasher>(
    config: CodecConfig,
    index: usize,
    artifact: &Artifact<S, H::Digest>,
    votes: Option<CertificateVotes<H::Digest>>,
    derivations: &mut Derivations<S, H>,
) -> bool {
    match artifact {
        Artifact::Vqc(certificate) => {
            let votes = votes.expect("an authenticated V-QC must carry its expanded votes");
            let Ok(validated) =
                validate_vqc_with_votes::<H, S, H::Digest>(certificate, config, votes)
            else {
                return false;
            };
            derivations.vqcs.push((index, validated));
            true
        }
        Artifact::Lqc(certificate) => {
            let votes = votes.expect("an authenticated L-QC must carry its expanded votes");
            let Ok(validated) = validate_lqc::<H, S, H::Digest>(certificate, config, votes) else {
                return false;
            };
            derivations.lqcs.push((index, validated));
            true
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multimmit::{
        machine::{Generation, Issued, JobId, Observation, VerificationTicket},
        mocks::{Committee, FnDsa},
        types::ChainId,
    };
    use commonware_cryptography::{Sha256, sha256::Digest as Sha256Digest};
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
    use std::cell::Cell;

    type Vote = DaVote<FnDsa, Sha256Digest>;

    fn committee() -> Committee<FnDsa> {
        Committee::builder(11, 6).build()
    }

    /// Returns `signer`'s share for a height-one header on chain zero committing to `label`.
    fn share(committee: &Committee<FnDsa>, signer: u32, label: &[u8]) -> Vote {
        committee.da_vote(
            Participant::new(signer),
            committee.transaction_header(ChainId::new(0), Sha256::hash(&[label])),
        )
    }

    /// Returns a job over `shares`, each item knowing the shares paired with it.
    fn job(shares: Vec<(Vote, Vec<Vote>)>) -> VerifyJob<FnDsa, Sha256Digest> {
        let job = JobId::new(1);
        let items = shares
            .into_iter()
            .enumerate()
            .map(|(index, (vote, known))| {
                let artifact = Artifact::DaVote(vote);
                let ticket = VerificationTicket::new(
                    job,
                    artifact.id::<Sha256>(),
                    Observation::new(1, index as u32),
                );
                let known = known
                    .into_iter()
                    .map(|vote| Arc::new(Artifact::DaVote(vote)))
                    .collect();
                VerificationItem::new(ticket, Arc::new(artifact), known)
            })
            .collect();
        VerifyJob::new(Issued::new(job, Generation::new(0)), items)
    }

    fn equivocators(job: &VerifyJob<FnDsa, Sha256Digest>) -> Vec<Option<Participant>> {
        let committee = committee();
        let mut completion =
            verify::<Sha256, _, _>(job, &mut test_rng(), &committee.verifier, &Sequential);
        assert!(completion.verdicts().iter().all(|verdict| verdict.valid()));
        (0..job.items().len())
            .map(|index| completion.take_da_equivocator(index))
            .collect()
    }

    #[test]
    fn coalescing_keeps_tickets_and_conflicts_local_to_each_job() {
        let committee = committee();
        let first = share(&committee, 0, b"first");
        let second = share(&committee, 0, b"second");
        let jobs = [
            job(vec![(first.clone(), vec![])]),
            job(vec![(second, vec![]), (first, vec![])]),
        ];
        let mut rng = test_rng();
        let results =
            verify_many::<Sha256, _, _>(&jobs, &mut rng, &committee.verifier, &Sequential);
        assert_eq!(results.len(), jobs.len());
        for (job, mut actual) in jobs.iter().zip(results) {
            let mut expected =
                verify::<Sha256, _, _>(job, &mut rng, &committee.verifier, &Sequential);
            assert_eq!(actual.issued(), job.issued());
            assert_eq!(actual.verdicts(), expected.verdicts());
            for index in 0..job.items().len() {
                assert_eq!(
                    actual.take_da_equivocator(index),
                    expected.take_da_equivocator(index)
                );
            }
        }
    }

    #[test]
    fn da_equivocation_verifies_only_with_a_conflicting_prior_share() {
        let committee = committee();
        let (first, second) = (
            share(&committee, 0, b"first"),
            share(&committee, 0, b"second"),
        );

        // Only a conflict warrants checking both signatures.
        let pairings = Cell::new(0);
        let verify = |_: &Vote| {
            pairings.set(pairings.get() + 1);
            true
        };
        assert!(!proves_da_equivocation(&first, [], verify));
        assert_eq!(
            pairings.get(),
            0,
            "the verifier must skip signature checks when no shares conflict"
        );
        assert!(proves_da_equivocation(&first, [&second], verify));
        assert_eq!(pairings.get(), 2);

        // A forged new share never proves equivocation, and its prior is not verified.
        pairings.set(0);
        assert!(!proves_da_equivocation(&first, [&second], |_| {
            pairings.set(pairings.get() + 1);
            false
        }));
        assert_eq!(pairings.get(), 1);

        // A valid new share with a forged prior does not prove equivocation either.
        pairings.set(0);
        assert!(!proves_da_equivocation(&first, [&second], |share| {
            pairings.set(pairings.get() + 1);
            share.header() == first.header()
        }));
        assert_eq!(pairings.get(), 2);
    }

    #[test]
    fn a_conflicting_share_is_charged_to_the_later_item() {
        let committee = committee();
        let job = job(vec![
            (share(&committee, 1, b"first"), Vec::new()),
            (share(&committee, 2, b"second"), Vec::new()),
            (share(&committee, 1, b"second"), Vec::new()),
            (share(&committee, 1, b"first"), Vec::new()),
        ]);

        // Signer 2 never conflicts, and a repeated header is not a conflict.
        let signer = Some(Participant::new(1));
        assert_eq!(equivocators(&job), [None, None, signer, signer]);
    }

    #[test]
    fn a_known_conflicting_share_proves_equivocation_on_the_first_item() {
        let committee = committee();
        let job = job(vec![
            (
                share(&committee, 1, b"first"),
                vec![share(&committee, 1, b"second")],
            ),
            (
                share(&committee, 2, b"first"),
                vec![share(&committee, 1, b"second")],
            ),
        ]);

        // A known share from another signer does not implicate this one.
        assert_eq!(equivocators(&job), [Some(Participant::new(1)), None]);
    }
}
