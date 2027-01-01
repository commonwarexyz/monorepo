//! Repair signing evidence before Marshal verifies a proof.
//!
//! Use [Generic::marshal_preflight] for a native segment. A boundary carries
//! two proofs that can use different signature suites. Use [Request::preflight]
//! if both use refreshable keys, or else the check of the side that does. Pass it
//! to [Repair::new](crate::wots_c::Repair::new) around the resolver consumer, and
//! chain [Repair::with_timeout](crate::wots_c::Repair::with_timeout) to bound how
//! long one supplier's manifest repair can hold an in-flight resolver key.
//! Start the resolver with [Engine::new_with_source](commonware_resolver::p2p::Engine::new_with_source).

use super::{
    boundary::{Pair, Request},
    wire::{Key, Proof, lqc_id},
};
use crate::{
    Epochable, Viewable as _,
    multimmit::{
        epoch::Sealed,
        scheme::{Generic, Scheme as Suite, wots_c::Scheme},
        types::{Artifact, Lqc, SignedTransactionBlock},
    },
    types::Epoch,
    wots_c::{Error, Mailbox, Manifest, Preflight, References, RepairCheck, join},
};
use bytes::Bytes;
use commonware_codec::{Decode, DecodeExt, ReadExt};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig};
use commonware_utils::sequence::U64;
use std::sync::Arc;

impl<P: PublicKey, E: EpochConfig, V: Variant> Generic<Scheme<P, E, V>> {
    /// Exports the manifests for carried blocks originally signed in this epoch.
    ///
    /// A seal may carry blocks across several rotations. Call this on each
    /// retained origin verifier and send the manifests alongside the envelopes.
    /// Install them in the corresponding origin catalogs before verifying the
    /// carried blocks. Missing local evidence returns [Error::Missing].
    pub fn sealed_manifests<D: Digest>(
        &self,
        seal: &Sealed<D>,
    ) -> Result<Vec<Arc<Manifest<E, V>>>, Error> {
        let mut refs = References::default();
        for bytes in seal.signed_blocks() {
            let epoch = Epoch::read(&mut bytes.clone()).map_err(|_| Error::Invalid)?;
            if epoch != self.epoch() {
                continue;
            }
            let block = SignedTransactionBlock::<Scheme<P, E, V>, D>::decode(bytes.clone())
                .map_err(|_| Error::Invalid)?;
            refs.attestation(block.attestation())?;
        }
        self.ordinary().catalog().export(&refs)
    }

    /// Checks what `proof` from `source` needs before it can be verified.
    fn check_proof<H: Hasher>(
        &self,
        mailbox: &Mailbox<P, E, V>,
        source: &P,
        proof: Lqc<Scheme<P, E, V>, H::Digest>,
    ) -> Option<RepairCheck> {
        self.references::<H>(&Artifact::Lqc(proof))
            .map_or(Some(RepairCheck::Invalid), |refs| {
                mailbox.preflight(source, refs)
            })
    }

    /// Builds the resolver check for exact and history-bearing L-QC responses.
    ///
    /// The mailbox must share this verifier's catalog. Only a matched proof
    /// response can trigger a pull. The segment checks all signatures and
    /// handles malformed responses, blocks and tip records directly.
    pub fn marshal_preflight<H: Hasher>(
        &self,
        mailbox: &Mailbox<P, E, V>,
    ) -> Result<Preflight<P, Key<H::Digest>>, Error> {
        let scheme = self.public_for(mailbox)?;
        let mailbox = mailbox.clone();
        let codec = scheme.codec_config();
        let max = codec
            .max_proof_bytes::<Scheme<P, E, V>, H::Digest>()
            .ok_or(Error::Config)?
            .get();
        Ok(Box::new(
            move |source: &P, key: &Key<H::Digest>, value: &Bytes| {
                if value.len() > max {
                    return None;
                }
                let lqc = match key {
                    Key::Blocks { .. } | Key::Records { .. } => return None,
                    Key::Proofs { .. } => {
                        let proof =
                            Proof::<Scheme<P, E, V>, H::Digest>::decode_cfg(value.clone(), &codec)
                                .ok()?;
                        if !proof.matches_history::<H>() || !key.admits(proof.lqc.view(), codec) {
                            return None;
                        }
                        Arc::unwrap_or_clone(proof.lqc)
                    }
                    Key::Lqc { id } => {
                        if lqc_id::<H>(value) != *id {
                            return None;
                        }
                        Lqc::decode_cfg(value.clone(), &codec).ok()?
                    }
                };
                scheme.check_proof::<H>(&mailbox, source, lqc)
            },
        ))
    }
}

impl<H: Hasher, S: Suite, N: Suite> Request<'_, H, S, N> {
    /// Both sides are fetched by the outgoing epoch, even when the witness
    /// uses a different committee, geometry or WOTS+C variant. A pair that does
    /// not answer the request asks for no manifests.
    fn preflight_with<P: 'static>(
        &self,
        check: impl Fn(&P, Pair<S, N, H::Digest>) -> Option<RepairCheck> + Send + Sync + 'static,
    ) -> Preflight<P, U64> {
        let epoch = U64::from(self.current.epoch());
        let answer = self.answer();
        Box::new(move |source, key, value| {
            if *key != epoch {
                return None;
            }
            answer
                .split(value.clone())
                .and_then(|(close, witness)| answer.open::<H, S, N>(close, witness))
                .map_or(Some(RepairCheck::Invalid), |pair| check(source, pair))
        })
    }
}

impl<H: Hasher, P: PublicKey, E: EpochConfig, V: Variant, N: Suite>
    Request<'_, H, Scheme<P, E, V>, N>
{
    /// Resolves the closing L-QC's manifests from the boundary supplier.
    ///
    /// Use the outgoing committee's mailbox. If the successor also uses
    /// refreshable keys, call [Request::preflight].
    pub fn closing_preflight(
        &self,
        mailbox: &Mailbox<P, E, V>,
    ) -> Result<Preflight<P, U64>, Error> {
        let (scheme, mailbox) = (self.current.public_for(mailbox)?, mailbox.clone());
        Ok(self.preflight_with(move |source, (closing, _)| {
            scheme.check_proof::<H>(&mailbox, source, closing)
        }))
    }
}

impl<H: Hasher, S: Suite, P: PublicKey, E: EpochConfig, V: Variant>
    Request<'_, H, S, Scheme<P, E, V>>
{
    /// Resolves the successor witness's manifests from the boundary supplier.
    ///
    /// Use the successor committee's mailbox. The request already has the
    /// successor's decoding parameters, so its engine need not be running.
    pub fn witness_preflight(
        &self,
        mailbox: &Mailbox<P, E, V>,
    ) -> Result<Preflight<P, U64>, Error> {
        let (scheme, mailbox) = (self.next.public_for(mailbox)?, mailbox.clone());
        Ok(self.preflight_with(move |source, (_, witness)| {
            scheme.check_proof::<H>(&mailbox, source, witness)
        }))
    }
}

impl<H: Hasher, P: PublicKey, E: EpochConfig, V: Variant, F: EpochConfig, U: Variant>
    Request<'_, H, Scheme<P, E, V>, Scheme<P, F, U>>
{
    /// Resolves the manifests of both sides when both committees use
    /// refreshable keys, with each committee's own mailbox.
    pub fn preflight(
        &self,
        closing: &Mailbox<P, E, V>,
        witness: &Mailbox<P, F, U>,
    ) -> Result<Preflight<P, U64>, Error> {
        let current = self.current.public_for(closing)?;
        let next = self.next.public_for(witness)?;
        let mailboxes = (closing.clone(), witness.clone());
        Ok(self.preflight_with(move |source, (closing, witness)| {
            join(
                current.check_proof::<H>(&mailboxes.0, source, closing),
                next.check_proof::<H>(&mailboxes.1, source, witness),
            )
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::{
            epoch::fixtures::{leader_for, quorum_for},
            marshal::{InvalidLqc, LqcVerifier, SchemeVerifier},
            types::{ClosingReport, PaymentReport, ReportBase, TipRecord, genesis_history},
        },
        wots_c::{
            RepairStatus,
            tests::cold::{self, Multimmit},
        },
    };
    use commonware_codec::Encode;
    use commonware_cryptography::Sha256;
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use std::time::Duration;

    #[test]
    fn historical_closing_proof_repairs_the_embedded_payment_certificate() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut ctx| async move {
            let cold::Payment {
                protocol,
                signer,
                verifier,
                certificate,
                source,
                reader,
                offline,
                ..
            } = cold::payment(ctx.child("forests")).await;
            let report =
                PaymentReport::new(ReportBase::Certified(certificate.clone()), vec![], 0).unwrap();
            let reports = ClosingReport::new(vec![report]).encode();
            // A separate generation for the closing vote prevents it from
            // incidentally satisfying the embedded receipt's dependency.
            drop(
                Multimmit::reserve(&signer, cold::SLOTS, false)
                    .unwrap()
                    .await
                    .unwrap(),
            );
            let reserved = Multimmit::reserve(&signer, 2, true).unwrap().await.unwrap();
            let early = quorum_for(
                std::slice::from_ref(&reserved),
                &signer,
                leader_for(&protocol, 1),
                &[],
            );
            let lqc = quorum_for(&[reserved], &signer, leader_for(&protocol, 5), &[reports]);
            let refs = verifier
                .references::<Sha256>(&Artifact::Lqc(lqc.clone()))
                .unwrap();
            assert_eq!(refs.iter().len(), 2);
            assert!(
                refs.iter()
                    .all(|(issuer, id)| !reader.catalog().contains(issuer, id))
            );

            let genesis = protocol.genesis();
            let record =
                TipRecord::at_tips(genesis_history::<Sha256>(genesis), genesis.tips().to_vec())
                    .unwrap();
            let proof = Proof {
                lqc: Arc::new(lqc),
                record: Arc::new(record),
            };
            let key = Key::Proofs { after: None };
            let check = verifier.marshal_preflight::<Sha256>(&reader).unwrap();
            let wrong = Proof {
                lqc: proof.lqc.clone(),
                record: Arc::new(
                    TipRecord::at_tips(
                        proof.record.commitment::<Sha256>(),
                        genesis.tips().to_vec(),
                    )
                    .unwrap(),
                ),
            };
            assert!(check(&source, &key, &wrong.encode()).is_none());

            // Marshal's own verifier blames nobody for a forest it lacks.
            let mut marshal =
                SchemeVerifier::new(ctx.child("marshal"), verifier.clone(), Sequential);
            assert!(matches!(
                LqcVerifier::<Sha256, _>::verify(&mut marshal, &proof.lqc).await,
                Err(InvalidLqc::Unresolved)
            ));

            // A request for the close repairs nothing else.
            let early = Proof {
                lqc: Arc::new(early),
                record: proof.record.clone(),
            }
            .encode();
            assert!(check(&source, &key, &early).is_none());
            assert!(
                check(
                    &source,
                    &Key::Proofs {
                        after: Some((proof.lqc.leader().history(), 0)),
                    },
                    &early
                )
                .is_some()
            );

            // The closing vote's own forest is not enough. Ingress must also
            // see the certificate inside its report.
            let evidence = verifier.repairs::<Sha256>(&reader).0;
            let artifact = Artifact::Lqc(proof.lqc.as_ref().clone());
            let voting = proof.lqc.bundle().signatures()[0].get().unwrap().forest;
            let manifest = signer.ordinary().catalog().manifest(voting).unwrap();
            reader.install((*manifest).clone()).await.unwrap();
            assert!(evidence(&source, &artifact).is_some());
            let bytes = proof.encode();
            let Some(RepairCheck::Pending(repair)) = check(&source, &key, &bytes) else {
                panic!("the embedded certificate must be cold");
            };
            assert_eq!(repair.await, RepairStatus::Ready);
            assert!(verifier.verify_receipt(&mut ctx, &certificate, &Sequential));
            assert!(
                LqcVerifier::<Sha256, _>::verify(&mut marshal, &proof.lqc)
                    .await
                    .is_ok()
            );
            assert_eq!(
                verifier.verify_standalone_lqc::<Sha256>(&mut ctx, &proof.lqc, &Sequential),
                Some(proof.lqc.id::<Sha256>())
            );
            assert!(check(&source, &key, &bytes).is_none());
            assert!(evidence(&source, &artifact).is_none());

            // The last forest arrives right after the verifier misses it. The
            // attempt still counts as cold, and the next one succeeds.
            let public = signer.ordinary().catalog();
            offline.import(voting, manifest.as_ref().clone()).unwrap();
            let embedded = refs.iter().find(|(_, id)| *id != voting).unwrap().1;
            let embedded = public.manifest(embedded).unwrap();
            *offline.late.lock() = Some(embedded.as_ref().clone());
            let racing = Multimmit::verifier(protocol.parameters(), offline).unwrap();
            let mut racing = SchemeVerifier::new(ctx.child("racing"), racing, Sequential);
            assert!(matches!(
                LqcVerifier::<Sha256, _>::verify(&mut racing, &proof.lqc).await,
                Err(InvalidLqc::Unresolved)
            ));
            assert!(
                LqcVerifier::<Sha256, _>::verify(&mut racing, &proof.lqc)
                    .await
                    .is_ok()
            );
        });
    }
}
