//! Check transaction signatures against the keys observed by the EVM.
//! State changes remain speculative until every worker has succeeded.
//!
//! ```text
//! execution     collect A   collect B   collect C   stage writes --+
//!                   |           |           |                      |
//! verification      +-- check A +-- check B +-- check C -----------+--> seal
//! ```

use super::{CryptoError, KeyType, verify_signature, wots::Payment};
use crate::{CwEvmExt, CwEvmTypes, CwTxEnvelope};
use alloy_consensus::transaction::Recovered;
use alloy_primitives::{B256, Bytes};
use commonware_cryptography_wots_c::verify_batch;
use commonware_parallel::Strategy;
use commonware_utils::sync::Mutex;
use evm2::{Evm, evm::TxResultWithState, registry::HandlerResult};
use std::{any::Any, collections::BTreeMap, fmt::Debug, pin::Pin, sync::Arc};

mod relay;
pub use relay::{RelayKey, RelayRequest, VerifiedByRelay};

/// One required authorization check for a custom transaction.
///
/// Capture immutable inputs from the current call and its live state. Equality
/// must compare every verification input, including the key, message, signature
/// and any chain or rule context used by the verifier. Verification must depend
/// only on these inputs. Equal witnesses of the same type can reuse a verdict.
pub trait TransactionWitness: Eq + Debug + Send + Sync + 'static {
    /// Authenticate this witness.
    fn verify(&self) -> Result<(), CryptoError>;

    /// Return one verdict per witness in input order, equivalent to calling
    /// [`Self::verify`] on each witness. A wrong output length rejects the group.
    fn verify_batch(inputs: &[&Self]) -> Vec<bool> {
        inputs.iter().map(|input| input.verify().is_ok()).collect()
    }
}

impl CwEvmExt {
    /// Check a required authorization witness from a custom transaction handler.
    ///
    /// Call this during both validation and execution. Propagate errors and
    /// treat success as tentative until admission or block verification finishes.
    /// Checks that supply a result to the running call must verify synchronously.
    pub fn verify_witness<V: TransactionWitness>(
        &mut self,
        checked_input: V,
    ) -> Result<(), CryptoError> {
        match &mut self.witnesses {
            WitnessSource::Local => checked_input.verify(),
            source => source.check(Check(Input::Custom(CustomCheck(Arc::new(checked_input))))),
        }
    }
}

/// Complete inputs to one transaction witness check, including the live key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Check(Input);

#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant, reason = "Keep the common payment inline")]
enum Input {
    Payment(Payment),
    Stateless {
        kind: KeyType,
        public: Bytes,
        digest: B256,
        signature: Bytes,
    },
    Custom(CustomCheck),
}

#[derive(Clone, Debug)]
struct CustomCheck(Arc<dyn ErasedWitness>);

impl PartialEq for CustomCheck {
    fn eq(&self, other: &Self) -> bool {
        self.0.same_as(other.0.as_ref())
    }
}

impl Eq for CustomCheck {}

trait ErasedWitness: Any + Debug + Send + Sync {
    fn same_as(&self, other: &dyn ErasedWitness) -> bool;
    fn verify_one(&self) -> Result<(), CryptoError>;
    fn verify_group(&self, group: &[(usize, &dyn ErasedWitness)]) -> Option<Vec<bool>>;
}

impl<V: TransactionWitness> ErasedWitness for V {
    fn same_as(&self, other: &dyn ErasedWitness) -> bool {
        (other as &dyn Any).downcast_ref::<V>() == Some(self)
    }

    fn verify_one(&self) -> Result<(), CryptoError> {
        self.verify()
    }

    fn verify_group(&self, group: &[(usize, &dyn ErasedWitness)]) -> Option<Vec<bool>> {
        let inputs = group
            .iter()
            .map(|(_, witness)| (*witness as &dyn Any).downcast_ref::<V>())
            .collect::<Option<Vec<_>>>()?;
        Some(V::verify_batch(&inputs))
    }
}

impl From<Payment> for Check {
    fn from(payment: Payment) -> Self {
        Self(Input::Payment(payment))
    }
}

/// Evidence for one exact signature check made by this node.
/// A relay approval cannot produce it.
#[derive(Clone, Debug)]
pub struct Verified(Check);

impl Verified {
    pub(super) fn covers(verified: &[Self], checks: &[Check]) -> bool {
        checks.iter().eq(verified.iter().map(|v| &v.0))
    }
}

// Only local verification produces evidence that block execution can reuse.
#[derive(Clone, Debug, Default)]
pub(crate) enum WitnessSource {
    #[default]
    Local,
    Collect(Vec<Check>),
    Reuse(Arc<[Verified]>),
}

impl WitnessSource {
    pub(super) fn stateless(
        &mut self,
        kind: KeyType,
        public: Bytes,
        digest: B256,
        signature: &Bytes,
    ) -> Result<(), CryptoError> {
        if signature.len() > kind.max_signature_len() {
            return Err(CryptoError::InvalidSignature("oversized witness"));
        }
        self.check(Check(Input::Stateless {
            kind,
            public,
            digest,
            signature: signature.clone(),
        }))
    }

    pub(super) fn check(&mut self, check: Check) -> Result<(), CryptoError> {
        match self {
            Self::Collect(pending) => {
                pending.push(check);
                Ok(())
            }
            Self::Reuse(verified) if verified.iter().any(|v| v.0 == check) => Ok(()),
            Self::Local | Self::Reuse(_) => check.verify(),
        }
    }

    pub(super) fn take_checks(&mut self) -> Vec<Check> {
        let Self::Collect(checks) = std::mem::take(self) else {
            unreachable!("transaction has no signature collector")
        };
        checks
    }
}

impl Check {
    /// Runs admission without entering the call. Authenticate every returned
    /// witness before reserving funds or advancing a pending key.
    pub fn prepare(
        evm: &mut Evm<'_, CwEvmTypes>,
        tx: &Recovered<CwTxEnvelope>,
    ) -> HandlerResult<Vec<Self>> {
        evm.ext_mut().witnesses = WitnessSource::Collect(Vec::new());
        let result = evm.validate_tx(tx);
        let checks = evm.ext_mut().witnesses.take_checks();
        result.map(|()| checks)
    }

    fn verify(&self) -> Result<(), CryptoError> {
        match &self.0 {
            Input::Payment(payment) => payment.verify(),
            Input::Stateless {
                kind,
                public,
                digest,
                signature,
            } => verify_signature(*kind, public, *digest, signature),
            Input::Custom(witness) => witness.0.verify_one(),
        }
    }

    // Group batchable checks by verifier and put verdicts back in signer order.
    //
    //   check       A   B   C   D   E
    //   WOTS+C      A       C
    //   custom V1       B           E
    //   custom V2               D
    fn verdicts(checks: &[Self]) -> Vec<bool> {
        // Keep native payments inline and use their dedicated batch verifier.
        let mut items = Vec::with_capacity(checks.len());
        let mut custom = BTreeMap::<_, Vec<_>>::new();
        for (index, check) in checks.iter().enumerate() {
            match &check.0 {
                Input::Payment(payment) => items.push(payment.item()),
                Input::Stateless { .. } => {}
                Input::Custom(witness) => {
                    let witness = witness.0.as_ref();
                    custom
                        .entry(witness.type_id())
                        .or_default()
                        .push((index, witness));
                }
            }
        }
        let payments = verify_batch(&items);
        assert_eq!(payments.len(), items.len());
        if items.len() == checks.len() {
            return payments;
        }

        // Custom verdicts stay false until a complete group supplies them.
        let mut payments = payments.into_iter();
        let mut verdicts: Vec<_> = checks
            .iter()
            .map(|check| match &check.0 {
                Input::Payment(_) => payments.next().expect("one verdict per payment"),
                Input::Stateless { .. } => check.verify().is_ok(),
                Input::Custom(_) => false,
            })
            .collect();
        for group in custom.into_values() {
            if let Some(batch) = group[0].1.verify_group(&group)
                && batch.len() == group.len()
            {
                for ((index, _), valid) in group.into_iter().zip(batch) {
                    verdicts[index] = valid;
                }
            }
        }
        verdicts
    }

    /// Issue evidence only for passing witnesses, retaining the input order.
    pub fn authenticate(checks: Vec<Self>) -> Vec<Option<Verified>> {
        let valid = Self::verdicts(&checks);
        checks
            .into_iter()
            .zip(valid)
            .map(|(check, ok)| ok.then_some(Verified(check)))
            .collect()
    }
}

type Job = Pin<Box<dyn Future<Output = Result<(), CryptoError>> + Send>>;
const WIDTH: usize = 16;

/// Signature work for one speculative execution. Only complete, conflict-free
/// executions can supply checks for the block that will be sealed.
#[derive(Default)]
#[must_use = "a speculative block requires successful verification"]
pub struct Verification {
    workers: Mutex<Vec<Job>>,
}

/// One execution worker's queue of live transaction witnesses.
#[must_use = "submit all checks before finishing verification"]
pub struct Batch<'a, S: Strategy> {
    strategy: &'a S,
    pending: Vec<Check>,
    jobs: Vec<Job>,
}

impl<'a, S: Strategy> Batch<'a, S> {
    /// Collect checks for a sequence of calls on one worker.
    pub fn new(strategy: &'a S) -> Self {
        Self {
            strategy,
            pending: Vec::new(),
            jobs: Vec::new(),
        }
    }

    fn enqueue(&mut self, checks: Vec<Check>) {
        if checks.is_empty() {
            return;
        }
        if self.pending.capacity() == 0 {
            self.pending.reserve(WIDTH);
        }
        self.pending.extend(checks);
        if self.pending.len() >= WIDTH {
            self.dispatch();
        }
    }

    fn dispatch(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let group = std::mem::take(&mut self.pending);
        self.jobs
            .push(Box::pin(self.strategy.try_spawn(group.len(), move |_| {
                Check::verdicts(&group)
                    .into_iter()
                    .all(|ok| ok)
                    .then_some(())
                    .ok_or(CryptoError::VerificationFailed)
            })));
    }

    /// Detach speculative effects. Keep them private until all checks succeed.
    pub fn transact(
        &mut self,
        evm: &mut Evm<'_, CwEvmTypes>,
        tx: &Recovered<CwTxEnvelope>,
        verified: &[Verified],
    ) -> HandlerResult<TxResultWithState<CwEvmTypes>> {
        evm.ext_mut().witnesses = WitnessSource::Collect(Vec::new());
        let result = evm.transact(tx).map(|executed| executed.detach());
        let checks = evm.ext_mut().witnesses.take_checks();

        // A rotation or a different parent can change the key while the
        // transaction digest and every witness byte stay the same.
        if result.is_ok() && !checks.is_empty() && !Verified::covers(verified, &checks) {
            self.enqueue(checks);
        }
        result
    }

    /// A follower may speculate through all calls. A proposer must be able
    /// to omit an invalid call before it changes the input to the next one.
    pub async fn ordered<M: AsMut<CwEvmExt>, T>(
        &mut self,
        machine: &mut M,
        proposing: bool,
        verified: Option<Arc<[Verified]>>,
        execute: impl AsyncFnOnce(&mut M) -> T,
    ) -> T {
        // A canceled database read must leave no permission to defer the next call.
        let guard = Scope(machine);
        guard.0.as_mut().witnesses = if proposing {
            verified.map_or(WitnessSource::Local, WitnessSource::Reuse)
        } else {
            WitnessSource::Collect(Vec::new())
        };
        let output = execute(guard.0).await;
        if !proposing {
            self.enqueue(guard.0.as_mut().witnesses.take_checks());
        }
        output
    }

    /// Flush the tail and return the verdict of all jobs from this worker.
    pub fn finish(
        mut self,
    ) -> impl Future<Output = Result<(), CryptoError>> + Send + 'static + use<S> {
        self.dispatch();
        let jobs = self.jobs;
        async move {
            for job in jobs {
                job.await?;
            }
            Ok(())
        }
    }
}

struct Scope<'a, M: AsMut<CwEvmExt>>(&'a mut M);

impl<M: AsMut<CwEvmExt>> Drop for Scope<'_, M> {
    fn drop(&mut self) {
        self.0.as_mut().witnesses = WitnessSource::Local;
    }
}

impl Verification {
    /// Schedule checks during execution. No worker shares its pending queue.
    pub fn collect<T, S: Strategy>(
        &self,
        strategy: &S,
        execute: impl FnOnce(&mut Batch<'_, S>) -> T,
    ) -> T {
        let mut batch = Batch::new(strategy);
        let result = execute(&mut batch);
        if !batch.pending.is_empty() || !batch.jobs.is_empty() {
            let job = batch.finish();
            self.workers.lock().push(Box::pin(job));
        }
        result
    }

    /// Reject the entire execution if any supplied signature failed.
    pub async fn finish(self) -> Result<(), CryptoError> {
        for worker in self.workers.into_inner() {
            worker.await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer as _, Verifier as _};
    use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey, PublicKey, Signature};
    use commonware_parallel::Sequential;
    use std::task::{Context, Waker};

    const WITNESS_NAMESPACE: &[u8] = b"_COMMONWARE_EVM_RULES_TEST_CUSTOM_WITNESS";

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct SignedWitness<const SCOPE: u8> {
        live_key: PublicKey<FnDsa512>,
        digest: B256,
        signature: Signature<FnDsa512>,
        scope: u8,
    }

    impl<const SCOPE: u8> TransactionWitness for SignedWitness<SCOPE> {
        fn verify(&self) -> Result<(), CryptoError> {
            (self.scope == SCOPE
                && self
                    .live_key
                    .verify(WITNESS_NAMESPACE, self.digest.as_slice(), &self.signature))
            .then_some(())
            .ok_or(CryptoError::VerificationFailed)
        }
    }

    fn signed_witness<const SCOPE: u8>(seed: u8) -> SignedWitness<SCOPE> {
        let key = PrivateKey::<FnDsa512>::from_seed(u64::from(seed));
        let digest = B256::repeat_byte(seed);
        SignedWitness {
            live_key: key.public_key(),
            signature: key.sign(WITNESS_NAMESPACE, digest.as_slice()),
            digest,
            scope: SCOPE,
        }
    }

    fn collect(input: impl TransactionWitness) -> Check {
        let mut ext = CwEvmExt {
            witnesses: WitnessSource::Collect(Vec::new()),
            ..Default::default()
        };
        ext.verify_witness(input).unwrap();
        let [check] = <[Check; 1]>::try_from(ext.witnesses.take_checks()).unwrap();
        check
    }

    struct Machine(CwEvmExt);

    impl AsMut<CwEvmExt> for Machine {
        fn as_mut(&mut self) -> &mut CwEvmExt {
            &mut self.0
        }
    }

    #[test]
    fn custom_cache_requires_the_exact_live_witness_and_verifier() {
        let live = signed_witness::<1>(1);
        let other = signed_witness::<1>(2);
        let check = collect(live.clone());
        let proof: Arc<[_]> = Check::authenticate(vec![check.clone()])
            .into_iter()
            .map(Option::unwrap)
            .collect();
        let mut vm = Machine(CwEvmExt::default());
        let mut batch = Batch::new(&Sequential);

        // Reuse the admitted witness when both the verifier and inputs match.
        assert!(Verified::covers(&proof, &[check]));
        Sequential
            .block_on(
                batch.ordered(&mut vm, true, Some(Arc::clone(&proof)), async |vm| {
                    vm.0.verify_witness(live.clone())
                }),
            )
            .unwrap();

        // Change one verification input at a time under the same cached verdict.
        let changed = [
            SignedWitness {
                live_key: other.live_key,
                ..live.clone()
            },
            SignedWitness {
                digest: other.digest,
                ..live.clone()
            },
            SignedWitness {
                signature: other.signature,
                ..live.clone()
            },
            SignedWitness {
                scope: 2,
                ..live.clone()
            },
        ];
        for input in changed {
            assert!(!Verified::covers(&proof, &[collect(input.clone())]));
            let result = Sequential.block_on(batch.ordered(
                &mut vm,
                true,
                Some(Arc::clone(&proof)),
                async |vm| vm.0.verify_witness(input),
            ));
            assert_eq!(result, Err(CryptoError::VerificationFailed));
        }

        // Use identical input fields with a verifier for a different scope.
        let different_verifier = SignedWitness::<2> {
            live_key: live.live_key,
            digest: live.digest,
            signature: live.signature,
            scope: live.scope,
        };
        assert!(!Verified::covers(
            &proof,
            &[collect(different_verifier.clone())]
        ));
        let result = Sequential.block_on(batch.ordered(&mut vm, true, Some(proof), async |vm| {
            vm.0.verify_witness(different_verifier)
        }));
        assert_eq!(result, Err(CryptoError::VerificationFailed));
    }

    #[test]
    fn custom_batches_preserve_mixed_verdicts_in_input_order() {
        let first = signed_witness::<1>(1);
        let second = signed_witness::<2>(2);
        let bad_first = SignedWitness {
            scope: 2,
            ..first.clone()
        };
        let bad_second = SignedWitness {
            scope: 1,
            ..second.clone()
        };
        let checks = [
            collect(first),
            collect(bad_second),
            collect(bad_first),
            collect(second),
        ];

        // Each passing outcome must carry the input from its original position.
        let verdicts = Check::authenticate(checks.to_vec());
        assert_eq!(verdicts.len(), checks.len());
        for (index, (verdict, check)) in verdicts.into_iter().zip(checks).enumerate() {
            if index == 0 || index == 3 {
                assert!(Verified::covers(&[verdict.unwrap()], &[check]));
            } else {
                assert!(verdict.is_none());
            }
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    struct WrongLength<const LONG: bool>(SignedWitness<1>);

    impl<const LONG: bool> TransactionWitness for WrongLength<LONG> {
        fn verify(&self) -> Result<(), CryptoError> {
            self.0.verify()
        }

        fn verify_batch(inputs: &[&Self]) -> Vec<bool> {
            let len = if LONG {
                inputs.len() + 1
            } else {
                inputs.len().saturating_sub(1)
            };
            vec![true; len]
        }
    }

    #[test]
    fn wrong_custom_batch_lengths_reject_the_whole_group() {
        let first = signed_witness::<1>(1);
        let second = signed_witness::<1>(2);
        let normal = collect(first.clone());

        // Interleave two malformed groups and one well-formed group.
        let verdicts = Check::authenticate(vec![
            collect(WrongLength::<false>(first.clone())),
            collect(WrongLength::<true>(first)),
            normal.clone(),
            collect(WrongLength::<false>(second.clone())),
            collect(WrongLength::<true>(second)),
        ]);
        assert_eq!(verdicts.len(), 5);
        assert!(verdicts[0].is_none());
        assert!(verdicts[1].is_none());
        assert!(Verified::covers(&[verdicts[2].clone().unwrap()], &[normal]));
        assert!(verdicts[3].is_none());
        assert!(verdicts[4].is_none());
    }

    #[test]
    fn custom_follower_defers_failures_and_relay_cannot_skip_them() {
        let input = SignedWitness {
            scope: 2,
            ..signed_witness::<1>(1)
        };
        let mut vm = Machine(CwEvmExt::default());
        let mut batch = Batch::new(&Sequential);

        // Without a collector, every call must return its own failure.
        let failed = Err(CryptoError::VerificationFailed);
        assert_eq!(vm.0.verify_witness(input.clone()), failed);
        vm.0.witnesses = WitnessSource::Collect(Vec::new());
        vm.0.verify_witness(input.clone()).unwrap();
        let checks = vm.0.witnesses.take_checks();
        assert_eq!(checks.len(), 1);
        assert_eq!(Check::relay_binding(B256::ZERO, B256::ZERO, &checks), None);

        // A follower collects the witness and rejects when it awaits the batch.
        let result = Sequential
            .block_on(batch.ordered(&mut vm, false, None, async |vm| vm.0.verify_witness(input)));
        assert_eq!(result, Ok(()));
        assert_eq!(Sequential.block_on(batch.finish()), failed);
    }

    #[test]
    fn cancelled_read_restores_local_verification() {
        let mut machine = Machine(CwEvmExt::default());
        let mut batch = Batch::new(&Sequential);
        let invalid = SignedWitness {
            scope: 2,
            ..signed_witness::<1>(1)
        };

        // Suspend inside the ordered call, then drop the pending read.
        let mut read = Box::pin(batch.ordered(&mut machine, false, None, async |vm| {
            assert!(matches!(vm.0.witnesses, WitnessSource::Collect(_)));
            vm.0.verify_witness(invalid.clone()).unwrap();
            std::future::pending::<()>().await;
        }));
        assert!(
            read.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(read);

        // Drop the canceled witness and restore immediate checks for the next call.
        assert_eq!(Sequential.block_on(batch.finish()), Ok(()));
        assert_eq!(
            machine.0.verify_witness(invalid),
            Err(CryptoError::VerificationFailed)
        );
        assert!(
            machine
                .0
                .witnesses
                .stateless(KeyType::MlDsa44, Bytes::new(), B256::ZERO, &Bytes::new())
                .is_err()
        );
    }
}
