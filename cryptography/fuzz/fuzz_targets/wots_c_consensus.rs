#![no_main]

//! Exercises small WOTS+C epoch trees, registrations, vote certificates, recovery, and light
//! proofs with separate input-selected scenarios. Tree builds and batch verifications also run
//! under parallel strategy shapes, which must give the sequential results.

use arbitrary::{Arbitrary, Unstructured};
use bytes::Bytes;
use commonware_codec::{
    Copying, Decode, DecodeExt as _, Encode as _, Error as CodecError, FixedSize, types::lazy::Lazy,
};
use commonware_cryptography::{
    Digest, Signer as _,
    certificate::{
        AssemblyError, Attestation, Attester as _, Membership, Roster as _, Signers,
        StatefulSigner as _, Subject, UnboundedCodec as _, Verifier as _,
    },
    ed25519,
    sha256::Digest as Sha256Digest,
};
use commonware_cryptography_wots_c::{
    LABEL_LEN, Label, PublicKey, SEED_LEN, TreeLayout, Variant, WotsCBlake3W16, WotsCSha3W16,
    WotsCSha256W16,
    consensus::{
        Certificate, CertificateProof, EpochCommitment, EpochConfig, EpochRegistration, EpochRoots,
        EpochSuperTree, EpochTree, LightCertificate, SignerProof, VoteSignature,
    },
};
use commonware_parallel::{
    Rayon, Sequential, ThreadPool, mocks::Explorer, rayon::ThreadPoolBuilder,
};
use commonware_utils::{FuzzRng, NZUsize, Participant, iter::NonEmpty, ordered::BiMap};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::{
    marker::PhantomData,
    sync::{Arc, OnceLock},
};

const MAX_INPUT_BYTES: usize = 256;
const STREAM_BYTES: usize = 320;
const MAX_NAMESPACE_LEN: usize = 16;
const MAX_MESSAGE_LEN: usize = 48;
const MAX_PARTICIPANTS: u8 = 4;
const MAX_VOTES: u8 = 2;
const MAX_FILL_LEN: usize = 64;
const MAX_ARBITRARY_PARTICIPANTS: usize = 8;
const ARBITRARY_BYTES: usize = 8192;
const VARIANTS: u8 = 3;
const POOL_THREADS: usize = 2;

type Epoch = TreeLayout<2, 3>;
type Scheme<V> = scheme::Scheme<ed25519::PublicKey, V, Epoch>;
type LightVerifier<V> = scheme::LightVerifier<ed25519::PublicKey, V, Epoch>;

struct Committee<V: Variant> {
    signers: Vec<Scheme<V>>,
    verifier: Scheme<V>,
    recovery: Vec<([u8; SEED_LEN], EpochRoots<V, Epoch>)>,
    participants: BiMap<ed25519::PublicKey, EpochRoots<V, Epoch>>,
}

#[derive(Clone, Copy, Debug)]
enum Scenario {
    Tree,
    Registration,
    Certificate,
    Light,
    Decode,
}

#[derive(Debug)]
struct FuzzInput {
    variant: u8,
    scenario: Scenario,
    active_roots: usize,
    participants: usize,
    votes: usize,
    start_slot: u64,
    prep_leaves: usize,
    omitted: u8,
    codec: u8,
    decode_mode: u8,
    edit_index: u16,
    attack: u8,
    mask: u8,
    fill: Vec<u8>,
    identity_seed: u64,
    epoch_id: u64,
    seed: [u8; SEED_LEN],
    label: Label,
    namespace: Vec<u8>,
    message: Vec<u8>,
}

fn bounded_bytes(u: &mut Unstructured<'_>, max: usize) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(0..=max)?;
    Ok(u.bytes(len)?.to_vec())
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let raw = u.bytes(u.len().min(MAX_INPUT_BYTES))?.to_vec();
        let mut selector = Unstructured::new(&raw);
        let variant = selector.int_in_range(0..=VARIANTS - 1)?;
        let scenario = match selector.int_in_range(0..=4u8)? {
            0 => Scenario::Tree,
            1 => Scenario::Registration,
            2 => Scenario::Certificate,
            3 => Scenario::Light,
            _ => Scenario::Decode,
        };
        let mut stream = selector.take_rest().to_vec();
        if stream.len() < STREAM_BYTES {
            let mut tail = vec![0; STREAM_BYTES - stream.len()];
            FuzzRng::new(raw).fill_bytes(&mut tail);
            stream.extend(tail);
        }
        let mut u = Unstructured::new(&stream);
        Ok(Self {
            variant,
            scenario,
            active_roots: u.int_in_range(1..=Epoch::NUM_ROOTS)?,
            participants: usize::from(u.int_in_range(1..=MAX_PARTICIPANTS)?),
            votes: usize::from(u.int_in_range(1..=MAX_VOTES)?),
            start_slot: u.int_in_range(0..=(Epoch::SLOTS - MAX_VOTES as usize) as u64)?,
            prep_leaves: u.int_in_range(0..=Epoch::SLOTS / Epoch::NUM_ROOTS)?,
            omitted: u.arbitrary()?,
            codec: u.int_in_range(0..=7u8)?,
            decode_mode: u.int_in_range(0..=3u8)?,
            edit_index: u.arbitrary()?,
            attack: u.int_in_range(0..=9u8)?,
            mask: u.arbitrary::<u8>()?.max(1),
            fill: bounded_bytes(&mut u, MAX_FILL_LEN)?,
            identity_seed: u.arbitrary()?,
            epoch_id: u.arbitrary()?,
            seed: u.arbitrary()?,
            label: u.arbitrary()?,
            namespace: bounded_bytes(&mut u, MAX_NAMESPACE_LEN)?,
            message: bounded_bytes(&mut u, MAX_MESSAGE_LEN)?,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FuzzSubject<'a, D: Digest> {
    message: &'a [u8],
    _digest: PhantomData<D>,
}

impl<D: Digest> Subject for FuzzSubject<'_, D> {
    type Namespace = Vec<u8>;

    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        derived
    }

    fn message(&self) -> Bytes {
        Bytes::copy_from_slice(self.message)
    }
}

fn make_subject<D: Digest>(message: &[u8]) -> FuzzSubject<'_, D> {
    FuzzSubject {
        message,
        _digest: PhantomData,
    }
}

/// One pool shared by all inputs: building a pool per input grows memory under ASan.
static POOL: OnceLock<ThreadPool> = OnceLock::new();

/// A strategy that takes the serial or a parallel shape of each call as the input's epoch id
/// picks, so a crash input replays the same shapes.
fn explorer(input: &FuzzInput) -> Explorer {
    let pool = POOL.get_or_init(|| {
        Arc::new(
            ThreadPoolBuilder::new(NZUsize!(POOL_THREADS))
                .build()
                .unwrap(),
        )
    });
    Explorer::seeded(&Rayon::with_pool(Arc::clone(pool)), input.epoch_id)
}

#[allow(dead_code)]
mod scheme {
    use super::FuzzSubject;
    commonware_cryptography_wots_c::impl_certificate_wots_c!(
        FuzzSubject<'a, D>,
        Vec<u8>,
        commonware_utils::N3f1
    );
}

fn tree<V: Variant>(input: &FuzzInput) {
    let strategy = Sequential;
    let tree =
        EpochTree::<V, Epoch>::build_prefix(input.seed, input.label, input.active_roots, &strategy);
    assert_eq!(tree.active_roots(), input.active_roots);
    assert_eq!(
        tree.max_slots(),
        input.active_roots * Epoch::SLOTS / Epoch::NUM_ROOTS
    );
    let roots = tree.roots();
    assert_eq!(roots.label, input.label);
    assert_eq!(roots.roots().len(), Epoch::NUM_ROOTS);
    assert_eq!(
        EpochRoots::<V, Epoch>::decode(roots.encode()).unwrap(),
        roots
    );
    assert!(EpochRoots::<V, Epoch>::new(input.label, roots.roots().to_vec()).is_some());
    assert!(EpochRoots::<V, Epoch>::new(input.label, vec![]).is_none());
    assert!(
        EpochTree::<V, Epoch>::from_roots_prefix(input.seed, roots.clone(), input.active_roots)
            .is_some()
    );
    match input.attack % 4 {
        0 => {
            assert!(
                EpochTree::<V, Epoch>::from_roots_prefix(input.seed, roots.clone(), 0).is_none()
            );
            assert_eq!(
                EpochTree::<V, Epoch>::from_roots(input.seed, roots).is_some(),
                input.active_roots == Epoch::NUM_ROOTS
            );
        }
        1 => {
            let mut wrong_seed = input.seed;
            wrong_seed[0] ^= input.mask;
            assert!(
                EpochTree::<V, Epoch>::from_roots_prefix(wrong_seed, roots, input.active_roots)
                    .is_none()
            );
        }
        2 => {
            let parallel = explorer(input);
            assert_eq!(
                EpochTree::<V, Epoch>::build_prefix(
                    input.seed,
                    input.label,
                    input.active_roots,
                    &parallel
                )
                .roots(),
                roots
            );
            let full = EpochTree::<V, Epoch>::build(input.seed, input.label).roots();
            assert_eq!(
                EpochTree::<V, Epoch>::build_parallel(input.seed, input.label, &parallel).roots(),
                full
            );
            if input.active_roots == Epoch::NUM_ROOTS {
                assert_eq!(full, roots);
            }
        }
        _ => {
            let full = EpochTree::<V, Epoch>::build(input.seed, input.label);
            let mut roots_vec = full.roots().roots().to_vec();
            let mut raw = roots_vec[1].encode().to_vec();
            raw[0] ^= input.mask;
            roots_vec[1] = PublicKey::<V>::decode(raw).unwrap();
            let changed = EpochRoots::new(input.label, roots_vec).unwrap();
            let recovered = EpochTree::<V, Epoch>::from_roots(input.seed, changed.clone()).unwrap();
            let identity = ed25519::PrivateKey::from_seed(input.identity_seed).public_key();
            let roster = BiMap::try_from(vec![(identity, changed)]).unwrap();
            let signer = Scheme::<V>::signer(&input.namespace, roster, recovered).unwrap();
            signer.recover_slot((Epoch::SLOTS / Epoch::NUM_ROOTS - 1) as u64);
            assert!(
                signer
                    .sign_after(make_subject::<Sha256Digest>(&input.message), 0)
                    .is_none()
            );
            assert_eq!(signer.next_slot(), Some(Epoch::SLOTS as u64));
        }
    }
}

fn registration<V: Variant>(input: &FuzzInput) {
    let tree = EpochTree::<V, Epoch>::build(input.seed, input.label);
    let key = ed25519::PrivateKey::from_seed(input.identity_seed);
    let identity = key.public_key();
    let registration = EpochRegistration::<ed25519::PublicKey, V, Epoch>::sign(
        &key,
        &input.namespace,
        input.epoch_id,
        tree.roots(),
    );
    assert_eq!(
        registration.encode().len(),
        EpochRegistration::<ed25519::PublicKey, V, Epoch>::SIZE
    );
    let decoded =
        EpochRegistration::<ed25519::PublicKey, V, Epoch>::decode(registration.encode()).unwrap();
    assert_eq!(decoded, registration);
    assert!(decoded.verify(&identity, &input.namespace));
    let mut wrong_ns = input.namespace.clone();
    wrong_ns.push(input.mask);
    assert!(!decoded.verify(&identity, &wrong_ns));
    let wrong_key =
        ed25519::PrivateKey::from_seed(input.identity_seed.wrapping_add(1)).public_key();
    assert!(!decoded.verify(&wrong_key, &input.namespace));
    let mut changed_roots = decoded.clone();
    changed_roots.roots.label[0] ^= input.mask;
    assert!(!changed_roots.verify(&identity, &input.namespace));
    let mut changed_signature = decoded.clone();
    let mut raw = changed_signature.signature.encode().to_vec();
    let at = usize::from(input.edit_index) % raw.len();
    raw[at] ^= input.mask;
    changed_signature.signature = ed25519::Signature::decode(raw).unwrap();
    assert!(!changed_signature.verify(&identity, &input.namespace));
    let mut changed_epoch = decoded;
    changed_epoch.epoch_id = changed_epoch.epoch_id.wrapping_add(1);
    assert!(!changed_epoch.verify(&identity, &input.namespace));
}

fn committee<V: Variant>(input: &FuzzInput) -> Committee<V> {
    let mut trees = Vec::with_capacity(input.participants);
    let mut pairs = Vec::with_capacity(input.participants);
    let mut recovery = Vec::with_capacity(input.participants);
    for i in 0..input.participants {
        let key = ed25519::PrivateKey::from_seed(input.identity_seed.wrapping_add(i as u64));
        let mut seed = input.seed;
        seed[0] ^= i as u8;
        let mut label = input.label;
        label[i % LABEL_LEN] ^= i as u8;
        let tree = EpochTree::<V, Epoch>::build(seed, label);
        let roots = tree.roots();
        pairs.push((key.public_key(), roots.clone()));
        recovery.push((seed, roots));
        trees.push(tree);
    }
    let participants = BiMap::try_from(pairs).expect("distinct committee identities and roots");
    let signers = trees
        .into_iter()
        .map(|tree| Scheme::<V>::signer(&input.namespace, participants.clone(), tree).unwrap())
        .collect();
    let verifier = Scheme::<V>::verifier(&input.namespace, participants.clone());
    Committee {
        signers,
        verifier,
        recovery,
        participants,
    }
}

fn certificate<V: Variant>(input: &FuzzInput, with_light: bool) {
    let Committee {
        signers,
        verifier,
        recovery,
        participants,
    } = committee::<V>(input);
    let strategy = Sequential;
    let parallel = explorer(input);
    let mut rng = FuzzRng::new(input.seed.to_vec());
    let subject = make_subject::<Sha256Digest>(&input.message);
    let roster = verifier.participants();
    assert_eq!(roster.len(), input.participants);
    assert_eq!(verifier.me(), None);
    for (i, signer) in signers.iter().enumerate() {
        let identity =
            ed25519::PrivateKey::from_seed(input.identity_seed.wrapping_add(i as u64)).public_key();
        let index = roster.position(&identity).expect("a committee member");
        assert_eq!(
            signer.me(),
            Some(Membership::Signer(Participant::from_usize(index)))
        );
        assert_eq!(signer.participants(), roster);
    }
    let active: Vec<usize> = (0..signers.len())
        .filter(|&i| signers.len() != 4 || i != usize::from(input.omitted % 4))
        .collect();
    for &i in &active {
        let signer = &signers[i];
        assert_eq!(
            signer.prepare_next_subtree(input.prep_leaves),
            input.prep_leaves
        );
        if input.start_slot > 0 {
            signer.recover_slot(input.start_slot - 1);
        }
        assert_eq!(signer.next_slot(), Some(input.start_slot));
    }
    let mut attestations: Vec<Attestation<Scheme<V>>> = Vec::new();
    for step in 0..input.votes {
        attestations = active
            .iter()
            .map(|&i| signers[i].sign_after(subject, 0).unwrap())
            .collect();
        for (&i, vote) in active.iter().zip(&attestations) {
            assert_eq!(
                signers[i].next_slot(),
                Some(input.start_slot + step as u64 + 1)
            );
            assert_eq!(
                u64::from(vote.signature.get().unwrap().slot),
                input.start_slot + step as u64
            );
        }
    }
    assert!(verifier.sign_after(subject, 0).is_none());
    for attestation in &attestations {
        assert!(verifier.verify_attestation(&mut rng, subject, attestation, &strategy));
        let vote = attestation.signature.get().unwrap();
        assert_eq!(
            VoteSignature::<V, Epoch>::decode(vote.encode()).unwrap(),
            *vote
        );
    }
    let honest = verifier.verify_attestations(&mut rng, subject, attestations.clone(), &strategy);
    assert_eq!(honest.verified, attestations);
    assert!(honest.invalid.is_empty());
    let shaped = verifier.verify_attestations(&mut rng, subject, attestations.clone(), &parallel);
    assert_eq!(shaped.verified, attestations);
    assert!(shaped.invalid.is_empty());

    let mut invalid = attestations[0].clone();
    let mut changed_vote = invalid.signature.get().unwrap().clone();
    match input.attack % 4 {
        0 => changed_vote.slot = Epoch::SLOTS as u32,
        1 => {
            let node = &mut changed_vote.path.as_mut()[0];
            let mut raw = node.encode().to_vec();
            let at = usize::from(input.edit_index) % raw.len();
            raw[at] ^= input.mask;
            *node = PublicKey::<V>::decode(raw).unwrap();
        }
        2 => {
            let mut raw = changed_vote.signature.encode().to_vec();
            let at = usize::from(input.edit_index) % raw.len();
            raw[at] ^= input.mask;
            changed_vote.signature =
                commonware_cryptography_wots_c::Signature::<V>::decode(raw).unwrap();
        }
        _ => invalid.signer = Participant::from_usize(input.participants),
    }
    if input.attack % 4 != 3 {
        invalid.signature = Lazy::from(changed_vote.clone());
    }
    assert!(!verifier.verify_attestation(&mut rng, subject, &invalid, &strategy));
    let mut mixed = attestations[1..].to_vec();
    mixed.push(invalid.clone());
    mixed.push(invalid.clone());
    let checked = verifier.verify_attestations(&mut rng, subject, mixed.clone(), &strategy);
    assert_eq!(checked.verified, attestations[1..]);
    assert_eq!(checked.invalid, vec![invalid.signer]);
    let shaped = verifier.verify_attestations(&mut rng, subject, mixed, &parallel);
    assert_eq!(shaped.verified, attestations[1..]);
    assert_eq!(shaped.invalid, vec![invalid.signer]);
    // The batch above names the one faulty signer, as an attributable, batchable scheme must.
    assert!(Scheme::<V>::is_attributable());
    assert!(Scheme::<V>::is_batchable());

    let Ok(cert) = verifier.assemble(
        NonEmpty::try_new(attestations.clone().into_iter()).unwrap(),
        &strategy,
    ) else {
        panic!("honest quorum assembles");
    };
    let Ok(shaped) = verifier.assemble(
        NonEmpty::try_new(attestations.clone().into_iter()).unwrap(),
        &parallel,
    ) else {
        panic!("honest quorum assembles under any strategy shape");
    };
    assert_eq!(shaped, cert);
    let participants_u32 = input.participants as u32;
    assert!(cert.encode().len() <= Scheme::<V>::max_certificate_size(participants_u32));
    assert_eq!(
        Certificate::<V, Epoch>::decode_cfg(
            cert.encode(),
            &Scheme::<V>::certificate_codec_config_unbounded()
        )
        .unwrap(),
        cert
    );
    let Ok(optimistic) = verifier.optimistic_assemble(
        &mut rng,
        subject,
        attestations[..1].to_vec(),
        attestations[1..].iter(),
        &strategy,
    ) else {
        panic!("honest verified and pending votes assemble");
    };
    assert_eq!(optimistic, cert);
    assert!(
        verifier
            .optimistic_assemble(
                &mut rng,
                subject,
                vec![invalid.clone()],
                attestations[1..].iter(),
                &strategy
            )
            .is_err()
    );
    assert!(matches!(
        verifier.assemble(
            NonEmpty::try_new(vec![attestations[0].clone(), attestations[0].clone()].into_iter())
                .unwrap(),
            &strategy
        ),
        Err(AssemblyError::DuplicateSigner(_))
    ));
    let mut unknown = attestations[0].clone();
    unknown.signer = Participant::from_usize(input.participants);
    assert!(matches!(
        verifier.assemble(
            NonEmpty::try_new(vec![unknown].into_iter()).unwrap(),
            &strategy
        ),
        Err(AssemblyError::UnknownSigner(_))
    ));
    if input.participants == 4 {
        assert!(matches!(
            verifier.assemble(
                NonEmpty::try_new(vec![attestations[0].clone()].into_iter()).unwrap(),
                &strategy
            ),
            Err(AssemblyError::InsufficientAttestations(_, _))
        ));
    }
    assert!(verifier.verify_certificate(&mut rng, subject, &cert, &strategy));
    assert_eq!(
        Certificate::<V, Epoch>::decode_cfg(cert.encode(), &verifier.certificate_codec_config())
            .unwrap(),
        cert
    );
    let mut wrong_message = input.message.clone();
    wrong_message.push(input.mask);
    let wrong = make_subject::<Sha256Digest>(&wrong_message);
    assert!(!verifier.verify_certificate(&mut rng, wrong, &cert, &strategy));
    let mut corrupted_cert = cert.clone();
    if input.attack % 4 == 3 {
        corrupted_cert.signatures[0].slot = Epoch::SLOTS as u32;
    } else {
        corrupted_cert.signatures[0] = changed_vote;
    }
    assert!(!verifier.verify_certificate(&mut rng, subject, &corrupted_cert, &strategy));
    assert_eq!(
        verifier.verify_certificates(
            &mut rng,
            &[(subject, &cert), (subject, &corrupted_cert)],
            &strategy
        ),
        vec![true, false]
    );
    assert_eq!(
        verifier.verify_certificates(
            &mut rng,
            &[(subject, &corrupted_cert), (subject, &cert)],
            &parallel
        ),
        vec![false, true]
    );
    let mut structural = cert.clone();
    match input.attack % 3 {
        0 => {
            structural.signatures.pop();
        }
        1 => {
            structural.signers =
                Signers::new(input.participants as u32 + 1, structural.signers.iter()).unwrap();
        }
        _ if input.participants == 4 => {
            structural.signers = Signers::new(4, structural.signers.iter().take(1)).unwrap();
            structural.signatures.truncate(1);
        }
        _ => {
            structural.signatures.pop();
        }
    }
    assert!(!verifier.verify_certificate(&mut rng, subject, &structural, &strategy));

    let first = &signers[active[0]];
    let vote = attestations[0].signature.get().unwrap();
    // A signer's debug output is the verifier's with only its position and slot counts in place
    // of `None`, so nothing derived from its seed shows. A fully built tree signs every slot.
    let Some(Membership::Signer(index)) = first.me() else {
        panic!("a signer has a position");
    };
    let shown = format!("{verifier:?}");
    let (before, after) = shown
        .split_once("signer: None")
        .expect("a verifier has no signer");
    assert_eq!(
        format!("{first:?}"),
        format!(
            "{before}signer: Some(SignerState {{ index: {index:?}, active_roots: {}, max_slots: {} }}){after}",
            Epoch::NUM_ROOTS,
            Epoch::SLOTS
        )
    );
    assert!(first.next_slot().is_some());
    assert!(verifier.next_slot().is_none());
    assert_eq!(verifier.next_slot(), None);
    assert_eq!(verifier.apply_signature(&attestations[0].signature), None);
    assert_eq!(verifier.prepare_next_subtree(1), 0);
    let (seed, roots) = &recovery[active[0]];
    let tree = EpochTree::<V, Epoch>::from_roots(*seed, roots.clone()).unwrap();
    let restarted = Scheme::<V>::signer(&input.namespace, participants, tree).unwrap();
    assert!(restarted.next_slot().is_some());
    assert_eq!(restarted.next_slot(), Some(0));
    assert_eq!(
        restarted.apply_signature(&attestations[0].signature),
        Some(u64::from(vote.slot))
    );
    let next = u64::from(vote.slot) + 1;
    assert_eq!(restarted.next_slot(), Some(next));
    if next < Epoch::SLOTS as u64 {
        let follow_up = restarted
            .sign_after(subject, 0)
            .expect("recovered signer has a free slot");
        assert_eq!(u64::from(follow_up.signature.get().unwrap().slot), next);
        assert!(verifier.verify_attestation(&mut rng, subject, &follow_up, &strategy));
    }
    let recovered_next = restarted.next_slot();
    restarted.recover_slot(0);
    restarted.apply_signature(&attestations[0].signature);
    assert_eq!(restarted.next_slot(), recovered_next);
    first.recover_slot((Epoch::SLOTS - 1) as u64);
    assert_eq!(first.next_slot(), Some(Epoch::SLOTS as u64));
    first.recover_slot(0);
    assert_eq!(first.next_slot(), Some(Epoch::SLOTS as u64));
    first.recover_slot(u64::MAX);
    assert_eq!(first.next_slot(), Some(u64::MAX));
    first.recover_slot(0);
    assert_eq!(first.next_slot(), Some(u64::MAX));
    assert!(first.sign_after(subject, 0).is_none());
    if !with_light {
        return;
    }

    let super_tree = verifier.epoch_super_tree(&strategy).unwrap();
    assert_eq!(super_tree.commitment().participants.get(), participants_u32);
    let commitment = super_tree.commitment();
    let root = commitment.root;
    assert_eq!(
        verifier
            .epoch_super_tree(&parallel)
            .unwrap()
            .commitment()
            .root,
        root
    );
    assert_eq!(root.as_ref(), root.encode().as_ref());
    assert_eq!(root.as_ref(), &root[..]);
    assert_eq!(V::Digest::decode(Copying(root.as_ref())).unwrap(), root);
    let mut malformed = cert.clone();
    malformed.signatures.pop();
    assert!(super_tree.prove(&malformed).is_none());
    malformed = cert.clone();
    malformed.signatures[0].slot = Epoch::SLOTS as u32;
    assert!(super_tree.prove(&malformed).is_none());
    malformed = cert.clone();
    malformed.signers = Signers::new(input.participants as u32 + 1, cert.signers.iter()).unwrap();
    assert!(super_tree.prove(&malformed).is_none());
    let proof = super_tree.prove(&cert).unwrap();
    assert!(proof.encode().len() <= LightVerifier::<V>::max_proof_size(participants_u32));
    let light = LightVerifier::<V>::new(&input.namespace, commitment);
    assert_eq!(light.commitment().root, root);
    assert_eq!(light.commitment().participants.get(), participants_u32);
    assert_eq!(
        EpochCommitment::<V::Digest>::decode(commitment.encode()).unwrap(),
        commitment
    );
    let mut zero_count = commitment.encode().to_vec();
    zero_count[..4].fill(0);
    assert!(EpochCommitment::<V::Digest>::decode(Copying(zero_count.as_slice())).is_err());
    assert!(light.verify_proof(subject, &cert, &proof, &strategy));
    let proof = CertificateProof::<ed25519::PublicKey, V::Digest, Epoch>::decode_cfg(
        proof.encode(),
        &light.proof_codec_config(),
    )
    .unwrap();
    let wrapped = super_tree.prove_certificate(cert).unwrap();
    assert_eq!(wrapped.proof, proof);
    assert!(light.verify_certificate(&mut rng, subject, &wrapped, &strategy));
    assert!(wrapped.encode().len() <= LightVerifier::<V>::max_certificate_size(participants_u32));
    assert_eq!(
        LightCertificate::<ed25519::PublicKey, V, Epoch>::decode_cfg(
            wrapped.encode(),
            &LightVerifier::<V>::certificate_codec_config_unbounded()
        )
        .unwrap(),
        wrapped
    );
    assert_eq!(
        LightCertificate::<ed25519::PublicKey, V, Epoch>::decode_cfg(
            wrapped.encode(),
            &light.certificate_codec_config()
        )
        .unwrap(),
        wrapped
    );
    assert!(!light.verify_certificate(&mut rng, wrong, &wrapped, &strategy));
    let mut corrupted = wrapped.clone();
    match input.attack % 10 {
        0 => corrupted.proof.signers[0].label[0] ^= input.mask,
        1 => {
            corrupted.proof.signers[0].identity =
                ed25519::PrivateKey::from_seed(input.identity_seed.wrapping_add(100)).public_key()
        }
        2 => {
            let current = &corrupted.proof.signers[0];
            let mut path = current.roots_path().to_vec();
            let mut bytes = path[0].as_ref().to_vec();
            bytes[usize::from(input.edit_index) % V::Digest::SIZE] ^= input.mask;
            path[0] = V::Digest::decode(Copying(bytes.as_slice())).unwrap();
            corrupted.proof.signers[0] =
                SignerProof::new(current.identity.clone(), current.label, path).unwrap();
        }
        3 if !corrupted.proof.validator_proof.is_empty() => {
            let mut bytes = corrupted.proof.validator_proof[0].as_ref().to_vec();
            bytes[usize::from(input.edit_index) % V::Digest::SIZE] ^= input.mask;
            corrupted.proof.validator_proof[0] =
                V::Digest::decode(Copying(bytes.as_slice())).unwrap();
        }
        4 => corrupted.certificate.signatures[0].slot = Epoch::SLOTS as u32,
        5 => {
            corrupted.certificate.signatures.pop();
        }
        6 => {
            corrupted.proof.signers.pop();
        }
        7 => corrupted.proof.validator_proof.push(
            V::Digest::decode(Copying(vec![input.mask; V::Digest::SIZE].as_slice())).unwrap(),
        ),
        8 if !corrupted.proof.validator_proof.is_empty() => {
            corrupted.proof.validator_proof.pop();
        }
        9 => {
            corrupted.certificate.signers = Signers::new(
                input.participants as u32 + 1,
                wrapped.certificate.signers.iter(),
            )
            .unwrap();
        }
        _ => corrupted.certificate.signatures[0].slot = Epoch::SLOTS as u32,
    }
    assert!(!light.verify_certificate(&mut rng, subject, &corrupted, &strategy));
    assert_eq!(
        light.verify_certificates(
            &mut rng,
            &[(subject, &wrapped), (subject, &corrupted)],
            &strategy
        ),
        vec![true, false]
    );
    assert_eq!(
        light.verify_certificates(
            &mut rng,
            &[(subject, &corrupted), (subject, &wrapped)],
            &parallel
        ),
        vec![false, true]
    );
}

fn probe<T>(value: &T, cfg: &T::Cfg, input: &FuzzInput) -> Option<T>
where
    T: Decode + commonware_codec::Encode + PartialEq + core::fmt::Debug,
{
    let encoded = value.encode();
    assert_eq!(&T::decode_cfg(encoded.clone(), cfg).unwrap(), value);
    let mut raw = match input.decode_mode {
        0 => {
            let mut raw = vec![0; encoded.len()];
            let copied = raw.len().min(input.fill.len());
            raw[..copied].copy_from_slice(&input.fill[..copied]);
            FuzzRng::new(input.fill.clone()).fill_bytes(&mut raw[copied..]);
            raw
        }
        _ => encoded.to_vec(),
    };
    match input.decode_mode {
        1 => {
            let at = usize::from(input.edit_index) % raw.len();
            raw[at] ^= input.mask;
        }
        2 => {
            raw.pop();
        }
        3 => raw.push(input.mask),
        _ => {}
    }
    let decoded = T::decode_cfg(Copying(raw.as_slice()), cfg);
    if input.decode_mode == 2 {
        assert!(matches!(&decoded, Err(CodecError::EndOfBuffer)));
    } else if input.decode_mode == 3 {
        assert!(matches!(&decoded, Err(CodecError::ExtraData(1))));
    }
    match decoded {
        Ok(value) => {
            assert_eq!(value.encode().as_ref(), raw.as_slice());
            Some(value)
        }
        Err(_) => None,
    }
}

fn check_arbitrary<T>(cfg: &T::Cfg, input: &FuzzInput)
where
    T: for<'a> Arbitrary<'a> + Decode + commonware_codec::Encode + PartialEq + core::fmt::Debug,
{
    let mut raw = vec![0; ARBITRARY_BYTES];
    let copied = raw.len().min(input.fill.len());
    raw[..copied].copy_from_slice(&input.fill[..copied]);
    FuzzRng::new(input.fill.clone()).fill_bytes(&mut raw[copied..]);
    let value =
        T::arbitrary(&mut Unstructured::new(&raw)).expect("arbitrary bytes generate a value");
    assert_eq!(T::decode_cfg(value.encode(), cfg).unwrap(), value);
}

fn sample_certificate<V: Variant>(
    input: &FuzzInput,
) -> (
    Scheme<V>,
    Certificate<V, Epoch>,
    EpochSuperTree<ed25519::PublicKey, V, Epoch>,
) {
    let Committee {
        signers, verifier, ..
    } = committee::<V>(input);
    let subject = make_subject::<Sha256Digest>(&input.message);
    let attestations: Vec<_> = signers
        .iter()
        .map(|signer| signer.sign_after(subject, 0).unwrap())
        .collect();
    let Ok(cert) = verifier.assemble(
        NonEmpty::try_new(attestations.into_iter()).unwrap(),
        &Sequential,
    ) else {
        panic!("honest quorum assembles");
    };
    let super_tree = verifier.epoch_super_tree(&Sequential).unwrap();
    (verifier, cert, super_tree)
}

fn decode<V: Variant>(input: &FuzzInput)
where
    V::Digest: for<'a> Arbitrary<'a>,
{
    let subject = make_subject::<Sha256Digest>(&input.message);
    match input.codec {
        0 => {
            check_arbitrary::<EpochRoots<V, Epoch>>(&(), input);
            let tree = EpochTree::<V, Epoch>::build_prefix(
                input.seed,
                input.label,
                input.active_roots,
                &Sequential,
            );
            let expected = tree.roots();
            assert!(
                EpochTree::<V, Epoch>::from_roots_prefix(
                    input.seed,
                    expected.clone(),
                    input.active_roots
                )
                .is_some()
            );
            if let Some(roots) = probe(&expected, &(), input) {
                let restored = EpochTree::<V, Epoch>::from_roots_prefix(
                    input.seed,
                    roots.clone(),
                    input.active_roots,
                );
                let valid = roots.label == input.label && roots.roots()[0] == expected.roots()[0];
                assert_eq!(restored.is_some(), valid);
                if let Some(restored) = restored {
                    assert_eq!(restored.roots(), roots);
                }
            }
        }
        1 => {
            check_arbitrary::<EpochRegistration<ed25519::PublicKey, V, Epoch>>(&(), input);
            let tree = EpochTree::<V, Epoch>::build(input.seed, input.label);
            let key = ed25519::PrivateKey::from_seed(input.identity_seed);
            let reg = EpochRegistration::<ed25519::PublicKey, V, Epoch>::sign(
                &key,
                &input.namespace,
                input.epoch_id,
                tree.roots(),
            );
            assert!(reg.verify(&key.public_key(), &input.namespace));
            if let Some(decoded) = probe(&reg, &(), input) {
                assert_eq!(
                    decoded.verify(&key.public_key(), &input.namespace),
                    decoded == reg
                );
            }
        }
        2 => {
            check_arbitrary::<VoteSignature<V, Epoch>>(&(), input);
            let Committee {
                signers, verifier, ..
            } = committee::<V>(input);
            let attestation = signers[0].sign_after(subject, 0).unwrap();
            assert!(verifier.verify_attestation(
                &mut FuzzRng::new(input.seed.to_vec()),
                subject,
                &attestation,
                &Sequential
            ));
            if let Some(vote) = probe(attestation.signature.get().unwrap(), &(), input) {
                let decoded = Attestation::<Scheme<V>> {
                    signer: attestation.signer,
                    signature: Lazy::from(vote),
                };
                assert_eq!(
                    verifier.verify_attestation(
                        &mut FuzzRng::new(input.seed.to_vec()),
                        subject,
                        &decoded,
                        &Sequential
                    ),
                    decoded == attestation
                );
            }
        }
        3 => {
            check_arbitrary::<Certificate<V, Epoch>>(&MAX_ARBITRARY_PARTICIPANTS, input);
            let (verifier, cert, _) = sample_certificate::<V>(input);
            assert!(verifier.verify_certificate(
                &mut FuzzRng::new(input.seed.to_vec()),
                subject,
                &cert,
                &Sequential
            ));
            if let Some(decoded) = probe(&cert, &verifier.certificate_codec_config(), input) {
                assert_eq!(
                    verifier.verify_certificate(
                        &mut FuzzRng::new(input.seed.to_vec()),
                        subject,
                        &decoded,
                        &Sequential
                    ),
                    decoded == cert
                );
            }
        }
        4..=7 => {
            let (_verifier, cert, super_tree) = sample_certificate::<V>(input);
            let proof = super_tree.prove(&cert).unwrap();
            let light = LightVerifier::<V>::new(&input.namespace, super_tree.commitment());
            assert!(light.verify_proof(subject, &cert, &proof, &Sequential));
            match input.codec {
                4 => {
                    check_arbitrary::<SignerProof<ed25519::PublicKey, V::Digest, Epoch>>(
                        &(),
                        input,
                    );
                    if let Some(signer) = probe(&proof.signers[0], &(), input) {
                        let mut changed = proof.clone();
                        changed.signers[0] = signer;
                        assert_eq!(
                            light.verify_proof(subject, &cert, &changed, &Sequential),
                            changed == proof
                        );
                    }
                }
                5 => {
                    check_arbitrary::<CertificateProof<ed25519::PublicKey, V::Digest, Epoch>>(
                        &MAX_ARBITRARY_PARTICIPANTS,
                        input,
                    );
                    if let Some(decoded) = probe(&proof, &light.proof_codec_config(), input) {
                        assert_eq!(
                            light.verify_proof(subject, &cert, &decoded, &Sequential),
                            decoded == proof
                        );
                    }
                }
                6 => {
                    check_arbitrary::<LightCertificate<ed25519::PublicKey, V, Epoch>>(
                        &MAX_ARBITRARY_PARTICIPANTS,
                        input,
                    );
                    let wrapped = super_tree.prove_certificate(cert).unwrap();
                    assert!(light.verify_certificate(
                        &mut FuzzRng::new(input.seed.to_vec()),
                        subject,
                        &wrapped,
                        &Sequential
                    ));
                    if let Some(light_cert) =
                        probe(&wrapped, &light.certificate_codec_config(), input)
                    {
                        assert_eq!(
                            light.verify_certificate(
                                &mut FuzzRng::new(input.seed.to_vec()),
                                subject,
                                &light_cert,
                                &Sequential
                            ),
                            light_cert == wrapped
                        );
                    }
                }
                _ => {
                    check_arbitrary::<V::Digest>(&(), input);
                    if let Some(root) = probe(&super_tree.commitment().root, &(), input) {
                        let verifier = LightVerifier::<V>::new(
                            &input.namespace,
                            EpochCommitment {
                                root,
                                ..super_tree.commitment()
                            },
                        );
                        assert_eq!(
                            verifier.verify_proof(subject, &cert, &proof, &Sequential),
                            root == super_tree.commitment().root
                        );
                    }
                }
            }
        }
        _ => unreachable!(),
    }
}

fn fuzz(input: FuzzInput) {
    match input.variant {
        0 => dispatch::<WotsCBlake3W16>(&input),
        1 => dispatch::<WotsCSha256W16>(&input),
        _ => dispatch::<WotsCSha3W16>(&input),
    }
}

fn dispatch<V: Variant>(input: &FuzzInput)
where
    V::Digest: for<'a> Arbitrary<'a>,
{
    match input.scenario {
        Scenario::Tree => tree::<V>(input),
        Scenario::Registration => registration::<V>(input),
        Scenario::Certificate => certificate::<V>(input, false),
        Scenario::Light => certificate::<V>(input, true),
        Scenario::Decode => decode::<V>(input),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
