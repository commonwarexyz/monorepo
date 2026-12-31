//! Runs both sides of SAKE handshakes and the connections that they establish.
//!
//! The two sides take turns on the thread of the case, so the case sees every block that they free.
//!
//! The state of an unfinished connection is a future. It has parts that nothing wrote yet, and enums
//! with variants of different sizes. A move to another block takes along what the stack held in
//! their place, so such a block can hold bytes of a value that has nothing to do with it. The cases
//! treat them in two ways:
//!
//! ```text
//! on the stack               in a freed block           handled by
//! secrets that a case drew   depends on the secret      clear_stack, before each poll
//! part of an address         changes between the runs   dependent, which skips the byte
//! ```

use crate::{
    recorder::freed,
    residue::{Public, Residue, Seed, nothing, residue},
};
use commonware_codec::{Copying, Decode as _, DecodeExt as _, Encode, FixedSize, Read};
use commonware_cryptography::{
    Blake3, ChaCha20Poly1305, Hasher as _, Kem, PublicKey, Secret, SecretHasher as _, Sha3_256,
    Signer, X25519, bls12381, ed25519,
    handshake::sake::{
        self as handshake, Context, EphemeralPublicKey, Names, SecretKey,
        authentication::{Authentication, Keys},
        dial_end, dial_start, listen_end, listen_start,
    },
    secp256r1,
    sha3_256::Digest,
    transcript::{Hasher, Transcript, Version},
};
use commonware_cryptography_ml_kem::MlKem768;
use commonware_math::algebra::Random as _;
use commonware_parallel::Sequential;
use commonware_runtime::{Clock, Error as RuntimeError, IoBufs, Sink, Stream};
use commonware_stream::{
    Entry as _, SakeCups, SakeSips, Upgrader, cups,
    sake::{Identity, KeyedVersion, Sake},
};
use commonware_utils::{TestRng, sync::Mutex};
use rand_core::{CryptoRng, Rng as _, TryCryptoRng, TryRng};
use std::{
    array,
    collections::{HashSet, VecDeque},
    convert::Infallible,
    future::{self, Future, poll_fn},
    hint::black_box,
    marker::PhantomData,
    mem,
    pin::Pin,
    sync::Arc,
    task::{self, Poll},
    time::{Duration, SystemTime},
};
use zeroize::optimization_barrier;

const NAMESPACE: &[u8] = b"wiping";

/// Number of secrets that [dependent] compares.
const SECRETS: usize = 8;

/// Size of a machine word.
const WORD: usize = size_of::<usize>();

/// Number of different bytes that a public position needs before it excuses single bytes.
const PUBLIC_VALUES: usize = 5;

/// Length of a part of a public value that excuses all its bytes.
const PUBLIC_PART: usize = 4;

/// Returns the freed blocks that hold part of the secret, like [residue], with three differences.
///
/// A byte that changes between runs with one secret does not count. All else in a run follows from
/// its secret, so only addresses change, and a copy of a secret is the same in every run.
///
/// A part of a public value also excuses bytes that have few values. The limbs of a public key have
/// such bytes.
///
/// A single word does not count. A part that nothing wrote can hold a word that a dependency left on
/// the stack, and every secret that these cases look for has more than one.
fn dependent(public: Public, run: impl Fn(Seed) + Sync) -> Vec<Residue> {
    let pass = |number: usize| {
        // An address can depend on the run before, so every pass takes another order.
        let mut rng = TestRng::new(number as u64);
        let mut order: [usize; SECRETS] = array::from_fn(|index| index);
        order.sort_by_cached_key(|_| rng.next_u64());
        let mut runs = [const { Vec::new() }; SECRETS];
        for index in order {
            runs[index] = freed(|| run(TestRng::new(index as u64)));
        }
        runs
    };
    pass(0);
    let passes: [_; 6] = array::from_fn(pass);
    let first = &passes[0];
    let sizes = |blocks: &Vec<Vec<u8>>| blocks.iter().map(Vec::len).collect::<Vec<_>>();
    for runs in &passes {
        assert!(runs.iter().all(|run| sizes(run) == sizes(&first[0])));
    }

    // Every secret has public values of the same sizes.
    let values: [_; SECRETS] = array::from_fn(|index| public(TestRng::new(index as u64)));
    let part = |values: &[Vec<Vec<u8>>; SECRETS], value: usize, start: usize| {
        let parts = values
            .each_ref()
            .map(|values| values[value][start..].first_chunk());
        parts.map(|part: Option<&[u8; PUBLIC_PART]>| part.copied())
    };
    let mut parts = HashSet::new();
    let mut bytes = HashSet::new();
    for (value, contents) in values[0].iter().enumerate() {
        for at in 0..contents.len() {
            parts.insert(part(&values, value, at));
            let column = values.each_ref().map(|values| values[value][at]);
            if column.iter().collect::<HashSet<_>>().len() >= PUBLIC_VALUES {
                bytes.insert(column);
            }
        }
    }
    parts.remove(&[None; SECRETS]);

    let secret = |block: usize, at: usize| {
        let column = first.each_ref().map(|blocks| blocks[block][at]);
        column.iter().any(|byte| *byte != column[0])
            && passes.iter().all(|runs| {
                let same = runs.each_ref().map(|blocks| blocks[block][at]);
                same == column
            })
            && !bytes.contains(&column)
            && !(at.saturating_sub(PUBLIC_PART - 1)..=at)
                .any(|start| parts.contains(&part(first, block, start)))
    };
    let mut found = Vec::new();
    for (block, contents) in first[0].iter().enumerate() {
        let size = contents.len();
        let mut words = vec![0; size.div_ceil(WORD)];
        for at in (0..size).filter(|&at| secret(block, at)) {
            words[at / WORD] += 1;
        }
        let bytes = words.chunk_by(|left, right| *left > 0 && *right > 0);
        let bytes = bytes.filter(|run| run.len() > 1).flatten().sum();
        if bytes > 0 {
            found.push(Residue { size, bytes });
        }
    }
    found
}

/// Moves a value to another heap block and returns it.
fn relocate<T>(value: T) -> T {
    let mut values = Vec::with_capacity(1);
    values.push(value);
    values.reserve_exact(1);
    black_box(&values);
    values.pop().unwrap()
}

/// Returns the blocks of a public key.
fn memory<P: PublicKey>(key: P) -> Vec<Vec<u8>> {
    freed(|| drop(black_box(Box::new(key))))
}

/// Time and randomness of one side. Like the context of a runtime, it holds a pointer to its
/// generator, so a move copies no part of it.
struct Local(Arc<Mutex<Secret<Seed>>>);

impl Local {
    fn new(seed: &mut Seed) -> Self {
        Self(Arc::new(Mutex::new(Secret::new(TestRng::new(
            seed.next_u64(),
        )))))
    }

    fn draw<T>(&self, draw: impl for<'a> FnOnce(&'a mut Seed) -> T) -> T {
        self.0.lock().expose_mut(draw)
    }
}

impl TryRng for Local {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.draw(|rng| rng.next_u32()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.draw(|rng| rng.next_u64()))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        self.draw(|rng| rng.fill_bytes(out));
        Ok(())
    }
}

impl TryCryptoRng for Local {}

impl Clock for Local {
    fn current(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1 << 30)
    }

    fn sleep(&self, _: Duration) -> impl Future<Output = ()> + Send + 'static + use<> {
        future::pending()
    }

    fn sleep_until(&self, _: SystemTime) -> impl Future<Output = ()> + Send + 'static + use<> {
        future::pending()
    }
}

/// A change of one byte on the way to the peer.
#[derive(Clone, Copy)]
struct Fault {
    /// The sender, 0 for the dialer and 1 for the listener.
    side: usize,
    /// Position among the messages of the sender.
    message: usize,
    /// Position from the start of the message, or from its end if negative.
    at: isize,
}

const fn fault(side: usize, message: usize, at: isize) -> Option<Fault> {
    Some(Fault { side, message, at })
}

/// What can go wrong in a connection.
///
/// ```text
///     dialer      claim   Syn                Ack   record
///     listener                      SynAck         record
/// ```
const FAULTS: [Option<Fault>; 9] = [
    None,
    // The length of the claim.
    fault(0, 0, 0),
    // The time and the signature of the Syn.
    fault(0, 1, 2),
    fault(0, 1, -1),
    // The time, the signature and the confirmation of the SynAck.
    fault(1, 0, 2),
    fault(1, 0, -40),
    fault(1, 0, -1),
    // The proof of the dialer.
    fault(0, 2, -1),
    // The first record of the listener.
    fault(1, 1, -1),
];

/// Bytes on the way from one side to the other. A side that is gone has dropped its pointer.
type Pipe = Arc<Mutex<VecDeque<u8>>>;

/// Sends to the peer and keeps every message.
struct Outgoing {
    pipe: Pipe,
    side: usize,
    fault: Option<Fault>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Sink for Outgoing {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
        let mut message = bufs.into().coalesce().as_ref().to_vec();
        {
            let mut sent = self.sent.lock();
            if let Some(Fault {
                side,
                message: number,
                at,
            }) = self.fault
                && (side, number) == (self.side, sent.len())
            {
                let at = if at < 0 {
                    message.len().strict_add_signed(at)
                } else {
                    at.unsigned_abs()
                };
                message[at] ^= 1;
            }
            self.pipe.lock().extend(&message);
            sent.push(message);
        }

        // Wait until the peer has read everything.
        poll_fn(|_| match self.pipe.lock().is_empty() {
            true => Poll::Ready(Ok(())),
            false if Arc::strong_count(&self.pipe) == 1 => {
                Poll::Ready(Err(RuntimeError::SendFailed))
            }
            false => Poll::Pending,
        })
        .await
    }
}

/// Receives from the peer. It takes the bytes that arrive even if they are too few.
struct Incoming {
    pipe: Pipe,
    buffer: Vec<u8>,
}

impl Stream for Incoming {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, RuntimeError> {
        poll_fn(|_| {
            let mut pipe = self.pipe.lock();
            let missing = (len - self.buffer.len()).min(pipe.len());
            self.buffer.extend(pipe.drain(..missing));
            if self.buffer.len() == len {
                return Poll::Ready(Ok(mem::take(&mut self.buffer).into()));
            }
            if Arc::strong_count(&self.pipe) == 1 {
                return Poll::Ready(Err(RuntimeError::RecvFailed));
            }
            Poll::Pending
        })
        .await
    }

    fn peek(&self, _: usize) -> &[u8] {
        &[]
    }
}

/// The two nodes of a connection, and the suite under which each knows the other.
struct Nodes<U: Upgrader> {
    dialer: U,
    listener: U,
    name: U::Name,
    dialed: U::Suite,
    accepted: U::Suite,
}

/// A way to set up a connection.
trait Setup: 'static {
    type Hasher: Hasher;
    type Upgrader: Upgrader<Name = ed25519::PublicKey, Suite: Clone + Send>;

    /// Returns what anyone can compute from the public keys and the messages.
    fn derived(
        _dialer: &ed25519::PublicKey,
        _listener: &ed25519::PublicKey,
        _sent: &[Vec<u8>],
    ) -> Vec<Vec<u8>> {
        Vec::new()
    }

    /// Returns two nodes with these identities.
    fn nodes(dialer: ed25519::PrivateKey, listener: ed25519::PrivateKey) -> Nodes<Self::Upgrader>;
}

type Plain = SakeCups<ed25519::PublicKey, ChaCha20Poly1305>;

fn sake<M>(identity: Identity<ed25519::PublicKey, M>) -> Sake<ed25519::PublicKey, M> {
    let bound = Duration::from_secs(1);
    Sake::new(identity, bound, bound, Sequential)
}

/// Peers named by their keys, with the first or the second version of both protocols.
struct Keyed<K, H, const VERSION: usize>(PhantomData<(K, H)>);

impl<K: Kem + Default, H: Hasher, const VERSION: usize> Setup for Keyed<K, H, VERSION> {
    type Hasher = H;
    type Upgrader = Plain;

    fn nodes(dialer: ed25519::PrivateKey, listener: ed25519::PrivateKey) -> Nodes<Plain> {
        let versions = [
            (KeyedVersion::V0, cups::Version::V0),
            (KeyedVersion::V1, cups::Version::V1),
        ];
        let (sake_version, cups_version) = versions[VERSION];
        let name = listener.public_key();
        let [dialer, listener] = [dialer, listener].map(|key| {
            let identity = Identity::new(key.public_key()).with::<H>(key, K::default());
            Plain::new(sake(identity))
        });
        let suite = dialer
            .keyed::<ed25519::PublicKey, _, H>(K::default(), sake_version, cups_version)
            .suite(&());
        Nodes {
            dialer,
            listener,
            name,
            dialed: suite.clone(),
            accepted: suite,
        }
    }
}

/// Peers that claim their keys under a scheme byte.
struct Named<K, H>(PhantomData<(K, H)>);

impl<K: Kem + Default, H: Hasher> Setup for Named<K, H> {
    type Hasher = H;
    type Upgrader = Plain;

    fn nodes(dialer: ed25519::PrivateKey, listener: ed25519::PrivateKey) -> Nodes<Plain> {
        let [caller, name] = [&dialer, &listener].map(Signer::public_key);
        let [dialer, listener] = [dialer, listener].map(|key| {
            let identity = Identity::new(key.public_key()).with::<H>(key, K::default());
            Plain::new(sake(identity))
        });
        let entry = dialer.named::<ed25519::PublicKey, _, H>(K::default(), 1, cups::Version::V1);
        Nodes {
            dialed: entry.suite(&name),
            accepted: entry.suite(&caller),
            dialer,
            listener,
            name,
        }
    }
}

/// A signer for tests of its owners. It keeps a secret, and its public key is the hash of the secret.
/// Anyone can compute a signature, which is a hash of the key, the position and the message.
struct Numbered;

impl Numbered {
    fn signature(key: &Digest, number: u64, namespace: &[u8], parts: &[&[u8]]) -> Digest {
        Sha3_256::hash(&[key, &number.to_be_bytes(), namespace, &parts.concat()])
    }
}

impl Keys for Numbered {
    const DOMAIN: &'static [u8] = b"wiping";
    const PARAMETERS: &'static [u8] = b"";
    type Signer = (u64, Secret<[u8; 32]>);
    type Verifier = (u64, Digest);
    type Key = Digest;
    type Signature = Digest;

    fn generate(mut rng: impl CryptoRng) -> (Self::Signer, Digest) {
        let mut secret = Secret::new([0; 32]);
        secret.expose_mut(|secret| rng.fill_bytes(secret));
        let key = secret.expose(|secret| Sha3_256::hash_secret(&[secret]));
        ((0, secret), key)
    }

    fn verifier(key: Digest) -> Self::Verifier {
        (0, key)
    }

    fn sign(
        (number, secret): Self::Signer,
        namespace: &[u8],
        parts: &[&[u8]],
    ) -> Option<(Self::Signer, Digest)> {
        let key = secret.expose(|secret| Sha3_256::hash_secret(&[secret]));
        let signature = Self::signature(&key, number, namespace, parts);
        Some(((number + 1, secret), signature))
    }

    fn verify(
        (number, key): Self::Verifier,
        namespace: &[u8],
        message: &[u8],
        signature: &Digest,
    ) -> Option<Self::Verifier> {
        (Self::signature(&key, number, namespace, &[message]) == *signature)
            .then_some((number + 1, key))
    }
}

/// Peers that exchange signing keys and no shared secret.
struct Signed;

impl Setup for Signed {
    /// The session identifier.
    fn derived(
        dialer: &ed25519::PublicKey,
        listener: &ed25519::PublicKey,
        sent: &[Vec<u8>],
    ) -> Vec<Vec<u8>> {
        // Both messages start with their length, the time and the key.
        let [syn, syn_ack] = [&sent[1], &sent[4]].map(|message| message[1..41].split_at(8));
        let mut id = Transcript::<Blake3>::new(NAMESPACE, Version::V1)
            .fork(b"_COMMONWARE_CRYPTOGRAPHY_SAKE");
        id.commit(&[2u8][..]);
        let mut id = id.fork(b"_COMMONWARE_CRYPTOGRAPHY_SAKE_AUTHENTICATION");
        id.commit(Numbered::DOMAIN).commit(Numbered::PARAMETERS);
        id.commit(&[1u8][..])
            .commit(dialer.as_ref())
            .commit(listener.as_ref());
        id.commit(syn.0)
            .commit(listener.as_ref())
            .commit(dialer.as_ref())
            .commit(syn.1);
        id.commit(syn_ack.0).commit(syn_ack.1);
        vec![id.summarize().to_vec()]
    }

    type Hasher = Blake3;
    type Upgrader = SakeSips<ed25519::PublicKey, ChaCha20Poly1305, Numbered>;

    fn nodes(dialer: ed25519::PrivateKey, listener: ed25519::PrivateKey) -> Nodes<Self::Upgrader> {
        let [caller, name] = [&dialer, &listener].map(Signer::public_key);
        let [dialer, listener] = [dialer, listener].map(|key| {
            let exchange = Authentication::<Numbered>::default();
            let identity = Identity::new(key.public_key()).with::<Blake3>(key, exchange);
            Self::Upgrader::new(sake(identity))
        });
        let entry = dialer.sips::<ed25519::PublicKey, Blake3>(1);
        Nodes {
            dialed: entry.suite(&name),
            accepted: entry.suite(&caller),
            dialer,
            listener,
            name,
        }
    }
}

/// Sends a record in both directions over a new connection, the dialer first. Returns [None] if one
/// does not arrive.
async fn exchange(
    (sender, receiver): (
        impl commonware_stream::Sender,
        impl commonware_stream::Receiver,
    ),
    dialer: bool,
) -> Option<()> {
    let (mut sender, mut receiver) = (relocate(sender), relocate(receiver));
    if dialer {
        sender.send(&b"record"[..]).await.ok()?;
    }
    receiver.recv().await.ok()?;
    if !dialer {
        sender.send(&b"record"[..]).await.ok()?;
    }
    Some(())
}

/// Overwrites the stack below the caller.
///
/// A future or an enum with parts that nothing wrote is moved to a block together with what the
/// stack held in their place. The secrets that the case draws must not be there.
#[inline(never)]
fn clear_stack() {
    let below = black_box([0u8; 1 << 20]);
    optimization_barrier(&below);
}

/// Returns the number that all secrets of a connection come from.
fn number(mut seed: Seed) -> u64 {
    let number = seed.next_u64();
    drop(seed);
    clear_stack();
    number
}

/// Returns the identities of the dialer and the listener, and the contexts of their connection.
#[inline(never)]
fn draw(seed: u64) -> ([ed25519::PrivateKey; 2], [Local; 2]) {
    let mut seed = TestRng::new(seed);
    let keys = [(); 2].map(|()| ed25519::PrivateKey::random(&mut seed));
    (keys, [(); 2].map(|()| Local::new(&mut seed)))
}

/// The outcome of a connection.
struct Outcome {
    /// Whether both sides received a record.
    connected: bool,
    /// Number of polls until both sides were done.
    polls: usize,
    /// All messages of both sides.
    sent: Vec<Vec<u8>>,
}

/// Connects two nodes with secret identities and stops after `limit` polls.
///
/// A send waits until the peer reads, so the polls stop each side at every point where it waits.
fn connect<S: Setup>(seed: u64, fault: Option<Fault>, limit: usize) -> Outcome {
    let ([dialer, listener], contexts) = draw(seed);
    clear_stack();
    let Nodes {
        dialer,
        listener,
        name,
        dialed,
        accepted,
    } = S::nodes(dialer, listener);
    clear_stack();

    let sent = [(); 2].map(|()| Arc::default());
    let pipes: [Pipe; 2] = [(); 2].map(|()| Arc::default());
    let [to_listener, to_dialer] = [0, 1].map(|side| Outgoing {
        pipe: Arc::clone(&pipes[side]),
        side,
        fault,
        sent: Arc::clone(&sent[side]),
    });
    let [from_dialer, from_listener] = pipes.map(|pipe| Incoming {
        pipe,
        buffer: Vec::new(),
    });

    let [dial_context, listen_context] = contexts;
    let dial = async move {
        let connection = dialer.dial(
            dial_context,
            NAMESPACE,
            64,
            name,
            dialed,
            None,
            from_listener,
            to_listener,
        );
        let (_, sender, receiver) = connection.await.ok()?;
        exchange((sender, receiver), true).await
    };
    let listen = async move {
        let connection = listener.listen(
            listen_context,
            NAMESPACE,
            64,
            |_| async { vec![accepted].into() },
            from_dialer,
            to_dialer,
        );
        let (_, _, _, sender, receiver) = connection.await.ok()?;
        exchange((sender, receiver), false).await
    };

    type Side = Pin<Box<dyn Future<Output = Option<()>>>>;
    let mut sides: [Option<Side>; 2] = [Some(Box::pin(dial)), Some(Box::pin(listen))];
    let mut context = task::Context::from_waker(task::Waker::noop());
    let mut connected = true;
    let mut polls = 0;
    while sides.iter().any(Option::is_some) && polls < limit {
        clear_stack();
        if let Some(side) = &mut sides[polls % 2]
            && let Poll::Ready(result) = side.as_mut().poll(&mut context)
        {
            connected &= result.is_some();
            sides[polls % 2] = None;
        }
        polls += 1;
    }
    drop(sides);
    Outcome {
        connected,
        polls,
        sent: sent.iter().flat_map(|sent| sent.lock().clone()).collect(),
    }
}

/// More polls than any connection needs.
const ALL: usize = 100;

/// Returns the messages, the public keys and what follows from them.
fn wire<S: Setup, const FAULT: usize>(seed: Seed) -> Vec<Vec<u8>> {
    let seed = number(seed);
    let mut public = connect::<S>(seed, FAULTS[FAULT], ALL).sent;
    let honest = connect::<S>(seed, None, ALL).sent;
    public.extend(honest.iter().cloned());
    let [dialer, listener] = draw(seed).0.map(|key| key.public_key());
    public.extend(S::derived(&dialer, &listener, &honest));
    for key in [dialer, listener] {
        let mut hash = Transcript::<S::Hasher>::new(b"_COMMONWARE_STREAM_SAKE_KEY", Version::V1);
        public.push(hash.commit(key.as_ref()).summarize().to_vec());
        public.extend(memory(key));
    }
    public
}

/// Checks a connection with one fault, or with none if `FAULT` is zero.
fn connection<S: Setup, const FAULT: usize>() {
    let found = dependent(wire::<S, FAULT>, |seed| {
        let outcome = connect::<S>(number(seed), FAULTS[FAULT], ALL);
        assert_eq!(outcome.connected, FAULT == 0);
        assert!(outcome.polls < ALL);
    });
    assert_eq!(found, []);
}

/// Drops both sides at every point where one of them waits.
fn dropped<S: Setup>() {
    let Outcome { polls, .. } = connect::<S>(0, None, ALL);
    let found = dependent(wire::<S, 0>, |seed| {
        let seed = number(seed);
        for limit in 1..polls {
            assert_eq!(connect::<S>(seed, None, limit).polls, limit);
        }
    });
    assert_eq!(found, []);
}

/// Checks a connection that works, one for each fault, and one that is dropped.
fn connections<S: Setup>() {
    connection::<S, 0>();
    connection::<S, 1>();
    connection::<S, 2>();
    connection::<S, 3>();
    connection::<S, 4>();
    connection::<S, 5>();
    connection::<S, 6>();
    connection::<S, 7>();
    connection::<S, 8>();
    dropped::<S>();
}

#[test]
fn x25519_connections() {
    connections::<Keyed<X25519, Blake3, 0>>();
    connections::<Keyed<X25519, Sha3_256, 1>>();
    connections::<Named<X25519, Blake3>>();
}

#[test]
fn ml_kem_connections() {
    connections::<Named<MlKem768, Sha3_256>>();
}

#[test]
fn signed_connections() {
    connections::<Signed>();
}

/// [X25519] with a public key of low order in the message of one side. The peer rejects it after it
/// computed with its own key.
#[derive(Clone, Copy, Debug, Default)]
struct LowOrder<const SIDE: usize>;

impl<const SIDE: usize> LowOrder<SIDE> {
    fn replace(side: usize, key: EphemeralPublicKey) -> EphemeralPublicKey {
        if side == SIDE {
            EphemeralPublicKey::decode(Copying(&[0; 32][..])).unwrap()
        } else {
            key
        }
    }
}

impl<const SIDE: usize> Kem for LowOrder<SIDE> {
    type DecapsulationKey = SecretKey;
    type EncapsulationKey = EphemeralPublicKey;
    type Ciphertext = EphemeralPublicKey;
    type SharedSecret = [u8; 32];

    fn generate(rng: impl CryptoRng) -> (SecretKey, EphemeralPublicKey) {
        let (dk, ek) = X25519::generate(rng);
        (dk, Self::replace(0, ek))
    }

    fn encapsulate(
        rng: impl CryptoRng,
        ek: &EphemeralPublicKey,
    ) -> Option<(EphemeralPublicKey, Secret<[u8; 32]>)> {
        let (ct, shared) = X25519::encapsulate(rng, ek)?;
        Some((Self::replace(1, ct), shared))
    }

    fn decapsulate(dk: SecretKey, ct: &EphemeralPublicKey) -> Option<Secret<[u8; 32]>> {
        X25519::decapsulate(dk, ct)
    }
}

#[test]
fn rejected_ephemeral_keys() {
    fn rejected<const SIDE: usize>() {
        let found = dependent(wire::<Named<LowOrder<SIDE>, Blake3>, 0>, |seed| {
            let outcome = connect::<Named<LowOrder<SIDE>, Blake3>>(number(seed), None, ALL);
            assert!(!outcome.connected);
        });
        assert_eq!(found, []);
    }
    rejected::<0>();
    rejected::<1>();
}

/// [X25519] with a copy of the shared secret in a block that the listener frees.
#[derive(Clone, Copy, Debug, Default)]
struct Leaky;

impl Kem for Leaky {
    type DecapsulationKey = SecretKey;
    type EncapsulationKey = EphemeralPublicKey;
    type Ciphertext = EphemeralPublicKey;
    type SharedSecret = [u8; 32];

    fn generate(rng: impl CryptoRng) -> (SecretKey, EphemeralPublicKey) {
        X25519::generate(rng)
    }

    fn encapsulate(
        rng: impl CryptoRng,
        ek: &EphemeralPublicKey,
    ) -> Option<(EphemeralPublicKey, Secret<[u8; 32]>)> {
        let (ct, shared) = X25519::encapsulate(rng, ek)?;
        shared.expose(|shared| drop(black_box(shared.to_vec())));
        Some((ct, shared))
    }

    fn decapsulate(dk: SecretKey, ct: &EphemeralPublicKey) -> Option<Secret<[u8; 32]>> {
        X25519::decapsulate(dk, ct)
    }
}

#[test]
fn check_finds_a_copy_in_a_connection() {
    type Leaks = Named<Leaky, Blake3>;
    let found = dependent(wire::<Leaks, 0>, |seed| {
        connect::<Leaks>(number(seed), None, ALL);
    });
    let copy = Residue {
        size: 32,
        bytes: 32,
    };
    assert_eq!(found, [copy]);
}

/// Returns a value that decodes from the encoding of `value`.
fn copy<T: Encode + Read<Cfg = ()>>(value: &T) -> T {
    T::decode_cfg(value.encode(), &()).unwrap()
}

/// Returns the context of one side of a handshake.
fn context<S: Signer, K: Kem>(own: &S, peer: &S, time: u64) -> Context<S, S::PublicKey, K> {
    let peer = peer.public_key();
    Context::new(
        NAMESPACE,
        time,
        0..2,
        own.clone(),
        peer,
        handshake::Version::V2(1),
    )
}

/// Runs a handshake on states that move to another block after each step. Two more are dropped, one
/// by a rejected message at each step. Returns the public keys and all messages.
fn steps<K: Kem>(mut seed: Seed) -> Vec<Vec<u8>> {
    let mut sent = Vec::new();
    let [dialer, listener] = [(); 2].map(|()| ed25519::PrivateKey::random(&mut seed));
    sent.extend([&dialer, &listener].map(|key| key.public_key().to_vec()));
    let names = Names::new(b"name", b"name");
    let mut dial = |seed: &mut Seed, time| {
        let (state, syn) = dial_start(seed, context::<_, K>(&dialer, &listener, time), names);
        sent.push(syn.encode().to_vec());
        (relocate(state), syn)
    };
    let (dialing, syn) = dial(&mut seed, 1);
    let (other, other_syn) = dial(&mut seed, 1);
    let (late, late_syn) = dial(&mut seed, 2);
    drop(late);

    // The listener rejects a time.
    let mut listen = |syn| {
        listen_start(
            &mut seed,
            context::<_, K>(&listener, &dialer, 1),
            names,
            syn,
        )
    };
    assert!(listen(late_syn).is_err());
    let (listening, syn_ack) = listen(syn).unwrap();
    let (abandoned, other_syn_ack) = listen(other_syn).unwrap();
    let [listening, abandoned] = [listening, abandoned].map(relocate);
    sent.extend([&syn_ack, &other_syn_ack].map(|message| message.encode().to_vec()));

    // A dialer rejects a signature over another handshake, and the listener such a proof.
    assert!(dial_end(other, copy(&syn_ack)).is_err());
    let (ack, session) = dial_end(dialing, syn_ack).unwrap();
    drop(relocate(session));
    sent.push(ack.encode().to_vec());
    assert!(listen_end(abandoned, copy(&ack)).is_err());
    drop(relocate(listen_end(listening, ack).unwrap()));
    sent
}

#[test]
fn handshake_steps() {
    fn check<K: Kem>() {
        fn public<K: Kem>(seed: Seed) -> Vec<Vec<u8>> {
            let mut public = steps::<K>(seed);
            for key in [0, 1] {
                let key = ed25519::PublicKey::decode(Copying(&public[key])).unwrap();
                public.extend(memory(key));
            }
            public
        }
        let found = dependent(public::<K>, |seed| {
            black_box(steps::<K>(seed));
        });
        assert_eq!(found, []);
    }
    check::<X25519>();
    check::<MlKem768>();
}

/// Leaves secret bytes on the stack below the caller.
#[inline(never)]
fn soil_stack(mut seed: Seed) {
    let mut bytes = [0; 1 << 14];
    seed.fill_bytes(&mut bytes);
    black_box(&bytes);
}

/// A key or signature that does not decode gives an error in a block. The block holds nothing that
/// was on the stack.
#[test]
fn malformed_encodings() {
    fn check<T: Read<Cfg = ()> + FixedSize>() {
        let found = residue(nothing, |seed| {
            soil_stack(seed);
            let encoded = &[0; 256][..T::SIZE];
            assert!(T::decode(Copying(encoded)).is_err());
        });
        assert_eq!(found, Ok(vec![]));
    }
    check::<secp256r1::standard::PrivateKey>();
    check::<secp256r1::standard::PublicKey>();
    check::<secp256r1::standard::Signature>();
    check::<secp256r1::recoverable::PrivateKey>();
    check::<secp256r1::recoverable::Signature>();
    check::<bls12381::PrivateKey>();
    check::<bls12381::PublicKey>();
    check::<bls12381::Signature>();
}
