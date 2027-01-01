//! Runs both sides of SAKE handshakes and the connections that they establish.
//!
//! # What the connections cover
//!
//! Both sides are futures that one thread polls in turns, and the frames go through memory. A side
//! waits at least once at each of these places, also if it could go on:
//!
//! ```text
//!     dialer      claim   Syn                            Ack   record
//!     listener       admission      SynAck                          record
//!
//!     send        until the peer has read the frame
//!     receive     for the first byte of a frame, and again for the rest
//!     admission   for the decision of the listener
//! ```
//!
//! A case drops both sides after each poll, so it drops them at each of these places in the order
//! that the polls give. Other orders are not covered. The strategy runs its jobs at once, so a side
//! does not wait for a signature or a key agreement, and no job runs on another thread.
//!
//! What is public depends on how far a connection got. A case compares with the frames that were
//! sent until its last poll and with what follows from them.
//!
//! # The stack
//!
//! A future has unwritten parts, and a move to the heap copies what the stack held there. Each poll
//! starts on a cleared stack, and each random draw and each signature of the test signer clears the
//! stack below it. A block can hold only what the same poll left, and in the frames below such a
//! call only what came after the last one. Production code does neither. An unwritten part can then
//! also hold working values of an earlier poll, such as those of a key agreement or a signature.
//! The cases do not see that. They show that no owner of a secret leaves a copy of it in a word
//! that `residue_in_noise` checks.

use crate::{
    recorder::{freed, read},
    residue::{Kind, Residue, SECRETS, Seed, nothing, residue, residue_in_noise},
};
use commonware_codec::{
    Copying, Decode as _, DecodeExt as _, Encode, Error as CodecError, FixedSize, Read,
};
use commonware_cryptography::{
    Blake3, ChaCha20Poly1305, Hasher as _, Kem, PublicKey, Secret, SecretHasher as _, Sha3_256,
    Signer, Verifier, X25519, bls12381, ed25519,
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
use commonware_cryptography_wots_c::{
    ChainSigner, ChainedSignature, Label, Variant, WotsCBlake3W16,
};
use commonware_math::algebra::Random as _;
use commonware_parallel::Sequential;
use commonware_runtime::{Clock, Error as RuntimeError, IoBufs, Sink, Stream};
use commonware_stream::{
    Entry as _, SakeCups, SakeSips, Upgrader, cups,
    sake::{Identity, KeyedVersion, Sake},
};
use commonware_stream_wots_c::Chains;
use commonware_utils::{TestRng, sync::Mutex};
use rand_core::{CryptoRng, Rng as _, TryCryptoRng, TryRng};
use std::{
    any::type_name,
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    convert::Infallible,
    fmt::Debug,
    future::{self, Future, poll_fn},
    hint::black_box,
    iter,
    marker::PhantomData,
    mem,
    pin::Pin,
    sync::Arc,
    task::{self, Poll},
    time::{Duration, SystemTime},
};
use zeroize::optimization_barrier;

const NAMESPACE: &[u8] = b"wiping";

/// Moves a value to another heap block and returns it.
pub fn relocate<T>(value: T) -> T {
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

/// Runs a function on a cleared stack and returns what it leaves in the first `depth` bytes of it.
///
/// `run` has a frame of its own. In the frame of its caller, its values could be above the padding.
///
/// ```text
///     call      | padding of 8 KiB |
///     enter                        | frames of `run` ...     |
///                                  ^ end       end - depth ^
/// ```
pub fn below(depth: usize, run: impl FnOnce()) -> Vec<u8> {
    /// Keeps the values out of the reach of [read].
    const PADDING: usize = 1 << 13;

    #[inline(never)]
    fn call(run: impl FnOnce()) -> usize {
        let padding = black_box([0u8; PADDING]);
        enter(run);
        (&raw const *black_box(&padding)).addr()
    }

    clear_stack();
    let end = call(run);
    read(end - depth, depth).unwrap()
}

/// Runs a part of a case in a frame of its own.
#[inline(never)]
fn enter<T>(run: impl FnOnce() -> T) -> T {
    run()
}

/// Returns the stack below a function that decodes a public key. The working values of the decoder
/// follow from the encoding alone.
fn decoding<P: PublicKey>(encoded: &[u8]) -> Vec<u8> {
    below(1 << 13, || {
        black_box(P::decode(Copying(encoded)).unwrap());
    })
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
        let value = self.0.lock().expose_mut(draw);
        clear_stack();
        value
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
///
/// Every value of it writes all of its bytes. An [Option] would put unwritten ones into the futures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fault {
    /// The sender, 0 for the dialer and 1 for the listener. No other number changes anything.
    side: usize,
    /// Position among the messages of the sender.
    message: usize,
    /// Position from the start of the message, or from its end if negative.
    at: isize,
}

const fn fault(side: usize, message: usize, at: isize) -> Fault {
    Fault { side, message, at }
}

/// All frames arrive as they are.
const HONEST: Fault = fault(2, 0, 0);

/// What can go wrong in a connection.
///
/// ```text
///     dialer      claim   Syn                Ack   record
///     listener                      SynAck         record
/// ```
const FAULTS: [Fault; 9] = [
    HONEST,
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

/// Where a side of a connection waits. A frame has the number of the frames that its sender sent
/// before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// For the peer to read a frame.
    Send(usize),
    /// For the first byte of a frame.
    Start(usize),
    /// For the rest of a frame.
    Rest(usize),
    /// For the listener to admit the dialer.
    Admission,
}

/// Where the dialer and the listener wait in a connection that works.
const WAITS: [&[Wait]; 2] = {
    use Wait::{Admission, Rest, Send, Start};
    [
        &[
            Send(0),
            Send(1),
            Start(0),
            Rest(0),
            Send(2),
            Send(3),
            Start(1),
            Rest(1),
        ],
        &[
            Start(0),
            Rest(0),
            Admission,
            Start(1),
            Rest(1),
            Send(0),
            Start(2),
            Rest(2),
            Start(3),
            Rest(3),
            Send(1),
        ],
    ]
};

/// A frame as its sender made it, and as the peer reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Frame {
    sent: Vec<u8>,
    received: Vec<u8>,
}

/// What a side has done so far.
#[derive(Clone, Default)]
struct Trace {
    /// The frames that it sent.
    frames: Vec<Frame>,
    /// Where it waited, without repetitions.
    waits: Vec<Wait>,
}

type Traces = Arc<Mutex<Trace>>;

/// Waits at least once, and then until `ready` gives a result.
fn wait<T>(
    trace: &Traces,
    wait: Wait,
    mut ready: impl FnMut() -> Option<T>,
) -> impl Future<Output = T> {
    let mut waited = false;
    poll_fn(move |_| {
        if waited && let Some(value) = ready() {
            return Poll::Ready(value);
        }
        waited = true;
        let waits = &mut trace.lock().waits;
        if waits.last() != Some(&wait) {
            waits.push(wait);
        }
        Poll::Pending
    })
}

/// Bytes on the way from one side to the other. A side that is gone has dropped its pointer.
type Pipe = Arc<Mutex<VecDeque<u8>>>;

/// Sends to the peer and keeps every frame.
struct Outgoing {
    pipe: Pipe,
    side: usize,
    fault: Fault,
    trace: Traces,
}

impl Sink for Outgoing {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
        let sent = bufs.into().coalesce().as_ref().to_vec();
        let mut received = sent.clone();
        let number = {
            let mut trace = self.trace.lock();
            let Fault { side, message, at } = self.fault;
            if (side, message) == (self.side, trace.frames.len()) {
                let at = if at < 0 {
                    received.len().strict_add_signed(at)
                } else {
                    at.unsigned_abs()
                };
                received[at] ^= 1;
            }
            self.pipe.lock().extend(&received);
            trace.frames.push(Frame { sent, received });
            trace.frames.len() - 1
        };

        // Wait until the peer has read everything.
        wait(&self.trace, Wait::Send(number), || {
            if self.pipe.lock().is_empty() {
                return Some(Ok(()));
            }
            (Arc::strong_count(&self.pipe) == 1).then_some(Err(RuntimeError::SendFailed))
        })
        .await
    }
}

/// Receives from the peer. It takes the bytes that arrive even if they are too few.
struct Incoming {
    pipe: Pipe,
    buffer: Vec<u8>,
    /// Number of bytes that it returned.
    read: usize,
    trace: Traces,
    peer: Traces,
}

impl Stream for Incoming {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, RuntimeError> {
        // Find the frame that the next byte belongs to.
        let mut at = self.read;
        let mut number = 0;
        for frame in &self.peer.lock().frames {
            let Some(rest) = at.checked_sub(frame.received.len()) else {
                break;
            };
            at = rest;
            number += 1;
        }
        let place = if at == 0 {
            Wait::Start(number)
        } else {
            Wait::Rest(number)
        };

        self.read += len;
        let Self { pipe, buffer, .. } = self;
        wait(&self.trace, place, || {
            {
                let mut pipe = pipe.lock();
                let missing = (len - buffer.len()).min(pipe.len());
                buffer.extend(pipe.drain(..missing));
            }
            if buffer.len() == len {
                return Some(Ok(mem::take(buffer).into()));
            }
            (Arc::strong_count(pipe) == 1).then_some(Err(RuntimeError::RecvFailed))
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

    /// The version of the handshake.
    const VERSION: handshake::Version;

    /// Size of the tag at the end of a SynAck.
    const TAG: usize = 32;

    /// Commits what the transcript of a handshake holds of its exchange.
    fn bind(transcript: Transcript<Self::Hasher>) -> Transcript<Self::Hasher> {
        match Self::VERSION {
            handshake::Version::V2(_) => transcript.fork(b"_COMMONWARE_CRYPTOGRAPHY_SAKE_KEM"),
            _ => transcript,
        }
    }

    /// Returns public values of the two sides that no frame holds. `computed` says what their keys
    /// did.
    fn held(_contexts: [Local; 2], _computed: Computed) -> Vec<Vec<u8>> {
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
    const VERSION: handshake::Version = [handshake::Version::V0, handshake::Version::V1][VERSION];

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
    const VERSION: handshake::Version = handshake::Version::V2(1);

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
///
/// If `LEAK` is set, a signature leaves a copy of the secret in a block.
struct Numbered<const LEAK: bool>;

impl<const LEAK: bool> Numbered<LEAK> {
    /// Hashes what a signature covers, and clears the stack below. The state of the hash is no
    /// secret, but the list of public values does not hold it.
    fn signature(key: &Digest, number: u64, namespace: &[u8], parts: &[&[u8]]) -> Digest {
        let length = (namespace.len() as u64).to_be_bytes();
        let message = parts.concat();
        let signature =
            openly(|| Sha3_256::hash(&[key, &number.to_be_bytes(), &length, namespace, &message]));
        clear_stack();
        signature
    }
}

impl<const LEAK: bool> Keys for Numbered<LEAK> {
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
        if LEAK {
            secret.expose(|secret| drop(black_box(secret.to_vec())));
        }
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

/// Record keys with public values that no frame holds.
trait Held: Keys {
    /// Returns these values for the two signers that [Keys::generate] makes of the contexts.
    fn held(_contexts: [Local; 2], computed: Computed) -> Vec<Vec<u8>> {
        computed.left
    }
}

impl<const LEAK: bool> Held for Numbered<LEAK> {}

/// What the keys of a connection did until it stopped.
#[derive(Default)]
struct Computed {
    /// The label of each signer, and the position of the last key that it generated.
    signers: BTreeMap<Label, u64>,
    /// What [openly] found on the stack.
    left: Vec<Vec<u8>>,
}

thread_local! {
    /// Set while a list of public values is made. The runs of a case are on another thread, where
    /// nothing is noted.
    static COMPUTED: RefCell<Option<Computed>> = const { RefCell::new(None) };
}

/// Runs a connection for its list of public values.
fn watch<T>(run: impl FnOnce() -> T) -> (T, Computed) {
    COMPUTED.set(Some(Computed::default()));
    let value = run();
    (value, COMPUTED.take().unwrap())
}

/// Changes what a list of public values gets to see.
fn computed(change: impl FnOnce(&mut Computed)) {
    COMPUTED.with_borrow_mut(|computed| computed.as_mut().map(change));
}

/// Runs a computation that anyone can do, and tells [watch] what it leaves on the stack.
///
/// `run` must read public values only. All that it leaves becomes public, so a computation on a secret
/// would excuse its working values.
fn openly<T>(run: impl Fn() -> T) -> T {
    computed(|computed| {
        let left = below(1 << 15, || {
            black_box(run());
        });
        computed.left.push(left);
    });
    run()
}

/// [Chains] that tells [watch] which keys a signer reached, and what a verifier left on the stack.
///
/// A verifier computes the nodes at the end of each chain. Anyone can do that with a signature, so
/// they are public, but no function returns them.
struct Chained<V>(PhantomData<V>);

impl<V: Variant> Chained<V> {
    fn generated(signer: &ChainSigner<V>, last: u64) {
        computed(|computed| {
            computed.signers.insert(signer.label(), last);
        });
    }
}

impl<V: Variant> Keys for Chained<V> {
    const DOMAIN: &'static [u8] = Chains::<V>::DOMAIN;
    const PARAMETERS: &'static [u8] = Chains::<V>::PARAMETERS;
    type Signer = ChainSigner<V>;
    type Verifier = <Chains<V> as Keys>::Verifier;
    type Key = <Chains<V> as Keys>::Key;
    type Signature = ChainedSignature<V>;

    fn generate(rng: impl CryptoRng) -> (Self::Signer, Self::Key) {
        let (signer, key) = Chains::<V>::generate(rng);
        Self::generated(&signer, 1);
        (signer, key)
    }

    fn verifier(key: Self::Key) -> Self::Verifier {
        Chains::<V>::verifier(key)
    }

    fn sign(
        signer: Self::Signer,
        namespace: &[u8],
        parts: &[&[u8]],
    ) -> Option<(Self::Signer, Self::Signature)> {
        let (signer, signature) = Chains::<V>::sign(signer, namespace, parts)?;
        Self::generated(&signer, signer.counter());
        Some((signer, signature))
    }

    fn prepare(signer: &mut Self::Signer) {
        Chains::<V>::prepare(signer);
        Self::generated(signer, signer.counter() + 1);
    }

    fn verify(
        verifier: Self::Verifier,
        namespace: &[u8],
        message: &[u8],
        signature: &Self::Signature,
    ) -> Option<Self::Verifier> {
        openly(|| Chains::<V>::verify(verifier.clone(), namespace, message, signature))
    }
}

/// Returns the label of the chain that a context gives, and its public keys in order.
fn chain<V: Variant>(context: Local) -> (Label, impl Iterator<Item = Vec<u8>>) {
    let (mut signer, key) = Chains::<V>::generate(context);
    let label = signer.label();
    let next = iter::repeat_with(move || {
        let signature = signer.sign_deferred(NAMESPACE, b"").unwrap();
        signature.next_public_key().encode().to_vec()
    });
    (label, iter::once(key.encode().to_vec()).chain(next))
}

/// A chain signer holds the public keys that it generated and did not use.
///
/// ```text
///     generate     0 1
///     sign         0 1       the signature holds key 1
///     prepare      0 1 2     only the signer holds key 2
/// ```
impl<V: Variant> Held for Chained<V> {
    fn held(contexts: [Local; 2], computed: Computed) -> Vec<Vec<u8>> {
        let mut held = computed.left;
        for context in contexts {
            let (label, keys) = chain::<V>(context);
            if let Some(&last) = computed.signers.get(&label) {
                held.extend(keys.take(last as usize + 1));
            }
        }
        held
    }
}

/// Peers that exchange signing keys and no shared secret.
struct Signed<K>(PhantomData<K>);

impl<K: Held> Setup for Signed<K> {
    type Hasher = Blake3;
    type Upgrader = SakeSips<ed25519::PublicKey, ChaCha20Poly1305, K>;
    const VERSION: handshake::Version = handshake::Version::V2(1);
    const TAG: usize = 0;

    fn bind(transcript: Transcript<Blake3>) -> Transcript<Blake3> {
        let mut transcript = transcript.fork(b"_COMMONWARE_CRYPTOGRAPHY_SAKE_AUTHENTICATION");
        transcript.commit(K::DOMAIN).commit(K::PARAMETERS);
        transcript
    }

    fn held(contexts: [Local; 2], computed: Computed) -> Vec<Vec<u8>> {
        K::held(contexts, computed)
    }

    fn nodes(dialer: ed25519::PrivateKey, listener: ed25519::PrivateKey) -> Nodes<Self::Upgrader> {
        let [caller, name] = [&dialer, &listener].map(Signer::public_key);
        let [dialer, listener] = [dialer, listener].map(|key| {
            let exchange = Authentication::<K>::default();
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
#[inline(never)]
pub fn clear_stack() {
    let below = black_box([0u8; 1 << 20]);
    optimization_barrier(&below);
}

/// Runs a part of a case on a stack that holds nothing.
///
/// The frame of [clear_stack] does not end with its zeros, so a frame in the same place could still
/// find a few old bytes. A frame in between keeps them away.
///
/// ```text
///     clear_stack    | saved |  zeros                               |
///     call           | padding of 1 KiB |
///     enter                             | frames of `run` ...
/// ```
pub fn on_clear_stack<T>(run: impl FnOnce() -> T) -> T {
    #[inline(never)]
    fn call<T>(run: impl FnOnce() -> T) -> T {
        let padding = black_box([0u8; 1 << 10]);
        let value = enter(run);
        black_box(&padding);
        value
    }

    clear_stack();
    call(run)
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
    /// What the dialer and the listener did.
    traces: [Trace; 2],
}

/// Connects two nodes with secret identities, and drops both sides after `limit` polls.
///
/// The polls alternate between the sides. A side waits at least once in each [Wait], also if it
/// could go on.
fn connect<S: Setup>(seed: u64, fault: Fault, limit: usize) -> Outcome {
    on_clear_stack(|| connect_here::<S>(seed, fault, limit))
}

fn connect_here<S: Setup>(seed: u64, fault: Fault, limit: usize) -> Outcome {
    let ([dialer, listener], contexts) = draw(seed);
    let Nodes {
        dialer,
        listener,
        name,
        dialed,
        accepted,
    } = on_clear_stack(|| S::nodes(dialer, listener));

    let traces: [Traces; 2] = [(); 2].map(|()| Arc::default());
    let pipes: [Pipe; 2] = [(); 2].map(|()| Arc::default());
    let [to_listener, to_dialer] = [0, 1].map(|side| Outgoing {
        pipe: Arc::clone(&pipes[side]),
        side,
        fault,
        trace: Arc::clone(&traces[side]),
    });
    let [from_listener, from_dialer] = [0, 1].map(|side| Incoming {
        pipe: Arc::clone(&pipes[1 - side]),
        buffer: Vec::new(),
        read: 0,
        trace: Arc::clone(&traces[side]),
        peer: Arc::clone(&traces[1 - side]),
    });
    drop(pipes);

    let [dial_context, listen_context] = contexts;
    let admission = Arc::clone(&traces[1]);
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
            |_| async move {
                wait(&admission, Wait::Admission, || Some(())).await;
                vec![accepted].into()
            },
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
        if let Some(side) = &mut sides[polls % 2]
            && let Poll::Ready(result) = on_clear_stack(|| side.as_mut().poll(&mut context))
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
        traces: traces.map(|trace| trace.lock().clone()),
    }
}

/// More polls than any connection needs.
const ALL: usize = 100;

/// Splits a frame of the first two messages into the time, the message of the exchange, and the
/// signature of the identity. `tag` is the size of what follows the signature.
///
/// ```text
///     | length | time (8) | message | signature (64) | tag |
/// ```
///
/// The length has seven bits per byte.
fn split(frame: &[u8], tag: usize) -> [&[u8]; 3] {
    let length = 1 + frame.iter().take_while(|byte| **byte >= 0x80).count();
    let (time, rest) = frame[length..frame.len() - tag].split_at(8);
    let (message, signature) = rest.split_at(rest.len() - ed25519::Signature::SIZE);
    [time, message, signature]
}

/// Returns the statements that the identities sign. Anyone can compute them from the public keys and
/// the frames of the first two messages.
fn statements<S: Setup>(
    [dialer, listener]: &[ed25519::PublicKey; 2],
    syn: &[u8],
    syn_ack: Option<&[u8]>,
) -> Vec<Vec<u8>> {
    use handshake::Version::{V0, V1, V2};

    let framing = match S::VERSION {
        V0 => Version::V0,
        V1 | V2(_) => Version::V1,
    };
    let transcript = Transcript::<S::Hasher>::new(NAMESPACE, framing);
    let mut transcript = match S::VERSION {
        V0 => transcript.fork(b"_COMMONWARE_CRYPTOGRAPHY_HANDSHAKE"),
        V1 | V2(_) => transcript.fork(b"_COMMONWARE_CRYPTOGRAPHY_SAKE"),
    };
    match S::VERSION {
        V0 => {}
        V1 => {
            transcript.commit(&[1][..]);
        }
        V2(_) => {
            transcript.commit(&[2][..]);
        }
    }
    let mut transcript = S::bind(transcript);
    if let V2(scheme) = S::VERSION {
        let names = [dialer, listener].map(AsRef::as_ref);
        transcript
            .commit(&[scheme][..])
            .commit(names[0])
            .commit(names[1]);
    }

    let [time, offer, _] = split(syn, 0);
    transcript.commit(time).commit(listener.as_ref());
    if S::VERSION != V0 {
        transcript.commit(dialer.as_ref());
    }
    let mut statements = vec![transcript.commit(offer).summarize().to_vec()];
    if S::VERSION == V0 {
        transcript.commit(dialer.as_ref());
    }
    if let Some(syn_ack) = syn_ack {
        let [time, reply, _] = split(syn_ack, S::TAG);
        statements.push(transcript.commit(time).commit(reply).summarize().to_vec());
    }
    statements
}

/// Returns the stack below the check of an identity. Its working values follow from the key, the
/// statement and the signature.
fn verifying(key: &ed25519::PublicKey, statement: &[u8], signature: &[u8]) -> Option<Vec<u8>> {
    let signature = ed25519::Signature::decode(Copying(signature)).ok()?;
    Some(below(1 << 12, || {
        black_box(Verifier::verify(key, b"", statement, &signature));
    }))
}

/// Returns what a connection makes public until it stops after `limit` polls: the public keys, the
/// frames that a side sent by then, and what follows from them.
fn public<S: Setup>(seed: Seed, fault: Fault, limit: usize) -> Vec<Vec<u8>> {
    let seed = number(seed);
    let mut public = Vec::new();
    let keys = draw(seed).0.map(|key| key.public_key());
    let (outcome, computed) = watch(|| connect::<S>(seed, fault, limit));
    let [dialed, listened] = outcome.traces.map(|side| {
        let forms = side
            .frames
            .into_iter()
            .map(|frame| [frame.sent, frame.received]);
        forms.collect::<Vec<_>>()
    });
    for syn in dialed.get(1).into_iter().flatten() {
        let replies = listened
            .first()
            .into_iter()
            .flatten()
            .map(|frame| Some(&frame[..]));
        for syn_ack in replies.chain([None]) {
            let statements = statements::<S>(&keys, syn, syn_ack);
            let signatures = [split(syn, 0)[2]].into_iter();
            let signatures = signatures.chain(syn_ack.map(|frame| split(frame, S::TAG)[2]));
            for ((key, statement), signature) in keys.iter().zip(&statements).zip(signatures) {
                public.extend(verifying(key, statement, signature));
            }
            public.extend(statements);
        }
    }
    public.extend([dialed, listened].concat().concat());
    public.extend(S::held(draw(seed).1, computed));
    for key in keys {
        let mut hash = Transcript::<S::Hasher>::new(b"_COMMONWARE_STREAM_SAKE_KEY", Version::V1);
        public.push(hash.commit(key.as_ref()).summarize().to_vec());
        public.push(decoding::<ed25519::PublicKey>(&key));
        public.extend(memory(key));
    }
    public
}

/// Most words with addresses or small numbers that a case may skip.
///
/// A part that nothing wrote can hold a word that an earlier frame left. Such a stale word can be
/// in up to four places, because [exchange] moves each half of a connection to a block of its own
/// and through two places of a future. This leaves room for two stale words.
const ADDRESSES: usize = 8;

/// Most other words that a case may skip. This leaves room for one stale word.
const HALVES: usize = 4;

/// Returns the blocks that hold part of the secret of a case. A failure prints the `case` and the words
/// that were skipped.
fn dependent(
    case: impl Debug,
    public: impl Fn(Seed) -> Vec<Vec<u8>>,
    run: impl Fn(Seed) + Sync,
) -> Vec<Residue> {
    dependent_within([ADDRESSES, HALVES], case, public, run)
}

/// Works like [dependent] with other bounds.
pub fn dependent_within(
    [most_addresses, most_halves]: [usize; 2],
    case: impl Debug,
    public: impl Fn(Seed) -> Vec<Vec<u8>>,
    run: impl Fn(Seed) + Sync,
) -> Vec<Residue> {
    let noisy = residue_in_noise(public, run).unwrap_or_else(|error| panic!("{case:?}: {error:?}"));
    let words = noisy.skipped.iter();
    let addresses = words.filter(|word| word.kind == Kind::Address).count();
    let halves = noisy.skipped.len() - addresses;
    assert!(
        addresses <= most_addresses && halves <= most_halves,
        "{case:?}: skipped {addresses} words with addresses and {halves} others: {:#?}",
        noisy.skipped
    );
    noisy.found
}

/// Checks a connection that ends by itself.
fn completed<S: Setup>(fault: Fault) {
    let found = dependent(
        (type_name::<S>(), fault),
        |seed| public::<S>(seed, fault, ALL),
        |seed| {
            let outcome = connect::<S>(number(seed), fault, ALL);
            assert_eq!(outcome.connected, fault == HONEST);
            assert!(outcome.polls < ALL);
        },
    );
    assert_eq!(found, [], "{fault:?}");
}

/// Checks a connection of which both sides are dropped after `limit` polls.
fn dropped<S: Setup>(limit: usize) {
    let found = dependent(
        (type_name::<S>(), "dropped after poll", limit),
        |seed| public::<S>(seed, HONEST, limit),
        |seed| assert_eq!(connect::<S>(number(seed), HONEST, limit).polls, limit),
    );
    assert_eq!(found, [], "dropped after {limit} polls");
}

/// Checks a connection that works, one for each fault, and one that is dropped after each poll.
fn connections<S: Setup>() {
    // Two runs with one seed send the same frames, so a secret does not change between them.
    let outcome = connect::<S>(0, HONEST, ALL);
    let [dialer, listener] = &outcome.traces;
    let again = connect::<S>(0, HONEST, ALL).traces;
    assert_eq!(
        [&dialer.frames, &listener.frames],
        [&again[0].frames, &again[1].frames]
    );

    // The drops cover every wait.
    assert_eq!([&dialer.waits[..], &listener.waits], WAITS);
    let mut waits = [(); 2].map(|()| Vec::new());
    for limit in 1..outcome.polls {
        let side = (limit - 1) % 2;
        waits[side].extend(
            connect::<S>(0, HONEST, limit).traces[side]
                .waits
                .last()
                .copied(),
        );
    }
    waits.iter_mut().for_each(Vec::dedup);
    assert_eq!([&waits[0][..], &waits[1]], WAITS);

    // The list of public values holds what the identities signed.
    let keys = draw(0).0.map(|key| key.public_key());
    let [syn, syn_ack] = [&dialer.frames[1].sent, &listener.frames[0].sent];
    let statements = statements::<S>(&keys, syn, Some(syn_ack));
    let signatures = [split(syn, 0), split(syn_ack, S::TAG)].map(|[_, _, signature]| signature);
    for ((key, statement), signature) in keys.iter().zip(&statements).zip(signatures) {
        let signature = ed25519::Signature::decode(Copying(signature)).unwrap();
        assert!(Verifier::verify(key, b"", statement, &signature));
    }

    for fault in FAULTS {
        completed::<S>(fault);
    }
    for limit in 1..outcome.polls {
        dropped::<S>(limit);
    }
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

/// The case shows that the exchange and the records move and drop a signer without a copy of it. It
/// says nothing about a signer that keeps its secret inline.
#[test]
fn signed_connections() {
    connections::<Signed<Numbered<false>>>();
    connections::<Signed<Chained<WotsCBlake3W16>>>();
}

/// A copy of the signer's secret in each signature. The dialer signs its proof and a record, and
/// the listener signs a record.
#[test]
fn check_finds_a_leaking_signer() {
    let found = dependent(
        "leaking signer",
        |seed| public::<Signed<Numbered<true>>>(seed, HONEST, ALL),
        |seed| {
            connect::<Signed<Numbered<true>>>(number(seed), HONEST, ALL);
        },
    );
    let copies = [(); 3].map(|()| Residue {
        size: 32,
        bytes: 32,
    });
    assert_eq!(found, copies);
}

/// A key that a signer did not generate yet is not public.
#[test]
fn check_finds_a_key_that_was_not_generated() {
    type Peers = Signed<Chained<WotsCBlake3W16>>;
    let next: Vec<_> = (0..SECRETS as u64)
        .map(|index| {
            let seed = number(TestRng::new(index));
            let (_, computed) = watch(|| connect::<Peers>(seed, HONEST, ALL));
            let [dialer, _] = draw(seed).1;
            let (label, mut keys) = chain::<WotsCBlake3W16>(dialer);
            let last = computed.signers[&label];
            (seed, keys.nth(last as usize + 1).unwrap())
        })
        .collect();
    let found = dependent(
        "next key",
        |seed| public::<Peers>(seed, HONEST, ALL),
        |seed| {
            let seed = number(seed);
            connect::<Peers>(seed, HONEST, ALL);
            let (_, key) = next.iter().find(|(other, _)| *other == seed).unwrap();
            black_box(key.clone());
        },
    );
    let key = Residue {
        size: 16,
        bytes: 16,
    };
    assert_eq!(found, [key]);
}

/// The dialer has not made its Ack when both sides are dropped, so a copy of the tag in it is not
/// public yet.
#[test]
fn check_finds_an_ack_that_was_not_sent() {
    type Peers = Named<X25519, Blake3>;
    let limit = (1..ALL)
        .find(|&limit| {
            !connect::<Peers>(0, HONEST, limit).traces[1]
                .frames
                .is_empty()
        })
        .unwrap();
    let sent = connect::<Peers>(0, HONEST, limit)
        .traces
        .map(|side| side.frames.len());
    assert_eq!(sent, [2, 1]);

    let tags: Vec<_> = (0..)
        .map(|index| number(TestRng::new(index)))
        .take(SECRETS)
        .map(|seed| {
            let [dialer, _] = connect::<Peers>(seed, HONEST, ALL).traces;
            (seed, dialer.frames[2].sent[1..].to_vec())
        })
        .collect();
    let found = dependent(
        "unsent Ack",
        |seed| public::<Peers>(seed, HONEST, limit),
        |seed| {
            let seed = number(seed);
            connect::<Peers>(seed, HONEST, limit);
            let (_, tag) = tags.iter().find(|(other, _)| *other == seed).unwrap();
            black_box(tag.clone());
        },
    );
    let copy = Residue {
        size: 32,
        bytes: 32,
    };
    assert_eq!(found, [copy]);
}

/// The known owners are freed, and their blocks are wiped. A leaked owner would leave no block.
#[test]
fn connections_free_wiped_owners() {
    /// Checks the owners of a connection. `keys` is the number of blocks with the size of a
    /// decapsulation key that hold a secret.
    fn check<S: Setup, K: Kem>(keys: usize) {
        /// Returns the size of the block that a value keeps its secret in.
        fn size<T: Send>(value: T) -> usize {
            let blocks = freed(|| drop(value));
            let [block] = &blocks[..] else {
                panic!("the value must have one block");
            };
            assert_eq!(*block, vec![0; block.len()]);
            block.len()
        }

        let blocks = freed(|| {
            assert!(connect::<S>(0, HONEST, ALL).connected);
        });
        let wiped = |size: usize| {
            let (wiped, others): (Vec<_>, Vec<_>) = blocks
                .iter()
                .filter(|block| block.len() == size)
                .partition(|block| **block == vec![0; size]);
            [wiped.len(), others.len()]
        };

        // Each side has a key per direction.
        let cipher = ChaCha20Poly1305::random(TestRng::new(0));
        assert_eq!(wiped(size(cipher)), [4, 0]);

        // Each fork of a transcript has a block. A change of the protocol can change their number.
        let transcript = Transcript::<S::Hasher>::new(NAMESPACE, Version::V1);
        assert_eq!(wiped(size(transcript)), [16, 0]);

        // Messages and hashes can have the size of a decapsulation key.
        let [found, _] = wiped(size(K::generate(TestRng::new(0)).0));
        assert_eq!(found, keys);
    }

    // Both sides have an X25519 key and a shared secret of the same size. Only the dialer has a
    // decapsulation key of ML-KEM.
    check::<Named<X25519, Blake3>, X25519>(4);
    check::<Named<MlKem768, Sha3_256>, MlKem768>(1);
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
        type Rejected<const SIDE: usize> = Named<LowOrder<SIDE>, Blake3>;
        let found = dependent(
            ("rejected key", SIDE),
            |seed| public::<Rejected<SIDE>>(seed, HONEST, ALL),
            |seed| {
                let outcome = connect::<Rejected<SIDE>>(number(seed), HONEST, ALL);
                assert!(!outcome.connected);
            },
        );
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
    let found = dependent(
        "copy of a shared secret",
        |seed| public::<Leaks>(seed, HONEST, ALL),
        |seed| {
            connect::<Leaks>(number(seed), HONEST, ALL);
        },
    );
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
        let found = dependent(type_name::<K>(), public::<K>, |seed| {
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

/// The error of a key or signature that does not decode is a value without a block, so it takes
/// nothing from the stack to the heap. A decoder frees only the blocks of a private key, wiped.
#[test]
fn malformed_encodings() {
    fn check<T: Read<Cfg = ()> + FixedSize>(context: &str, message: &str, blocks: usize) {
        let decode = || match T::decode(Copying(&[0; 256][..T::SIZE])) {
            Err(CodecError::Invalid(found, reason)) => {
                assert_eq!((found, reason), (context, message));
            }
            Err(error) => panic!("unexpected error {error:?}"),
            Ok(_) => panic!("zeros must not decode"),
        };
        let found = residue(nothing, |seed| {
            soil_stack(seed);
            decode();
        });
        assert_eq!(found, Ok(vec![]));
        assert_eq!(freed(decode), vec![vec![0; 32]; blocks]);
    }
    check::<secp256r1::standard::PrivateKey>("secp256r1", "malformed private key", 1);
    check::<secp256r1::standard::PublicKey>("secp256r1", "Invalid PublicKey", 0);
    check::<secp256r1::standard::Signature>("secp256r1", "malformed signature", 0);
    check::<secp256r1::recoverable::PrivateKey>("secp256r1", "malformed private key", 1);
    check::<secp256r1::recoverable::Signature>("secp256r1", "malformed signature", 0);
    check::<bls12381::PrivateKey>("Scalar", "Invalid", 2);
    check::<bls12381::PublicKey>("G1", "Bad encoding", 0);
    check::<bls12381::Signature>("G2", "Bad encoding", 0);
}
