use commonware_cryptography::{ChaCha20Poly1305, Signer as _, ed25519};
use commonware_cryptography_wots_c::{
    Variant, WotsCBlake3W16, WotsCBlake3W256, WotsCBlake3W256Balanced,
};
use commonware_runtime::{
    Clock as _, Error as RuntimeError, IoBuf, IoBufs, Runner as _, Sink, Supervisor as _,
    deterministic::{self, Context},
    mocks,
};
use commonware_stream::{
    Admission, Entry as _, Receiver as _, SakeCups, SakeCupsSuite, Sender as _, Upgrader, cups,
    sake,
};
use commonware_stream_wots_c::{Config, WotsC};
use serde_json::json;
use std::{
    hint::black_box,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const NS: &[u8] = b"_COMMONWARE_STREAM_BENCH";
const MAX_MSG: u32 = 128 * 1024;
type Sake = SakeCups<ed25519::PublicKey, ChaCha20Poly1305>;
type Wots<V> = WotsC<ed25519::PrivateKey, V>;
struct CountingSink {
    sink: mocks::Sink,
    bytes: Arc<AtomicUsize>,
    discard: Arc<AtomicBool>,
}

impl CountingSink {
    fn new(sink: mocks::Sink) -> (Self, Arc<AtomicUsize>, Arc<AtomicBool>) {
        let bytes = Arc::new(AtomicUsize::new(0));
        let discard = Arc::new(AtomicBool::new(false));
        (
            Self {
                sink,
                bytes: bytes.clone(),
                discard: discard.clone(),
            },
            bytes,
            discard,
        )
    }
}

impl Sink for CountingSink {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
        let bufs = bufs.into();
        let mut n = 0usize;
        bufs.for_each_chunk(|c| n += c.len());
        self.bytes.fetch_add(n, Ordering::Relaxed);
        if self.discard.load(Ordering::Relaxed) {
            black_box(bufs);
            return Ok(());
        }
        self.sink.send(bufs).await
    }
}

fn sake_peer(seed: u64, version: cups::Version) -> (Sake, SakeCupsSuite) {
    let key = ed25519::PrivateKey::from_seed(seed);
    let up = Sake::new(sake::Sake::new(
        sake::Identity::new(key.public_key()).with(key, sake::X25519),
        Duration::from_secs(5),
        Duration::from_secs(10),
    ));
    let suite = up
        .keyed::<ed25519::PublicKey, _>(sake::X25519, sake::Legacy::V1, version)
        .suite(&());
    (up, suite)
}

fn wots_peer<V: Variant>(seed: u64) -> (Wots<V>, ()) {
    (
        WotsC::new(ed25519::PrivateKey::from_seed(seed), Config::default()),
        (),
    )
}

type Tx<U> = <U as Upgrader>::Sender<mocks::Stream, CountingSink>;
type Rx<U> = <U as Upgrader>::Receiver<mocks::Stream, CountingSink>;

async fn connect<U>(
    ctx: &Context,
    make: &impl Fn(u64) -> (U, U::Suite),
    peer: u64,
) -> (Tx<U>, Rx<U>, f64, Arc<AtomicUsize>, usize, Arc<AtomicBool>)
where
    U: Upgrader<Name = ed25519::PublicKey>,
    U::Suite: Send,
{
    let (dialer, dialer_suite) = make(1);
    let (listener, listener_suite) = make(peer);
    let d_name = dialer.name();
    let l_name = listener.name();
    let expected = d_name.clone();
    let (a, input_l) = mocks::Channel::init_with_buffer_size(2 * 1024 * 1024);
    let (b, input_d) = mocks::Channel::init();
    let (out_d, sent, discard) = CountingSink::new(a);
    let (out_l, reply, _) = CountingSink::new(b);
    let dc = ctx.child("dialer");
    let lc = ctx.child("listener");
    let t = Instant::now();
    let ((_, tx, _), (authenticated, _, _, _, rx)) = futures::try_join!(
        dialer.dial(
            dc,
            NS,
            MAX_MSG,
            l_name,
            listener_suite,
            None,
            input_d,
            out_d
        ),
        listener.listen(
            lc,
            NS,
            MAX_MSG,
            move |name| async move {
                assert_eq!(name, expected);
                Admission::from(vec![dialer_suite])
            },
            input_l,
            out_l
        ),
    )
    .unwrap();
    let us = t.elapsed().as_secs_f64() * 1e6;
    assert_eq!(authenticated, d_name);
    (tx, rx, us, sent, reply.load(Ordering::Relaxed), discard)
}

async fn one_to_one<U>(ctx: &Context, name: &str, make: impl Fn(u64) -> (U, U::Suite))
where
    U: Upgrader<Name = ed25519::PublicKey>,
    U::Suite: Send,
{
    for i in 0..36 {
        let (_, _, us, d, l, _) = connect(ctx, &make, 2).await;
        if i >= 5 {
            println!(
                "{}",
                json!({"kind":"handshake","name":name,"sample":i-5,"us":us,"d2l":d.load(Ordering::Relaxed),"l2d":l})
            );
        }
    }
    for n in [64, 256, 1024, 16384, 65536] {
        let (mut tx, mut rx, _, sent, _, _) = connect(ctx, &make, 2).await;
        let payload = IoBuf::from(vec![0xa5u8; n]);
        for _ in 0..16 {
            tx.send(payload.clone()).await.unwrap();
            assert_eq!(
                rx.recv().await.unwrap().coalesce().as_ref(),
                payload.as_ref()
            );
        }
        let iters = if name.starts_with("CUPS") {
            if n < 16384 { 4096 } else { 1024 }
        } else if n < 65536 {
            1024
        } else {
            512
        };
        for width in [1, 16] {
            for sample in 0..5 {
                let mut send = Duration::ZERO;
                let mut recv = Duration::ZERO;
                sent.store(0, Ordering::Relaxed);
                for _ in 0..iters / width {
                    let a = Instant::now();
                    if width == 1 {
                        tx.send(payload.clone()).await.unwrap();
                    } else {
                        tx.send_many(std::iter::repeat_n(payload.clone(), width))
                            .await
                            .unwrap();
                    }
                    send += a.elapsed();
                    let b = Instant::now();
                    for _ in 0..width {
                        black_box(rx.recv().await.unwrap());
                    }
                    recv += b.elapsed();
                }
                let wire = sent.load(Ordering::Relaxed);
                let factor = 1e6 / iters as f64;
                println!(
                    "{}",
                    json!({"kind":"message","name":name,"bytes":n,"batch":width,"sample":sample,"iters":iters,"send_us":send.as_secs_f64()*factor,"recv_us":recv.as_secs_f64()*factor,"us":(send+recv).as_secs_f64()*factor,"wire":wire as f64 / iters as f64})
                );
            }
        }
        tx.send(payload.clone()).await.unwrap();
        assert_eq!(
            rx.recv().await.unwrap().coalesce().as_ref(),
            payload.as_ref()
        );
    }
}

const SIZES: [usize; 4] = [256, 4096, 16384, 65536];
const COUNTS: [usize; 4] = [1, 10, 50, 100];

async fn pairwise<U>(ctx: &Context, name: &str, make: impl Fn(u64) -> (U, U::Suite))
where
    U: Upgrader<Name = ed25519::PublicKey>,
    U::Suite: Send,
{
    let mut senders = vec![];
    for p in 0..100 {
        let (tx, _, _, _, _, discard) = connect(ctx, &make, 100 + p).await;
        discard.store(true, Ordering::Relaxed);
        senders.push(tx);
    }
    for bytes in SIZES {
        let payload = IoBuf::from(vec![0x5au8; bytes]);

        for peers in COUNTS {
            let iters = usize::max(8, 1024 / peers);
            for sample in 0..6 {
                let start = Instant::now();
                for _ in 0..iters {
                    for tx in &mut senders[..peers] {
                        tx.send(payload.clone()).await.unwrap();
                    }
                }
                let us = start.elapsed().as_secs_f64() * 1e6 / iters as f64;
                if sample > 0 {
                    println!(
                        "{}",
                        json!({"kind":"fanout","name":name,"bytes":bytes,"peers":peers,"sample":sample-1,"iters":iters,"us":us})
                    );
                }
            }
        }
    }
}

fn main() {
    deterministic::Runner::default().start(|ctx| async move {
        ctx.sleep(Duration::from_millis(1_700_000_000_000)).await;
        one_to_one(&ctx, "CUPS V0", |s| sake_peer(s, cups::Version::V0)).await;
        one_to_one(&ctx, "CUPS V1", |s| sake_peer(s, cups::Version::V1)).await;
        one_to_one(&ctx, "W16", wots_peer::<WotsCBlake3W16>).await;
        one_to_one(&ctx, "W256 balanced", wots_peer::<WotsCBlake3W256Balanced>).await;
        one_to_one(&ctx, "W256", wots_peer::<WotsCBlake3W256>).await;
        pairwise(&ctx, "CUPS V1", |s| sake_peer(s, cups::Version::V1)).await;
        pairwise(&ctx, "W16", wots_peer::<WotsCBlake3W16>).await;
        pairwise(&ctx, "W256 balanced", wots_peer::<WotsCBlake3W256Balanced>).await;
        pairwise(&ctx, "W256", wots_peer::<WotsCBlake3W256>).await;
    });
}
