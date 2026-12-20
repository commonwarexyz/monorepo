//! Fuzz harness for refreshable WOTS+C codecs, manifest repair and lease recovery.
//!
//! Expensive SLH-DSA fixtures are signed once in [`initialize`]. Every call to
//! [`exercise`] runs against fresh catalogs, network queues and durable
//! storage partitions.

use super::{
    Actor, Authority, Catalog, Certificate, Config, Initial, Manifest, Protocol, Registration,
    Signature, actor::ANNOUNCE,
};
use crate::{
    multimmit::mocks::cluster::{BOUNDED_QUOTA, link_all, start_network},
    types::Epoch,
};
use commonware_codec::{Copying, Decode, DecodeExt, Encode};
use commonware_cryptography::{Signer as _, ed25519};
use commonware_cryptography_wots_c::consensus::Epoch2p4Roots2;
use commonware_p2p::{Recipients, Sender as _};
use commonware_parallel::Sequential;
use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, deterministic};
use commonware_utils::{NZUsize, Participant, TestRng};
use std::{
    collections::BTreeSet,
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
    time::Duration,
};

type E = Epoch2p4Roots2;
type Name = ed25519::PublicKey;

/// Namespace used exclusively by the refresh fuzz fixtures.
const NS: &[u8] = b"_COMMONWARE_CONSENSUS_WOTS_REFRESH_FUZZ";

struct Fixture {
    owner: Name,
    authority: Authority,
    registration: Registration<E>,
    manifests: [Manifest<E>; 2],
}

impl Fixture {
    fn catalog(&self, protocol: Protocol) -> Arc<Catalog<Name, E>> {
        Catalog::new(
            protocol,
            NS,
            Epoch::new(1),
            vec![(self.owner.clone(), self.registration.clone())],
        )
        .unwrap()
    }
}

fn fixture(protocol: Protocol) -> Fixture {
    let owner = ed25519::PrivateKey::from_seed(123).public_key();
    let authority = Authority::from_seed(71);
    let mut rng = TestRng::new(981);
    let registration = Initial::generate(&mut rng, &Sequential).registration(&authority);
    let catalog = Catalog::new(
        protocol,
        NS,
        Epoch::new(1),
        vec![(owner.clone(), registration.clone())],
    )
    .unwrap();
    let manifests = std::array::from_fn(|_| {
        let roots = Initial::generate(&mut rng, &Sequential)
            .registration(&authority)
            .roots;
        Manifest::sign(
            &authority,
            catalog.commitment(),
            Participant::new(0),
            1,
            roots,
        )
    });
    Fixture {
        owner,
        authority,
        registration,
        manifests,
    }
}

fn config(partition: &str) -> Config {
    Config {
        partition: partition.to_owned(),
        capacity: NZUsize!(8),
        interval: Duration::from_secs(1),
        burst: NZUsize!(8),
        lease: NZUsize!(4),
        control_reserve: 1,
        retry: Duration::from_millis(20),
    }
}

static SIMPLEX: LazyLock<Fixture> = LazyLock::new(|| fixture(Protocol::Simplex));
static MULTIMMIT: LazyLock<Fixture> = LazyLock::new(|| fixture(Protocol::Multimmit));

/// Precomputes the SLH-DSA fixtures outside the fuzzer's per-input timeout.
pub fn initialize() {
    LazyLock::force(&SIMPLEX);
    LazyLock::force(&MULTIMMIT);
}

/// Exercises bounded codecs, manifest tampering, repair through a relay and lease recovery.
///
/// The bits of `input[0]` select the protocol, rival manifest, delayed links,
/// tampered announcements and crash-recovery lease simulation.
pub fn exercise(input: &[u8]) {
    if let Ok(sig) = Signature::<E>::decode(Copying(input)) {
        assert_eq!(sig.encode().as_ref(), input);
    }
    if let Ok(cert) = Certificate::<E>::decode_cfg(Copying(input), &64) {
        assert_eq!(cert.encode().as_ref(), input);
    }
    if let Ok(manifest) = Manifest::<E>::decode(Copying(input)) {
        assert_eq!(manifest.encode().as_ref(), input);
    }
    let Some(&mode) = input.first() else {
        return;
    };
    let (keys, protocol) = if mode & 1 == 0 {
        (&*SIMPLEX, Protocol::Simplex)
    } else {
        (&*MULTIMMIT, Protocol::Multimmit)
    };
    let fixture = &keys.manifests[usize::from((mode >> 1) & 1)];
    let id = fixture.id();
    let mut mutated = fixture.encode().to_vec();
    for chunk in input[1..].as_chunks::<3>().0.iter().take(32) {
        let index = usize::from(u16::from_le_bytes([chunk[0], chunk[1]])) % mutated.len();
        mutated[index] ^= chunk[2];
    }
    let catalog = keys.catalog(protocol);
    if let Ok(candidate) = Manifest::decode(Copying(&mutated[..])) {
        assert_eq!(
            catalog.import(id, candidate).is_ok(),
            mutated == fixture.encode()
        );
    }
    if mode & 64 != 0 {
        exercise_leases(keys, protocol, input);
    }
    if mode & 4 == 0 {
        return;
    }
    let seed = input
        .iter()
        .take(8)
        .fold(0u64, |s, &b| (s << 8) | u64::from(b));
    let runner = deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(5))),
    );
    runner.start(|ctx| async move {
        let a = keys.owner.clone();
        let b = ed25519::PrivateKey::from_seed(124).public_key();
        // Recovery must still succeed through an honest relay if the issuer
        // is disconnected for a bad announcement or a conflicting serial.
        let relay = ed25519::PrivateKey::from_seed(125).public_key();
        let peers = vec![a.clone(), b.clone(), relay.clone()];
        let network = start_network(&ctx, peers.clone(), 32768).await;
        let (mut send, _rx) = network
            .control(a.clone())
            .register(0, BOUNDED_QUOTA)
            .await
            .unwrap();
        let net_b = network
            .control(b.clone())
            .register(0, BOUNDED_QUOTA)
            .await
            .unwrap();
        let target = keys.catalog(protocol);
        let (reader, mail) = Actor::open(
            ctx.child("reader"),
            config("reader"),
            Arc::clone(&target),
            Sequential,
        )
        .await
        .unwrap();
        let _reader = reader.start(net_b, network.control(b.clone()));
        let issuer = Participant::new(0);
        if mode & 8 != 0 {
            assert!(mail.ensure(a.clone(), issuer, id).await.is_err());
            assert!(!target.contains(issuer, id));
        }
        link_all(&network, &peers).await;
        ctx.sleep(Duration::from_millis(10)).await;
        if mode & 16 != 0 {
            let mut bytes = vec![ANNOUNCE];
            bytes.extend(mutated);
            send.send(Recipients::One(b.clone()), bytes, false);
            ctx.sleep(Duration::from_millis(10)).await;
        }
        let (server, source) = Actor::open(
            ctx.child("server"),
            config("server"),
            keys.catalog(protocol),
            Sequential,
        )
        .await
        .unwrap();
        let control = network.control(relay.clone());
        let _server = server.start(control.register(0, BOUNDED_QUOTA).await.unwrap(), control);
        if mode & 32 != 0 {
            let rival = keys.manifests[usize::from((mode >> 1) & 1) ^ 1].clone();
            source.install(rival.clone()).await.unwrap();
            mail.ensure(relay.clone(), issuer, rival.id())
                .await
                .unwrap();
        }
        source.install(fixture.clone()).await.unwrap();
        mail.ensure(relay.clone(), issuer, id).await.unwrap();
        assert_eq!(target.manifest(id).unwrap().encode(), fixture.encode());
        let blocked = network.blocked().await.unwrap();
        assert!(blocked.iter().all(|(_, peer)| peer == &a));
        if mode & 32 != 0 {
            assert!(blocked.iter().any(|(from, peer)| from == &b && peer == &a));
        }
    });
}

/// Exercises the lease writer across a crash with unsubmitted, canceled and
/// spent permits. Stops before standby preparation to isolate the lease
/// boundary without signing a fresh SLH-DSA manifest per input.
fn exercise_leases(keys: &Fixture, protocol: Protocol, input: &[u8]) {
    let end = 1 + usize::from(input.get(1).copied().unwrap_or_default() % 15);
    let mut limits = config("recovery");
    limits.lease = NonZeroUsize::new(end).unwrap();
    let mut spent = BTreeSet::new();
    let mut checkpoint = None;
    for boot in 0..2 {
        let runner = checkpoint
            .take()
            .map_or_else(deterministic::Runner::default, deterministic::Runner::from);
        let (slots, state) = runner.start_and_recover(|ctx| {
            let catalog = keys.catalog(protocol);
            let authority = keys.authority.clone();
            let initial =
                (boot == 0).then(|| Initial::<E>::generate(&mut TestRng::new(981), &Sequential));
            let limits = limits.clone();
            async move {
                let (actor, _) = Actor::open(ctx.child("lease"), limits, catalog, Sequential)
                    .await
                    .unwrap();
                let (_actor, session) = actor.signer(authority, initial).await.unwrap();
                let mut slots = Vec::new();
                for &op in input.iter().take(16) {
                    let count = 1 + usize::from(op % 4);
                    let mut batch = Vec::with_capacity(count);
                    session
                        .issuer
                        .take(count, op & 4 != 0, |key| batch.push(key))
                        .unwrap();
                    for (id, key) in batch {
                        if op & 8 == 0 {
                            slots.push((id, key.sign(&[op; 32]).slot));
                        }
                    }
                }
                slots
            }
        });
        for (id, slot) in slots {
            let slot_index = slot as usize;
            assert!(slot_index >= boot * end && slot_index < (boot + 1) * end);
            assert!(spent.insert((id, slot)));
        }
        checkpoint = Some(state);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn byzantine_and_delayed_repair() {
        for mode in [4, 13, 22, 31, 44, 63, 68, 79] {
            super::exercise(&[mode, 91, 0, 128, 13, 0, 1]);
        }
    }
}
