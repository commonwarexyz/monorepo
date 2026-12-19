//! Replays selective delivery and corruption of real refresh proofs. The expensive
//! authority signs the fixture once. Every execution uses new public catalogs,
//! fresh network queues and independent durable partitions.

use super::{
    Actor, Authority, Catalog, Certificate, Config, Initial, Manifest, Protocol, Registration,
    Signature,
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
    sync::{Arc, LazyLock},
    time::Duration,
};

type E = Epoch2p4Roots2;
type Name = ed25519::PublicKey;
const NS: &[u8] = b"_COMMONWARE_CONSENSUS_WOTS_REFRESH_FUZZ";

struct Fixture {
    owner: Name,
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
        registration,
        manifests,
    }
}

fn config(partition: &str) -> Config {
    Config {
        partition: partition.to_owned(),
        capacity: NZUsize!(8),
        retention: NZUsize!(8),
        lease: NZUsize!(4),
        control_reserve: 1,
        retry: Duration::from_millis(20),
    }
}

/// Drives the bounded codecs and an authenticated two-peer repair session.
/// The low bits select engine, rival declaration, dropped link and tampering.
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
    static SIMPLEX: LazyLock<Fixture> = LazyLock::new(|| fixture(Protocol::Simplex));
    static MULTIMMIT: LazyLock<Fixture> = LazyLock::new(|| fixture(Protocol::Multimmit));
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
        let peers = vec![a.clone(), b.clone()];
        let network = start_network(&ctx, peers.clone(), 32768).await;
        let (mut send, rx) = network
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
            target.clone(),
            Sequential,
        )
        .await
        .unwrap();
        let _reader = reader.start(net_b);
        let issuer = Participant::new(0);
        if mode & 8 != 0 {
            assert!(mail.ensure(a.clone(), issuer, id).await.is_err());
            assert!(!target.contains(issuer, id));
        }
        link_all(&network, &peers).await;
        ctx.sleep(Duration::from_millis(10)).await;
        if mode & 16 != 0 {
            let mut bytes = vec![2];
            bytes.extend(mutated);
            send.send(Recipients::One(b), bytes, false);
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
        let _server = server.start((send, rx));
        if mode & 32 != 0 {
            let rival = keys.manifests[usize::from((mode >> 1) & 1) ^ 1].clone();
            source.install(rival.clone()).await.unwrap();
            mail.ensure(a.clone(), issuer, rival.id()).await.unwrap();
        }
        source.install(fixture.clone()).await.unwrap();
        mail.ensure(a, issuer, id).await.unwrap();
        assert_eq!(target.manifest(id).unwrap().encode(), fixture.encode());
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn byzantine_and_delayed_repair() {
        for mode in [4, 13, 22, 31, 44, 63] {
            super::exercise(&[mode, 91, 0, 128, 13, 0, 1]);
        }
    }
}
