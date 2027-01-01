//! Commit to a secret log and agree to its hash.
//!
//! This example demonstrates how to build an application that employs [commonware_consensus::simplex].
//! Whenever it is a participant's turn to build a block, they randomly generate a 16-byte secret message and send the
//! hashed message to other participants. Participants use consensus to ensure everyone agrees on the same hash in the same
//! view.
//!
//! # Persistence
//!
//! All consensus data is persisted to disk in the `storage-dir` directory. If you shutdown (whether unclean or not),
//! consensus will resume where it left off when you restart.
//!
//! # Broadcast and Backfilling
//!
//! This example demonstrates how [commonware_consensus::simplex] can minimally be used. It purposely avoids
//! introducing logic to handle broadcasting secret messages and/or backfilling old hashes/messages. Think of this as
//! an exercise for the reader.
//!
//! # Usage (Run at Least 3 to Make Progress)
//!
//! _To run this example, you must first install [Rust](https://www.rust-lang.org/tools/install)._
//!
//! ## Participant 0 (Bootstrapper)
//!
//! ```sh
//! cargo run --release -- --me 0@3000 --participants 0,1,2,3 --storage-dir /tmp/commonware-log/0
//! ```
//!
//! ## Participant 1
//!
//! ```sh
//! cargo run --release -- --bootstrappers 0@127.0.0.1:3000 --me 1@3001 --participants 0,1,2,3 --storage-dir /tmp/commonware-log/1
//! ```
//!
//! ## Participant 2
//!
//! ```sh
//! cargo run --release -- --bootstrappers 0@127.0.0.1:3000 --me 2@3002 --participants 0,1,2,3 --storage-dir /tmp/commonware-log/2
//! ```
//!
//! ## Participant 3
//!
//! ```sh
//! cargo run --release -- --bootstrappers 0@127.0.0.1:3000 --me 3@3003 --participants 0,1,2,3 --storage-dir /tmp/commonware-log/3
//! ```

mod application;
mod gui;

use clap::{Arg, Command, value_parser};
use commonware_codec::FixedSize as _;
use commonware_consensus::{
    simplex::{self, ForwardPolicy, SkipPolicy, elector::RoundRobin},
    types::{Epoch, ViewDelta},
};
use commonware_cryptography::{Blake3, ChaCha20Poly1305, Sha256, Signer as _, ed25519, sha256};
use commonware_p2p::{
    Manager as _,
    authenticated::{self, discovery},
    max_message_size,
};
use commonware_parallel::Sequential;
use commonware_runtime::{Quota, Runner, Supervisor as _, buffer::paged::CacheRef, tokio};
use commonware_stream::{
    Entry as _,
    cups::{self, Cups},
    sake::{self, Identity, Sake},
};
use commonware_utils::{
    NZDuration, NZU16, NZU32, NZU64, NZUsize, TryCollect,
    ordered::{BiMap, Set},
    union,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    str::FromStr,
    time::Duration,
};

/// Unique namespace to avoid message replay attacks.
const APPLICATION_NAMESPACE: &[u8] = b"_COMMONWARE_EXAMPLES_LOG";

/// Capacity of the network's internal actor mailboxes.
const MAILBOX_SIZE: NonZeroUsize = NZUsize!(1_000);

fn main() {
    // Parse arguments
    let matches = Command::new("commonware-log")
        .about("generate secret logs and agree on their hash")
        .arg(
            Arg::new("bootstrappers")
                .long("bootstrappers")
                .required(false)
                .value_delimiter(',')
                .value_parser(value_parser!(String)),
        )
        .arg(Arg::new("me").long("me").required(true))
        .arg(
            Arg::new("participants")
                .long("participants")
                .required(true)
                .value_delimiter(',')
                .value_parser(value_parser!(u64))
                .help("All participant keys (arbiter and contributors), including your own"),
        )
        .arg(Arg::new("storage-dir").long("storage-dir").required(true))
        .get_matches();

    // Configure my identity
    let me = matches
        .get_one::<String>("me")
        .expect("Please provide identity");
    let parts = me.split('@').collect::<Vec<&str>>();
    if parts.len() != 2 {
        panic!("Identity not well-formed");
    }
    let key = parts[0].parse::<u64>().expect("Key not well-formed");
    let signer = ed25519::PrivateKey::from_seed(key);
    tracing::info!(key = ?signer.public_key(), "loaded signer");

    // Configure my port
    let port = parts[1].parse::<u16>().expect("Port not well-formed");
    tracing::info!(port, "loaded port");

    // Configure allowed peers
    let participants = matches
        .get_many::<u64>("participants")
        .expect("Please provide allowed keys")
        .cloned()
        .collect::<Vec<_>>();
    if participants.is_empty() {
        panic!("Please provide at least one participant");
    }
    let validators: Set<_> = participants
        .iter()
        .map(|peer| {
            let verifier = ed25519::PrivateKey::from_seed(*peer).public_key();
            tracing::info!(key = ?verifier, "registered authorized key",);
            verifier
        })
        .try_collect()
        .expect("public keys are unique");
    let max_peers_per_set = authenticated::peer_set_limit(&validators, &signer.public_key());

    // Configure the handshake and the registry entry every peer runs: peers named by their
    // Ed25519 keys at SAKE V1 and CUPS V1.
    let upgrader = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
        Identity::new(signer.public_key()).with::<Blake3>(signer.clone(), sake::X25519),
        Duration::from_secs(5),
        Duration::from_secs(10),
        Sequential,
    ));
    let keyed: cups::Entry<sake::Keyed<ed25519::PublicKey, _>> =
        upgrader.keyed(sake::X25519, sake::KeyedVersion::V1, cups::Version::V1);

    // Configure bootstrappers (if provided)
    let suite = keyed.suite(&());
    let bootstrappers = matches.get_many::<String>("bootstrappers");
    let mut bootstrapper_identities = Vec::new();
    if let Some(bootstrappers) = bootstrappers {
        for bootstrapper in bootstrappers {
            let parts = bootstrapper.split('@').collect::<Vec<&str>>();
            let bootstrapper_key = parts[0]
                .parse::<u64>()
                .expect("Bootstrapper key not well-formed");
            let verifier = ed25519::PrivateKey::from_seed(bootstrapper_key).public_key();
            let bootstrapper_address =
                SocketAddr::from_str(parts[1]).expect("Bootstrapper address not well-formed");
            bootstrapper_identities.push((verifier, bootstrapper_address.into(), suite.clone()));
        }
    }

    // Configure storage directory
    let storage_directory = matches
        .get_one::<String>("storage-dir")
        .expect("Please provide storage directory");

    // Initialize context
    let runtime_cfg = tokio::Config::new().with_storage_directory(storage_directory);
    let executor = tokio::Runner::new(runtime_cfg);

    // Configure the network, sized for consensus and peer discovery messages
    let participants = u32::try_from(validators.len()).expect("validator count must fit in u32");
    let payload = simplex::max_payload_size::<application::Scheme, sha256::Digest>(participants);
    let gossip = discovery::min_message_size::<ed25519::PublicKey>(
        max_peers_per_set,
        ed25519::Signature::SIZE,
    );
    let p2p_cfg = discovery::Config::local(
        upgrader,
        &union(APPLICATION_NAMESPACE, b"_P2P"),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        bootstrapper_identities.clone(),
        max_peers_per_set,
        max_message_size([payload, gossip]),
        MAILBOX_SIZE,
    );

    // Start context
    executor.start(async |context| {
        // Initialize network
        let (mut network, mut oracle) = discovery::Network::new(context.child("network"), p2p_cfg);

        // Provide authorized peers
        //
        // In a real-world scenario, this would be updated as new peer sets are created (like when
        // the composition of a validator set changes).
        oracle.track(0, keyed.peers(validators.clone()));

        // Register consensus channels
        //
        // To support more views per second, increase the rate.
        let message_rate = Quota::per_second(NZU32!(10));
        let (vote_sender, vote_receiver) = network.register(0, message_rate);
        let (certificate_sender, certificate_receiver) = network.register(1, message_rate);
        let (resolver_sender, resolver_receiver) = network.register(2, message_rate);

        // Initialize application
        let namespace = union(APPLICATION_NAMESPACE, b"_CONSENSUS");
        let scheme =
            application::Scheme::signer(&namespace, BiMap::from(validators), signer.clone())
                .expect("private key must be in participants");
        let (application, scheme, reporter, mailbox) = application::Application::<_, Sha256>::new(
            context.child("application"),
            application::Config {
                scheme,
                mailbox_size: NZUsize!(1024),
            },
        );

        // Initialize consensus
        let cfg = simplex::Config {
            scheme,
            elector: RoundRobin::<Sha256>::default(),
            blocker: oracle,
            automaton: mailbox.clone(),
            relay: mailbox.clone(),
            reporter: reporter.clone(),
            partition: String::from("log"),
            mailbox_size: NZUsize!(1024),
            epoch: Epoch::zero(),
            floor: simplex::Floor::Genesis(application::genesis::<Sha256>()),
            views_per_section: NZU64!(1024),
            replay_buffer: NZUsize!(1024 * 1024),
            write_buffer: NZUsize!(1024 * 1024),
            leader_timeout: NZDuration!(Duration::from_secs(1)),
            certification_timeout: Duration::from_secs(2),
            timeout_retry: NZDuration!(Duration::from_secs(10)),
            fetch_timeout: NZDuration!(Duration::from_secs(1)),
            fetch_retry_delay: Duration::from_millis(100),
            view_retention: ViewDelta::new(10),
            skip: SkipPolicy::Enabled {
                timeout: Duration::from_secs(11),
                budget: simplex::SkipBudget::Participants,
            },
            page_cache: CacheRef::new(NZU16!(16_384), NZUsize!(10_000)),
            strategy: Sequential,
            forward: ForwardPolicy::Disabled,
            track_historical_votes: false,
        };
        let engine = simplex::Engine::new(context.child("engine"), cfg);

        // Start consensus
        application.start();
        network.start();
        engine.start(
            (vote_sender, vote_receiver),
            (certificate_sender, certificate_receiver),
            (resolver_sender, resolver_receiver),
        );

        // Block on GUI
        let gui = gui::Gui::new(context.child("gui"));
        gui.run().await;
    });
}
