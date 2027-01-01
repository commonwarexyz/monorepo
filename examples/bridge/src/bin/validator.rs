use clap::{Arg, Command, value_parser};
use commonware_bridge::{
    APPLICATION_NAMESPACE, CONSENSUS_SUFFIX, CertificateVerifier, INDEXER_NAMESPACE, MAILBOX_SIZE,
    MAX_MESSAGE_SIZE, P2P_SUFFIX, application,
};
use commonware_codec::{Decode, DecodeExt, FixedSize as _};
use commonware_consensus::{
    simplex::{
        self, Engine, Floor, ForwardPolicy, SkipPolicy, elector::RoundRobin,
        scheme::bls12381_threshold::standard::Scheme,
    },
    types::{Epoch, ViewDelta},
};
use commonware_cryptography::{
    Blake3, ChaCha20Poly1305, Sha256, Signer as _,
    bls12381::primitives::{
        group,
        sharing::{ModeVersion, Sharing},
        variant::{MinSig, Variant},
    },
    ed25519, sha256,
};
use commonware_formatting::from_hex;
use commonware_p2p::{Manager as _, authenticated, max_message_size};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Network, Quota, Runner, Strategizer, Supervisor as _, buffer::paged::CacheRef, tokio,
};
use commonware_stream::{
    Entry as _, Upgrader as _,
    cups::{self, Cups},
    sake::{self, Identity, Sake},
    utils::Timeout,
};
use commonware_utils::{NZDuration, NZU16, NZU32, NZU64, NZUsize, TryCollect, ordered::Set, union};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    time::Duration,
};

fn main() {
    // Parse arguments
    let matches = Command::new("validator")
        .about("produce finality certificates and verify external finality certificates")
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
                .help("All participants"),
        )
        .arg(Arg::new("storage-dir").long("storage-dir").required(true))
        .arg(Arg::new("indexer").long("indexer").required(true))
        .arg(Arg::new("identity").long("identity").required(true))
        .arg(Arg::new("share").long("share").required(true))
        .arg(Arg::new("other-public").long("other-public").required(true))
        .get_matches();

    // Create logger
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .init();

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
        .copied();
    if participants.len() == 0 {
        panic!("Please provide at least one participant");
    }
    let validators: Set<_> = participants
        .into_iter()
        .map(|peer| {
            let verifier = ed25519::PrivateKey::from_seed(peer).public_key();
            tracing::info!(key = ?verifier, "registered authorized key");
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

    // Configure threshold
    let identity = matches
        .get_one::<String>("identity")
        .expect("Please provide identity");
    let identity = from_hex(identity).expect("Identity not well-formed");
    let identity: Sharing<MinSig> = Sharing::decode_cfg(
        identity,
        &(NZU32!(validators.len() as u32), ModeVersion::v0()),
    )
    .expect("Identity not well-formed");
    let share = matches
        .get_one::<String>("share")
        .expect("Please provide share");
    let share = from_hex(share).expect("Share not well-formed");
    let share = group::Share::decode(share).expect("Share not well-formed");

    // Configure indexer
    let indexer = matches
        .get_one::<String>("indexer")
        .expect("Please provide indexer");
    let parts = indexer.split('@').collect::<Vec<&str>>();
    let indexer_key = parts[0]
        .parse::<u64>()
        .expect("Indexer key not well-formed");
    let indexer = ed25519::PrivateKey::from_seed(indexer_key).public_key();
    let indexer_address = SocketAddr::from_str(parts[1]).expect("Indexer address not well-formed");

    // Configure other public
    let other_public = matches
        .get_one::<String>("other-public")
        .expect("Please provide other public");
    let other_public = from_hex(other_public).expect("Other identity not well-formed");
    let other_public =
        <MinSig as Variant>::Public::decode(other_public).expect("Other identity not well-formed");

    // Initialize context
    let runtime_cfg = tokio::Config::new().with_storage_directory(storage_directory);
    let executor = tokio::Runner::new(runtime_cfg);

    // Configure indexer
    let indexer_upgrader = Timeout::new(
        Cups::<_, ChaCha20Poly1305>::new(Sake::new(
            Identity::new(signer.public_key()).with::<Blake3>(signer, sake::X25519),
            Duration::from_secs(1),
            Duration::from_secs(60),
            Sequential,
        )),
        NZDuration!(Duration::from_secs(5)),
    );

    // Configure the network, sized for consensus and peer discovery messages
    let participants = u32::try_from(validators.len()).expect("validator count must fit in u32");
    let payload = simplex::max_payload_size::<Scheme<ed25519::PublicKey, MinSig>, sha256::Digest>(
        participants,
    );
    let gossip = authenticated::discovery::min_message_size::<ed25519::PublicKey>(
        max_peers_per_set,
        ed25519::Signature::SIZE,
    );
    let p2p_cfg = authenticated::discovery::Config::local(
        upgrader,
        &union(APPLICATION_NAMESPACE, P2P_SUFFIX),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        bootstrapper_identities.clone(),
        max_peers_per_set,
        max_message_size([payload, gossip]),
        MAILBOX_SIZE,
    );

    // Start context
    executor.start(|context| async move {
        // Dial indexer
        let (sink, stream) = context
            .dial(indexer_address)
            .await
            .expect("Failed to dial indexer");
        let indexer = indexer_upgrader
            .dial(
                context.child("dialer"),
                INDEXER_NAMESPACE,
                MAX_MESSAGE_SIZE,
                indexer.clone(),
                suite.clone(),
                None,
                stream,
                sink,
            )
            .await
            .map(|(_, sender, receiver)| (sender, receiver))
            .expect("Failed to upgrade connection with indexer");

        // Setup p2p
        let (mut network, mut oracle) =
            authenticated::discovery::Network::new(context.child("network"), p2p_cfg);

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
        let strategy = context.strategy(NZUsize!(2));
        let consensus_namespace = union(APPLICATION_NAMESPACE, CONSENSUS_SUFFIX);
        let this_network =
            Scheme::signer(&consensus_namespace, validators.clone(), identity, share)
                .expect("share must be in participants");
        let other_network = CertificateVerifier::new(&consensus_namespace, other_public);
        let (application, scheme, mailbox) = application::Application::<_, Sha256, _, _>::new(
            context.child("application"),
            application::Config {
                indexer,
                this_network,
                other_network,
                mailbox_size: NZUsize!(1024),
            },
        );

        // Initialize consensus
        let engine = Engine::new(
            context.child("engine"),
            simplex::Config {
                scheme,
                elector: RoundRobin::<Sha256>::default(),
                blocker: oracle,
                automaton: mailbox.clone(),
                relay: mailbox.clone(),
                reporter: mailbox.clone(),
                partition: String::from("log"),
                mailbox_size: NZUsize!(1024),
                epoch: Epoch::zero(),
                floor: Floor::Genesis(application::genesis::<Sha256>()),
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
                strategy,
                forward: ForwardPolicy::Disabled,
                track_historical_votes: false,
            },
        );

        // Start consensus
        network.start();
        engine.start(
            (vote_sender, vote_receiver),
            (certificate_sender, certificate_receiver),
            (resolver_sender, resolver_receiver),
        );

        // Block on application
        application.run().await;
    });
}
