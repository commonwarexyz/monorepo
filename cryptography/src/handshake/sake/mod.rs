//! Simple Authenticated Key Exchange (SAKE).
//!
//! SAKE authenticates an ephemeral [Exchange] with each peer's identity [Signer](crate::Signer).
//! Both exchanges authenticate both peers:
//!
//! ```text
//! exchange         authenticates peers   also establishes
//! KEM              yes                   a shared secret
//! authentication   yes                   fresh keys that authenticate later messages
//! ```
//!
//! A [Kem](crate::Kem) produces a secret [Transcript](crate::transcript::Transcript).
//! Authentication alone provides no shared secret.
//! [Context] selects the exchange and [transcript hasher](crate::transcript::Hasher).
//! They default to [X25519] and [BLAKE3](crate::Blake3).
//!
//! _This construction is unrelated to [EAP-SAKE] or the [symmetric-key SAKE] protocol._
//!
//! # Protocol
//!
//! Each peer creates a [Context] with the application namespace, its signer, the expected peer key
//! and the [Version]. It supplies its local time and the range of peer timestamps it accepts, both
//! in milliseconds. When starting the handshake, each peer passes both [Names] with its own first.
//!
//! `D` and `L` are the dialer and listener identity keys. Each signs a timestamp and fresh
//! public material. The listener's signature also covers the dialer's offer.
//!
//! ```text
//!   Dialer                                      Listener
//!     |-- Syn(t_D, X, sig_D) ---------------------->|
//!     |<-- SynAck(t_L, Y, sig_L, confirmation) -----|
//!     |-- Ack(proof) ------------------------------>|
//!
//!   exchange        X                 Y                 confirmation   proof
//!   KEM             encapsulation key ciphertext        tag L -> D     tag D -> L
//!   authentication  verification key  verification key  empty          proof under X
//! ```
//!
//! 1. [dial_start] generates `X` and signs the initial transcript to produce [Syn].
//! 2. [listen_start] checks `t_D` and verifies `sig_D` before generating `Y` and signing
//!    the extended transcript. A KEM also commits the shared secret and returns a confirmation.
//! 3. [dial_end] checks `t_L` and verifies `sig_L`. A KEM decapsulates `Y` and checks the
//!    listener's confirmation. The dialer must send its proof before application data.
//! 4. [listen_end] verifies the proof before releasing the session. A KEM checks the tag. An
//!    authentication exchange verifies the proof with `X` and advances that verifier.
//!
//! # Transcript
//!
//! The transcript commits the application namespace as one packet, then forks it with the
//! version's protocol namespace. V1 then commits a single-byte mode packet containing `1`, and
//! V2 one containing `2`. V0 omits it. V2 then forks under the name of its exchange:
//!
//! ```text
//! KEM              _COMMONWARE_CRYPTOGRAPHY_SAKE_KEM
//! authentication   _COMMONWARE_CRYPTOGRAPHY_SAKE_AUTHENTICATION
//! ```
//!
//! V0 and V1 run only a KEM and omit its name. An authentication exchange also commits the domain
//! and parameters of its signature scheme as separate packets. Each field below is also a separate
//! packet.
//!
//! Each signature authenticates the transcript at the indicated point. The transcript omits
//! the signatures themselves. V0 and V1 also omit the signature scheme. If signatures over
//! one key convert between two schemes without the private key, a relay can translate them
//! without either peer noticing. V2 commits a scheme byte.
//!
//! | Version | Fields before `sig_D` | Fields before `sig_L` |
//! |---------|-----------------------|-----------------------|
//! | V0 | `t_D, L, X` | `t_D, L, X, D, t_L, Y` |
//! | V1 | `t_D, L, D, X` | `t_D, L, D, X, t_L, Y` |
//! | V2 | `s, N_D, N_L, t_D, L, D, X` | `s, N_D, N_L, t_D, L, D, X, t_L, Y` |
//!
//! `s` is the scheme byte of [Version::V2].
//! `N_D` and `N_L` are the names the dialer and the listener go by ([Names]). Names are
//! committed dialer first and identities listener first.
//!
//! With a KEM, each peer appends the shared secret. From the final transcript `T` the tags are
//! `T.fork(b"confirmation_l2d").summarize()` and `T.fork(b"confirmation_d2l").summarize()`.
//! Separate labels bind each confirmation to its direction. Successful completion returns `T`
//! for a record protocol to derive its traffic keys.
//!
//! With authentication, the summary of `T` is public and identifies the session to both peers. The
//! dialer signs it under `_COMMONWARE_CRYPTOGRAPHY_SAKE_AUTHENTICATION_ACK`. A record protocol
//! signs under its own namespaces, each followed by the identifier. `sig_L` already covers this
//! summary under an empty namespace, so an application that signs the identifier for another
//! purpose must use a nonempty namespace of its own.
//!
//! # Versions
//!
//! Peers must agree on the [Version] and transcript hasher out of band. The version determines
//! which packets each signature covers. It does not change the message formats, which depend on the
//! exchange and the signature. A KEM runs under every version. Authentication requires
//! [Version::V2].
//!
//! - [Version::V0] uses `_COMMONWARE_CRYPTOGRAPHY_HANDSHAKE` and
//!   [transcript::Version::V0](crate::transcript::Version::V0). The fixed packet schema makes this
//!   framing unambiguous. V0 commits `D` after `sig_D`, so it requires a signature scheme with
//!   conservative exclusive ownership. If a signature also verifies under a different public key, a
//!   dialer can complete the exchange under that key when the listener admits it.
//! - [Version::V1] uses `_COMMONWARE_CRYPTOGRAPHY_SAKE` and
//!   [transcript::Version::V1](crate::transcript::Version::V1). Each peer signs both keys.
//! - [Version::V2] uses the namespace and framing of V1. It commits mode `2`, the exchange, the
//!   scheme byte and both names before either peer signs.
//!
//! V0 and V1 authenticate keys alone. If two names refer to the same key, a relay can make a peer
//! accept a connection under the wrong name. These versions bind a name to the connection only when
//! the key determines the name.
//!
//! In V2 the dialer signs both names. If the listener disagrees on either name, it rejects the
//! [Syn] before replying, with the same error as for a wrong key. The application must encode
//! distinct names as distinct bytes.
//!
//! # Security
//!
//! The listener checks the signed [Syn] before responding. A valid [Syn] can be replayed within
//! the accepted timestamp range. The final proof covers the listener's fresh reply and
//! requires the dialer's ephemeral private key. Timestamps alone do not prove fresh participation.
//!
//! With a KEM, fresh secrets provide forward secrecy against later compromise of the identity
//! signing keys, provided the ephemeral secrets and secret transcript state have been erased.
//! With a KEM that uses implicit rejection, an invalid `Y` yields an unrelated secret and the
//! dialer rejects the listener's confirmation. With authentication, records must bind their
//! session and direction. The public session identifier provides no confidentiality.
//!
//! Peers agree on the key type, exchange, transcript hasher and record format out of band. V0
//! and V1 carry no identifier for these choices. In [Version::V2], assigning a distinct scheme byte
//! to each registry entry binds its choices to both signatures and the resulting session.
//!
//! # Zeroization
//!
//! Each step returns one value that owns the secrets until the next step:
//!
//! ```text
//! from           until        owner                         secrets
//! dial_start     dial_end     DialState                     ephemeral or record key
//! listen_start   listen_end   ListenState                   shared secret, or record key
//! either end     the caller   the output of the exchange    shared secret, or record key
//! ```
//!
//! Dropping an owner wipes its secrets. This holds for a finished handshake, for one that a check
//! rejects, and for one that is abandoned between two steps. A shared secret is only in the state of
//! the [Transcript](crate::transcript::Transcript) that absorbed it. This needs a
//! [Kem](crate::Kem) and a signer of an [authentication] exchange that keep their secrets as
//! [Kem::DecapsulationKey](crate::Kem::DecapsulationKey) and
//! [Keys::Signer](authentication::Keys::Signer) require.
//!
//! Not wiped are copies that the compiler makes on the stack, and registers.
//!
//! # Limits
//!
//! SAKE provides no identity hiding, 0-RTT data or resumption. Callers must enforce a handshake
//! deadline separately from the accepted timestamp range.
//!
//! [EAP-SAKE]: https://www.rfc-editor.org/rfc/rfc4763
//! [symmetric-key SAKE]: https://eprint.iacr.org/2019/444

mod error;
pub use crate::x25519::{EphemeralPublicKey, SecretKey, X25519};
pub use error::Error;

mod exchange;
pub use exchange::Exchange;
commonware_macros::stability_mod!(ALPHA, pub mod authentication);
mod protocol;
pub use protocol::{
    Ack, Context, DialState, ListenState, Names, Syn, SynAck, Version, dial_end, dial_start,
    listen_end, listen_start,
};

#[cfg(all(test, feature = "arbitrary"))]
mod conformance;
