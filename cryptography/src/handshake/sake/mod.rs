//! Simple Authenticated Key Exchange (SAKE).
//!
//! SAKE establishes a shared secret [Transcript](crate::transcript::Transcript) through a signed
//! ephemeral key exchange. Each peer authenticates with a [Signer](crate::Signer). The [Context]
//! type selects the [Kem](crate::Kem) and [transcript hasher](crate::transcript::Hasher). They
//! default to [X25519] and [BLAKE3](crate::Blake3).
//!
//! _This construction is unrelated to [EAP-SAKE] or the [symmetric-key SAKE] protocol._
//!
//! # Protocol
//!
//! Each peer creates a [Context] with the application namespace, its signer, the expected peer key
//! and the [Version]. It supplies its local time and the range of peer timestamps it accepts, both
//! in milliseconds. When starting the handshake, each peer passes both [Names] with its own first.
//!
//! `D` and `L` are the public keys of the dialer and listener. Their timestamps are `t_D` and
//! `t_L`. The dialer generates a fresh encapsulation key `X` and the listener replies with
//! ciphertext `Y`.
//!
//! ```text
//! Dialer                                       Listener
//!   |-- Syn(t_D, X, sig_D) ----------------------->|
//!   |<-- SynAck(t_L, Y, sig_L, confirmation_l2d) --|
//!   |-- Ack(confirmation_d2l) -------------------->|
//! ```
//!
//! 1. [dial_start] generates `X` and signs the initial transcript to produce [Syn].
//! 2. [listen_start] checks `t_D` against the accepted range and verifies `sig_D` before
//!    encapsulating a fresh secret for `X` as `Y` and signing the extended transcript. It fails
//!    if the KEM rejects `X`. Otherwise it commits the shared secret and returns [SynAck] with
//!    its key confirmation.
//! 3. [dial_end] checks `t_L`, verifies `sig_L`, and decapsulates `Y`. It fails if the KEM
//!    rejects `Y` or the listener confirmation is incorrect. Otherwise it returns [Ack] and the
//!    secret transcript. The dialer must send [Ack] before application data.
//! 4. [listen_end] verifies the dialer's confirmation before returning the same secret
//!    transcript. The listener may then accept application data.
//!
//! # Transcript
//!
//! The transcript commits the application namespace as one packet, then forks it with the
//! version's protocol namespace. V1 then commits a single-byte mode packet containing `1`, and
//! V2 one containing `2`. V0 omits it. Each field below is committed as a separate encoded
//! packet, in order. Signatures authenticate the transcript at the indicated point and are not
//! themselves committed. V0 and V1 do not commit the signature scheme either, so two schemes
//! over one key whose signatures convert into each other without the private key are not told
//! apart against a party on the path. V2 commits a scheme byte.
//!
//! | Version | Fields before `sig_D` | Fields before `sig_L` |
//! |---------|-----------------------|-----------------------|
//! | V0 | `t_D, L, X` | `t_D, L, X, D, t_L, Y` |
//! | V1 | `t_D, L, D, X` | `t_D, L, D, X, t_L, Y` |
//! | V2 | `s, N_D, N_L, t_D, L, D, X` | `s, N_D, N_L, t_D, L, D, X, t_L, Y` |
//!
//! `s` is the scheme byte of [Version::V2].
//! `N_D` and `N_L` are the names the dialer and the listener go by ([Names]). Names are
//! committed dialer first and identities listener first. Every version then appends the KEM
//! shared secret before the confirmations.
//!
//! From the final transcript `T`, the confirmations are
//! `T.fork(b"confirmation_l2d").summarize()` and `T.fork(b"confirmation_d2l").summarize()`.
//! Separate labels bind each confirmation to its direction. Successful completion returns `T`
//! for a record protocol to derive its traffic keys.
//!
//! # Versions
//!
//! Peers must agree on the [Version] and transcript hasher out of band. The version determines
//! which packets each signature covers. All versions share the same message formats.
//!
//! - [Version::V0] uses `_COMMONWARE_CRYPTOGRAPHY_HANDSHAKE` and
//!   [transcript::Version::V0](crate::transcript::Version::V0). The fixed packet schema makes this
//!   framing unambiguous. V0 commits `D` after `sig_D`, so it requires a signature scheme with
//!   conservative exclusive ownership. If a signature also verifies under a different public key, a
//!   dialer can complete the exchange under that key when the listener admits it.
//! - [Version::V1] uses `_COMMONWARE_CRYPTOGRAPHY_SAKE` and
//!   [transcript::Version::V1](crate::transcript::Version::V1). Each peer signs both keys.
//! - [Version::V2] uses the namespace and framing of V1. It commits mode `2`, the scheme byte and
//!   both names before either peer signs.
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
//! the accepted timestamp range. The final confirmation proves possession of this exchange's
//! shared secret. Timestamps alone do not prove fresh participation.
//!
//! Fresh ephemeral secrets provide forward secrecy against later compromise of the identity
//! signing keys, provided the ephemeral secrets and secret transcript state have been erased.
//! With a KEM that uses implicit rejection, an invalid `Y` yields an unrelated secret and the
//! dialer rejects the listener's confirmation. Protecting application messages requires a record
//! protocol using keys derived from the transcript.
//!
//! Peers agree on the key type, KEM, transcript hasher, cipher and record format out of band. V0
//! and V1 carry no identifier for these choices. In [Version::V2], assigning a distinct scheme byte
//! to each registry entry binds its choices to both signatures and the derived keys.
//!
//! SAKE provides no identity hiding, 0-RTT data or resumption. Callers must enforce a handshake
//! deadline separately from the accepted timestamp range.
//!
//! [EAP-SAKE]: https://www.rfc-editor.org/rfc/rfc4763
//! [symmetric-key SAKE]: https://eprint.iacr.org/2019/444

mod error;
pub use crate::x25519::{EphemeralPublicKey, SecretKey, X25519};
pub use error::Error;

// The formal module is fuzz glue like crate::fuzz, so it is as unstable. cargo lawful
// extracts it from this crate with `--cfg lawful`.
commonware_macros::stability_scope!(ALPHA, cfg(any(test, feature = "fuzz", lawful)) {
    mod formal;
    #[cfg(feature = "fuzz")]
    pub use formal::fuzz as fuzz_formal;
});

mod protocol;
pub use protocol::{
    Ack, Context, DialState, ListenState, Names, Syn, SynAck, Version, dial_end, dial_start,
    listen_end, listen_start,
};

#[cfg(all(test, feature = "arbitrary"))]
mod conformance;
