//! Simple Authenticated Key Exchange (SAKE).
//!
//! SAKE establishes a shared secret [Transcript](crate::transcript::Transcript) from a signed
//! ephemeral key exchange. Any key encapsulation mechanism ([Kem](crate::Kem)) can perform the
//! exchange. [Context] selects the KEM and [transcript hasher](crate::transcript::Hasher),
//! which default to [X25519] and [BLAKE3](crate::Blake3). Any [Signer](crate::Signer)
//! can provide the identity signatures.
//!
//! _This construction is unrelated to [EAP-SAKE] or the [symmetric-key SAKE] protocol._
//!
//! # Protocol
//!
//! Each peer supplies a [Context] with an application namespace, its signer, the expected peer
//! identity, a local timestamp, an accepted peer timestamp range, a KEM, a transcript hasher
//! and a [Version].
//! It starts the handshake with the [Names] of both peers, its own first.
//! Timestamps are in milliseconds. Let `D` and `L` be the public identities, `t_D` and `t_L`
//! their timestamps, `X` the dialer's fresh encapsulation key, and `Y` the listener's ciphertext.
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
//! Both peers must agree on the [Version] and transcript hasher out of band. Changing either
//! changes the signed summaries and secret transcript while preserving the message encodings.
//!
//! - [Version::V0] uses `_COMMONWARE_CRYPTOGRAPHY_HANDSHAKE` and
//!   [transcript::Version::V0](crate::transcript::Version::V0). Its fixed packet schema makes
//!   this framing unambiguous. It commits `D` after `sig_D`, so authentication requires a
//!   signature scheme with conservative exclusive ownership: a signature must not also verify
//!   under a substituted public key. Otherwise a dialer can complete the exchange under such
//!   a key if the listener admits it.
//! - [Version::V1] uses `_COMMONWARE_CRYPTOGRAPHY_SAKE` and
//!   [transcript::Version::V1](crate::transcript::Version::V1). Both identities precede every
//!   signature, binding each signer to its declared identity.
//! - [Version::V2] uses the namespace and framing of V1, commits mode `2`, then its scheme byte
//!   and both names. V0 and V1 authenticate keys alone. That binds a connection to a name
//!   only if each peer is named by the key it uses. If a name is a label that the caller maps to
//!   a key, and two names map to one key, a third party can relay a V0 or V1 handshake so that an
//!   honest peer files the connection under the wrong name. Under V2 the dialer signs its view
//!   of both names, and a listener whose view differs rejects the [Syn] before it answers. The
//!   caller chooses the bytes of a name and must give distinct names distinct bytes. A
//!   disagreement on a name fails with the same error as a wrong key. The scheme byte names an
//!   entry of the application's protocol registry (key type, KEM, transcript hasher and record
//!   protocol), so distinct entries cannot cross-authenticate (see [Version::V2]).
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
//! The construction does not hide identities or provide 0-RTT data or resumption. Peers agree
//! on the KEM, transcript hasher, cipher and record format out of band. V0 and V1 carry no
//! identifier for these choices. Under [Version::V2], giving each registry entry its own scheme
//! byte binds those choices to both signatures and the derived keys.
//! Callers must enforce a handshake deadline separately from the accepted timestamp range.
//!
//! [EAP-SAKE]: https://www.rfc-editor.org/rfc/rfc4763
//! [symmetric-key SAKE]: https://eprint.iacr.org/2019/444

mod error;
pub use crate::x25519::{EphemeralPublicKey, SecretKey, X25519};
pub use error::Error;

mod protocol;
pub use protocol::{
    Ack, Context, DialState, ListenState, Names, Syn, SynAck, Version, dial_end, dial_start,
    listen_end, listen_start,
};

#[cfg(all(test, feature = "arbitrary"))]
mod conformance;
