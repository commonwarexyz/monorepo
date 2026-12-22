//! The opening frame shared by SAKE and other signed handshakes.

use crate::{
    sake::Error,
    utils::codec::{Error as FrameError, recv_frame, send_frame},
};
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt as _, Write};
use commonware_cryptography::transcript::{self, Hasher, Summary, Transcript};
use commonware_runtime::{Buf as _, BufMut, IoBufMut, Sink, Stream};

/// Namespace of the transcript that hashes a public key for a V2 claim.
const KEY_NAMESPACE: &[u8] = b"_COMMONWARE_STREAM_SAKE_KEY";

/// Hash the encoded public key as one framed packet. Keys can have different lengths.
pub(crate) fn key_hash<H: Hasher>(encoded: &[u8]) -> Summary {
    let mut transcript = Transcript::<H>::new(KEY_NAMESPACE, transcript::Version::V1);
    transcript.commit(encoded);
    transcript.summarize()
}

/// The fields following the dialer's name in a named entry.
pub(crate) struct Claim {
    /// Scheme byte of the suite the dialer runs.
    pub(crate) scheme: u8,

    /// Hash of the key the dialer signs with.
    pub(crate) dialer: Summary,

    /// Hash of the key the dialer dials.
    pub(crate) listener: Summary,
}

impl Claim {
    /// Select the first admitted pair matching the scheme and both key hashes.
    /// An open local credential still requires a signer for the dialed key.
    pub(crate) fn select<T>(
        &self,
        pairs: impl IntoIterator<Item = T>,
        keys: impl Fn(&T) -> Option<(u8, Summary, Option<Summary>)>,
    ) -> Result<T, Error> {
        let mut error = Error::UnacceptedScheme(Some(self.scheme));
        for pair in pairs {
            let Some((scheme, dialer, listener)) = keys(&pair) else {
                continue;
            };
            if scheme != self.scheme {
                continue;
            }
            if dialer != self.dialer {
                if matches!(error, Error::UnacceptedScheme(_)) {
                    error = Error::UnacceptedKey;
                }
                continue;
            }
            if listener.is_none_or(|key| key == self.listener) {
                return Ok(pair);
            }
            error = Error::UnacceptedPair;
        }
        Err(error)
    }
}

impl FixedSize for Claim {
    const SIZE: usize = u8::SIZE + 2 * Summary::SIZE;
}

impl Write for Claim {
    fn write(&self, buf: &mut impl BufMut) {
        self.scheme.write(buf);
        self.dialer.write(buf);
        self.listener.write(buf);
    }
}

impl Read for Claim {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            scheme: u8::read(buf)?,
            dialer: Summary::read(buf)?,
            listener: Summary::read(buf)?,
        })
    }
}

/// Send the local name followed by the claim for a named entry.
pub(crate) fn send_claim<N, T>(
    sink: &mut T,
    name: &N,
    claim: Option<Claim>,
) -> impl Future<Output = Result<(), FrameError>> + Send
where
    N: Write + FixedSize,
    T: Sink,
{
    let size = N::SIZE
        .checked_add(claim.as_ref().map_or(0, |_| Claim::SIZE))
        .expect("handshake frame should fit in usize");
    let max_size = u32::try_from(size).expect("handshake frame should fit in u32");
    let mut frame = IoBufMut::with_capacity(size);
    name.write(&mut frame);
    if let Some(claim) = claim {
        claim.write(&mut frame);
    }
    send_frame(sink, frame.freeze(), max_size)
}

/// Bound the length of a name and a V2 claim by the largest u32 frame.
///
/// # Panics
///
/// Panics if a name does not fit in a u32 frame.
pub(crate) const fn claim_bound<N: FixedSize>() -> u32 {
    assert!(
        N::SIZE <= u32::MAX as usize,
        "handshake frame should fit in u32"
    );
    (N::SIZE as u32).saturating_add(Claim::SIZE as u32)
}

/// The frame length distinguishes a name alone from a name followed by a claim.
///
/// ```text
///   length         frame
///   N::SIZE        name
///   N::SIZE + 65   name | scheme | hash(dialer key) | hash(listener key)
/// ```
///
/// Reject any other length. For an oversized frame only the length prefix is read.
pub(crate) async fn recv_claim<N, T>(stream: &mut T) -> Result<(N, Option<Claim>), Error>
where
    N: Read<Cfg = ()> + FixedSize,
    T: Stream,
{
    let mut frame = recv_frame(stream, claim_bound::<N>()).await?;
    let follows = frame.remaining().checked_sub(N::SIZE);
    if !matches!(follows, Some(0 | Claim::SIZE)) {
        return Err(Error::UnableToDecode(CodecError::Invalid(
            "Claim",
            "length must be a name alone or a name, a scheme byte, and two key hashes",
        )));
    }
    let name = N::read(&mut frame)?;
    let claim = if frame.has_remaining() {
        Some(Claim::read(&mut frame)?)
    } else {
        None
    };
    Ok((name, claim))
}
