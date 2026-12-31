//! Live transaction endpoints are independent of the keys used to vote or dial peers.

use super::PolicyError;
use alloy_primitives::U256;
use commonware_utils::{Hostname, hostname::MAX_HOSTNAME_LEN};
use std::{net::IpAddr, num::NonZeroU16};

/// Host and port of a validator's HTTPS transaction relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submission {
    host: String,
    port: NonZeroU16,
}

fn invalid() -> PolicyError {
    PolicyError::InvalidCommittee("invalid transaction submission endpoint".into())
}

impl Submission {
    /// Accepts an IPv4 or IPv6 literal without brackets, or an ASCII DNS name.
    /// The submitting service applies its network policy after DNS resolution.
    pub fn new(host: &str, port: u16) -> Result<Self, PolicyError> {
        if host.len() > MAX_HOSTNAME_LEN {
            return Err(invalid());
        }
        let port = NonZeroU16::new(port).ok_or_else(invalid)?;
        let host = if let Ok(ip) = host.parse::<IpAddr>() {
            let ip = ip.to_canonical();
            if ip.is_unspecified()
                || ip.is_multicast()
                || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            {
                return Err(invalid());
            }
            ip.to_string()
        } else {
            // URL parsers can reinterpret a numeric last label as a shortened
            // or hexadecimal IPv4 address. Only accept IPs parsed above.
            let name = Hostname::new(host.to_ascii_lowercase()).map_err(|_| invalid())?;
            let last = name.as_str().rsplit('.').next().expect("nonempty hostname");
            if last.bytes().all(|b| b.is_ascii_digit())
                || last
                    .strip_prefix("0x")
                    .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(invalid());
            }
            name.into_string()
        };
        Ok(Self { host, port })
    }

    /// Canonical host without a URL scheme, port or path.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// HTTPS port.
    pub const fn port(&self) -> u16 {
        self.port.get()
    }

    pub(super) fn optional(host: &str, port: u16) -> Result<Option<Self>, PolicyError> {
        if host.is_empty() && port == 0 {
            return Ok(None);
        }
        Self::new(host, port).map(Some)
    }
}

// Every endpoint fits in eight words. The first word also encodes its size.
//
//   word 0   [ port (2 B) | length (1 B) | first 29 host bytes ]
//   word 1+  [ remaining host bytes, zero padded on the right  ]
//   absent   [ zero                                           ]
pub(super) const fn slot(name: u64, word: usize) -> U256 {
    U256::from_limbs([word as u64, name, 3, 0])
}

const PREFIX: usize = 3;

pub(super) fn encode(endpoint: Option<&Submission>) -> Vec<U256> {
    let Some(endpoint) = endpoint else {
        return Vec::new();
    };
    let mut bytes = [0u8; PREFIX + MAX_HOSTNAME_LEN];
    bytes[..2].copy_from_slice(&endpoint.port().to_be_bytes());
    bytes[2] = endpoint.host.len() as u8;
    bytes[PREFIX..PREFIX + endpoint.host.len()].copy_from_slice(endpoint.host.as_bytes());
    let (words, _) = bytes.as_chunks::<32>();
    words
        .iter()
        .take((PREFIX + endpoint.host.len()).div_ceil(32))
        .map(|&word| U256::from_be_bytes(word))
        .collect()
}

pub(super) fn words(first: U256) -> Result<usize, PolicyError> {
    if first.is_zero() {
        return Ok(0);
    }
    let len = first.to_be_bytes::<32>()[2] as usize;
    if !(1..=MAX_HOSTNAME_LEN).contains(&len) {
        return Err(invalid());
    }
    Ok((PREFIX + len).div_ceil(32))
}

pub(super) fn decode(data: &[U256]) -> Result<Option<Submission>, PolicyError> {
    let Some(&first) = data.first() else {
        return Ok(None);
    };
    if words(first)? != data.len() {
        return Err(invalid());
    }
    let mut bytes = [0u8; PREFIX + MAX_HOSTNAME_LEN];
    let (words, _) = bytes.as_chunks_mut::<32>();
    for (chunk, word) in words.iter_mut().zip(data) {
        *chunk = word.to_be_bytes();
    }
    let end = PREFIX + bytes[2] as usize;
    let host = std::str::from_utf8(&bytes[PREFIX..end]).map_err(|_| invalid())?;
    let endpoint = Submission::new(host, u16::from_be_bytes([bytes[0], bytes[1]]))?;
    if endpoint.host != host || bytes[end..].iter().any(|&b| b != 0) {
        return Err(invalid());
    }
    Ok(Some(endpoint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AdminValidatorPolicy, StakingPolicy, VALIDATOR_PRECOMPILE_ADDRESS};
    use alloy_primitives::Address;
    use commonware_cryptography::ed25519;
    use commonware_utils::ordered::Map;

    #[test]
    fn submission_boundaries_and_storage() {
        let policy = AdminValidatorPolicy::<ed25519::PublicKey>::new(Address::ZERO, Map::default());
        for i in 0..8 {
            assert!(policy.changes_address(VALIDATOR_PRECOMPILE_ADDRESS, slot(1, i)));
            assert!(!policy.changes_address(Address::ZERO, slot(1, i)));
        }
        assert!(!policy.changes_address(VALIDATOR_PRECOMPILE_ADDRESS, slot(1, 8)));

        let label = "a".repeat(63);
        let maximum = format!("{label}.{label}.{label}.{}", "z".repeat(61));
        for host in [
            "192.0.2.8",
            "2001:db8::8",
            "a.example",
            &"a".repeat(29),
            &"a".repeat(30),
            &maximum,
        ] {
            let endpoint = Submission::new(host, u16::MAX).unwrap();
            let encoded = encode(Some(&endpoint));
            assert_eq!(encoded.len(), (host.len() + 3).div_ceil(32));
            assert_eq!(decode(&encoded).unwrap(), Some(endpoint));
            if encoded.len() > 1 {
                assert!(decode(&encoded[..1]).is_err());
            }
        }
        assert_eq!(maximum.len(), 253);
        assert!(Submission::new(&(maximum + "a"), 443).is_err());
        assert_eq!(
            Submission::new("::ffff:192.0.2.1", 443).unwrap().host(),
            "192.0.2.1"
        );
        assert_eq!(Submission::optional("", 0).unwrap(), None);
        for host in [
            "0.0.0.0",
            "::",
            "::1%en0",
            "[::1]",
            "user@relay",
            "host/",
            "0x7f000001",
            "-.host",
            "host:443",
        ] {
            assert!(Submission::new(host, 443).is_err(), "{host}");
        }

        // Reject out-of-range lengths before slicing the stored name.
        for len in [0, 254, 255] {
            let mut header = [0xff; 32];
            header[2] = len;
            assert!(words(U256::from_be_bytes(header)).is_err());
        }
        assert!(decode(&[U256::ZERO]).is_err());
    }
}
