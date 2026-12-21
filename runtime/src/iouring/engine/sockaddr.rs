//! Native socket addresses for the io_uring network adapter.
//!
//! Connect requests box [`SockAddr`] to keep its address stable until the
//! operation completes. A cancellation CQE does not release it. Accept decodes
//! the address returned by the kernel through [`SockAddr::decode`].

use std::{
    io,
    mem::MaybeUninit,
    net::{SocketAddr, SocketAddrV6},
    ptr,
};

/// An IPv4 or IPv6 socket address in native form.
pub enum SockAddr {
    /// Native IPv4 address.
    V4(libc::sockaddr_in),
    /// Native IPv6 address, including flow information and interface scope.
    V6(libc::sockaddr_in6),
}

impl From<SocketAddr> for SockAddr {
    fn from(address: SocketAddr) -> Self {
        match address {
            SocketAddr::V4(address) => Self::V4(libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: address.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.ip().octets()),
                },
                sin_zero: [0; 8],
            }),
            SocketAddr::V6(address) => Self::V6(libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: address.port().to_be(),
                sin6_flowinfo: address.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: address.ip().octets(),
                },
                sin6_scope_id: address.scope_id(),
            }),
        }
    }
}

impl SockAddr {
    /// Decode a native IPv4 or IPv6 socket address.
    ///
    /// Returns [`io::ErrorKind::InvalidData`] for a short address or an
    /// unsupported family.
    ///
    /// # Safety
    ///
    /// If `len` covers the family field, it must be initialized. If `len`
    /// covers a full IPv4 or IPv6 address of the indicated family, the port and
    /// IP address must be initialized, plus the flow information and scope ID
    /// for IPv6.
    pub unsafe fn decode(
        address: &MaybeUninit<libc::sockaddr_storage>,
        len: libc::socklen_t,
    ) -> io::Result<SocketAddr> {
        let len = len as usize;
        if len < size_of::<libc::sa_family_t>() {
            return Err(io::ErrorKind::InvalidData.into());
        }

        let address = address.as_ptr();

        // SAFETY: The length covers the leading family field, so the caller
        // initialized it.
        let family = unsafe { (*address).ss_family };
        match i32::from(family) {
            libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
                let address = address.cast::<libc::sockaddr_in>();

                // SAFETY: sockaddr_storage is at least as large and as aligned
                // as sockaddr_in, and the caller initialized the IP address and
                // port. These reads skip sin_zero.
                let (ip, port) = unsafe { ((*address).sin_addr.s_addr, (*address).sin_port) };
                Ok(SocketAddr::from((ip.to_ne_bytes(), u16::from_be(port))))
            }
            libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
                let address = address.cast::<libc::sockaddr_in6>();

                // SAFETY: sockaddr_storage is at least as large and as aligned
                // as sockaddr_in6, and the caller initialized each field read
                // here.
                let peer = unsafe {
                    SocketAddrV6::new(
                        (*address).sin6_addr.s6_addr.into(),
                        u16::from_be((*address).sin6_port),
                        (*address).sin6_flowinfo,
                        (*address).sin6_scope_id,
                    )
                };
                Ok(SocketAddr::V6(peer))
            }
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// Return a pointer to the native address and its size.
    ///
    /// The caller must keep this value alive, unmoved, and unchanged while
    /// using the pointer.
    pub const fn as_raw(&self) -> (*const libc::sockaddr, libc::socklen_t) {
        match self {
            Self::V4(address) => (
                ptr::from_ref(address).cast(),
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ),
            Self::V6(address) => (
                ptr::from_ref(address).cast(),
                size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            ),
        }
    }
}

#[cfg(test)]
#[commonware_macros::test_group("miri")]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};

    #[test]
    fn test_decode_ipv4_with_unused_bytes_uninitialized() {
        let mut address = MaybeUninit::<libc::sockaddr_storage>::uninit();
        let raw = address.as_mut_ptr().cast::<libc::sockaddr_in>();

        // SAFETY: The storage fits sockaddr_in. These are raw field writes.
        unsafe {
            (&raw mut (*raw).sin_family).write(libc::AF_INET as libc::sa_family_t);
            (&raw mut (*raw).sin_port).write(u16::from_ne_bytes([0x12, 0x34]));
            (&raw mut (*raw).sin_addr.s_addr).write(u32::from_ne_bytes([192, 0, 2, 17]));
        }

        // SAFETY: All fields used by the IPv4 decoder are initialized.
        let peer =
            unsafe { SockAddr::decode(&address, size_of::<libc::sockaddr_in>() as _) }.unwrap();
        assert_eq!(peer, SocketAddr::from(([192, 0, 2, 17], 0x1234)));
    }

    #[test]
    fn test_decode_ipv6_flow_and_scope() {
        let mut address = MaybeUninit::<libc::sockaddr_storage>::uninit();
        let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x1234, 0x5678);

        // SAFETY: The storage fits sockaddr_in6.
        unsafe {
            address
                .as_mut_ptr()
                .cast::<libc::sockaddr_in6>()
                .write(libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: u16::from_ne_bytes([0x43, 0x21]),
                    sin6_flowinfo: 0x12345,
                    sin6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                    sin6_scope_id: 7,
                });
        }

        // SAFETY: All fields used by the IPv6 decoder are initialized.
        let peer =
            unsafe { SockAddr::decode(&address, size_of::<libc::sockaddr_in6>() as _) }.unwrap();
        assert_eq!(
            peer,
            SocketAddr::V6(SocketAddrV6::new(ip, 0x4321, 0x12345, 7))
        );
    }

    #[test]
    fn test_decode_truncated_addresses() {
        let mut address = MaybeUninit::<libc::sockaddr_storage>::uninit();

        // SAFETY: This length does not cover the family field.
        let result =
            unsafe { SockAddr::decode(&address, (size_of::<libc::sa_family_t>() - 1) as _) };
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);

        for (family, len) in [
            (libc::AF_INET, size_of::<libc::sockaddr_in>() - 1),
            (libc::AF_INET6, size_of::<libc::sockaddr_in6>() - 1),
        ] {
            // SAFETY: The pointer names the family field in writable storage.
            unsafe {
                (&raw mut (*address.as_mut_ptr()).ss_family).write(family as libc::sa_family_t);
            }

            // SAFETY: The family is initialized, and the address is too short
            // to load any other fields.
            let result = unsafe { SockAddr::decode(&address, len as _) };
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn test_decode_unknown_family() {
        let mut address = MaybeUninit::<libc::sockaddr_storage>::uninit();

        // SAFETY: The pointer names the family field in writable storage.
        unsafe {
            (&raw mut (*address.as_mut_ptr()).ss_family).write(libc::AF_UNIX as libc::sa_family_t);
        }

        // SAFETY: The family is initialized and the decoder does not read
        // address fields for an unsupported family.
        let result =
            unsafe { SockAddr::decode(&address, size_of::<libc::sockaddr_storage>() as _) };
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn test_ipv4_conversion_and_raw_parts() {
        let address = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 17), 0x1234);
        let native = SockAddr::from(SocketAddr::V4(address));
        let SockAddr::V4(raw) = &native else {
            panic!("expected an IPv4 address");
        };

        assert_eq!(raw.sin_family, libc::AF_INET as libc::sa_family_t);
        assert_eq!(raw.sin_zero, [0; 8]);

        // The address and port must have network-order bytes in memory.
        assert_eq!(raw.sin_addr.s_addr.to_ne_bytes(), [192, 0, 2, 17]);
        assert_eq!(raw.sin_port.to_ne_bytes(), [0x12, 0x34]);

        let (pointer, len) = native.as_raw();
        assert_eq!(pointer, ptr::from_ref(raw).cast());
        assert_eq!(len as usize, size_of::<libc::sockaddr_in>());
    }

    #[test]
    fn test_ipv6_conversion_and_raw_parts() {
        let address = SocketAddrV6::new("fe80::1234:5678".parse().unwrap(), 0x4321, 0x12345, 7);
        let native = SockAddr::from(SocketAddr::V6(address));
        let SockAddr::V6(raw) = &native else {
            panic!("expected an IPv6 address");
        };

        assert_eq!(raw.sin6_family, libc::AF_INET6 as libc::sa_family_t);
        assert_eq!(
            raw.sin6_addr.s6_addr,
            [
                0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 0x56, 0x78
            ]
        );
        assert_eq!(raw.sin6_port.to_ne_bytes(), [0x43, 0x21]);

        // Nonzero metadata must survive conversion along with the address.
        assert_eq!(raw.sin6_flowinfo, 0x12345);
        assert_eq!(raw.sin6_scope_id, 7);

        let (pointer, len) = native.as_raw();
        assert_eq!(pointer, ptr::from_ref(raw).cast());
        assert_eq!(len as usize, size_of::<libc::sockaddr_in6>());
    }
}
