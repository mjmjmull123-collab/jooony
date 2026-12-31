//! HAProxy PROXY Protocol v2 (binary) encoder.
//!
//! Emits the exact 12-byte v2 signature, one 16-byte header block for TCPv4
//! (28 bytes total) or one 40-byte block for TCPv6 (52 bytes total), and
//! normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) down to TCPv4 so
//! upstream parsers (3x-ui / Xray / Pasargad) always decode cleanly.
//!
//! The header is sent exactly once at the start of each new TCP connection
//! from the exit side to the local upstream. Disabled (default) sends zero
//! extra bytes — byte-for-byte the legacy behavior.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The 12-byte PROXY protocol v2 signature.
pub const SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// v2 PROXY command, byte 13: version=2 (high nibble), command=PROXY (0x1).
const VER_CMD: u8 = 0x21;
/// Address family + protocol, byte 14: AF_INET (0x1) + STREAM (0x1).
const AF_INET_STREAM: u8 = 0x11;
/// Address family + protocol, byte 14: AF_INET6 (0x2) + STREAM (0x1).
const AF_INET6_STREAM: u8 = 0x21;

/// Normalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`, including `::ffff:0:a.b.c.d`)
/// to its IPv4 form; anything else is returned untouched.
pub fn norm_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Build the exact PROXY protocol v2 header for one TCP connection.
///
/// * both v4 -> 28 bytes (0x11, len 12)
/// * both v6 -> 52 bytes (0x21, len 36)
/// * mixed   -> v6 form (52 bytes) with the v4 side mapped into `::ffff:a.b.c.d`
pub fn proxy_header_v2(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(&SIG);
    out.push(VER_CMD);
    match (norm_ip(src.ip()), norm_ip(dst.ip())) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            out.push(AF_INET_STREAM);
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
        (s, d) => {
            out.push(AF_INET6_STREAM);
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&v6_octets(s));
            out.extend_from_slice(&v6_octets(d));
        }
    }
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(&dst.port().to_be_bytes());
    out
}

fn v6_octets(ip: IpAddr) -> [u8; 16] {
    match norm_ip(ip) {
        IpAddr::V6(v6) => v6.octets(),
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
    }
}

/// In-tunnel peer prefix: entry encodes the real client address on the mux
/// stream so the exit can rebuild it for the PROXY header.
/// Layout: 1 byte family (0x04 v4 | 0x06 v6) + address + 2-byte big-endian port.
pub fn encode_peer_prefix(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(0x04);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x06);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

/// Decode a peer prefix (see [`encode_peer_prefix`]).
pub fn decode_peer_prefix(b: &[u8]) -> Option<SocketAddr> {
    let (ip, port_off): (IpAddr, usize) = match *b.first()? {
        0x04 => {
            if b.len() < 7 {
                return None;
            }
            (IpAddr::V4(Ipv4Addr::new(b[1], b[2], b[3], b[4])), 5)
        }
        0x06 => {
            if b.len() < 19 {
                return None;
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[1..17]);
            (IpAddr::V6(o.into()), 17)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([b[port_off], b[port_off + 1]]);
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV4, SocketAddrV6};

    #[test]
    fn v2_header_ipv4_is_exactly_28_bytes() {
        let src: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let dst: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let h = proxy_header_v2(src, dst);
        assert_eq!(h.len(), 28);
        let mut want = Vec::new();
        want.extend_from_slice(&SIG);
        want.push(0x21);
        want.push(0x11);
        want.extend_from_slice(&12u16.to_be_bytes());
        want.extend_from_slice(&[192, 0, 2, 1]);
        want.extend_from_slice(&[198, 51, 100, 2]);
        want.extend_from_slice(&12345u16.to_be_bytes());
        want.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(h, want, "byte-for-byte 28-byte IPv4 v2 header mismatch");
    }

    #[test]
    fn v2_header_ipv6_is_exactly_52_bytes() {
        let src: SocketAddr = "[2001:db8::1]:8080".parse().unwrap();
        let dst: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let h = proxy_header_v2(src, dst);
        assert_eq!(h.len(), 52);
        let mut want = Vec::new();
        want.extend_from_slice(&SIG);
        want.push(0x21);
        want.push(0x21);
        want.extend_from_slice(&36u16.to_be_bytes());
        want.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        want.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
        want.extend_from_slice(&8080u16.to_be_bytes());
        want.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(h, want, "byte-for-byte 52-byte IPv6 v2 header mismatch");
    }

    #[test]
    fn ipv4_mapped_ipv6_normalizes_to_28_byte_ipv4_header() {
        let src: SocketAddr = "[::ffff:192.0.2.7]:4567".parse().unwrap();
        let dst: SocketAddr = "[::ffff:198.51.100.9]:443".parse().unwrap();
        let h = proxy_header_v2(src, dst);
        assert_eq!(h.len(), 28, "mapped v6 must collapse to the 28-byte v4 header");
        assert_eq!(h[12], 0x21);
        assert_eq!(h[13], 0x11, "must be AF_INET, not AF_INET6");
        assert_eq!(&h[16..20], &[192, 0, 2, 7]);
        assert_eq!(&h[20..24], &[198, 51, 100, 9]);
        assert_eq!(u16::from_be_bytes([h[24], h[25]]), 4567);
        assert_eq!(u16::from_be_bytes([h[26], h[27]]), 443);
        // mixed v4 src + REAL v6 dst -> v6 form with v4 mapped in
        let v4: SocketAddr = SocketAddrV4::new([192, 0, 2, 7].into(), 4567).into();
        let realv6: SocketAddr = "[2001:db8::9]:443".parse().unwrap();
        let mixed = proxy_header_v2(v4, realv6);
        assert_eq!(mixed.len(), 52);
        assert_eq!(mixed[13], 0x21, "mixed must use AF_INET6");
        assert_eq!(&mixed[16..28], &Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped().octets()[..12]);
    }

    #[test]
    fn peer_prefix_roundtrip() {
        let a: SocketAddr = "192.0.2.7:4567".parse().unwrap();
        let b: SocketAddr = "[2001:db8::9]:99".parse().unwrap();
        assert_eq!(decode_peer_prefix(&encode_peer_prefix(a)), Some(a));
        assert_eq!(decode_peer_prefix(&encode_peer_prefix(b)), Some(b));
        assert_eq!(decode_peer_prefix(&[]), None);
        assert_eq!(decode_peer_prefix(&[0x05, 0, 0, 0, 0, 0, 0]), None);
    }
}
