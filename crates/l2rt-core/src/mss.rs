//! TCP MSS Clamping for `no_std` environments.
//!
//! Inspects IPv4/IPv6 TCP SYN segments inside Ethernet frames (including
//! 802.1Q VLAN-tagged frames) and lowers the MSS option when it exceeds the
//! configured maximum, updating the TCP checksum incrementally.

use crate::checksum;
use crate::types::{
    RouterError, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_VLAN, ETH_HEADER_LEN, IPPROTO_TCP,
    IPPROTO_IPV6_FRAG,
};

const TCP_MIN_HEADER_LEN: usize = 20;
const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV6_FIXED_HEADER_LEN: usize = 40;
const TCP_OPT_MSS: u8 = 2;
const TCP_OPT_EOL: u8 = 0;
const TCP_OPT_NOP: u8 = 1;
const TCP_FLAG_SYN: u8 = 0x02;
const IPV6_NEXT_HOP_BY_HOP: u8 = 0;
const IPV6_NEXT_ROUTING: u8 = 43;
const IPV6_NEXT_DEST_OPTS: u8 = 60;

/// Clamp the MSS option in a TCP segment.
///
/// Returns `Ok(true)` if an MSS option was rewritten, `Ok(false)` if no
/// change was needed (including non-SYN segments), or an error for malformed
/// headers/options.
pub fn clamp_tcp_mss_segment(tcp_segment: &mut [u8], max_mss: u16) -> Result<bool, RouterError> {
    if tcp_segment.len() < TCP_MIN_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let data_offset = ((tcp_segment[12] >> 4) as usize) * 4;
    if data_offset < TCP_MIN_HEADER_LEN || data_offset > tcp_segment.len() {
        return Err(RouterError::InvalidHeaderLength);
    }

    // Only SYN segments carry an MSS option worth clamping.
    if (tcp_segment[13] & TCP_FLAG_SYN) == 0 {
        return Ok(false);
    }

    let mut i = TCP_MIN_HEADER_LEN;
    while i < data_offset {
        let kind = tcp_segment[i];
        match kind {
            TCP_OPT_EOL => break,
            TCP_OPT_NOP => {
                i += 1;
            }
            TCP_OPT_MSS => {
                // Need kind, length, and 2-byte MSS value.
                if i + 2 > data_offset {
                    return Err(RouterError::InvalidHeaderLength);
                }
                let opt_len = tcp_segment[i + 1] as usize;
                if opt_len != 4 || i + opt_len > data_offset {
                    return Err(RouterError::InvalidHeaderLength);
                }
                let old_mss = u16::from_be_bytes([tcp_segment[i + 2], tcp_segment[i + 3]]);
                if old_mss > max_mss {
                    tcp_segment[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());

                    let old_checksum = u16::from_be_bytes([tcp_segment[16], tcp_segment[17]]);
                    // Checksum is computed over 16-bit big-endian words aligned to TCP offset 0.
                    // If the MSS value starts at an odd offset, its high/low bytes straddle two
                    // 16-bit words; byte-swapping gives the exact equivalent 16-bit delta.
                    let (old_word, new_word) = if (i + 2) % 2 == 0 {
                        (old_mss, max_mss)
                    } else {
                        (old_mss.swap_bytes(), max_mss.swap_bytes())
                    };
                    let new_checksum =
                        checksum::incremental_update_u16(old_checksum, old_word, new_word);
                    tcp_segment[16..18].copy_from_slice(&new_checksum.to_be_bytes());
                    return Ok(true);
                }
                i += opt_len;
            }
            _ => {
                if i + 2 > data_offset {
                    return Err(RouterError::InvalidHeaderLength);
                }
                let opt_len = tcp_segment[i + 1] as usize;
                if opt_len < 2 || i + opt_len > data_offset {
                    return Err(RouterError::InvalidHeaderLength);
                }
                i += opt_len;
            }
        }
    }

    Ok(false)
}

/// Inspect a TCP segment to determine whether an MSS option exceeds `max_mss`.
///
/// Performs the same validation as [`clamp_tcp_mss_segment`] and returns
/// `Ok(true)` if and only if clamping the MSS option would modify the segment.
pub fn inspect_tcp_mss_segment(tcp_segment: &[u8], max_mss: u16) -> Result<bool, RouterError> {
    if tcp_segment.len() < TCP_MIN_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let data_offset = ((tcp_segment[12] >> 4) as usize) * 4;
    if data_offset < TCP_MIN_HEADER_LEN || data_offset > tcp_segment.len() {
        return Err(RouterError::InvalidHeaderLength);
    }

    // Only SYN segments carry an MSS option worth clamping.
    if (tcp_segment[13] & TCP_FLAG_SYN) == 0 {
        return Ok(false);
    }

    let mut i = TCP_MIN_HEADER_LEN;
    while i < data_offset {
        let kind = tcp_segment[i];
        match kind {
            TCP_OPT_EOL => break,
            TCP_OPT_NOP => {
                i += 1;
            }
            TCP_OPT_MSS => {
                // Need kind, length, and 2-byte MSS value.
                if i + 2 > data_offset {
                    return Err(RouterError::InvalidHeaderLength);
                }
                let opt_len = tcp_segment[i + 1] as usize;
                if opt_len != 4 || i + opt_len > data_offset {
                    return Err(RouterError::InvalidHeaderLength);
                }
                let old_mss = u16::from_be_bytes([tcp_segment[i + 2], tcp_segment[i + 3]]);
                if old_mss > max_mss {
                    return Ok(true);
                }
                i += opt_len;
            }
            _ => {
                if i + 2 > data_offset {
                    return Err(RouterError::InvalidHeaderLength);
                }
                let opt_len = tcp_segment[i + 1] as usize;
                if opt_len < 2 || i + opt_len > data_offset {
                    return Err(RouterError::InvalidHeaderLength);
                }
                i += opt_len;
            }
        }
    }

    Ok(false)
}

/// Parse an Ethernet frame (optionally with up to two 802.1Q VLAN tags) and
/// clamp the MSS option of an embedded IPv4/IPv6 TCP SYN segment.
///
/// Non-IP, non-TCP, and non-initial-fragment frames are ignored and return
/// `Ok(false)`.
#[inline]
pub fn clamp_tcp_mss_in_eth_frame(
    eth_frame: &mut [u8],
    max_mss: u16,
) -> Result<bool, RouterError> {
    if eth_frame.len() < ETH_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let mut ether_type = u16::from_be_bytes([eth_frame[12], eth_frame[13]]);
    let mut offset = ETH_HEADER_LEN;

    // Support up to two stacked IEEE 802.1Q VLAN tags.
    let mut vlan_tags = 0usize;
    while ether_type == ETHERTYPE_VLAN && vlan_tags < 2 {
        if offset + 4 > eth_frame.len() {
            return Err(RouterError::PacketTooShort);
        }
        // Skip TCI (2 bytes), read inner EtherType.
        ether_type = u16::from_be_bytes([eth_frame[offset + 2], eth_frame[offset + 3]]);
        offset += 4;
        vlan_tags += 1;
    }

    match ether_type {
        ETHERTYPE_IPV4 => clamp_ipv4_frame(eth_frame, offset, max_mss),
        ETHERTYPE_IPV6 => clamp_ipv6_frame(eth_frame, offset, max_mss),
        _ => Ok(false),
    }
}

/// Parse an Ethernet frame (optionally with up to two 802.1Q VLAN tags) and
/// report whether clamping the MSS option of an embedded IPv4/IPv6 TCP SYN
/// segment would modify the frame.
///
/// Performs exactly the same validation as [`clamp_tcp_mss_in_eth_frame`]
/// without mutating the frame. Non-IP, non-TCP, and non-initial-fragment
/// frames are ignored and return `Ok(false)`.
#[inline]
pub fn inspect_tcp_mss_in_eth_frame(
    eth_frame: &[u8],
    max_mss: u16,
) -> Result<bool, RouterError> {
    if eth_frame.len() < ETH_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let mut ether_type = u16::from_be_bytes([eth_frame[12], eth_frame[13]]);
    let mut offset = ETH_HEADER_LEN;

    // Support up to two stacked IEEE 802.1Q VLAN tags.
    let mut vlan_tags = 0usize;
    while ether_type == ETHERTYPE_VLAN && vlan_tags < 2 {
        if offset + 4 > eth_frame.len() {
            return Err(RouterError::PacketTooShort);
        }
        // Skip TCI (2 bytes), read inner EtherType.
        ether_type = u16::from_be_bytes([eth_frame[offset + 2], eth_frame[offset + 3]]);
        offset += 4;
        vlan_tags += 1;
    }

    match ether_type {
        ETHERTYPE_IPV4 => inspect_ipv4_frame(eth_frame, offset, max_mss),
        ETHERTYPE_IPV6 => inspect_ipv6_frame(eth_frame, offset, max_mss),
        _ => Ok(false),
    }
}

fn inspect_ipv4_frame(
    eth_frame: &[u8],
    ip_offset: usize,
    max_mss: u16,
) -> Result<bool, RouterError> {
    let ip = &eth_frame[ip_offset..];
    if ip.len() < IPV4_MIN_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let version = ip[0] >> 4;
    if version != 4 {
        return Err(RouterError::InvalidIpVersion);
    }

    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || ihl > ip.len() {
        return Err(RouterError::InvalidHeaderLength);
    }

    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_len < ihl {
        return Err(RouterError::InvalidHeaderLength);
    }
    if total_len > ip.len() {
        return Err(RouterError::PacketTooShort);
    }

    let frag_flags_offset = u16::from_be_bytes([ip[6], ip[7]]);
    if (frag_flags_offset & 0x1FFF) != 0 {
        // Non-initial fragment: TCP header is not present here.
        return Ok(false);
    }

    if ip[9] != IPPROTO_TCP {
        return Ok(false);
    }

    let tcp_start = ip_offset + ihl;
    let tcp_end = ip_offset + total_len;
    inspect_tcp_mss_segment(&eth_frame[tcp_start..tcp_end], max_mss)
}

fn inspect_ipv6_frame(
    eth_frame: &[u8],
    ip_offset: usize,
    max_mss: u16,
) -> Result<bool, RouterError> {
    let ip = &eth_frame[ip_offset..];
    if ip.len() < IPV6_FIXED_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let version = ip[0] >> 4;
    if version != 6 {
        return Err(RouterError::InvalidIpVersion);
    }

    let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let packet_end = IPV6_FIXED_HEADER_LEN + payload_len;
    if packet_end > ip.len() {
        return Err(RouterError::PacketTooShort);
    }

    let mut next_header = ip[6];
    let mut cursor = IPV6_FIXED_HEADER_LEN;

    loop {
        if next_header == IPPROTO_TCP {
            let tcp_start = ip_offset + cursor;
            let tcp_end = ip_offset + packet_end;
            if tcp_start > tcp_end {
                return Err(RouterError::InvalidHeaderLength);
            }
            return inspect_tcp_mss_segment(&eth_frame[tcp_start..tcp_end], max_mss);
        }

        match next_header {
            IPV6_NEXT_HOP_BY_HOP | IPV6_NEXT_ROUTING | IPV6_NEXT_DEST_OPTS => {
                if cursor + 2 > packet_end {
                    return Err(RouterError::PacketTooShort);
                }
                let ext_next = ip[cursor];
                let ext_len = ((ip[cursor + 1] as usize) + 1) * 8;
                if cursor + ext_len > packet_end {
                    return Err(RouterError::InvalidHeaderLength);
                }
                next_header = ext_next;
                cursor += ext_len;
            }
            IPPROTO_IPV6_FRAG => {
                if cursor + 8 > packet_end {
                    return Err(RouterError::PacketTooShort);
                }
                let frag_field = u16::from_be_bytes([ip[cursor + 2], ip[cursor + 3]]);
                let fragment_offset = frag_field >> 3;
                if fragment_offset != 0 {
                    // Non-initial fragment: TCP header is not present here.
                    return Ok(false);
                }
                next_header = ip[cursor];
                cursor += 8;
            }
            _ => return Ok(false),
        }
    }
}

fn clamp_ipv4_frame(
    eth_frame: &mut [u8],
    ip_offset: usize,
    max_mss: u16,
) -> Result<bool, RouterError> {
    let ip = &eth_frame[ip_offset..];
    if ip.len() < IPV4_MIN_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let version = ip[0] >> 4;
    if version != 4 {
        return Err(RouterError::InvalidIpVersion);
    }

    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || ihl > ip.len() {
        return Err(RouterError::InvalidHeaderLength);
    }

    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_len < ihl {
        return Err(RouterError::InvalidHeaderLength);
    }
    if total_len > ip.len() {
        return Err(RouterError::PacketTooShort);
    }

    let frag_flags_offset = u16::from_be_bytes([ip[6], ip[7]]);
    if (frag_flags_offset & 0x1FFF) != 0 {
        // Non-initial fragment: TCP header is not present here.
        return Ok(false);
    }

    if ip[9] != IPPROTO_TCP {
        return Ok(false);
    }

    let tcp_start = ip_offset + ihl;
    let tcp_end = ip_offset + total_len;
    clamp_tcp_mss_segment(&mut eth_frame[tcp_start..tcp_end], max_mss)
}

fn clamp_ipv6_frame(
    eth_frame: &mut [u8],
    ip_offset: usize,
    max_mss: u16,
) -> Result<bool, RouterError> {
    let ip = &eth_frame[ip_offset..];
    if ip.len() < IPV6_FIXED_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let version = ip[0] >> 4;
    if version != 6 {
        return Err(RouterError::InvalidIpVersion);
    }

    let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let packet_end = IPV6_FIXED_HEADER_LEN + payload_len;
    if packet_end > ip.len() {
        return Err(RouterError::PacketTooShort);
    }

    let mut next_header = ip[6];
    let mut cursor = IPV6_FIXED_HEADER_LEN;

    loop {
        if next_header == IPPROTO_TCP {
            let tcp_start = ip_offset + cursor;
            let tcp_end = ip_offset + packet_end;
            if tcp_start > tcp_end {
                return Err(RouterError::InvalidHeaderLength);
            }
            return clamp_tcp_mss_segment(&mut eth_frame[tcp_start..tcp_end], max_mss);
        }

        match next_header {
            IPV6_NEXT_HOP_BY_HOP | IPV6_NEXT_ROUTING | IPV6_NEXT_DEST_OPTS => {
                if cursor + 2 > packet_end {
                    return Err(RouterError::PacketTooShort);
                }
                let ext_next = ip[cursor];
                let ext_len = ((ip[cursor + 1] as usize) + 1) * 8;
                if cursor + ext_len > packet_end {
                    return Err(RouterError::InvalidHeaderLength);
                }
                next_header = ext_next;
                cursor += ext_len;
            }
            IPPROTO_IPV6_FRAG => {
                if cursor + 8 > packet_end {
                    return Err(RouterError::PacketTooShort);
                }
                let frag_field = u16::from_be_bytes([ip[cursor + 2], ip[cursor + 3]]);
                let fragment_offset = frag_field >> 3;
                if fragment_offset != 0 {
                    // Non-initial fragment: TCP header is not present here.
                    return Ok(false);
                }
                next_header = ip[cursor];
                cursor += 8;
            }
            _ => return Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PacketBuf;

    const SRC_IPV4: [u8; 4] = [192, 168, 1, 10];
    const DST_IPV4: [u8; 4] = [192, 168, 1, 20];
    const SRC_IPV6: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];
    const DST_IPV6: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    ];

    fn make_tcp(flags: u8, options: &[u8]) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0, "TCP options must be 4-byte aligned");
        let data_offset = (TCP_MIN_HEADER_LEN + options.len()) / 4;
        let mut tcp = vec![0u8; TCP_MIN_HEADER_LEN + options.len()];
        tcp[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&0x5678u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x0000_0001u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&0u32.to_be_bytes());
        tcp[12] = (data_offset as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&0x7210u16.to_be_bytes());
        tcp[16..18].copy_from_slice(&0u16.to_be_bytes());
        tcp[18..20].copy_from_slice(&0u16.to_be_bytes());
        tcp[20..].copy_from_slice(options);
        tcp
    }

    fn mss_option(mss: u16) -> [u8; 4] {
        let b = mss.to_be_bytes();
        [2, 4, b[0], b[1]]
    }

    fn ipv4_frame(tcp: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN + tcp.len()];
        // Ethernet header.
        frame[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

        let ip = &mut frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN];
        ip[0] = 0x45;
        ip[1] = 0;
        ip[2..4].copy_from_slice(&((IPV4_MIN_HEADER_LEN + tcp.len()) as u16).to_be_bytes());
        ip[4..6].copy_from_slice(&0x0001u16.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        ip[8] = 64;
        ip[9] = IPPROTO_TCP;
        ip[10..12].copy_from_slice(&0u16.to_be_bytes());
        ip[12..16].copy_from_slice(&SRC_IPV4);
        ip[16..20].copy_from_slice(&DST_IPV4);
        let csum = checksum::ipv4_header_checksum(ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());

        frame[ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN..].copy_from_slice(tcp);
        frame
    }

    fn ipv6_frame(next_header: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; ETH_HEADER_LEN + IPV6_FIXED_HEADER_LEN + payload.len()];
        frame[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

        let ip = &mut frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV6_FIXED_HEADER_LEN];
        ip[0] = 0x60;
        ip[1..4].copy_from_slice(&[0, 0, 0]);
        ip[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        ip[6] = next_header;
        ip[7] = 64;
        ip[8..24].copy_from_slice(&SRC_IPV6);
        ip[24..40].copy_from_slice(&DST_IPV6);

        frame[ETH_HEADER_LEN + IPV6_FIXED_HEADER_LEN..].copy_from_slice(payload);
        frame
    }

    fn wrap_vlan(frame: &[u8], vid: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(frame.len() + 4);
        out.extend_from_slice(&frame[..12]);
        out.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
        out.extend_from_slice(&vid.to_be_bytes());
        out.extend_from_slice(&frame[12..]);
        out
    }

    fn seal_ipv4(tcp: &mut [u8]) {
        tcp[16..18].copy_from_slice(&0u16.to_be_bytes());
        let csum = checksum::tcp_checksum_ipv4(SRC_IPV4, DST_IPV4, tcp);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    }

    fn seal_ipv6(tcp: &mut [u8]) {
        tcp[16..18].copy_from_slice(&0u16.to_be_bytes());
        let csum = checksum::tcp_checksum_ipv6(SRC_IPV6, DST_IPV6, tcp);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    }

    #[test]
    fn clamps_ipv4_tcp_syn_and_updates_checksum() {
        let mut tcp = make_tcp(0x02, &mss_option(1460));
        seal_ipv4(&mut tcp);
        let mut frame = ipv4_frame(&tcp);

        assert_eq!(
            clamp_tcp_mss_in_eth_frame(&mut frame, 1400),
            Ok(true)
        );
        let tcp_offset = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
        let clamped = &mut frame[tcp_offset..];
        assert_eq!(u16::from_be_bytes([clamped[22], clamped[23]]), 1400);
        let expected = checksum::tcp_checksum_ipv4(SRC_IPV4, DST_IPV4, clamped);
        assert_eq!(u16::from_be_bytes([clamped[16], clamped[17]]), expected);
    }

    #[test]
    fn clamps_ipv6_tcp_syn_and_updates_checksum() {
        let mut tcp = make_tcp(0x02, &mss_option(1440));
        seal_ipv6(&mut tcp);
        let mut frame = ipv6_frame(IPPROTO_TCP, &tcp);

        assert_eq!(
            clamp_tcp_mss_in_eth_frame(&mut frame, 1280),
            Ok(true)
        );
        let tcp_offset = ETH_HEADER_LEN + IPV6_FIXED_HEADER_LEN;
        let clamped = &mut frame[tcp_offset..];
        assert_eq!(u16::from_be_bytes([clamped[22], clamped[23]]), 1280);
        let expected = checksum::tcp_checksum_ipv6(SRC_IPV6, DST_IPV6, clamped);
        assert_eq!(u16::from_be_bytes([clamped[16], clamped[17]]), expected);
    }

    #[test]
    fn clamps_single_and_double_vlan_tagged_ipv4_and_ipv6() {
        // Single VLAN, IPv4.
        let mut tcp4 = make_tcp(0x02, &mss_option(1460));
        seal_ipv4(&mut tcp4);
        let base4 = ipv4_frame(&tcp4);
        let mut vlan4 = wrap_vlan(&base4, 100);
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut vlan4, 1400), Ok(true));
        let tcp4_off = ETH_HEADER_LEN + 4 + IPV4_MIN_HEADER_LEN;
        assert_eq!(u16::from_be_bytes([vlan4[tcp4_off + 22], vlan4[tcp4_off + 23]]), 1400);
        assert_eq!(
            u16::from_be_bytes([vlan4[tcp4_off + 16], vlan4[tcp4_off + 17]]),
            checksum::tcp_checksum_ipv4(SRC_IPV4, DST_IPV4, &vlan4[tcp4_off..])
        );

        // Double VLAN, IPv4.
        let mut tcp4d = make_tcp(0x02, &mss_option(1460));
        seal_ipv4(&mut tcp4d);
        let mut double4 = wrap_vlan(&wrap_vlan(&ipv4_frame(&tcp4d), 100), 200);
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut double4, 1200), Ok(true));
        let tcp4d_off = ETH_HEADER_LEN + 8 + IPV4_MIN_HEADER_LEN;
        assert_eq!(
            u16::from_be_bytes([double4[tcp4d_off + 22], double4[tcp4d_off + 23]]),
            1200
        );
        assert_eq!(
            u16::from_be_bytes([double4[tcp4d_off + 16], double4[tcp4d_off + 17]]),
            checksum::tcp_checksum_ipv4(SRC_IPV4, DST_IPV4, &double4[tcp4d_off..])
        );

        // Single VLAN, IPv6.
        let mut tcp6 = make_tcp(0x02, &mss_option(1440));
        seal_ipv6(&mut tcp6);
        let mut vlan6 = wrap_vlan(&ipv6_frame(IPPROTO_TCP, &tcp6), 300);
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut vlan6, 1280), Ok(true));
        let tcp6_off = ETH_HEADER_LEN + 4 + IPV6_FIXED_HEADER_LEN;
        assert_eq!(
            u16::from_be_bytes([vlan6[tcp6_off + 22], vlan6[tcp6_off + 23]]),
            1280
        );
        assert_eq!(
            u16::from_be_bytes([vlan6[tcp6_off + 16], vlan6[tcp6_off + 17]]),
            checksum::tcp_checksum_ipv6(SRC_IPV6, DST_IPV6, &vlan6[tcp6_off..])
        );

        // Double VLAN, IPv6.
        let mut tcp6d = make_tcp(0x02, &mss_option(1440));
        seal_ipv6(&mut tcp6d);
        let mut double6 = wrap_vlan(&wrap_vlan(&ipv6_frame(IPPROTO_TCP, &tcp6d), 300), 400);
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut double6, 1000), Ok(true));
        let tcp6d_off = ETH_HEADER_LEN + 8 + IPV6_FIXED_HEADER_LEN;
        assert_eq!(
            u16::from_be_bytes([double6[tcp6d_off + 22], double6[tcp6d_off + 23]]),
            1000
        );
        assert_eq!(
            u16::from_be_bytes([double6[tcp6d_off + 16], double6[tcp6d_off + 17]]),
            checksum::tcp_checksum_ipv6(SRC_IPV6, DST_IPV6, &double6[tcp6d_off..])
        );
    }

    #[test]
    fn mss_at_or_below_max_is_untouched() {
        let mut tcp = make_tcp(0x02, &mss_option(1400));
        seal_ipv4(&mut tcp);
        let mut frame = ipv4_frame(&tcp);
        let original = frame.clone();
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut frame, 1400), Ok(false));
        assert_eq!(frame, original);
    }

    #[test]
    fn non_syn_packet_is_untouched() {
        let mut tcp = make_tcp(0x10, &mss_option(1460)); // ACK only
        seal_ipv4(&mut tcp);
        let mut frame = ipv4_frame(&tcp);
        let original = frame.clone();
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut frame, 1400), Ok(false));
        assert_eq!(frame, original);
    }

    #[test]
    fn nop_padded_mss_option_is_clamped() {
        // NOP, NOP, MSS(1460), NOP, NOP
        let mut options = [0u8; 8];
        options[0] = 1;
        options[1] = 1;
        options[2..6].copy_from_slice(&mss_option(1460));
        options[6] = 1;
        options[7] = 1;
        let mut tcp = make_tcp(0x02, &options);
        seal_ipv4(&mut tcp);
        let mut frame = ipv4_frame(&tcp);
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut frame, 1300), Ok(true));
        let tcp_off = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
        let clamped = &mut frame[tcp_off..];
        assert_eq!(u16::from_be_bytes([clamped[24], clamped[25]]), 1300);
        assert_eq!(
            u16::from_be_bytes([clamped[16], clamped[17]]),
            checksum::tcp_checksum_ipv4(SRC_IPV4, DST_IPV4, clamped)
        );
    }

    #[test]
    fn odd_offset_nop_padded_mss_option_updates_checksum_correctly() {
        // Single NOP (odd offset!) + MSS(1460) + NOP + NOP + EOL = 8 bytes
        let mut options = [0u8; 8];
        options[0] = 1; // single NOP puts MSS value at odd offset 23..25
        options[1..5].copy_from_slice(&mss_option(1460));
        options[5] = 1;
        options[6] = 1;
        options[7] = 0;
        let mut tcp = make_tcp(0x02, &options);
        seal_ipv4(&mut tcp);
        let mut frame = ipv4_frame(&tcp);
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut frame, 1360), Ok(true));
        let tcp_off = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
        let clamped = &mut frame[tcp_off..];
        assert_eq!(u16::from_be_bytes([clamped[23], clamped[24]]), 1360);
        assert_eq!(
            u16::from_be_bytes([clamped[16], clamped[17]]),
            checksum::tcp_checksum_ipv4(SRC_IPV4, DST_IPV4, clamped)
        );
    }

    #[test]
    fn eol_terminates_option_scan() {
        // EOL followed by a malformed option should be ignored.
        let mut options = [0u8; 4];
        options[0] = 0; // EOL
        options[1] = 4; // malformed looking bytes after EOL
        options[2] = 0;
        options[3] = 0;
        let mut tcp = make_tcp(0x02, &options);
        seal_ipv4(&mut tcp);
        let mut frame = ipv4_frame(&tcp);
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut frame, 1400), Ok(false));
    }

    #[test]
    fn malformed_option_length_returns_error() {
        // Option kind 4 with length 1 (< 2).
        let mut options = [0u8; 4];
        options[0] = 4;
        options[1] = 1;
        let mut tcp = make_tcp(0x02, &options);
        assert_eq!(
            clamp_tcp_mss_segment(&mut tcp, 1400),
            Err(RouterError::InvalidHeaderLength)
        );

        // Option kind 4 with length extending past data offset.
        let mut options = [0u8; 4];
        options[0] = 4;
        options[1] = 8;
        let mut tcp = make_tcp(0x02, &options);
        assert_eq!(
            clamp_tcp_mss_segment(&mut tcp, 1400),
            Err(RouterError::InvalidHeaderLength)
        );

        // MSS option with length != 4.
        let mut options = [0u8; 4];
        options[0] = 2;
        options[1] = 5;
        let mut tcp = make_tcp(0x02, &options);
        assert_eq!(
            clamp_tcp_mss_segment(&mut tcp, 1400),
            Err(RouterError::InvalidHeaderLength)
        );

        // Truncated option (kind byte with no length byte before data offset).
        let mut tcp = vec![0u8; 24];
        tcp[12] = 0x60;
        tcp[13] = 0x02;
        tcp[20] = 4;
        assert_eq!(
            clamp_tcp_mss_segment(&mut tcp, 1400),
            Err(RouterError::InvalidHeaderLength)
        );
    }

    #[test]
    fn short_or_invalid_tcp_segments_are_rejected() {
        let mut short = [0u8; 19];
        assert_eq!(
            clamp_tcp_mss_segment(&mut short, 1400),
            Err(RouterError::PacketTooShort)
        );

        let mut bad_offset_low = make_tcp(0x02, &[]);
        bad_offset_low[12] = 0x40; // data offset 16 < 20
        assert_eq!(
            clamp_tcp_mss_segment(&mut bad_offset_low, 1400),
            Err(RouterError::InvalidHeaderLength)
        );

        let mut bad_offset_high = make_tcp(0x02, &[]);
        bad_offset_high[12] = 0xF0; // data offset 60 > len 20
        assert_eq!(
            clamp_tcp_mss_segment(&mut bad_offset_high, 1400),
            Err(RouterError::InvalidHeaderLength)
        );
    }

    #[test]
    fn ignores_non_ip_non_tcp_and_fragments() {
        // ARP frame.
        let mut arp = vec![0u8; ETH_HEADER_LEN + 28];
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut arp, 1400), Ok(false));

        // UDP IPv4 frame.
        let mut udp = ipv4_frame(&make_tcp(0x02, &mss_option(1460)));
        udp[ETH_HEADER_LEN + 9] = 17; // UDP
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut udp, 1400), Ok(false));

        // Non-initial IPv4 fragment.
        let mut frag4 = ipv4_frame(&make_tcp(0x02, &mss_option(1460)));
        frag4[ETH_HEADER_LEN + 6..ETH_HEADER_LEN + 8].copy_from_slice(&0x0001u16.to_be_bytes());
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut frag4, 1400), Ok(false));

        // Non-initial IPv6 fragment.
        let mut tcp = make_tcp(0x02, &mss_option(1460));
        seal_ipv6(&mut tcp);
        // Fragment header: next=TCP, offset non-zero (offset=1 => 0x0008 | M=1).
        let mut frag_payload = Vec::new();
        frag_payload.extend_from_slice(&[IPPROTO_TCP, 0, 0x00, 0x09, 0, 0, 0, 1]);
        frag_payload.extend_from_slice(&tcp);
        let mut frag6 = ipv6_frame(IPPROTO_IPV6_FRAG, &frag_payload);
        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut frag6, 1400), Ok(false));
    }

    #[test]
    fn clamps_through_ipv6_extension_headers() {
        // Hop-by-Hop (8 bytes) + Destination Options (8 bytes) + TCP.
        let mut tcp = make_tcp(0x02, &mss_option(1440));
        seal_ipv6(&mut tcp);
        let mut ext = Vec::new();
        // Hop-by-Hop: next = Destination Options (60), hdr ext len = 0.
        ext.extend_from_slice(&[IPV6_NEXT_DEST_OPTS, 0, 0, 0, 0, 0, 0, 0]);
        // Destination Options: next = TCP, len = 0.
        ext.extend_from_slice(&[IPPROTO_TCP, 0, 0, 0, 0, 0, 0, 0]);
        ext.extend_from_slice(&tcp);
        let mut frame = ipv6_frame(IPV6_NEXT_HOP_BY_HOP, &ext);

        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut frame, 1200), Ok(true));
        let tcp_off = ETH_HEADER_LEN + IPV6_FIXED_HEADER_LEN + 16;
        let clamped = &mut frame[tcp_off..];
        assert_eq!(u16::from_be_bytes([clamped[22], clamped[23]]), 1200);
        assert_eq!(
            u16::from_be_bytes([clamped[16], clamped[17]]),
            checksum::tcp_checksum_ipv6(SRC_IPV6, DST_IPV6, clamped)
        );
    }

    #[test]
    fn clamps_through_first_ipv6_fragment_header() {
        let mut tcp = make_tcp(0x02, &mss_option(1440));
        seal_ipv6(&mut tcp);
        let mut payload = Vec::new();
        // Fragment header with offset 0 and M=1: next=TCP, field=0x0001.
        payload.extend_from_slice(&[IPPROTO_TCP, 0, 0x00, 0x01, 0, 0, 0, 1]);
        payload.extend_from_slice(&tcp);
        let mut frame = ipv6_frame(IPPROTO_IPV6_FRAG, &payload);

        assert_eq!(clamp_tcp_mss_in_eth_frame(&mut frame, 1200), Ok(true));
        let tcp_off = ETH_HEADER_LEN + IPV6_FIXED_HEADER_LEN + 8;
        let clamped = &mut frame[tcp_off..];
        assert_eq!(u16::from_be_bytes([clamped[22], clamped[23]]), 1200);
        assert_eq!(
            u16::from_be_bytes([clamped[16], clamped[17]]),
            checksum::tcp_checksum_ipv6(SRC_IPV6, DST_IPV6, clamped)
        );
    }

    #[test]
    fn rejects_short_ethernet_frame() {
        let mut frame = [0u8; ETH_HEADER_LEN - 1];
        assert_eq!(
            clamp_tcp_mss_in_eth_frame(&mut frame, 1400),
            Err(RouterError::PacketTooShort)
        );
    }

    #[test]
    fn inspect_matches_clamp_results() {
        let max_mss = 1400u16;

        fn check(case: &[u8], max_mss: u16) {
            let inspected = inspect_tcp_mss_in_eth_frame(case, max_mss);
            let mut mutable = case.to_vec();
            let clamped = clamp_tcp_mss_in_eth_frame(&mut mutable, max_mss);
            assert_eq!(inspected, clamped);
            if matches!(clamped, Ok(true)) {
                assert_ne!(mutable, case);
            } else {
                assert_eq!(mutable, case);
            }
        }

        // Non-IP (ARP).
        let mut arp = vec![0u8; ETH_HEADER_LEN + 28];
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        check(&arp, max_mss);

        // IPv4 UDP.
        let mut udp = ipv4_frame(&make_tcp(0x02, &mss_option(1460)));
        udp[ETH_HEADER_LEN + 9] = 17;
        check(&udp, max_mss);

        // IPv4 TCP non-SYN.
        let mut tcp_ack = make_tcp(0x10, &mss_option(1460));
        seal_ipv4(&mut tcp_ack);
        check(&ipv4_frame(&tcp_ack), max_mss);

        // IPv4 TCP SYN needing clamp.
        let mut tcp_syn = make_tcp(0x02, &mss_option(1460));
        seal_ipv4(&mut tcp_syn);
        check(&ipv4_frame(&tcp_syn), max_mss);

        // IPv4 TCP SYN already <= max_mss.
        let mut tcp_ok = make_tcp(0x02, &mss_option(1400));
        seal_ipv4(&mut tcp_ok);
        check(&ipv4_frame(&tcp_ok), max_mss);

        // IPv6 TCP SYN needing clamp.
        let mut tcp6 = make_tcp(0x02, &mss_option(1440));
        seal_ipv6(&mut tcp6);
        check(&ipv6_frame(IPPROTO_TCP, &tcp6), 1280);

        // VLAN-tagged TCP SYN.
        let vlan = wrap_vlan(&ipv4_frame(&tcp_syn), 100);
        check(&vlan, max_mss);

        // Malformed short / invalid-length frames.
        check(&[0u8; ETH_HEADER_LEN - 1], max_mss);
        let mut short_ip = ipv4_frame(&tcp_syn);
        short_ip.truncate(ETH_HEADER_LEN + 10);
        check(&short_ip, max_mss);
        let mut bad_ip_len = ipv4_frame(&tcp_syn);
        bad_ip_len[ETH_HEADER_LEN] = 0x44; // invalid IHL (< 5)
        check(&bad_ip_len, max_mss);
        let mut bad_tcp_off = make_tcp(0x02, &mss_option(1460));
        bad_tcp_off[12] = 0x40;
        check(&ipv4_frame(&bad_tcp_off), max_mss);
        let mut bad_opt = [0u8; 4];
        bad_opt[0] = 4;
        bad_opt[1] = 1;
        let bad_opt_tcp = make_tcp(0x02, &bad_opt);
        check(&ipv4_frame(&bad_opt_tcp), max_mss);
    }

    #[test]
    fn works_with_packet_buf() {
        let tcp = make_tcp(0x02, &mss_option(1460));
        let mut tcp_syn = tcp.clone();
        seal_ipv4(&mut tcp_syn);
        let frame = ipv4_frame(&tcp_syn);
        let mut buf = PacketBuf::from_slice(&frame).unwrap();
        assert_eq!(
            clamp_tcp_mss_in_eth_frame(buf.as_mut_slice(), 1400),
            Ok(true)
        );
        let tcp_off = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
        let clamped = &buf.as_slice()[tcp_off..];
        assert_eq!(u16::from_be_bytes([clamped[22], clamped[23]]), 1400);
        assert_eq!(
            u16::from_be_bytes([clamped[16], clamped[17]]),
            checksum::tcp_checksum_ipv4(SRC_IPV4, DST_IPV4, clamped)
        );
    }
}
