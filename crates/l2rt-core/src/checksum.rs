//! Internet checksum utilities for `no_std` environments.
//!
//! Implements the one's complement 16-bit checksum used by IPv4, TCP, and
//! UDP, plus RFC 1624 incremental checksum updates.

/// Compute the one's complement sum of 16-bit big-endian words.
///
/// An odd trailing byte is padded with a zero byte on the right (treated as
/// the low byte of a 16-bit word). Carries are not folded here; call
/// [`finalize_checksum`] for that.
#[inline]
pub fn ones_complement_sum(data: &[u8]) -> u32 {
    let mut acc: u64 = 0;
    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let x = u64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        acc += (x & 0x0000_FFFF_0000_FFFF) + ((x >> 16) & 0x0000_FFFF_0000_FFFF);
    }
    let mut sum = ((acc >> 32) + (acc & 0xFFFF_FFFF)) as u32;
    let rest = chunks.remainder();
    let mut words = rest.chunks_exact(2);
    for chunk in &mut words {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&byte) = words.remainder().first() {
        sum += (byte as u32) << 8;
    }
    sum
}

/// Fold carries into 16 bits and return the bitwise complement.
#[inline]
pub fn finalize_checksum(mut sum: u32) -> u16 {
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    !(sum as u16)
}

/// Compute the IPv4 header checksum.
#[inline]
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    finalize_checksum(ones_complement_sum(header))
}

/// Compute the TCP checksum for an IPv4 packet, including the IPv4
/// pseudo-header. The existing checksum field at `tcp_segment[16..18]` is
/// treated as zero.
#[inline]
pub fn tcp_checksum_ipv4(src: [u8; 4], dst: [u8; 4], tcp_segment: &[u8]) -> u16 {
    let mut sum = ones_complement_sum(&src);
    sum += ones_complement_sum(&dst);
    // Zero byte + protocol (TCP = 6), then TCP segment length.
    sum += 0x0006u32;
    sum += tcp_segment.len() as u32;

    sum += tcp_segment_sum_without_checksum(tcp_segment);
    finalize_checksum(sum)
}

/// Compute the TCP checksum for an IPv6 packet, including the IPv6
/// pseudo-header. The existing checksum field at `tcp_segment[16..18]` is
/// treated as zero.
#[inline]
pub fn tcp_checksum_ipv6(src: [u8; 16], dst: [u8; 16], tcp_segment: &[u8]) -> u16 {
    let mut sum = ones_complement_sum(&src);
    sum += ones_complement_sum(&dst);
    // 32-bit upper-layer packet length.
    let len = tcp_segment.len() as u32;
    sum += (len >> 16) & 0xFFFF;
    sum += len & 0xFFFF;
    // Three zero bytes followed by the next-header value (TCP = 6).
    sum += 0x0006u32;

    sum += tcp_segment_sum_without_checksum(tcp_segment);
    finalize_checksum(sum)
}

/// Sum the TCP segment while treating bytes 16..18 (the checksum field) as
/// zero.
#[inline]
fn tcp_segment_sum_without_checksum(tcp_segment: &[u8]) -> u32 {
    if tcp_segment.len() <= 16 {
        ones_complement_sum(tcp_segment)
    } else {
        let mut sum = ones_complement_sum(&tcp_segment[..16]);
        if tcp_segment.len() > 18 {
            // Offset 18 is even, so parity/alignment is preserved.
            sum += ones_complement_sum(&tcp_segment[18..]);
        }
        sum
    }
}

/// Incrementally update a 16-bit one's complement checksum after a 16-bit
/// aligned field changes from `old_val` to `new_val` (RFC 1624 Eq. 3).
///
/// `HC' = ~(~HC + ~m + m')`, which matches full recomputation including the
/// `0x0000` / `0xFFFF` one's complement zero edge cases.
#[inline]
pub fn incremental_update_u16(old_checksum: u16, old_val: u16, new_val: u16) -> u16 {
    let sum = (!old_checksum as u32) + (!old_val as u32) + (new_val as u32);
    finalize_checksum(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ones_complement_sum_known_vector() {
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(ones_complement_sum(&data), 0x2ddf0);
        assert_eq!(finalize_checksum(0x2ddf0), 0x220d);
    }

    #[test]
    fn ones_complement_sum_matches_reference_for_many_lengths() {
        fn reference(data: &[u8]) -> u32 {
            let mut sum: u32 = 0;
            let mut i = 0;
            while i + 1 < data.len() {
                sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
                i += 2;
            }
            if i < data.len() {
                sum += (data[i] as u32) << 8;
            }
            sum
        }

        let mut state = 0x1234_5678_9abc_def0u64;
        let mut data = [0u8; 300];
        for byte in data.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        for len in 0..=data.len() {
            assert_eq!(
                ones_complement_sum(&data[..len]),
                reference(&data[..len]),
                "len={len}"
            );
        }
    }

    #[test]
    fn ones_complement_sum_pads_odd_byte_on_right() {
        assert_eq!(ones_complement_sum(&[0x12]), 0x1200);
        assert_eq!(ones_complement_sum(&[0x12, 0x34, 0x56]), 0x1234 + 0x5600);
        assert_eq!(ones_complement_sum(&[]), 0);
    }

    #[test]
    fn finalize_checksum_folds_carries() {
        assert_eq!(finalize_checksum(0x0000), 0xFFFF);
        assert_eq!(finalize_checksum(0xFFFF), 0x0000);
        assert_eq!(finalize_checksum(0x1_0000), 0xFFFE);
        assert_eq!(finalize_checksum(0x1_FFFF), 0xFFFE);
        assert_eq!(finalize_checksum(0x2_FFFD), 0x0000);
    }

    #[test]
    fn ipv4_header_checksum_known_vector() {
        // Standard IPv4 header with checksum field zeroed.
        let header = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(ipv4_header_checksum(&header), 0xb861);
    }

    fn base_tcp_segment() -> [u8; 20] {
        [
            0x12, 0x34, // src port
            0x56, 0x78, // dst port
            0x00, 0x00, 0x00, 0x01, // seq
            0x00, 0x00, 0x00, 0x00, // ack
            0x50, // data offset (5 * 4 = 20)
            0x02, // SYN
            0x72, 0x10, // window
            0x00, 0x00, // checksum placeholder
            0x00, 0x00, // urgent pointer
        ]
    }

    #[test]
    fn incremental_update_rfc1624_example() {
        assert_eq!(incremental_update_u16(0xdd2f, 0x5555, 0x3285), 0x0000);
    }

    #[test]
    fn incremental_update_matches_ipv4_recomputation() {
        let src = [192, 168, 0, 1];
        let dst = [192, 168, 0, 2];
        let cases = [
            (0x05b4u16, 0x0580u16), // 1460 -> 1400
            (1460, 1200),
            (0x0000, 0xffff),
            (0xffff, 0x0000),
            (0x0000, 0x0001),
            (0xffff, 0xfffe),
            (0x1234, 0x1234),
            (0x0001, 0x0000),
            (0x8000, 0x7fff),
        ];

        // Field at offset 18 (urgent pointer) is 16-bit aligned and not used
        // in the checksum computation itself.
        for (old_val, new_val) in cases {
            let mut seg = base_tcp_segment();
            seg[18..20].copy_from_slice(&old_val.to_be_bytes());
            let old_checksum = tcp_checksum_ipv4(src, dst, &seg);
            seg[16..18].copy_from_slice(&old_checksum.to_be_bytes());

            seg[18..20].copy_from_slice(&new_val.to_be_bytes());
            let expected = tcp_checksum_ipv4(src, dst, &seg);
            let updated = incremental_update_u16(old_checksum, old_val, new_val);
            assert_eq!(
                updated, expected,
                "ipv4 old={old_val:#06x} new={new_val:#06x}"
            );
        }
    }

    #[test]
    fn incremental_update_matches_ipv6_recomputation() {
        let src = [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let dst = [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ];
        let cases = [
            (0x05b4u16, 0x0580u16),
            (1460, 1200),
            (0x0000, 0xffff),
            (0xffff, 0x0000),
            (0x0000, 0x0001),
            (0xffff, 0xfffe),
            (0x1234, 0x1234),
            (0x0001, 0x0000),
            (0x8000, 0x7fff),
        ];

        for (old_val, new_val) in cases {
            let mut seg = base_tcp_segment();
            seg[18..20].copy_from_slice(&old_val.to_be_bytes());
            let old_checksum = tcp_checksum_ipv6(src, dst, &seg);
            seg[16..18].copy_from_slice(&old_checksum.to_be_bytes());

            seg[18..20].copy_from_slice(&new_val.to_be_bytes());
            let expected = tcp_checksum_ipv6(src, dst, &seg);
            let updated = incremental_update_u16(old_checksum, old_val, new_val);
            assert_eq!(
                updated, expected,
                "ipv6 old={old_val:#06x} new={new_val:#06x}"
            );
        }
    }

    #[test]
    fn tcp_checksum_ignores_existing_checksum_field() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let mut seg = base_tcp_segment();
        let csum0 = tcp_checksum_ipv4(src, dst, &seg);
        seg[16..18].copy_from_slice(&0xdeadu16.to_be_bytes());
        let csum1 = tcp_checksum_ipv4(src, dst, &seg);
        assert_eq!(csum0, csum1);

        let src6 = [0u8; 16];
        let dst6 = [1u8; 16];
        let mut seg6 = base_tcp_segment();
        let csum6_0 = tcp_checksum_ipv6(src6, dst6, &seg6);
        seg6[16..18].copy_from_slice(&0xbeefu16.to_be_bytes());
        let csum6_1 = tcp_checksum_ipv6(src6, dst6, &seg6);
        assert_eq!(csum6_0, csum6_1);
    }

    #[test]
    fn tcp_checksum_odd_length_payload() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let mut seg = base_tcp_segment().to_vec();
        seg.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
        let csum = tcp_checksum_ipv4(src, dst, &seg);
        // Recompute with the checksum field in place and confirm a valid
        // RFC 1071 verification result of zero.
        seg[16..18].copy_from_slice(&csum.to_be_bytes());
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(seg.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(&seg);
        let sum = ones_complement_sum(&pseudo);
        assert_eq!(finalize_checksum(sum), 0);
    }
}
