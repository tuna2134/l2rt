//! IPv6 Fragmentation & Reassembly (RFC 8200 Section 4.5) for `no_std` environments.
//!
//! Uses fixed-size arrays only: no heap allocation and no `std`.

use crate::types::{
    Ipv6Addr, PacketBuf, RouterError, ETHERTYPE_IPV6, ETH_HEADER_LEN, IPPROTO_IPV6_FRAG,
    IPV6_HEADER_LEN, MAX_PACKET_SIZE,
};

/// Length of the IPv6 Fragment Header (RFC 8200).
pub const IPV6_FRAG_HEADER_LEN: usize = 8;

/// Minimum IPv6 MTU defined by RFC 8200.
pub const MIN_IPV6_MTU: usize = 1280;

/// Maximum number of fragments produced from a single packet.
pub const MAX_FRAGMENTS_PER_PACKET: usize = 16;

/// Maximum number of concurrent reassembly sessions.
pub const MAX_REASSEMBLY_SESSIONS: usize = 16;

/// Maximum reassembled IPv6 payload size.
pub const MAX_REASSEMBLY_PAYLOAD: usize = MAX_PACKET_SIZE - IPV6_HEADER_LEN;

/// Parsed/encoded IPv6 Fragment Header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6FragmentHeader {
    pub next_header: u8,
    /// Fragment offset in 8-byte units (13-bit, max `0x1FFF`).
    pub fragment_offset: u16,
    pub more_fragments: bool,
    pub identification: u32,
}

impl Ipv6FragmentHeader {
    /// Encode the fragment header into its 8-byte wire format.
    #[inline]
    pub fn encode(&self) -> [u8; IPV6_FRAG_HEADER_LEN] {
        let offset_flags =
            ((self.fragment_offset & 0x1FFF) << 3) | u16::from(self.more_fragments);
        let id = self.identification.to_be_bytes();
        [
            self.next_header,
            0,
            (offset_flags >> 8) as u8,
            offset_flags as u8,
            id[0],
            id[1],
            id[2],
            id[3],
        ]
    }

    /// Parse and validate an IPv6 fragment header.
    #[inline]
    pub fn parse(bytes: &[u8]) -> Result<Self, RouterError> {
        if bytes.len() < IPV6_FRAG_HEADER_LEN {
            return Err(RouterError::PacketTooShort);
        }
        let next_header = bytes[0];
        let offset_flags = u16::from_be_bytes([bytes[2], bytes[3]]);
        let fragment_offset = offset_flags >> 3;
        let more_fragments = (offset_flags & 0x0001) != 0;
        let identification = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Ok(Self {
            next_header,
            fragment_offset,
            more_fragments,
            identification,
        })
    }
}

fn fragment_ipv6_with_prefix(
    ipv6_packet: &[u8],
    prefix: &[u8],
    mtu: usize,
    identification: u32,
    out: &mut [PacketBuf; MAX_FRAGMENTS_PER_PACKET],
) -> Result<usize, RouterError> {
    if ipv6_packet.len() < IPV6_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }
    if (ipv6_packet[0] >> 4) != 6 {
        return Err(RouterError::InvalidIpVersion);
    }

    let payload_len = u16::from_be_bytes([ipv6_packet[4], ipv6_packet[5]]) as usize;
    let expected_total = IPV6_HEADER_LEN + payload_len;
    if ipv6_packet.len() < expected_total {
        return Err(RouterError::PacketTooShort);
    }
    if ipv6_packet.len() > expected_total {
        return Err(RouterError::PacketTooLarge);
    }

    let min_fragment_mtu = IPV6_HEADER_LEN + IPV6_FRAG_HEADER_LEN + 8;
    if mtu < min_fragment_mtu {
        return Err(RouterError::MtuTooSmall);
    }

    let prefix_len = prefix.len();
    if ipv6_packet.len() <= mtu {
        let total_len = prefix_len + expected_total;
        if total_len > MAX_PACKET_SIZE {
            return Err(RouterError::PacketTooLarge);
        }
        let buf = &mut out[0];
        buf.data[..prefix_len].copy_from_slice(prefix);
        buf.data[prefix_len..total_len].copy_from_slice(ipv6_packet);
        buf.len = total_len;
        return Ok(1);
    }

    let payload = &ipv6_packet[IPV6_HEADER_LEN..expected_total];
    let max_chunk = ((mtu - IPV6_HEADER_LEN - IPV6_FRAG_HEADER_LEN) / 8) * 8;
    let needed = payload.len().div_ceil(max_chunk);
    if needed > MAX_FRAGMENTS_PER_PACKET {
        return Err(RouterError::BufferFull);
    }

    let original_next_header = ipv6_packet[6];
    let mut offset = 0usize;
    let mut count = 0usize;
    while offset < payload.len() {
        let remaining = payload.len() - offset;
        let chunk_len = remaining.min(max_chunk);
        let chunk = &payload[offset..offset + chunk_len];
        let is_last = offset + chunk_len == payload.len();
        let fragment_len = IPV6_HEADER_LEN + IPV6_FRAG_HEADER_LEN + chunk_len;
        let total_len = prefix_len + fragment_len;
        if total_len > MAX_PACKET_SIZE {
            return Err(RouterError::PacketTooLarge);
        }

        let buf = &mut out[count];
        buf.data[..prefix_len].copy_from_slice(prefix);
        let ipv6_off = prefix_len;
        buf.data[ipv6_off..ipv6_off + IPV6_HEADER_LEN]
            .copy_from_slice(&ipv6_packet[..IPV6_HEADER_LEN]);
        let fragment_payload_len = (IPV6_FRAG_HEADER_LEN + chunk_len) as u16;
        buf.data[ipv6_off + 4..ipv6_off + 6]
            .copy_from_slice(&fragment_payload_len.to_be_bytes());
        buf.data[ipv6_off + 6] = IPPROTO_IPV6_FRAG;

        let frag_header = Ipv6FragmentHeader {
            next_header: original_next_header,
            fragment_offset: (offset / 8) as u16,
            more_fragments: !is_last,
            identification,
        };
        let frag_header_offset = ipv6_off + IPV6_HEADER_LEN;
        buf.data[frag_header_offset..frag_header_offset + IPV6_FRAG_HEADER_LEN]
            .copy_from_slice(&frag_header.encode());

        let chunk_offset = frag_header_offset + IPV6_FRAG_HEADER_LEN;
        buf.data[chunk_offset..chunk_offset + chunk_len].copy_from_slice(chunk);
        buf.len = total_len;
        count += 1;
        offset += chunk_len;
    }

    Ok(count)
}

/// Fragment an IPv6 packet so that each output fragment is at most `mtu` bytes.
pub fn fragment_ipv6_packet(
    ipv6_packet: &[u8],
    mtu: usize,
    identification: u32,
    out: &mut [PacketBuf; MAX_FRAGMENTS_PER_PACKET],
) -> Result<usize, RouterError> {
    fragment_ipv6_with_prefix(ipv6_packet, &[], mtu, identification, out)
}

/// Fragment an Ethernet/IPv6 frame, preserving the Ethernet header on every fragment.
pub fn fragment_eth_ipv6_frame(
    eth_frame: &[u8],
    mtu: usize,
    identification: u32,
    out: &mut [PacketBuf; MAX_FRAGMENTS_PER_PACKET],
) -> Result<usize, RouterError> {
    if eth_frame.len() < ETH_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }
    let ether_type = u16::from_be_bytes([eth_frame[12], eth_frame[13]]);
    if ether_type != ETHERTYPE_IPV6 {
        return Err(RouterError::InvalidEtherType);
    }

    fragment_ipv6_with_prefix(
        &eth_frame[ETH_HEADER_LEN..],
        &eth_frame[..ETH_HEADER_LEN],
        mtu,
        identification,
        out,
    )
}

#[derive(Debug, Clone)]
struct ReassemblySession {
    active: bool,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    identification: u32,
    original_next_header: u8,
    has_first_fragment: bool,
    ipv6_header: [u8; IPV6_HEADER_LEN],
    created_tick: u64,
    total_len: Option<usize>,
    payload: [u8; MAX_REASSEMBLY_PAYLOAD],
    received_bitmap: [u64; 4],
}

const EMPTY_SESSION: ReassemblySession = ReassemblySession {
    active: false,
    src: Ipv6Addr::UNSPECIFIED,
    dst: Ipv6Addr::UNSPECIFIED,
    identification: 0,
    original_next_header: 0,
    has_first_fragment: false,
    ipv6_header: [0u8; IPV6_HEADER_LEN],
    created_tick: 0,
    total_len: None,
    payload: [0u8; MAX_REASSEMBLY_PAYLOAD],
    received_bitmap: [0u64; 4],
};

/// Fixed-size IPv6 fragment reassembly table.
#[derive(Debug, Clone)]
pub struct ReassemblyTable {
    sessions: [ReassemblySession; MAX_REASSEMBLY_SESSIONS],
    timeout_ticks: u64,
}

impl ReassemblyTable {
    /// Create a new reassembly table with the given session timeout in ticks.
    pub const fn new(timeout_ticks: u64) -> Self {
        Self {
            sessions: [EMPTY_SESSION; MAX_REASSEMBLY_SESSIONS],
            timeout_ticks,
        }
    }

    #[inline]
    fn is_expired(timeout_ticks: u64, session: &ReassemblySession, now_tick: u64) -> bool {
        now_tick.saturating_sub(session.created_tick) > timeout_ticks
    }

    fn initialize_session(
        session: &mut ReassemblySession,
        src: Ipv6Addr,
        dst: Ipv6Addr,
        identification: u32,
        now_tick: u64,
    ) {
        session.active = true;
        session.src = src;
        session.dst = dst;
        session.identification = identification;
        session.original_next_header = 0;
        session.has_first_fragment = false;
        // `ipv6_header` is only read once `has_first_fragment` is true, which
        // only happens after the first fragment writes it. `payload` is only
        // read after every 8-byte block covering it has been marked received,
        // which only happens after those bytes have been written.
        session.created_tick = now_tick;
        session.total_len = None;
        session.received_bitmap = [0u64; 4];
    }

    #[inline]
    fn mark_blocks(bitmap: &mut [u64; 4], start_block: usize, end_block: usize) {
        let end_block = end_block.min(255);
        let start_word = start_block / 64;
        let end_word = end_block / 64;
        if start_word > end_word {
            return;
        }
        let start_bit = start_block % 64;
        let end_bit = end_block % 64;
        let end_mask = if end_bit == 63 {
            u64::MAX
        } else {
            (1u64 << (end_bit + 1)) - 1
        };
        if start_word == end_word {
            bitmap[start_word] |= (u64::MAX << start_bit) & end_mask;
            return;
        }
        bitmap[start_word] |= u64::MAX << start_bit;
        for word in &mut bitmap[start_word + 1..end_word] {
            *word = u64::MAX;
        }
        bitmap[end_word] |= end_mask;
    }

    #[inline]
    fn blocks_received(bitmap: &[u64; 4], blocks_needed: usize) -> bool {
        if blocks_needed > 256 {
            return false;
        }
        let full_words = blocks_needed / 64;
        for &word in &bitmap[..full_words] {
            if word != u64::MAX {
                return false;
            }
        }
        let rem = blocks_needed % 64;
        if rem != 0 {
            let mask = (1u64 << rem) - 1;
            if bitmap[full_words] & mask != mask {
                return false;
            }
        }
        true
    }

    /// Insert an IPv6 fragment (or a complete non-fragmented IPv6 packet).
    ///
    /// Returns `Ok(Some(packet))` once a packet is complete, or `Ok(None)` while
    /// more fragments are needed.
    pub fn insert_fragment(
        &mut self,
        ipv6_packet: &[u8],
        now_tick: u64,
    ) -> Result<Option<PacketBuf>, RouterError> {
        let mut out = PacketBuf::new();
        if self.insert_fragment_into(ipv6_packet, now_tick, &mut out)? {
            Ok(Some(out))
        } else {
            Ok(None)
        }
    }

    /// Insert an IPv6 fragment (or a complete non-fragmented IPv6 packet),
    /// writing any completed packet directly into `out`.
    ///
    /// Returns `Ok(true)` once a packet has been written to `out`, or
    /// `Ok(false)` while more fragments are needed.
    pub fn insert_fragment_into(
        &mut self,
        ipv6_packet: &[u8],
        now_tick: u64,
        out: &mut PacketBuf,
    ) -> Result<bool, RouterError> {
        if ipv6_packet.len() < IPV6_HEADER_LEN {
            return Err(RouterError::PacketTooShort);
        }
        if (ipv6_packet[0] >> 4) != 6 {
            return Err(RouterError::InvalidIpVersion);
        }

        let ipv6_payload_len = u16::from_be_bytes([ipv6_packet[4], ipv6_packet[5]]) as usize;
        let ipv6_end = IPV6_HEADER_LEN
            .checked_add(ipv6_payload_len)
            .ok_or(RouterError::PacketTooLarge)?;
        if ipv6_packet.len() < ipv6_end {
            return Err(RouterError::PacketTooShort);
        }
        let ipv6_trimmed = &ipv6_packet[..ipv6_end];

        if ipv6_trimmed[6] != IPPROTO_IPV6_FRAG {
            out.set_from_slice(ipv6_trimmed)?;
            return Ok(true);
        }

        if ipv6_payload_len < IPV6_FRAG_HEADER_LEN {
            return Err(RouterError::PacketTooShort);
        }

        let frag_header = Ipv6FragmentHeader::parse(
            &ipv6_trimmed[IPV6_HEADER_LEN..IPV6_HEADER_LEN + IPV6_FRAG_HEADER_LEN],
        )?;
        let fragment_payload =
            &ipv6_trimmed[IPV6_HEADER_LEN + IPV6_FRAG_HEADER_LEN..];

        if frag_header.more_fragments
            && (fragment_payload.is_empty() || fragment_payload.len() % 8 != 0)
        {
            return Err(RouterError::InvalidHeaderLength);
        }

        let byte_offset = (frag_header.fragment_offset as usize) * 8;
        let frag_len = fragment_payload.len();
        let end = byte_offset
            .checked_add(frag_len)
            .ok_or(RouterError::PacketTooLarge)?;
        if end > MAX_REASSEMBLY_PAYLOAD {
            return Err(RouterError::PacketTooLarge);
        }

        let mut src_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&ipv6_packet[8..24]);
        let src = Ipv6Addr::new(src_bytes);
        let mut dst_bytes = [0u8; 16];
        dst_bytes.copy_from_slice(&ipv6_packet[24..40]);
        let dst = Ipv6Addr::new(dst_bytes);

        // Single pass: expire stale sessions, locate a matching active session,
        // and remember the first slot that is (or becomes) free.
        let timeout_ticks = self.timeout_ticks;
        let mut session_index = None;
        let mut free_index = None;
        for (i, session) in self.sessions.iter_mut().enumerate() {
            if session.active {
                if Self::is_expired(timeout_ticks, session, now_tick) {
                    session.active = false;
                } else if session_index.is_none()
                    && session.src == src
                    && session.dst == dst
                    && session.identification == frag_header.identification
                {
                    session_index = Some(i);
                }
            }
            if !session.active && free_index.is_none() {
                free_index = Some(i);
            }
        }

        let session_index = match session_index {
            Some(i) => i,
            None => match free_index {
                Some(i) => {
                    Self::initialize_session(
                        &mut self.sessions[i],
                        src,
                        dst,
                        frag_header.identification,
                        now_tick,
                    );
                    i
                }
                None => return Err(RouterError::FragmentTableFull),
            },
        };

        {
            let session = &mut self.sessions[session_index];
            session.payload[byte_offset..end].copy_from_slice(fragment_payload);
            if !frag_header.more_fragments && (end & 7) != 0 {
                let pad_end = ((end + 7) & !7).min(MAX_REASSEMBLY_PAYLOAD);
                session.payload[end..pad_end].fill(0);
            }
        }

        if frag_len > 0 {
            let start_block = byte_offset / 8;
            let end_block = (end - 1) / 8;
            let bitmap = &mut self.sessions[session_index].received_bitmap;
            Self::mark_blocks(bitmap, start_block, end_block);
        }

        {
            let session = &mut self.sessions[session_index];
            if byte_offset == 0 {
                session.original_next_header = frag_header.next_header;
                session.has_first_fragment = true;
                session.ipv6_header[..IPV6_HEADER_LEN]
                    .copy_from_slice(&ipv6_trimmed[..IPV6_HEADER_LEN]);
            }
            if !frag_header.more_fragments {
                session.total_len = Some(end);
            }
        }

        let total_len = self.sessions[session_index].total_len;
        let has_first = self.sessions[session_index].has_first_fragment;
        if let (Some(total_len), true) = (total_len, has_first) {
            let blocks_needed = total_len.div_ceil(8);
            let complete = Self::blocks_received(
                &self.sessions[session_index].received_bitmap,
                blocks_needed,
            );

            if complete {
                if total_len > MAX_REASSEMBLY_PAYLOAD {
                    return Err(RouterError::PacketTooLarge);
                }
                {
                    let session = &self.sessions[session_index];
                    out.data[..IPV6_HEADER_LEN].copy_from_slice(&session.ipv6_header);
                    out.data[4..6].copy_from_slice(&(total_len as u16).to_be_bytes());
                    out.data[6] = session.original_next_header;
                    out.data[IPV6_HEADER_LEN..IPV6_HEADER_LEN + total_len]
                        .copy_from_slice(&session.payload[..total_len]);
                    out.len = IPV6_HEADER_LEN + total_len;
                }
                self.sessions[session_index].active = false;
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Expire inactive sessions whose age exceeds the configured timeout.
    pub fn expire(&mut self, now_tick: u64) -> usize {
        let mut removed = 0usize;
        for session in self.sessions.iter_mut() {
            if session.active && Self::is_expired(self.timeout_ticks, session, now_tick) {
                session.active = false;
                removed += 1;
            }
        }
        removed
    }

    /// Number of currently active reassembly sessions.
    pub fn active_sessions(&self) -> usize {
        self.sessions.iter().filter(|session| session.active).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::IPPROTO_TCP;

    const SRC: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    const DST: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);

    fn build_ipv6_packet(next_header: u8, payload: &[u8]) -> std::vec::Vec<u8> {
        let mut packet = std::vec![0u8; IPV6_HEADER_LEN + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[6] = next_header;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&SRC.0);
        packet[24..40].copy_from_slice(&DST.0);
        packet[40..].copy_from_slice(payload);
        packet
    }

    fn build_eth_frame(ipv6_packet: &[u8]) -> std::vec::Vec<u8> {
        let mut frame = std::vec![0u8; ETH_HEADER_LEN + ipv6_packet.len()];
        frame[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
        frame[14..].copy_from_slice(ipv6_packet);
        frame
    }

    #[test]
    fn fragment_header_encode_and_parse_roundtrip() {
        let header = Ipv6FragmentHeader {
            next_header: IPPROTO_TCP,
            fragment_offset: 0x1234,
            more_fragments: true,
            identification: 0xDEAD_BEEF,
        };
        let encoded = header.encode();
        assert_eq!(encoded, [6, 0, 0x91, 0xA1, 0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(Ipv6FragmentHeader::parse(&encoded).unwrap(), header);

        let max_offset = Ipv6FragmentHeader {
            next_header: 17,
            fragment_offset: 0x1FFF,
            more_fragments: true,
            identification: 0x0102_0304,
        };
        assert_eq!(max_offset.encode(), [17, 0, 0xFF, 0xF9, 1, 2, 3, 4]);
        assert_eq!(
            Ipv6FragmentHeader::parse(&max_offset.encode()).unwrap(),
            max_offset
        );

        assert_eq!(
            Ipv6FragmentHeader::parse(&[0u8; IPV6_FRAG_HEADER_LEN - 1]),
            Err(RouterError::PacketTooShort)
        );
    }

    #[test]
    fn no_fragment_packet_passes_through() {
        let original = build_ipv6_packet(IPPROTO_TCP, &[0xAB; 20]);
        let mut out = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
        let count = fragment_ipv6_packet(&original, 1280, 42, &mut out).unwrap();
        assert_eq!(count, 1);
        assert_eq!(out[0].as_slice(), original.as_slice());

        let mut table = ReassemblyTable::new(100);
        let result = table
            .insert_fragment(&original, 1)
            .unwrap()
            .expect("non-fragmented packet should pass through");
        assert_eq!(result.as_slice(), original.as_slice());
        assert_eq!(table.active_sessions(), 0);
    }

    #[test]
    fn fragments_and_reassembles_in_order() {
        let payload: std::vec::Vec<u8> = (0..200u8).collect();
        let original = build_ipv6_packet(IPPROTO_TCP, &payload);
        let mut out = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
        let count = fragment_ipv6_packet(&original, 80, 0x1122_3344, &mut out).unwrap();
        assert_eq!(count, 7); // max_chunk = 32 bytes

        for i in 0..count {
            let fragment = out[i].as_slice();
            assert!(fragment.len() <= 80);
            assert_eq!(fragment[0] >> 4, 6);
            assert_eq!(fragment[6], IPPROTO_IPV6_FRAG);
            let frag_payload_len = u16::from_be_bytes([fragment[4], fragment[5]]) as usize;
            assert_eq!(frag_payload_len + IPV6_HEADER_LEN, fragment.len());
            let frag_header =
                Ipv6FragmentHeader::parse(&fragment[IPV6_HEADER_LEN..IPV6_HEADER_LEN + 8])
                    .unwrap();
            assert_eq!(frag_header.next_header, IPPROTO_TCP);
            assert_eq!(frag_header.identification, 0x1122_3344);
            assert_eq!(frag_header.fragment_offset as usize * 8, i * 32);
            assert_eq!(frag_header.more_fragments, i + 1 != count);
        }

        let mut table = ReassemblyTable::new(100);
        for i in 0..count {
            let result = table.insert_fragment(out[i].as_slice(), 10 + i as u64).unwrap();
            if i + 1 == count {
                let reassembled = result.unwrap();
                assert_eq!(reassembled.as_slice(), original.as_slice());
            } else {
                assert!(result.is_none());
            }
        }
        assert_eq!(table.active_sessions(), 0);
    }

    #[test]
    fn reassembles_out_of_order_fragments() {
        let payload: std::vec::Vec<u8> = (0..150u8).map(|b| b.wrapping_mul(3)).collect();
        let original = build_ipv6_packet(IPPROTO_TCP, &payload);
        let mut out = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
        let count = fragment_ipv6_packet(&original, 80, 0xCAFE_BABE, &mut out).unwrap();
        assert_eq!(count, 5); // 150 / 32 -> 5 fragments

        let order = [2usize, 0, 4, 1, 3];
        let mut table = ReassemblyTable::new(1000);
        let mut reassembled = None;
        for (n, &i) in order.iter().enumerate() {
            let result = table
                .insert_fragment(out[i].as_slice(), 20 + n as u64)
                .unwrap();
            if let Some(packet) = result {
                reassembled = Some(packet);
            }
        }
        let reassembled = reassembled.expect("all fragments arrived");
        assert_eq!(reassembled.as_slice(), original.as_slice());
        assert_eq!(table.active_sessions(), 0);
    }

    #[test]
    fn eth_ipv6_fragment_and_reassemble_roundtrip() {
        let payload: std::vec::Vec<u8> = (0..100u8).collect();
        let original = build_ipv6_packet(IPPROTO_TCP, &payload);
        let eth_frame = build_eth_frame(&original);
        let mut out = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
        let count = fragment_eth_ipv6_frame(&eth_frame, 72, 0x5566_7788, &mut out).unwrap();
        assert!(count > 1);

        let mut table = ReassemblyTable::new(100);
        let mut reassembled = None;
        for i in 0..count {
            let frame = out[i].as_slice();
            assert_eq!(&frame[..ETH_HEADER_LEN], &eth_frame[..ETH_HEADER_LEN]);
            let ipv6_fragment = &frame[ETH_HEADER_LEN..];
            assert_eq!(ipv6_fragment[6], IPPROTO_IPV6_FRAG);
            if let Some(packet) = table.insert_fragment(ipv6_fragment, 1 + i as u64).unwrap() {
                reassembled = Some(packet);
            }
        }
        assert_eq!(reassembled.unwrap().as_slice(), original.as_slice());
        assert_eq!(table.active_sessions(), 0);
    }

    #[test]
    fn session_timeout_expires() {
        let payload: std::vec::Vec<u8> = std::vec![0x11; 64];
        let original = build_ipv6_packet(IPPROTO_TCP, &payload);
        let mut out = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
        let count = fragment_ipv6_packet(&original, 56, 0x0102_0304, &mut out).unwrap();
        assert_eq!(count, 8); // max_chunk = 8 bytes

        let mut table = ReassemblyTable::new(10);
        assert!(table.insert_fragment(out[0].as_slice(), 5).unwrap().is_none());
        assert_eq!(table.active_sessions(), 1);

        // Age == timeout is still valid.
        assert_eq!(table.expire(15), 0);
        assert_eq!(table.active_sessions(), 1);

        // Age > timeout expires the session.
        assert_eq!(table.expire(16), 1);
        assert_eq!(table.active_sessions(), 0);
    }

    #[test]
    fn non_8_byte_aligned_last_fragment_reassembles() {
        let payload: std::vec::Vec<u8> = (0..20u8).collect();
        let original = build_ipv6_packet(IPPROTO_TCP, &payload);
        let mut out = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];

        // Minimum supported fragmentation MTU is 56 bytes; payload 20 splits 8+8+4.
        let count = fragment_ipv6_packet(&original, 56, 0x9988_7766, &mut out).unwrap();
        assert_eq!(count, 3);
        let last_header =
            Ipv6FragmentHeader::parse(&out[2].as_slice()[IPV6_HEADER_LEN..IPV6_HEADER_LEN + 8])
                .unwrap();
        assert!(!last_header.more_fragments);
        assert_eq!(last_header.fragment_offset, 2);
        assert_eq!(out[2].len, IPV6_HEADER_LEN + IPV6_FRAG_HEADER_LEN + 4);

        let mut table = ReassemblyTable::new(100);
        assert!(table.insert_fragment(out[0].as_slice(), 1).unwrap().is_none());
        assert!(table.insert_fragment(out[1].as_slice(), 2).unwrap().is_none());
        let reassembled = table
            .insert_fragment(out[2].as_slice(), 3)
            .unwrap()
            .expect("last fragment should complete reassembly");
        assert_eq!(reassembled.as_slice(), original.as_slice());
    }

    #[test]
    fn invalid_non_last_fragment_length_rejected() {
        let mut table = ReassemblyTable::new(100);

        // Non-final fragment with payload length not divisible by 8.
        let mut bad_len =
            build_ipv6_packet(IPPROTO_IPV6_FRAG, &[0u8; IPV6_FRAG_HEADER_LEN + 7]);
        let bad_header = Ipv6FragmentHeader {
            next_header: IPPROTO_TCP,
            fragment_offset: 0,
            more_fragments: true,
            identification: 7,
        };
        bad_len[IPV6_HEADER_LEN..IPV6_HEADER_LEN + 8].copy_from_slice(&bad_header.encode());
        assert_eq!(
            table.insert_fragment(&bad_len, 1).err(),
            Some(RouterError::InvalidHeaderLength)
        );

        // Non-final fragment with zero payload length.
        let mut empty = build_ipv6_packet(IPPROTO_IPV6_FRAG, &[0u8; IPV6_FRAG_HEADER_LEN]);
        empty[IPV6_HEADER_LEN..IPV6_HEADER_LEN + 8].copy_from_slice(&bad_header.encode());
        assert_eq!(
            table.insert_fragment(&empty, 1).err(),
            Some(RouterError::InvalidHeaderLength)
        );
        assert_eq!(table.active_sessions(), 0);
    }

    #[test]
    fn mtu_too_small_rejected() {
        let original = build_ipv6_packet(IPPROTO_TCP, &[0x22; 128]);
        let mut out = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
        assert_eq!(
            fragment_ipv6_packet(&original, 55, 1, &mut out),
            Err(RouterError::MtuTooSmall)
        );

        let eth_frame = build_eth_frame(&original);
        assert_eq!(
            fragment_eth_ipv6_frame(&eth_frame, 55, 1, &mut out),
            Err(RouterError::MtuTooSmall)
        );
    }

    #[test]
    fn ethernet_header_and_type_validation() {
        let original = build_ipv6_packet(IPPROTO_TCP, &[0x33; 40]);
        let eth_frame = build_eth_frame(&original);
        let mut out = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];

        assert_eq!(
            fragment_eth_ipv6_frame(&eth_frame[..ETH_HEADER_LEN - 1], 1280, 1, &mut out),
            Err(RouterError::PacketTooShort)
        );

        let mut bad_eth = eth_frame.clone();
        bad_eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        assert_eq!(
            fragment_eth_ipv6_frame(&bad_eth, 1280, 1, &mut out),
            Err(RouterError::InvalidEtherType)
        );
    }

    #[test]
    fn too_many_fragments_returns_buffer_full() {
        let original = build_ipv6_packet(IPPROTO_TCP, &[0x44; 200]);
        let mut out = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
        // max_chunk = 8 bytes -> 25 fragments > MAX_FRAGMENTS_PER_PACKET.
        assert_eq!(
            fragment_ipv6_packet(&original, 60, 1, &mut out),
            Err(RouterError::BufferFull)
        );
    }

    #[test]
    fn table_full_and_slot_reuse() {
        let payload: std::vec::Vec<u8> = std::vec![0x55; 24];
        let original = build_ipv6_packet(IPPROTO_TCP, &payload);
        let mut out = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
        let count = fragment_ipv6_packet(&original, 56, 999, &mut out).unwrap();
        assert!(count > 1);
        let first_fragment = out[0].as_slice();

        let mut table = ReassemblyTable::new(10);
        for i in 0..MAX_REASSEMBLY_SESSIONS {
            let mut fragment = first_fragment.to_vec();
            // Vary source address to create distinct sessions with same identification.
            fragment[8..24].copy_from_slice(
                &Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, i as u16 + 2]).0,
            );
            assert!(table.insert_fragment(&fragment, 1).unwrap().is_none());
        }
        assert_eq!(table.active_sessions(), MAX_REASSEMBLY_SESSIONS);

        let extra = first_fragment.to_vec();
        assert_eq!(
            table.insert_fragment(&extra, 2).err(),
            Some(RouterError::FragmentTableFull)
        );

        // Expiring sessions frees slots for new fragments.
        assert_eq!(table.expire(12), MAX_REASSEMBLY_SESSIONS);
        assert_eq!(table.active_sessions(), 0);
        assert!(table.insert_fragment(&extra, 13).unwrap().is_none());
        assert_eq!(table.active_sessions(), 1);
    }

    #[test]
    fn insert_fragment_trims_trailing_ethernet_padding() {
        let payload: std::vec::Vec<u8> = (0..20u8).collect();
        let original = build_ipv6_packet(IPPROTO_TCP, &payload);
        let mut out = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
        let count = fragment_ipv6_packet(&original, 56, 0x1357_2468, &mut out).unwrap();
        assert_eq!(count, 3);

        let mut table = ReassemblyTable::new(100);
        for i in 0..count {
            let mut padded = out[i].as_slice().to_vec();
            padded.extend_from_slice(&[0x00; 12]); // trailing Ethernet padding
            let res = table.insert_fragment(&padded, 1 + i as u64).unwrap();
            if i + 1 == count {
                assert_eq!(res.unwrap().as_slice(), original.as_slice());
            } else {
                assert!(res.is_none());
            }
        }
    }

    #[test]
    fn wordwise_bitmap_edge_cases() {
        let max_blocks = MAX_REASSEMBLY_PAYLOAD.div_ceil(8);
        assert_eq!(max_blocks, 251);
        for blocks_needed in [1usize, 63, 64, 65, 200, max_blocks] {
            let mut bitmap = [0u64; 4];
            ReassemblyTable::mark_blocks(&mut bitmap, 0, blocks_needed - 1);
            assert!(
                ReassemblyTable::blocks_received(&bitmap, blocks_needed),
                "blocks_needed={blocks_needed}"
            );
            // Clearing the final block must make the check fail.
            let last_block = blocks_needed - 1;
            bitmap[last_block / 64] &= !(1u64 << (last_block % 64));
            assert!(
                !ReassemblyTable::blocks_received(&bitmap, blocks_needed),
                "missing last block for blocks_needed={blocks_needed}"
            );
        }

        // Partial ranges within one word and crossing word boundaries.
        let mut bitmap = [0u64; 4];
        ReassemblyTable::mark_blocks(&mut bitmap, 3, 70);
        assert_eq!(bitmap[0], u64::MAX << 3);
        assert_eq!(bitmap[1], (1u64 << 7) - 1);
        assert_eq!(bitmap[2], 0);
    }

    #[test]
    fn reassembly_payload_bounds_are_enforced() {
        let mut table = ReassemblyTable::new(100);
        // Maximum offset (0x1FFF * 8 = 65528) with payload exceeds buffer.
        let mut packet = build_ipv6_packet(IPPROTO_IPV6_FRAG, &[0u8; 8]);
        let header = Ipv6FragmentHeader {
            next_header: IPPROTO_TCP,
            fragment_offset: 0x1FFF,
            more_fragments: false,
            identification: 5,
        };
        packet[IPV6_HEADER_LEN..IPV6_HEADER_LEN + 8].copy_from_slice(&header.encode());
        assert_eq!(
            table.insert_fragment(&packet, 1).err(),
            Some(RouterError::PacketTooLarge)
        );
    }
}
