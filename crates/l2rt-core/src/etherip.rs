//! EtherIP over IPv6 (RFC 3378) for `no_std` environments.

use crate::types::{
    Ipv6Addr, MacAddr, PacketBuf, RouterError, ETHERTYPE_IPV6, ETH_HEADER_LEN, IPPROTO_ETHERIP,
    IPV6_HEADER_LEN, MAX_PACKET_SIZE,
};

/// Length of the EtherIP header (Version/Reserved fields).
pub const ETHERIP_HEADER_LEN: usize = 2;

/// EtherIP protocol version defined by RFC 3378.
pub const ETHERIP_VERSION: u8 = 3;

/// Fixed two-byte EtherIP header: 4-bit version followed by 12 reserved bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EtherIpHeader {
    pub version: u8,
    pub reserved: u16,
}

impl EtherIpHeader {
    /// Encode the header into its two-byte wire format.
    #[inline]
    pub fn encode(&self) -> [u8; ETHERIP_HEADER_LEN] {
        let word = ((self.version as u16 & 0x0F) << 12) | (self.reserved & 0x0FFF);
        [(word >> 8) as u8, word as u8]
    }

    /// Parse and validate a two-byte EtherIP header.
    #[inline]
    pub fn parse(bytes: &[u8]) -> Result<Self, RouterError> {
        if bytes.len() < ETHERIP_HEADER_LEN {
            return Err(RouterError::PacketTooShort);
        }
        let word = u16::from_be_bytes([bytes[0], bytes[1]]);
        let version = (word >> 12) as u8;
        let reserved = word & 0x0FFF;
        if version != ETHERIP_VERSION || reserved != 0 {
            return Err(RouterError::InvalidEtherIpVersion);
        }
        Ok(Self { version, reserved })
    }
}

/// Configuration for an IPv6 EtherIP tunnel endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EtherIpTunnelConfig {
    pub local_ipv6: Ipv6Addr,
    pub remote_ipv6: Ipv6Addr,
    pub local_mac: MacAddr,
    pub remote_mac: MacAddr,
    pub hop_limit: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
}

impl EtherIpTunnelConfig {
    /// Create a tunnel configuration with default IPv6 header fields.
    #[inline]
    pub const fn new(
        local_ipv6: Ipv6Addr,
        remote_ipv6: Ipv6Addr,
        local_mac: MacAddr,
        remote_mac: MacAddr,
    ) -> Self {
        Self {
            local_ipv6,
            remote_ipv6,
            local_mac,
            remote_mac,
            hop_limit: 64,
            traffic_class: 0,
            flow_label: 0,
        }
    }
}

/// Result of decapsulating an EtherIP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecapsulatedEtherIp<'a> {
    pub src_ipv6: Ipv6Addr,
    pub dst_ipv6: Ipv6Addr,
    pub inner_frame: &'a [u8],
}

/// Encapsulate an inner Ethernet frame in an outer Ethernet/IPv6/EtherIP packet.
pub fn encapsulate_ipv6(
    inner_eth_frame: &[u8],
    cfg: &EtherIpTunnelConfig,
) -> Result<PacketBuf, RouterError> {
    let mut buf = PacketBuf::new();
    encapsulate_ipv6_into(inner_eth_frame, cfg, &mut buf)?;
    Ok(buf)
}

/// Encapsulate an inner Ethernet frame directly into `out`.
pub fn encapsulate_ipv6_into(
    inner_eth_frame: &[u8],
    cfg: &EtherIpTunnelConfig,
    out: &mut PacketBuf,
) -> Result<(), RouterError> {
    if inner_eth_frame.len() < ETH_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let payload_len = ETHERIP_HEADER_LEN
        .checked_add(inner_eth_frame.len())
        .ok_or(RouterError::PacketTooLarge)?;
    if payload_len > u16::MAX as usize {
        return Err(RouterError::PacketTooLarge);
    }

    let total_len = ETH_HEADER_LEN
        .checked_add(IPV6_HEADER_LEN)
        .and_then(|n| n.checked_add(payload_len))
        .ok_or(RouterError::PacketTooLarge)?;
    if total_len > MAX_PACKET_SIZE {
        return Err(RouterError::PacketTooLarge);
    }

    let data = &mut out.data;

    // Outer Ethernet header.
    data[0..6].copy_from_slice(&cfg.remote_mac.0);
    data[6..12].copy_from_slice(&cfg.local_mac.0);
    data[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

    // Outer IPv6 fixed header.
    let ipv6 = &mut data[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV6_HEADER_LEN];
    let version_tc_flow = ((6u32 & 0x0F) << 28)
        | ((cfg.traffic_class as u32 & 0xFF) << 20)
        | (cfg.flow_label & 0x000F_FFFF);
    ipv6[0..4].copy_from_slice(&version_tc_flow.to_be_bytes());
    ipv6[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    ipv6[6] = IPPROTO_ETHERIP;
    ipv6[7] = cfg.hop_limit;
    ipv6[8..24].copy_from_slice(&cfg.local_ipv6.0);
    ipv6[24..40].copy_from_slice(&cfg.remote_ipv6.0);

    // EtherIP header (version in the high nibble, reserved bits zero).
    let etherip_offset = ETH_HEADER_LEN + IPV6_HEADER_LEN;
    data[etherip_offset] = ETHERIP_VERSION << 4;
    data[etherip_offset + 1] = 0;

    // Inner Ethernet frame.
    let inner_offset = etherip_offset + ETHERIP_HEADER_LEN;
    data[inner_offset..inner_offset + inner_eth_frame.len()].copy_from_slice(inner_eth_frame);

    out.len = total_len;
    Ok(())
}

/// Decapsulate an IPv6 packet carrying an EtherIP payload.
pub fn decapsulate_ipv6_packet<'a>(
    ipv6_packet: &'a [u8],
    expected_local: Option<Ipv6Addr>,
    expected_remote: Option<Ipv6Addr>,
) -> Result<DecapsulatedEtherIp<'a>, RouterError> {
    if ipv6_packet.len() < IPV6_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let version = ipv6_packet[0] >> 4;
    if version != 6 {
        return Err(RouterError::InvalidIpVersion);
    }

    if ipv6_packet[6] != IPPROTO_ETHERIP {
        return Err(RouterError::InvalidProtocol);
    }

    let payload_len = u16::from_be_bytes([ipv6_packet[4], ipv6_packet[5]]) as usize;
    if payload_len < ETHERIP_HEADER_LEN + ETH_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let packet_end = IPV6_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(RouterError::PacketTooLarge)?;
    if ipv6_packet.len() < packet_end {
        return Err(RouterError::PacketTooShort);
    }

    if let Some(local) = expected_local {
        if ipv6_packet[24..40] != local.0[..] {
            return Err(RouterError::AddressMismatch);
        }
    }
    if let Some(remote) = expected_remote {
        if ipv6_packet[8..24] != remote.0[..] {
            return Err(RouterError::AddressMismatch);
        }
    }

    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&ipv6_packet[8..24]);
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&ipv6_packet[24..40]);
    let src_ipv6 = Ipv6Addr::new(src_bytes);
    let dst_ipv6 = Ipv6Addr::new(dst_bytes);

    let payload = &ipv6_packet[IPV6_HEADER_LEN..packet_end];
    let _header = EtherIpHeader::parse(&payload[..ETHERIP_HEADER_LEN])?;

    let inner_frame = &payload[ETHERIP_HEADER_LEN..];
    Ok(DecapsulatedEtherIp {
        src_ipv6,
        dst_ipv6,
        inner_frame,
    })
}

/// Decapsulate an outer Ethernet/IPv6 packet carrying an EtherIP payload.
pub fn decapsulate_ipv6<'a>(
    outer_eth_frame: &'a [u8],
    expected_local: Option<Ipv6Addr>,
    expected_remote: Option<Ipv6Addr>,
) -> Result<DecapsulatedEtherIp<'a>, RouterError> {
    if outer_eth_frame.len() < ETH_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let ether_type = u16::from_be_bytes([outer_eth_frame[12], outer_eth_frame[13]]);
    if ether_type != ETHERTYPE_IPV6 {
        return Err(RouterError::InvalidEtherType);
    }

    decapsulate_ipv6_packet(
        &outer_eth_frame[ETH_HEADER_LEN..],
        expected_local,
        expected_remote,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ETHERTYPE_IPV4, IPPROTO_TCP};

    const LOCAL_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    const REMOTE_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    const LOCAL_IP: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    const REMOTE_IP: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
    const OTHER_IP: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 3]);

    fn test_config() -> EtherIpTunnelConfig {
        EtherIpTunnelConfig::new(LOCAL_IP, REMOTE_IP, LOCAL_MAC, REMOTE_MAC)
    }

    fn inner_frame() -> [u8; 14 + 4] {
        [
            // Destination MAC
            0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // Source MAC
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // IPv4 EtherType + payload
            0x08, 0x00, 0xde, 0xad, 0xbe, 0xef,
        ]
    }

    #[test]
    fn etherip_header_encodes_and_parses() {
        let header = EtherIpHeader {
            version: ETHERIP_VERSION,
            reserved: 0,
        };
        assert_eq!(header.encode(), [0x30, 0x00]);
        assert_eq!(EtherIpHeader::parse(&[0x30, 0x00]).unwrap(), header);
    }

    #[test]
    fn etherip_header_rejects_invalid_version_and_reserved() {
        assert_eq!(
            EtherIpHeader::parse(&[0x40, 0x00]),
            Err(RouterError::InvalidEtherIpVersion)
        );
        assert_eq!(
            EtherIpHeader::parse(&[0x30, 0x01]),
            Err(RouterError::InvalidEtherIpVersion)
        );
        assert_eq!(
            EtherIpHeader::parse(&[0x30]),
            Err(RouterError::PacketTooShort)
        );
    }

    #[test]
    fn tunnel_config_defaults() {
        let cfg = test_config();
        assert_eq!(cfg.hop_limit, 64);
        assert_eq!(cfg.traffic_class, 0);
        assert_eq!(cfg.flow_label, 0);
    }

    #[test]
    fn roundtrip_encapsulate_and_decapsulate() {
        let cfg = test_config();
        let inner = inner_frame();
        let packet = encapsulate_ipv6(&inner, &cfg).unwrap();

        // Outer Ethernet header checks.
        assert_eq!(&packet.as_slice()[0..6], &REMOTE_MAC.0);
        assert_eq!(&packet.as_slice()[6..12], &LOCAL_MAC.0);
        assert_eq!(&packet.as_slice()[12..14], &ETHERTYPE_IPV6.to_be_bytes());

        // Outer IPv6 header checks.
        let ipv6 = &packet.as_slice()[ETH_HEADER_LEN..];
        assert_eq!(ipv6[0] >> 4, 6);
        assert_eq!(ipv6[6], IPPROTO_ETHERIP);
        assert_eq!(ipv6[7], 64);
        assert_eq!(
            u16::from_be_bytes([ipv6[4], ipv6[5]]) as usize,
            ETHERIP_HEADER_LEN + inner.len()
        );
        assert_eq!(&ipv6[8..24], &LOCAL_IP.0);
        assert_eq!(&ipv6[24..40], &REMOTE_IP.0);
        assert_eq!(&ipv6[40..42], &[0x30, 0x00]);
        assert_eq!(packet.len, ETH_HEADER_LEN + IPV6_HEADER_LEN + 2 + inner.len());

        let decap = decapsulate_ipv6(packet.as_slice(), Some(REMOTE_IP), Some(LOCAL_IP)).unwrap();
        assert_eq!(decap.src_ipv6, LOCAL_IP);
        assert_eq!(decap.dst_ipv6, REMOTE_IP);
        assert_eq!(decap.inner_frame, &inner);

        // Also decapsulate from the raw IPv6 packet.
        let decap_raw =
            decapsulate_ipv6_packet(&packet.as_slice()[ETH_HEADER_LEN..], None, None).unwrap();
        assert_eq!(decap_raw.inner_frame, &inner);
    }

    #[test]
    fn traffic_class_and_flow_label_are_encoded() {
        let mut cfg = test_config();
        cfg.traffic_class = 0xAB;
        cfg.flow_label = 0x12345;
        cfg.hop_limit = 32;
        let inner = inner_frame();
        let packet = encapsulate_ipv6(&inner, &cfg).unwrap();
        let ipv6 = &packet.as_slice()[ETH_HEADER_LEN..];
        let first_word = u32::from_be_bytes([ipv6[0], ipv6[1], ipv6[2], ipv6[3]]);
        assert_eq!(first_word >> 28, 6);
        assert_eq!((first_word >> 20) & 0xFF, 0xAB);
        assert_eq!(first_word & 0x000F_FFFF, 0x12345);
        assert_eq!(ipv6[7], 32);
    }

    #[test]
    fn encapsulate_rejects_short_inner_frame() {
        let cfg = test_config();
        assert_eq!(
            encapsulate_ipv6(&[0u8; ETH_HEADER_LEN - 1], &cfg).err(),
            Some(RouterError::PacketTooShort)
        );
    }

    #[test]
    fn encapsulate_rejects_oversized_frame() {
        let cfg = test_config();
        let max_inner = MAX_PACKET_SIZE - ETH_HEADER_LEN - IPV6_HEADER_LEN - ETHERIP_HEADER_LEN;
        let too_large = vec![0u8; max_inner + 1];
        assert_eq!(
            encapsulate_ipv6(&too_large, &cfg).err(),
            Some(RouterError::PacketTooLarge)
        );
    }

    #[test]
    fn decapsulate_rejects_short_outer_ethernet() {
        let result = decapsulate_ipv6(&[0u8; ETH_HEADER_LEN - 1], None, None);
        assert_eq!(result, Err(RouterError::PacketTooShort));
    }

    #[test]
    fn decapsulate_rejects_non_ipv6_ethertype() {
        let cfg = test_config();
        let inner = inner_frame();
        let packet = encapsulate_ipv6(&inner, &cfg).unwrap();
        let mut bytes = packet.as_slice().to_vec();
        bytes[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        assert_eq!(
            decapsulate_ipv6(&bytes, None, None),
            Err(RouterError::InvalidEtherType)
        );
    }

    #[test]
    fn decapsulate_rejects_short_ipv6_packet() {
        assert_eq!(
            decapsulate_ipv6_packet(&[0u8; IPV6_HEADER_LEN - 1], None, None),
            Err(RouterError::PacketTooShort)
        );
    }

    #[test]
    fn decapsulate_rejects_invalid_ip_version() {
        let cfg = test_config();
        let inner = inner_frame();
        let packet = encapsulate_ipv6(&inner, &cfg).unwrap();
        let mut bytes = packet.as_slice()[ETH_HEADER_LEN..].to_vec();
        bytes[0] = (4u8 << 4) | (bytes[0] & 0x0F);
        assert_eq!(
            decapsulate_ipv6_packet(&bytes, None, None),
            Err(RouterError::InvalidIpVersion)
        );
    }

    #[test]
    fn decapsulate_rejects_invalid_protocol() {
        let cfg = test_config();
        let inner = inner_frame();
        let packet = encapsulate_ipv6(&inner, &cfg).unwrap();
        let mut bytes = packet.as_slice()[ETH_HEADER_LEN..].to_vec();
        bytes[6] = IPPROTO_TCP;
        assert_eq!(
            decapsulate_ipv6_packet(&bytes, None, None),
            Err(RouterError::InvalidProtocol)
        );
    }

    #[test]
    fn decapsulate_rejects_invalid_etherip_version_and_reserved() {
        let cfg = test_config();
        let inner = inner_frame();
        let packet = encapsulate_ipv6(&inner, &cfg).unwrap();
        let ipv6 = &packet.as_slice()[ETH_HEADER_LEN..];

        let mut bad_version = ipv6.to_vec();
        bad_version[IPV6_HEADER_LEN] = 0x40;
        assert_eq!(
            decapsulate_ipv6_packet(&bad_version, None, None),
            Err(RouterError::InvalidEtherIpVersion)
        );

        let mut bad_reserved = ipv6.to_vec();
        bad_reserved[IPV6_HEADER_LEN + 1] = 0x01;
        assert_eq!(
            decapsulate_ipv6_packet(&bad_reserved, None, None),
            Err(RouterError::InvalidEtherIpVersion)
        );
    }

    #[test]
    fn decapsulate_rejects_truncated_payload() {
        let cfg = test_config();
        let inner = inner_frame();
        let packet = encapsulate_ipv6(&inner, &cfg).unwrap();
        let truncated = &packet.as_slice()[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV6_HEADER_LEN + 2];
        assert_eq!(
            decapsulate_ipv6_packet(truncated, None, None),
            Err(RouterError::PacketTooShort)
        );
    }

    #[test]
    fn decapsulate_rejects_payload_too_short_for_inner_ethernet() {
        let cfg = test_config();
        let inner = inner_frame();
        let packet = encapsulate_ipv6(&inner, &cfg).unwrap();
        let mut bytes = packet.as_slice()[ETH_HEADER_LEN..].to_vec();
        // Set IPv6 payload_len to less than EtherIP header + Ethernet header.
        bytes[4..6].copy_from_slice(&((ETHERIP_HEADER_LEN + ETH_HEADER_LEN - 1) as u16).to_be_bytes());
        assert_eq!(
            decapsulate_ipv6_packet(&bytes, None, None),
            Err(RouterError::PacketTooShort)
        );
    }

    #[test]
    fn decapsulate_trims_trailing_ethernet_padding() {
        let cfg = test_config();
        let inner = inner_frame();
        let packet = encapsulate_ipv6(&inner, &cfg).unwrap();

        let mut padded = packet.as_slice().to_vec();
        padded.extend_from_slice(&[0xAA; 16]);
        let decap = decapsulate_ipv6(&padded, Some(REMOTE_IP), Some(LOCAL_IP)).unwrap();
        assert_eq!(decap.inner_frame, &inner);
        assert_eq!(decap.inner_frame.len(), inner.len());
    }

    #[test]
    fn decapsulate_filters_addresses() {
        let cfg = test_config();
        let inner = inner_frame();
        let packet = encapsulate_ipv6(&inner, &cfg).unwrap();

        assert_eq!(
            decapsulate_ipv6(packet.as_slice(), Some(OTHER_IP), None),
            Err(RouterError::AddressMismatch)
        );
        assert_eq!(
            decapsulate_ipv6(packet.as_slice(), None, Some(OTHER_IP)),
            Err(RouterError::AddressMismatch)
        );
        assert!(decapsulate_ipv6(packet.as_slice(), Some(REMOTE_IP), Some(LOCAL_IP)).is_ok());
        assert!(decapsulate_ipv6(packet.as_slice(), None, None).is_ok());
    }

    #[test]
    fn decapsulate_packet_too_large_is_not_an_issue_for_trailing_bytes() {
        // IPv6 payload_len bounds the inner frame even when the slice has extra bytes.
        let cfg = test_config();
        let inner = inner_frame();
        let packet = encapsulate_ipv6(&inner, &cfg).unwrap();
        let mut ipv6 = packet.as_slice()[ETH_HEADER_LEN..].to_vec();
        ipv6.extend_from_slice(&[0x55; 8]);
        let decap = decapsulate_ipv6_packet(&ipv6, None, None).unwrap();
        assert_eq!(decap.inner_frame, &inner);
    }
}
