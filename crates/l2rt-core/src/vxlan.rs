//! VXLAN (RFC 7348) L2 tunnel encapsulation/decapsulation over IPv4 and IPv6.

use crate::checksum::{finalize_checksum, ipv4_header_checksum, ones_complement_sum};
use crate::types::{
    Ipv6Addr, MacAddr, PacketBuf, RouterError, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETH_HEADER_LEN,
    IPV6_HEADER_LEN, MAX_PACKET_SIZE,
};

/// Length of the VXLAN header (8 bytes).
pub const VXLAN_HEADER_LEN: usize = 8;

/// Length of a UDP header (8 bytes).
pub const UDP_HEADER_LEN: usize = 8;

/// IANA-assigned VXLAN UDP destination port.
pub const VXLAN_DEFAULT_PORT: u16 = 4789;

/// VXLAN flag bit: the "I" (VXLAN Network Identifier present) bit.
pub const VXLAN_FLAG_I: u8 = 0x08;

/// Maximum 24-bit VXLAN Network Identifier.
pub const VXLAN_MAX_VNI: u32 = 0x00FF_FFFF;

/// IP protocol number for UDP.
pub const IPPROTO_UDP: u8 = 17;

/// First port of the ephemeral port range (RFC 6335).
const EPHEMERAL_PORT_MIN: u16 = 49152;
/// Number of ports in the ephemeral range 49152..=65535.
const EPHEMERAL_PORT_COUNT: u32 = 16384;

/// Fixed IPv4 header length (no options).
const IPV4_HEADER_LEN: usize = 20;

/// VXLAN header as defined by RFC 7348.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VxlanHeader {
    pub flags: u8,
    pub vni: u32,
}

impl VxlanHeader {
    /// Encode the header into its 8-byte wire format.
    #[inline]
    pub fn encode(&self) -> [u8; VXLAN_HEADER_LEN] {
        let vni = self.vni & VXLAN_MAX_VNI;
        [
            self.flags,
            0,
            0,
            0,
            ((vni >> 16) & 0xFF) as u8,
            ((vni >> 8) & 0xFF) as u8,
            (vni & 0xFF) as u8,
            0,
        ]
    }

    /// Parse and validate an 8-byte VXLAN header.
    #[inline]
    pub fn parse(bytes: &[u8]) -> Result<Self, RouterError> {
        if bytes.len() < VXLAN_HEADER_LEN {
            return Err(RouterError::PacketTooShort);
        }
        let flags = bytes[0];
        if flags & VXLAN_FLAG_I == 0 {
            return Err(RouterError::InvalidHeaderLength);
        }
        let vni = ((bytes[4] as u32) << 16) | ((bytes[5] as u32) << 8) | (bytes[6] as u32);
        if vni > VXLAN_MAX_VNI {
            return Err(RouterError::InvalidHeaderLength);
        }
        Ok(Self { flags, vni })
    }
}

/// Underlay addressing for a VXLAN tunnel endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VxlanUnderlay {
    Ipv4 { local: [u8; 4], remote: [u8; 4] },
    Ipv6 { local: Ipv6Addr, remote: Ipv6Addr },
}

/// Configuration for a VXLAN tunnel endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VxlanTunnelConfig {
    pub vni: u32,
    pub underlay: VxlanUnderlay,
    pub local_mac: MacAddr,
    pub remote_mac: MacAddr,
    pub dst_port: u16,
    pub ttl_or_hop_limit: u8,
}

impl VxlanTunnelConfig {
    /// Create a VXLAN configuration over an IPv4 underlay.
    #[inline]
    pub const fn new_ipv4(
        vni: u32,
        local: [u8; 4],
        remote: [u8; 4],
        local_mac: MacAddr,
        remote_mac: MacAddr,
    ) -> Self {
        Self {
            vni,
            underlay: VxlanUnderlay::Ipv4 { local, remote },
            local_mac,
            remote_mac,
            dst_port: VXLAN_DEFAULT_PORT,
            ttl_or_hop_limit: 64,
        }
    }

    /// Create a VXLAN configuration over an IPv6 underlay.
    #[inline]
    pub const fn new_ipv6(
        vni: u32,
        local: Ipv6Addr,
        remote: Ipv6Addr,
        local_mac: MacAddr,
        remote_mac: MacAddr,
    ) -> Self {
        Self {
            vni,
            underlay: VxlanUnderlay::Ipv6 { local, remote },
            local_mac,
            remote_mac,
            dst_port: VXLAN_DEFAULT_PORT,
            ttl_or_hop_limit: 64,
        }
    }
}

/// Result of decapsulating a VXLAN packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecapsulatedVxlan<'a> {
    pub vni: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub inner_frame: &'a [u8],
}

/// Hash the inner frame's L2/L3 header into the ephemeral UDP source port
/// range 49152..=65535 for ECMP/RSS load balancing (RFC 7348 Section 5).
pub fn entropy_src_port(inner_eth_frame: &[u8]) -> u16 {
    // Hash only the Ethernet + IP header so distinct inner payloads for the
    // same L2/L3 flow map to the same outer UDP source port.
    let header_len = if inner_eth_frame.len() < ETH_HEADER_LEN {
        inner_eth_frame.len()
    } else {
        let ether_type = u16::from_be_bytes([
            inner_eth_frame[12],
            inner_eth_frame[13],
        ]);
        match ether_type {
            ETHERTYPE_IPV4 if inner_eth_frame.len() > ETH_HEADER_LEN => {
                let ihl = (inner_eth_frame[ETH_HEADER_LEN] & 0x0F) as usize;
                if ihl >= 5 {
                    ETH_HEADER_LEN
                        .saturating_add(ihl * 4)
                        .min(inner_eth_frame.len())
                } else {
                    (ETH_HEADER_LEN + 20).min(inner_eth_frame.len())
                }
            }
            ETHERTYPE_IPV6 => (ETH_HEADER_LEN + IPV6_HEADER_LEN).min(inner_eth_frame.len()),
            _ => ETH_HEADER_LEN.min(inner_eth_frame.len()),
        }
    };
    let l2_l3_header = &inner_eth_frame[..header_len];

    // FNV-1a 32-bit hash over the inner L2/L3 header bytes.
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in l2_l3_header {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    EPHEMERAL_PORT_MIN + (hash % EPHEMERAL_PORT_COUNT) as u16
}

/// Compute the UDP checksum over an IPv6 pseudo-header and UDP segment.
/// The checksum output is never zero: the one's complement zero result is
/// transmitted as 0xFFFF per RFC 8200.
fn udp_checksum_ipv6(src: Ipv6Addr, dst: Ipv6Addr, udp_segment: &[u8]) -> u16 {
    let mut sum = ones_complement_sum(&src.0);
    sum += ones_complement_sum(&dst.0);
    let len = udp_segment.len() as u32;
    sum += (len >> 16) & 0xFFFF;
    sum += len & 0xFFFF;
    // Three zero bytes followed by Next Header = UDP (17).
    sum += IPPROTO_UDP as u32;
    sum += ones_complement_sum(udp_segment);
    let checksum = finalize_checksum(sum);
    if checksum == 0 {
        0xFFFF
    } else {
        checksum
    }
}

/// Encapsulate an inner Ethernet frame in an outer Ethernet/IP/UDP/VXLAN packet.
pub fn encapsulate_vxlan(
    inner_eth_frame: &[u8],
    cfg: &VxlanTunnelConfig,
) -> Result<PacketBuf, RouterError> {
    let mut buf = PacketBuf::new();
    encapsulate_vxlan_into(inner_eth_frame, cfg, &mut buf)?;
    Ok(buf)
}

/// Encapsulate an inner Ethernet frame directly into `out`.
pub fn encapsulate_vxlan_into(
    inner_eth_frame: &[u8],
    cfg: &VxlanTunnelConfig,
    out: &mut PacketBuf,
) -> Result<(), RouterError> {
    if inner_eth_frame.len() < ETH_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }
    if cfg.vni > VXLAN_MAX_VNI {
        return Err(RouterError::InvalidHeaderLength);
    }

    let vxlan_len = VXLAN_HEADER_LEN
        .checked_add(inner_eth_frame.len())
        .ok_or(RouterError::PacketTooLarge)?;
    let udp_len = UDP_HEADER_LEN
        .checked_add(vxlan_len)
        .ok_or(RouterError::PacketTooLarge)?;
    if udp_len > u16::MAX as usize {
        return Err(RouterError::PacketTooLarge);
    }

    let vni = cfg.vni & VXLAN_MAX_VNI;
    let src_port = entropy_src_port(inner_eth_frame);

    match cfg.underlay {
        VxlanUnderlay::Ipv4 { local, remote } => {
            let ip_total_len = IPV4_HEADER_LEN
                .checked_add(udp_len)
                .ok_or(RouterError::PacketTooLarge)?;
            if ip_total_len > u16::MAX as usize {
                return Err(RouterError::PacketTooLarge);
            }
            let total_len = ETH_HEADER_LEN
                .checked_add(ip_total_len)
                .ok_or(RouterError::PacketTooLarge)?;
            if total_len > MAX_PACKET_SIZE {
                return Err(RouterError::PacketTooLarge);
            }

            let data = &mut out.data;

            // Outer Ethernet header.
            data[0..6].copy_from_slice(&cfg.remote_mac.0);
            data[6..12].copy_from_slice(&cfg.local_mac.0);
            data[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

            // Outer IPv4 header.
            let ipv4_off = ETH_HEADER_LEN;
            let ipv4 = &mut data[ipv4_off..ipv4_off + IPV4_HEADER_LEN];
            ipv4[0] = 0x45;
            ipv4[1] = 0;
            ipv4[2..4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
            ipv4[4..6].copy_from_slice(&0u16.to_be_bytes());
            ipv4[6..8].copy_from_slice(&0u16.to_be_bytes());
            ipv4[8] = cfg.ttl_or_hop_limit;
            ipv4[9] = IPPROTO_UDP;
            ipv4[10..12].copy_from_slice(&0u16.to_be_bytes());
            ipv4[12..16].copy_from_slice(&local);
            ipv4[16..20].copy_from_slice(&remote);
            let checksum =
                ipv4_header_checksum(&data[ipv4_off..ipv4_off + IPV4_HEADER_LEN]);
            data[ipv4_off + 10..ipv4_off + 12].copy_from_slice(&checksum.to_be_bytes());

            // Outer UDP header (checksum 0 is permitted over IPv4).
            let udp_off = ipv4_off + IPV4_HEADER_LEN;
            data[udp_off..udp_off + 2].copy_from_slice(&src_port.to_be_bytes());
            data[udp_off + 2..udp_off + 4].copy_from_slice(&cfg.dst_port.to_be_bytes());
            data[udp_off + 4..udp_off + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            data[udp_off + 6..udp_off + 8].copy_from_slice(&0u16.to_be_bytes());

            // VXLAN header.
            let vxlan_off = udp_off + UDP_HEADER_LEN;
            data[vxlan_off] = VXLAN_FLAG_I;
            data[vxlan_off + 1..vxlan_off + 4].fill(0);
            data[vxlan_off + 4] = ((vni >> 16) & 0xFF) as u8;
            data[vxlan_off + 5] = ((vni >> 8) & 0xFF) as u8;
            data[vxlan_off + 6] = (vni & 0xFF) as u8;
            data[vxlan_off + 7] = 0;

            // Inner Ethernet frame.
            let inner_off = vxlan_off + VXLAN_HEADER_LEN;
            data[inner_off..inner_off + inner_eth_frame.len()].copy_from_slice(inner_eth_frame);

            out.len = total_len;
            Ok(())
        }
        VxlanUnderlay::Ipv6 { local, remote } => {
            let total_len = ETH_HEADER_LEN
                .checked_add(IPV6_HEADER_LEN)
                .and_then(|n| n.checked_add(udp_len))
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
            let ipv6_off = ETH_HEADER_LEN;
            let ipv6 = &mut data[ipv6_off..ipv6_off + IPV6_HEADER_LEN];
            let version_tc_flow = 6u32 << 28;
            ipv6[0..4].copy_from_slice(&version_tc_flow.to_be_bytes());
            ipv6[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            ipv6[6] = IPPROTO_UDP;
            ipv6[7] = cfg.ttl_or_hop_limit;
            ipv6[8..24].copy_from_slice(&local.0);
            ipv6[24..40].copy_from_slice(&remote.0);

            // Outer UDP header.
            let udp_off = ipv6_off + IPV6_HEADER_LEN;
            data[udp_off..udp_off + 2].copy_from_slice(&src_port.to_be_bytes());
            data[udp_off + 2..udp_off + 4].copy_from_slice(&cfg.dst_port.to_be_bytes());
            data[udp_off + 4..udp_off + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            data[udp_off + 6..udp_off + 8].copy_from_slice(&0u16.to_be_bytes());

            // VXLAN header.
            let vxlan_off = udp_off + UDP_HEADER_LEN;
            data[vxlan_off] = VXLAN_FLAG_I;
            data[vxlan_off + 1..vxlan_off + 4].fill(0);
            data[vxlan_off + 4] = ((vni >> 16) & 0xFF) as u8;
            data[vxlan_off + 5] = ((vni >> 8) & 0xFF) as u8;
            data[vxlan_off + 6] = (vni & 0xFF) as u8;
            data[vxlan_off + 7] = 0;

            // Inner Ethernet frame.
            let inner_off = vxlan_off + VXLAN_HEADER_LEN;
            data[inner_off..inner_off + inner_eth_frame.len()].copy_from_slice(inner_eth_frame);

            // IPv6 UDP checksum includes the pseudo-header.
            let checksum =
                udp_checksum_ipv6(local, remote, &data[udp_off..udp_off + udp_len]);
            data[udp_off + 6..udp_off + 8].copy_from_slice(&checksum.to_be_bytes());

            out.len = total_len;
            Ok(())
        }
    }
}

/// Decapsulate a raw IPv4 packet carrying a UDP/VXLAN payload.
pub fn decapsulate_vxlan_ipv4_packet<'a>(
    ipv4_packet: &'a [u8],
    expected_vni: Option<u32>,
    expected_dst_port: Option<u16>,
    expected_local: Option<[u8; 4]>,
    expected_remote: Option<[u8; 4]>,
) -> Result<DecapsulatedVxlan<'a>, RouterError> {
    if ipv4_packet.len() < IPV4_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }
    if ipv4_packet[0] >> 4 != 4 {
        return Err(RouterError::InvalidIpVersion);
    }
    let ihl = (ipv4_packet[0] & 0x0F) as usize;
    if ihl < 5 {
        return Err(RouterError::InvalidHeaderLength);
    }
    let header_len = ihl * 4;
    if ipv4_packet.len() < header_len {
        return Err(RouterError::PacketTooShort);
    }
    if ipv4_packet[9] != IPPROTO_UDP {
        return Err(RouterError::InvalidProtocol);
    }
    let total_len = u16::from_be_bytes([ipv4_packet[2], ipv4_packet[3]]) as usize;
    if total_len < header_len {
        return Err(RouterError::PacketTooShort);
    }
    if ipv4_packet.len() < total_len {
        return Err(RouterError::PacketTooShort);
    }

    if let Some(local) = expected_local {
        if ipv4_packet[16..20] != local[..] {
            return Err(RouterError::AddressMismatch);
        }
    }
    if let Some(remote) = expected_remote {
        if ipv4_packet[12..16] != remote[..] {
            return Err(RouterError::AddressMismatch);
        }
    }

    let min_udp_len = UDP_HEADER_LEN + VXLAN_HEADER_LEN + ETH_HEADER_LEN;
    if total_len < header_len + UDP_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }
    let udp_off = header_len;
    let src_port = u16::from_be_bytes([ipv4_packet[udp_off], ipv4_packet[udp_off + 1]]);
    let dst_port = u16::from_be_bytes([ipv4_packet[udp_off + 2], ipv4_packet[udp_off + 3]]);
    let udp_len = u16::from_be_bytes([ipv4_packet[udp_off + 4], ipv4_packet[udp_off + 5]])
        as usize;
    if udp_len < min_udp_len {
        return Err(RouterError::PacketTooShort);
    }
    let udp_end = udp_off
        .checked_add(udp_len)
        .ok_or(RouterError::PacketTooLarge)?;
    if udp_end > total_len {
        return Err(RouterError::PacketTooShort);
    }

    let vxlan_off = udp_off + UDP_HEADER_LEN;
    if vxlan_off + VXLAN_HEADER_LEN > udp_end {
        return Err(RouterError::PacketTooShort);
    }
    let vxlan_header =
        VxlanHeader::parse(&ipv4_packet[vxlan_off..vxlan_off + VXLAN_HEADER_LEN])?;

    if let Some(vni) = expected_vni {
        if vxlan_header.vni != vni {
            return Err(RouterError::AddressMismatch);
        }
    }
    if let Some(port) = expected_dst_port {
        if dst_port != port {
            return Err(RouterError::AddressMismatch);
        }
    }

    let inner_frame = &ipv4_packet[vxlan_off + VXLAN_HEADER_LEN..udp_end];
    if inner_frame.len() < ETH_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    Ok(DecapsulatedVxlan {
        vni: vxlan_header.vni,
        src_port,
        dst_port,
        inner_frame,
    })
}

/// Decapsulate a raw IPv6 packet carrying a UDP/VXLAN payload.
pub fn decapsulate_vxlan_ipv6_packet<'a>(
    ipv6_packet: &'a [u8],
    expected_vni: Option<u32>,
    expected_dst_port: Option<u16>,
    expected_local: Option<Ipv6Addr>,
    expected_remote: Option<Ipv6Addr>,
) -> Result<DecapsulatedVxlan<'a>, RouterError> {
    if ipv6_packet.len() < IPV6_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }
    if ipv6_packet[0] >> 4 != 6 {
        return Err(RouterError::InvalidIpVersion);
    }
    if ipv6_packet[6] != IPPROTO_UDP {
        return Err(RouterError::InvalidProtocol);
    }
    let payload_len = u16::from_be_bytes([ipv6_packet[4], ipv6_packet[5]]) as usize;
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

    let min_udp_len = UDP_HEADER_LEN + VXLAN_HEADER_LEN + ETH_HEADER_LEN;
    if payload_len < UDP_HEADER_LEN || payload_len < min_udp_len {
        return Err(RouterError::PacketTooShort);
    }
    let udp_off = IPV6_HEADER_LEN;
    let src_port = u16::from_be_bytes([ipv6_packet[udp_off], ipv6_packet[udp_off + 1]]);
    let dst_port = u16::from_be_bytes([ipv6_packet[udp_off + 2], ipv6_packet[udp_off + 3]]);
    let udp_len = u16::from_be_bytes([ipv6_packet[udp_off + 4], ipv6_packet[udp_off + 5]])
        as usize;
    if udp_len < min_udp_len {
        return Err(RouterError::PacketTooShort);
    }
    let udp_end = udp_off
        .checked_add(udp_len)
        .ok_or(RouterError::PacketTooLarge)?;
    if udp_end > packet_end {
        return Err(RouterError::PacketTooShort);
    }

    let vxlan_off = udp_off + UDP_HEADER_LEN;
    if vxlan_off + VXLAN_HEADER_LEN > udp_end {
        return Err(RouterError::PacketTooShort);
    }
    let vxlan_header =
        VxlanHeader::parse(&ipv6_packet[vxlan_off..vxlan_off + VXLAN_HEADER_LEN])?;

    if let Some(vni) = expected_vni {
        if vxlan_header.vni != vni {
            return Err(RouterError::AddressMismatch);
        }
    }
    if let Some(port) = expected_dst_port {
        if dst_port != port {
            return Err(RouterError::AddressMismatch);
        }
    }

    let inner_frame = &ipv6_packet[vxlan_off + VXLAN_HEADER_LEN..udp_end];
    if inner_frame.len() < ETH_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    Ok(DecapsulatedVxlan {
        vni: vxlan_header.vni,
        src_port,
        dst_port,
        inner_frame,
    })
}

/// Decapsulate an outer Ethernet frame carrying IPv4 or IPv6 UDP/VXLAN.
pub fn decapsulate_vxlan<'a>(
    outer_eth_frame: &'a [u8],
    cfg: Option<&VxlanTunnelConfig>,
) -> Result<DecapsulatedVxlan<'a>, RouterError> {
    if outer_eth_frame.len() < ETH_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }
    let ether_type = u16::from_be_bytes([outer_eth_frame[12], outer_eth_frame[13]]);
    let outer_ip = &outer_eth_frame[ETH_HEADER_LEN..];

    match ether_type {
        ETHERTYPE_IPV4 => match cfg {
            Some(cfg) => match cfg.underlay {
                VxlanUnderlay::Ipv4 { local, remote } => {
                    // Tunnel configurations may be written from either endpoint's
                    // perspective; pick the matching orientation up front so a
                    // packet from the expected peer only needs one parse.
                    let (expected_local, expected_remote) = if outer_ip.len() >= IPV4_HEADER_LEN
                        && outer_ip[16..20] == remote[..]
                        && outer_ip[12..16] == local[..]
                    {
                        (remote, local)
                    } else {
                        (local, remote)
                    };
                    decapsulate_vxlan_ipv4_packet(
                        outer_ip,
                        Some(cfg.vni),
                        Some(cfg.dst_port),
                        Some(expected_local),
                        Some(expected_remote),
                    )
                }
                VxlanUnderlay::Ipv6 { .. } => Err(RouterError::InvalidEtherType),
            },
            None => decapsulate_vxlan_ipv4_packet(outer_ip, None, None, None, None),
        },
        ETHERTYPE_IPV6 => match cfg {
            Some(cfg) => match cfg.underlay {
                VxlanUnderlay::Ipv6 { local, remote } => {
                    let (expected_local, expected_remote) = if outer_ip.len() >= IPV6_HEADER_LEN
                        && outer_ip[24..40] == remote.0[..]
                        && outer_ip[8..24] == local.0[..]
                    {
                        (remote, local)
                    } else {
                        (local, remote)
                    };
                    decapsulate_vxlan_ipv6_packet(
                        outer_ip,
                        Some(cfg.vni),
                        Some(cfg.dst_port),
                        Some(expected_local),
                        Some(expected_remote),
                    )
                }
                VxlanUnderlay::Ipv4 { .. } => Err(RouterError::InvalidEtherType),
            },
            None => decapsulate_vxlan_ipv6_packet(outer_ip, None, None, None, None),
        },
        _ => Err(RouterError::InvalidEtherType),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::finalize_checksum;
    use crate::types::ETHERTYPE_IPV4;

    const LOCAL_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    const REMOTE_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    const LOCAL_V4: [u8; 4] = [192, 0, 2, 1];
    const REMOTE_V4: [u8; 4] = [192, 0, 2, 2];
    const OTHER_V4: [u8; 4] = [192, 0, 2, 99];
    const LOCAL_V6: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    const REMOTE_V6: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
    const OTHER_V6: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 99]);

    fn inner_frame() -> [u8; 14 + 8] {
        [
            0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // dst MAC
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // src MAC
            0x08, 0x00, // EtherType IPv4
            0xde, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x56, 0x78,
        ]
    }

    fn v4_config() -> VxlanTunnelConfig {
        VxlanTunnelConfig::new_ipv4(0x123456, LOCAL_V4, REMOTE_V4, LOCAL_MAC, REMOTE_MAC)
    }

    fn v6_config() -> VxlanTunnelConfig {
        VxlanTunnelConfig::new_ipv6(0xABCDEF, LOCAL_V6, REMOTE_V6, LOCAL_MAC, REMOTE_MAC)
    }

    #[test]
    fn vxlan_header_encode_parse_roundtrip() {
        let header = VxlanHeader {
            flags: VXLAN_FLAG_I,
            vni: 0x00AB_CDEF,
        };
        let bytes = header.encode();
        assert_eq!(bytes[0], VXLAN_FLAG_I);
        assert_eq!(&bytes[1..4], &[0, 0, 0]);
        assert_eq!(&bytes[4..7], &[0xAB, 0xCD, 0xEF]);
        assert_eq!(bytes[7], 0);
        assert_eq!(VxlanHeader::parse(&bytes).unwrap(), header);
    }

    #[test]
    fn vxlan_header_rejects_missing_i_bit_and_short_input() {
        assert_eq!(
            VxlanHeader::parse(&[0u8; VXLAN_HEADER_LEN - 1]),
            Err(RouterError::PacketTooShort)
        );
        let mut bytes = VxlanHeader {
            flags: VXLAN_FLAG_I,
            vni: 42,
        }
        .encode();
        bytes[0] = 0;
        assert_eq!(
            VxlanHeader::parse(&bytes),
            Err(RouterError::InvalidHeaderLength)
        );
    }

    #[test]
    fn tunnel_config_defaults() {
        let v4 = v4_config();
        assert_eq!(v4.dst_port, VXLAN_DEFAULT_PORT);
        assert_eq!(v4.ttl_or_hop_limit, 64);
        let v6 = v6_config();
        assert_eq!(v6.dst_port, VXLAN_DEFAULT_PORT);
        assert_eq!(v6.ttl_or_hop_limit, 64);
    }

    #[test]
    fn entropy_src_port_is_in_ephemeral_range() {
        let frames: [&[u8]; 5] = [
            &[],
            &[0x00],
            &inner_frame(),
            &[0xFF; 64],
            &[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0],
        ];
        for frame in frames {
            let port = entropy_src_port(frame);
            assert!((49152..=65535).contains(&port), "port {port} out of range");
            assert_eq!(port, entropy_src_port(frame));
        }
        let mut other = inner_frame();
        other[5] ^= 0x55;
        assert_ne!(entropy_src_port(&inner_frame()), entropy_src_port(&other));
    }

    #[test]
    fn ipv4_roundtrip_and_wire_format() {
        let cfg = v4_config();
        let inner = inner_frame();
        let packet = encapsulate_vxlan(&inner, &cfg).unwrap();
        let bytes = packet.as_slice();

        assert_eq!(
            bytes.len(),
            ETH_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN + VXLAN_HEADER_LEN + inner.len()
        );
        assert_eq!(&bytes[0..6], &REMOTE_MAC.0);
        assert_eq!(&bytes[6..12], &LOCAL_MAC.0);
        assert_eq!(&bytes[12..14], &ETHERTYPE_IPV4.to_be_bytes());

        let ipv4 = &bytes[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_HEADER_LEN];
        assert_eq!(ipv4[0], 0x45);
        assert_eq!(ipv4[8], 64);
        assert_eq!(ipv4[9], IPPROTO_UDP);
        assert_eq!(&ipv4[12..16], &LOCAL_V4);
        assert_eq!(&ipv4[16..20], &REMOTE_V4);
        assert_eq!(ipv4_header_checksum(ipv4), 0);
        assert_eq!(
            u16::from_be_bytes([ipv4[2], ipv4[3]]) as usize,
            IPV4_HEADER_LEN + UDP_HEADER_LEN + VXLAN_HEADER_LEN + inner.len()
        );

        let udp_off = ETH_HEADER_LEN + IPV4_HEADER_LEN;
        let src_port = u16::from_be_bytes([bytes[udp_off], bytes[udp_off + 1]]);
        assert!((49152..=65535).contains(&src_port));
        assert_eq!(src_port, entropy_src_port(&inner));
        assert_eq!(
            u16::from_be_bytes([bytes[udp_off + 2], bytes[udp_off + 3]]),
            VXLAN_DEFAULT_PORT
        );
        assert_eq!(
            u16::from_be_bytes([bytes[udp_off + 4], bytes[udp_off + 5]]) as usize,
            UDP_HEADER_LEN + VXLAN_HEADER_LEN + inner.len()
        );
        assert_eq!(&bytes[udp_off + 6..udp_off + 8], &[0, 0]);

        let decap = decapsulate_vxlan(bytes, Some(&cfg)).unwrap();
        assert_eq!(decap.vni, cfg.vni);
        assert_eq!(decap.src_port, src_port);
        assert_eq!(decap.dst_port, VXLAN_DEFAULT_PORT);
        assert_eq!(decap.inner_frame, &inner);

        let raw = decapsulate_vxlan_ipv4_packet(
            &bytes[ETH_HEADER_LEN..],
            Some(cfg.vni),
            Some(cfg.dst_port),
            Some(REMOTE_V4),
            Some(LOCAL_V4),
        )
        .unwrap();
        assert_eq!(raw.inner_frame, &inner);
        assert_eq!(decap, raw);
    }

    #[test]
    fn ipv6_roundtrip_and_udp_checksum() {
        let cfg = v6_config();
        let inner = inner_frame();
        let packet = encapsulate_vxlan(&inner, &cfg).unwrap();
        let bytes = packet.as_slice();

        assert_eq!(
            bytes.len(),
            ETH_HEADER_LEN + IPV6_HEADER_LEN + UDP_HEADER_LEN + VXLAN_HEADER_LEN + inner.len()
        );
        assert_eq!(&bytes[12..14], &ETHERTYPE_IPV6.to_be_bytes());

        let ipv6 = &bytes[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV6_HEADER_LEN];
        assert_eq!(ipv6[0] >> 4, 6);
        assert_eq!(ipv6[6], IPPROTO_UDP);
        assert_eq!(ipv6[7], 64);
        assert_eq!(&ipv6[8..24], &LOCAL_V6.0);
        assert_eq!(&ipv6[24..40], &REMOTE_V6.0);

        let udp_off = ETH_HEADER_LEN + IPV6_HEADER_LEN;
        let udp_len = u16::from_be_bytes([bytes[udp_off + 4], bytes[udp_off + 5]]) as usize;
        assert_eq!(udp_len, UDP_HEADER_LEN + VXLAN_HEADER_LEN + inner.len());
        assert_eq!(
            u16::from_be_bytes([ipv6[4], ipv6[5]]) as usize,
            udp_len
        );
        let checksum = u16::from_be_bytes([bytes[udp_off + 6], bytes[udp_off + 7]]);
        assert_ne!(checksum, 0);

        // Independently verify the IPv6 UDP pseudo-header checksum.
        let udp = &bytes[udp_off..udp_off + udp_len];
        let mut sum = ones_complement_sum(&LOCAL_V6.0);
        sum += ones_complement_sum(&REMOTE_V6.0);
        sum += (udp_len as u32) >> 16;
        sum += (udp_len as u32) & 0xFFFF;
        sum += IPPROTO_UDP as u32;
        sum += ones_complement_sum(udp);
        assert_eq!(finalize_checksum(sum), 0);

        let decap = decapsulate_vxlan(bytes, Some(&cfg)).unwrap();
        assert_eq!(decap.vni, cfg.vni);
        assert_eq!(decap.dst_port, VXLAN_DEFAULT_PORT);
        assert_eq!(decap.inner_frame, &inner);

        let raw = decapsulate_vxlan_ipv6_packet(
            &bytes[ETH_HEADER_LEN..],
            Some(cfg.vni),
            Some(cfg.dst_port),
            Some(REMOTE_V6),
            Some(LOCAL_V6),
        )
        .unwrap();
        assert_eq!(raw, decap);
    }

    #[test]
    fn ipv6_udp_checksum_odd_length_inner_frame() {
        let cfg = v6_config();
        let inner = [0xAAu8; ETH_HEADER_LEN + 3];
        let packet = encapsulate_vxlan(&inner, &cfg).unwrap();
        let bytes = packet.as_slice();
        let udp_off = ETH_HEADER_LEN + IPV6_HEADER_LEN;
        let udp_len = u16::from_be_bytes([bytes[udp_off + 4], bytes[udp_off + 5]]) as usize;
        let udp = &bytes[udp_off..udp_off + udp_len];
        let mut sum = ones_complement_sum(&LOCAL_V6.0);
        sum += ones_complement_sum(&REMOTE_V6.0);
        sum += (udp_len as u32) >> 16;
        sum += (udp_len as u32) & 0xFFFF;
        sum += IPPROTO_UDP as u32;
        sum += ones_complement_sum(udp);
        assert_eq!(finalize_checksum(sum), 0);
        assert_eq!(
            decapsulate_vxlan(bytes, Some(&cfg)).unwrap().inner_frame,
            &inner
        );
    }

    #[test]
    fn rejects_vni_mismatch() {
        let cfg = v4_config();
        let inner = inner_frame();
        let packet = encapsulate_vxlan(&inner, &cfg).unwrap();

        assert_eq!(
            decapsulate_vxlan(packet.as_slice(), Some(&cfg.with_vni(0x000001))),
            Err(RouterError::AddressMismatch)
        );
        assert_eq!(
            decapsulate_vxlan_ipv4_packet(
                &packet.as_slice()[ETH_HEADER_LEN..],
                Some(cfg.vni + 1),
                None,
                None,
                None,
            ),
            Err(RouterError::AddressMismatch)
        );

        let cfg6 = v6_config();
        let packet6 = encapsulate_vxlan(&inner, &cfg6).unwrap();
        assert_eq!(
            decapsulate_vxlan(packet6.as_slice(), Some(&cfg6.with_vni(cfg6.vni + 1))),
            Err(RouterError::AddressMismatch)
        );
    }

    #[test]
    fn rejects_invalid_i_bit() {
        let cfg = v4_config();
        let inner = inner_frame();
        let mut packet = encapsulate_vxlan(&inner, &cfg).unwrap();
        let vxlan_off = ETH_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN;
        packet.data[vxlan_off] = 0;
        assert_eq!(
            decapsulate_vxlan(packet.as_slice(), Some(&cfg)),
            Err(RouterError::InvalidHeaderLength)
        );

        let cfg6 = v6_config();
        let mut packet6 = encapsulate_vxlan(&inner, &cfg6).unwrap();
        let vxlan_off6 = ETH_HEADER_LEN + IPV6_HEADER_LEN + UDP_HEADER_LEN;
        packet6.data[vxlan_off6] &= !VXLAN_FLAG_I;
        assert_eq!(
            decapsulate_vxlan(packet6.as_slice(), Some(&cfg6)),
            Err(RouterError::InvalidHeaderLength)
        );
    }

    #[test]
    fn rejects_port_mismatch() {
        let cfg = v4_config();
        let inner = inner_frame();
        let packet = encapsulate_vxlan(&inner, &cfg).unwrap();
        let mut wrong = cfg;
        wrong.dst_port = 4790;
        assert_eq!(
            decapsulate_vxlan(packet.as_slice(), Some(&wrong)),
            Err(RouterError::AddressMismatch)
        );
        assert_eq!(
            decapsulate_vxlan_ipv4_packet(
                &packet.as_slice()[ETH_HEADER_LEN..],
                None,
                Some(4790),
                None,
                None,
            ),
            Err(RouterError::AddressMismatch)
        );

        let cfg6 = v6_config();
        let packet6 = encapsulate_vxlan(&inner, &cfg6).unwrap();
        let mut wrong6 = cfg6;
        wrong6.dst_port = 4790;
        assert_eq!(
            decapsulate_vxlan(packet6.as_slice(), Some(&wrong6)),
            Err(RouterError::AddressMismatch)
        );
    }

    #[test]
    fn rejects_address_mismatch() {
        let cfg = v4_config();
        let inner = inner_frame();
        let packet = encapsulate_vxlan(&inner, &cfg).unwrap();
        assert_eq!(
            decapsulate_vxlan_ipv4_packet(
                &packet.as_slice()[ETH_HEADER_LEN..],
                None,
                None,
                Some(OTHER_V4),
                None,
            ),
            Err(RouterError::AddressMismatch)
        );
        assert_eq!(
            decapsulate_vxlan_ipv4_packet(
                &packet.as_slice()[ETH_HEADER_LEN..],
                None,
                None,
                None,
                Some(OTHER_V4),
            ),
            Err(RouterError::AddressMismatch)
        );

        let mut wrong = cfg;
        wrong.underlay = VxlanUnderlay::Ipv4 {
            local: OTHER_V4,
            remote: OTHER_V4,
        };
        assert_eq!(
            decapsulate_vxlan(packet.as_slice(), Some(&wrong)),
            Err(RouterError::AddressMismatch)
        );

        let cfg6 = v6_config();
        let packet6 = encapsulate_vxlan(&inner, &cfg6).unwrap();
        assert_eq!(
            decapsulate_vxlan_ipv6_packet(
                &packet6.as_slice()[ETH_HEADER_LEN..],
                None,
                None,
                Some(OTHER_V6),
                None,
            ),
            Err(RouterError::AddressMismatch)
        );
        assert_eq!(
            decapsulate_vxlan_ipv6_packet(
                &packet6.as_slice()[ETH_HEADER_LEN..],
                None,
                None,
                None,
                Some(OTHER_V6),
            ),
            Err(RouterError::AddressMismatch)
        );
    }

    #[test]
    fn trims_trailing_outer_padding() {
        let inner = inner_frame();

        let cfg4 = v4_config();
        let p4 = encapsulate_vxlan(&inner, &cfg4).unwrap();
        let mut padded4 = p4.as_slice().to_vec();
        padded4.extend_from_slice(&[0xAA; 32]);
        let d4 = decapsulate_vxlan(&padded4, Some(&cfg4)).unwrap();
        assert_eq!(d4.inner_frame, &inner);
        assert_eq!(d4.inner_frame.len(), inner.len());

        let cfg6 = v6_config();
        let p6 = encapsulate_vxlan(&inner, &cfg6).unwrap();
        let mut padded6 = p6.as_slice().to_vec();
        padded6.extend_from_slice(&[0xBB; 32]);
        let d6 = decapsulate_vxlan(&padded6, Some(&cfg6)).unwrap();
        assert_eq!(d6.inner_frame, &inner);
        assert_eq!(d6.inner_frame.len(), inner.len());
    }

    #[test]
    fn rejects_short_and_malformed_inputs() {
        let cfg = v4_config();
        assert_eq!(
            encapsulate_vxlan(&[0u8; ETH_HEADER_LEN - 1], &cfg).err(),
            Some(RouterError::PacketTooShort)
        );
        assert_eq!(
            decapsulate_vxlan(&[0u8; ETH_HEADER_LEN - 1], None),
            Err(RouterError::PacketTooShort)
        );
        let mut invalid_cfg = cfg;
        invalid_cfg.vni = VXLAN_MAX_VNI + 1;
        assert_eq!(
            encapsulate_vxlan(&inner_frame(), &invalid_cfg).err(),
            Some(RouterError::InvalidHeaderLength)
        );

        let inner = inner_frame();
        let packet = encapsulate_vxlan(&inner, &cfg).unwrap();
        let mut wrong_type = packet.as_slice().to_vec();
        wrong_type[12..14].copy_from_slice(&0x86D5u16.to_be_bytes());
        assert_eq!(
            decapsulate_vxlan(&wrong_type, None),
            Err(RouterError::InvalidEtherType)
        );
    }

    /// Small test helper to derive a config with a different VNI.
    impl VxlanTunnelConfig {
        fn with_vni(&self, vni: u32) -> Self {
            let mut c = *self;
            c.vni = vni;
            c
        }
    }
}
