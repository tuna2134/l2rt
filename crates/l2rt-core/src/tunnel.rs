//! Extensible L2 tunnel protocol abstraction (EtherIP, VXLAN, future protocols).
//!
//! New tunnel protocols can be added by extending [`TunnelKind`] and
//! [`TunnelConfig`] and implementing [`L2TunnelCodec`] for the protocol's
//! configuration type. [`TunnelRegistry`] stores a fixed-size table of
//! heterogeneous tunnel configurations without requiring heap allocation.

use crate::etherip::{
    self, EtherIpTunnelConfig, ETHERIP_HEADER_LEN,
};
use crate::types::{
    PacketBuf, RouterError, ETH_HEADER_LEN, IPV6_HEADER_LEN,
};
use crate::vxlan::{
    self, VxlanTunnelConfig, VxlanUnderlay, UDP_HEADER_LEN, VXLAN_HEADER_LEN,
};

/// Fixed IPv4 header length used for VXLAN overhead accounting.
const IPV4_HEADER_LEN: usize = 20;

/// Maximum number of tunnels tracked by a [`TunnelRegistry`].
pub const MAX_TUNNELS: usize = 16;

/// Maximum tunnel name length in bytes.
pub const MAX_TUNNEL_NAME_LEN: usize = 32;

/// Identifier for a supported L2 tunnel protocol / underlay combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TunnelKind {
    EtherIpV6,
    VxlanIpv4,
    VxlanIpv6,
}

/// Configuration for any supported L2 tunnel protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelConfig {
    EtherIpV6(EtherIpTunnelConfig),
    Vxlan(VxlanTunnelConfig),
}

/// Common interface implemented by every L2 tunnel protocol codec.
pub trait L2TunnelCodec {
    /// Return the protocol kind and underlay for this tunnel.
    fn kind(&self) -> TunnelKind;

    /// Number of bytes added around an inner Ethernet frame (outer Ethernet
    /// header, outer IP header, tunnel headers).
    fn overhead_bytes(&self) -> usize;

    /// True when the outer tunnel transport is IPv6.
    fn encapsulates_ipv6(&self) -> bool;

    /// Encapsulate an inner Ethernet frame into an outer Ethernet packet.
    fn encapsulate(&self, inner_eth_frame: &[u8]) -> Result<PacketBuf, RouterError>;

    /// Encapsulate an inner Ethernet frame directly into `out`.
    #[inline]
    fn encapsulate_into(&self, inner_eth_frame: &[u8], out: &mut PacketBuf) -> Result<(), RouterError> {
        let pkt = self.encapsulate(inner_eth_frame)?;
        out.copy_from_packet(&pkt);
        Ok(())
    }

    /// Decapsulate an outer Ethernet frame, returning the inner Ethernet frame.
    fn decapsulate_eth<'a>(
        &self,
        outer_eth_frame: &'a [u8],
    ) -> Result<&'a [u8], RouterError>;

    /// Decapsulate a raw outer IPv6 packet payload, returning the inner frame.
    fn decapsulate_ipv6_payload<'a>(
        &self,
        ipv6_packet: &'a [u8],
    ) -> Result<&'a [u8], RouterError>;
}

impl L2TunnelCodec for EtherIpTunnelConfig {
    #[inline]
    fn kind(&self) -> TunnelKind {
        TunnelKind::EtherIpV6
    }

    #[inline]
    fn overhead_bytes(&self) -> usize {
        ETH_HEADER_LEN + IPV6_HEADER_LEN + ETHERIP_HEADER_LEN
    }

    #[inline]
    fn encapsulates_ipv6(&self) -> bool {
        true
    }

    #[inline]
    fn encapsulate(&self, inner_eth_frame: &[u8]) -> Result<PacketBuf, RouterError> {
        etherip::encapsulate_ipv6(inner_eth_frame, self)
    }

    #[inline]
    fn encapsulate_into(&self, inner_eth_frame: &[u8], out: &mut PacketBuf) -> Result<(), RouterError> {
        etherip::encapsulate_ipv6_into(inner_eth_frame, self, out)
    }

    #[inline]
    fn decapsulate_eth<'a>(
        &self,
        outer_eth_frame: &'a [u8],
    ) -> Result<&'a [u8], RouterError> {
        // Accept either endpoint orientation of the (local, remote) address pair,
        // choosing up front to avoid parsing twice on the common path.
        let ipv6_off = ETH_HEADER_LEN;
        let (expected_local, expected_remote) =
            if outer_eth_frame.len() >= ipv6_off + IPV6_HEADER_LEN
                && outer_eth_frame[ipv6_off + 24..ipv6_off + 40] == self.remote_ipv6.0[..]
                && outer_eth_frame[ipv6_off + 8..ipv6_off + 24] == self.local_ipv6.0[..]
            {
                (self.remote_ipv6, self.local_ipv6)
            } else {
                (self.local_ipv6, self.remote_ipv6)
            };
        etherip::decapsulate_ipv6(outer_eth_frame, Some(expected_local), Some(expected_remote))
            .map(|decap| decap.inner_frame)
    }

    #[inline]
    fn decapsulate_ipv6_payload<'a>(
        &self,
        ipv6_packet: &'a [u8],
    ) -> Result<&'a [u8], RouterError> {
        let (expected_local, expected_remote) = if ipv6_packet.len() >= IPV6_HEADER_LEN
            && ipv6_packet[24..40] == self.remote_ipv6.0[..]
            && ipv6_packet[8..24] == self.local_ipv6.0[..]
        {
            (self.remote_ipv6, self.local_ipv6)
        } else {
            (self.local_ipv6, self.remote_ipv6)
        };
        etherip::decapsulate_ipv6_packet(
            ipv6_packet,
            Some(expected_local),
            Some(expected_remote),
        )
        .map(|decap| decap.inner_frame)
    }
}

impl L2TunnelCodec for VxlanTunnelConfig {
    #[inline]
    fn kind(&self) -> TunnelKind {
        match self.underlay {
            VxlanUnderlay::Ipv4 { .. } => TunnelKind::VxlanIpv4,
            VxlanUnderlay::Ipv6 { .. } => TunnelKind::VxlanIpv6,
        }
    }

    #[inline]
    fn overhead_bytes(&self) -> usize {
        match self.underlay {
            VxlanUnderlay::Ipv4 { .. } => {
                ETH_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN + VXLAN_HEADER_LEN
            }
            VxlanUnderlay::Ipv6 { .. } => {
                ETH_HEADER_LEN + IPV6_HEADER_LEN + UDP_HEADER_LEN + VXLAN_HEADER_LEN
            }
        }
    }

    #[inline]
    fn encapsulates_ipv6(&self) -> bool {
        matches!(self.underlay, VxlanUnderlay::Ipv6 { .. })
    }

    #[inline]
    fn encapsulate(&self, inner_eth_frame: &[u8]) -> Result<PacketBuf, RouterError> {
        vxlan::encapsulate_vxlan(inner_eth_frame, self)
    }

    #[inline]
    fn encapsulate_into(&self, inner_eth_frame: &[u8], out: &mut PacketBuf) -> Result<(), RouterError> {
        vxlan::encapsulate_vxlan_into(inner_eth_frame, self, out)
    }

    #[inline]
    fn decapsulate_eth<'a>(
        &self,
        outer_eth_frame: &'a [u8],
    ) -> Result<&'a [u8], RouterError> {
        vxlan::decapsulate_vxlan(outer_eth_frame, Some(self)).map(|decap| decap.inner_frame)
    }

    #[inline]
    fn decapsulate_ipv6_payload<'a>(
        &self,
        ipv6_packet: &'a [u8],
    ) -> Result<&'a [u8], RouterError> {
        match self.underlay {
            VxlanUnderlay::Ipv6 { local, remote } => {
                let (expected_local, expected_remote) = if ipv6_packet.len() >= IPV6_HEADER_LEN
                    && ipv6_packet[24..40] == remote.0[..]
                    && ipv6_packet[8..24] == local.0[..]
                {
                    (remote, local)
                } else {
                    (local, remote)
                };
                vxlan::decapsulate_vxlan_ipv6_packet(
                    ipv6_packet,
                    Some(self.vni),
                    Some(self.dst_port),
                    Some(expected_local),
                    Some(expected_remote),
                )
                .map(|decap| decap.inner_frame)
            }
            VxlanUnderlay::Ipv4 { .. } => Err(RouterError::InvalidEtherType),
        }
    }
}

impl L2TunnelCodec for TunnelConfig {
    #[inline]
    fn kind(&self) -> TunnelKind {
        match self {
            TunnelConfig::EtherIpV6(cfg) => cfg.kind(),
            TunnelConfig::Vxlan(cfg) => cfg.kind(),
        }
    }

    #[inline]
    fn overhead_bytes(&self) -> usize {
        match self {
            TunnelConfig::EtherIpV6(cfg) => cfg.overhead_bytes(),
            TunnelConfig::Vxlan(cfg) => cfg.overhead_bytes(),
        }
    }

    #[inline]
    fn encapsulates_ipv6(&self) -> bool {
        match self {
            TunnelConfig::EtherIpV6(cfg) => cfg.encapsulates_ipv6(),
            TunnelConfig::Vxlan(cfg) => cfg.encapsulates_ipv6(),
        }
    }

    #[inline]
    fn encapsulate(&self, inner_eth_frame: &[u8]) -> Result<PacketBuf, RouterError> {
        match self {
            TunnelConfig::EtherIpV6(cfg) => cfg.encapsulate(inner_eth_frame),
            TunnelConfig::Vxlan(cfg) => cfg.encapsulate(inner_eth_frame),
        }
    }

    #[inline]
    fn encapsulate_into(&self, inner_eth_frame: &[u8], out: &mut PacketBuf) -> Result<(), RouterError> {
        match self {
            TunnelConfig::EtherIpV6(cfg) => cfg.encapsulate_into(inner_eth_frame, out),
            TunnelConfig::Vxlan(cfg) => cfg.encapsulate_into(inner_eth_frame, out),
        }
    }

    #[inline]
    fn decapsulate_eth<'a>(
        &self,
        outer_eth_frame: &'a [u8],
    ) -> Result<&'a [u8], RouterError> {
        match self {
            TunnelConfig::EtherIpV6(cfg) => cfg.decapsulate_eth(outer_eth_frame),
            TunnelConfig::Vxlan(cfg) => cfg.decapsulate_eth(outer_eth_frame),
        }
    }

    #[inline]
    fn decapsulate_ipv6_payload<'a>(
        &self,
        ipv6_packet: &'a [u8],
    ) -> Result<&'a [u8], RouterError> {
        match self {
            TunnelConfig::EtherIpV6(cfg) => cfg.decapsulate_ipv6_payload(ipv6_packet),
            TunnelConfig::Vxlan(cfg) => cfg.decapsulate_ipv6_payload(ipv6_packet),
        }
    }
}

/// A single registered tunnel entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelEntry {
    name: [u8; MAX_TUNNEL_NAME_LEN],
    name_len: usize,
    pub port: u16,
    pub config: TunnelConfig,
}

impl TunnelEntry {
    /// Registered tunnel name.
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }

    /// Registered tunnel name bytes.
    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len]
    }
}

/// Fixed-size registry of named tunnels and their UDP ports.
#[derive(Debug, Clone)]
pub struct TunnelRegistry {
    entries: [Option<TunnelEntry>; MAX_TUNNELS],
}

impl Default for TunnelRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelRegistry {
    /// Create an empty registry.
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_TUNNELS],
        }
    }

    /// Default UDP port for a tunnel configuration (0 for non-UDP tunnels).
    pub fn default_port(config: &TunnelConfig) -> u16 {
        match config {
            TunnelConfig::EtherIpV6(_) => 0,
            TunnelConfig::Vxlan(cfg) => cfg.dst_port,
        }
    }

    /// Register a tunnel under `name`. If the name already exists, its entry
    /// is replaced. Returns `BufferFull` when the registry has no free slots.
    pub fn register(&mut self, name: &str, config: TunnelConfig) -> Result<(), RouterError> {
        let port = Self::default_port(&config);
        self.register_with_port(name, port, config)
    }

    /// Register a tunnel with an explicit lookup port. If the name already
    /// exists, its entry is updated in place.
    pub fn register_with_port(
        &mut self,
        name: &str,
        port: u16,
        config: TunnelConfig,
    ) -> Result<(), RouterError> {
        let name_bytes = name.as_bytes();
        if name_bytes.len() > MAX_TUNNEL_NAME_LEN {
            return Err(RouterError::InvalidHeaderLength);
        }

        let mut free_index = None;
        for (i, slot) in self.entries.iter_mut().enumerate() {
            match slot {
                Some(entry) if entry.name_bytes() == name_bytes => {
                    entry.port = port;
                    entry.config = config;
                    return Ok(());
                }
                Some(_) => {}
                None => {
                    if free_index.is_none() {
                        free_index = Some(i);
                    }
                }
            }
        }

        let index = free_index.ok_or(RouterError::BufferFull)?;
        let mut stored_name = [0u8; MAX_TUNNEL_NAME_LEN];
        stored_name[..name_bytes.len()].copy_from_slice(name_bytes);
        self.entries[index] = Some(TunnelEntry {
            name: stored_name,
            name_len: name_bytes.len(),
            port,
            config,
        });
        Ok(())
    }

    /// Look up an entry by name.
    pub fn get_entry(&self, name: &str) -> Option<&TunnelEntry> {
        self.entries
            .iter()
            .filter_map(|slot| slot.as_ref())
            .find(|entry| entry.name() == name)
    }

    /// Look up a tunnel configuration by name.
    pub fn get(&self, name: &str) -> Option<&TunnelConfig> {
        self.get_entry(name).map(|entry| &entry.config)
    }

    /// Alias for [`TunnelRegistry::get`].
    pub fn get_by_name(&self, name: &str) -> Option<&TunnelConfig> {
        self.get(name)
    }

    /// Look up a tunnel configuration by its UDP port.
    pub fn get_by_port(&self, port: u16) -> Option<&TunnelConfig> {
        self.entries
            .iter()
            .filter_map(|slot| slot.as_ref())
            .find(|entry| entry.port == port)
            .map(|entry| &entry.config)
    }

    /// Look up a VXLAN tunnel configuration by VNI.
    pub fn get_by_vni(&self, vni: u32) -> Option<&TunnelConfig> {
        self.entries
            .iter()
            .filter_map(|slot| slot.as_ref())
            .find(|entry| match entry.config {
                TunnelConfig::Vxlan(cfg) => cfg.vni == vni,
                TunnelConfig::EtherIpV6(_) => false,
            })
            .map(|entry| &entry.config)
    }

    /// True if a tunnel with `name` is registered.
    pub fn contains(&self, name: &str) -> bool {
        self.get_entry(name).is_some()
    }

    /// Number of registered tunnels.
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|slot| slot.is_some()).count()
    }

    /// True if no tunnels are registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Iterate over registered tunnels in registration order.
    pub fn iter(&self) -> impl Iterator<Item = &TunnelEntry> {
        self.entries.iter().filter_map(|slot| slot.as_ref())
    }

    /// Remove all registered tunnels.
    pub fn clear(&mut self) {
        self.entries = [None; MAX_TUNNELS];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Ipv6Addr, MacAddr};

    const LOCAL_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    const REMOTE_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    const LOCAL_V6: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    const REMOTE_V6: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
    const LOCAL_V4: [u8; 4] = [192, 0, 2, 1];
    const REMOTE_V4: [u8; 4] = [192, 0, 2, 2];

    fn inner_frame() -> [u8; 14 + 8] {
        [
            0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // dst MAC
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // src MAC
            0x08, 0x00, // EtherType IPv4
            0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04,
        ]
    }

    fn etherip_config() -> EtherIpTunnelConfig {
        EtherIpTunnelConfig::new(LOCAL_V6, REMOTE_V6, LOCAL_MAC, REMOTE_MAC)
    }

    fn vxlan_v4_config() -> VxlanTunnelConfig {
        VxlanTunnelConfig::new_ipv4(100, LOCAL_V4, REMOTE_V4, LOCAL_MAC, REMOTE_MAC)
    }

    fn vxlan_v6_config() -> VxlanTunnelConfig {
        let mut cfg = VxlanTunnelConfig::new_ipv6(200, LOCAL_V6, REMOTE_V6, LOCAL_MAC, REMOTE_MAC);
        cfg.dst_port = 4790;
        cfg
    }

    #[test]
    fn codec_metadata() {
        let e = etherip_config();
        assert_eq!(e.kind(), TunnelKind::EtherIpV6);
        assert_eq!(e.overhead_bytes(), 56);
        assert!(e.encapsulates_ipv6());

        let v4 = vxlan_v4_config();
        assert_eq!(v4.kind(), TunnelKind::VxlanIpv4);
        assert_eq!(v4.overhead_bytes(), 50);
        assert!(!v4.encapsulates_ipv6());

        let v6 = vxlan_v6_config();
        assert_eq!(v6.kind(), TunnelKind::VxlanIpv6);
        assert_eq!(v6.overhead_bytes(), 70);
        assert!(v6.encapsulates_ipv6());

        let wrapped_e = TunnelConfig::EtherIpV6(e);
        assert_eq!(wrapped_e.kind(), TunnelKind::EtherIpV6);
        assert_eq!(wrapped_e.overhead_bytes(), 56);
        assert!(wrapped_e.encapsulates_ipv6());
        let wrapped_v4 = TunnelConfig::Vxlan(v4);
        assert_eq!(wrapped_v4.kind(), TunnelKind::VxlanIpv4);
        assert_eq!(wrapped_v4.overhead_bytes(), 50);
        assert!(!wrapped_v4.encapsulates_ipv6());
        let wrapped_v6 = TunnelConfig::Vxlan(v6);
        assert_eq!(wrapped_v6.kind(), TunnelKind::VxlanIpv6);
        assert_eq!(wrapped_v6.overhead_bytes(), 70);
        assert!(wrapped_v6.encapsulates_ipv6());
    }

    #[test]
    fn polymorphic_dispatch_across_protocols() {
        let e = etherip_config();
        let v4 = vxlan_v4_config();
        let v6 = vxlan_v6_config();
        let codecs: [&dyn L2TunnelCodec; 3] = [&e, &v4, &v6];
        let inner = inner_frame();

        for codec in codecs {
            let packet = codec.encapsulate(&inner).unwrap();
            let bytes = packet.as_slice();
            assert_eq!(
                bytes.len(),
                inner.len() + codec.overhead_bytes(),
                "kind {:?}",
                codec.kind()
            );
            let decapped = codec.decapsulate_eth(bytes).unwrap();
            assert_eq!(decapped, &inner, "kind {:?}", codec.kind());
        }
    }

    #[test]
    fn ipv6_payload_decapsulation_dispatch() {
        let e = etherip_config();
        let v6 = vxlan_v6_config();
        let v4 = vxlan_v4_config();
        let inner = inner_frame();

        for codec in [&e as &dyn L2TunnelCodec, &v6 as &dyn L2TunnelCodec] {
            let packet = codec.encapsulate(&inner).unwrap();
            let payload = &packet.as_slice()[ETH_HEADER_LEN..];
            assert_eq!(
                codec.decapsulate_ipv6_payload(payload).unwrap(),
                &inner,
                "kind {:?}",
                codec.kind()
            );
        }

        let v4_packet = v4.encapsulate(&inner).unwrap();
        assert_eq!(
            v4.decapsulate_ipv6_payload(&v4_packet.as_slice()[ETH_HEADER_LEN..]),
            Err(RouterError::InvalidEtherType)
        );
    }

    #[test]
    fn tunnel_config_trait_delegation() {
        let inner = inner_frame();
        let configs = [
            TunnelConfig::EtherIpV6(etherip_config()),
            TunnelConfig::Vxlan(vxlan_v4_config()),
            TunnelConfig::Vxlan(vxlan_v6_config()),
        ];
        for config in &configs {
            let packet = config.encapsulate(&inner).unwrap();
            assert_eq!(config.decapsulate_eth(packet.as_slice()).unwrap(), &inner);
        }
    }

    #[test]
    fn registry_maps_names_ports_and_vnis() {
        let mut registry = TunnelRegistry::new();
        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);

        let e = TunnelConfig::EtherIpV6(etherip_config());
        let v4 = TunnelConfig::Vxlan(vxlan_v4_config());
        let v6 = TunnelConfig::Vxlan(vxlan_v6_config());

        registry.register("etherip", e).unwrap();
        registry.register("vxlan-v4", v4).unwrap();
        registry.register("vxlan-v6", v6).unwrap();
        assert_eq!(registry.len(), 3);
        assert!(!registry.is_empty());

        assert_eq!(registry.get("etherip"), Some(&e));
        assert_eq!(registry.get_by_name("vxlan-v4"), Some(&v4));
        assert_eq!(registry.get_entry("vxlan-v6").unwrap().name(), "vxlan-v6");
        assert!(registry.contains("etherip"));
        assert!(!registry.contains("missing"));
        assert_eq!(registry.get("missing"), None);

        assert_eq!(registry.get_by_port(0), Some(&e));
        assert_eq!(registry.get_by_port(4789), Some(&v4));
        assert_eq!(registry.get_by_port(4790), Some(&v6));
        assert_eq!(registry.get_by_port(1234), None);

        assert_eq!(registry.get_by_vni(100), Some(&v4));
        assert_eq!(registry.get_by_vni(200), Some(&v6));
        assert_eq!(registry.get_by_vni(999), None);

        let names: Vec<&str> = registry.iter().map(|entry| entry.name()).collect();
        assert_eq!(names, vec!["etherip", "vxlan-v4", "vxlan-v6"]);

        // Registering the same name updates in place rather than consuming a slot.
        let v4_updated = TunnelConfig::Vxlan({
            let mut cfg = vxlan_v4_config();
            cfg.vni = 101;
            cfg
        });
        registry.register("vxlan-v4", v4_updated).unwrap();
        assert_eq!(registry.len(), 3);
        assert_eq!(registry.get("vxlan-v4"), Some(&v4_updated));
        assert_eq!(registry.get_by_vni(101), Some(&v4_updated));

        registry.clear();
        assert!(registry.is_empty());
    }

    #[test]
    fn registry_capacity_and_name_limits() {
        let mut registry = TunnelRegistry::new();
        let cfg = TunnelConfig::Vxlan(vxlan_v4_config());

        for i in 0..MAX_TUNNELS {
            let name = format!("tunnel-{i}");
            registry.register(&name, cfg).unwrap();
        }
        assert_eq!(registry.len(), MAX_TUNNELS);
        assert_eq!(
            registry.register("overflow", cfg),
            Err(RouterError::BufferFull)
        );

        let mut fresh = TunnelRegistry::new();
        let long_name = "x".repeat(MAX_TUNNEL_NAME_LEN + 1);
        assert_eq!(
            fresh.register(&long_name, cfg),
            Err(RouterError::InvalidHeaderLength)
        );
        assert!(fresh.is_empty());
    }

    #[test]
    fn registry_supports_explicit_port_and_multiple_vnis_on_same_port() {
        let mut registry = TunnelRegistry::new();
        let mut cfg_a = vxlan_v4_config();
        cfg_a.vni = 300;
        let mut cfg_b = vxlan_v4_config();
        cfg_b.vni = 301;

        registry
            .register_with_port("a", 5000, TunnelConfig::Vxlan(cfg_a))
            .unwrap();
        registry
            .register_with_port("b", 5001, TunnelConfig::Vxlan(cfg_b))
            .unwrap();
        assert_eq!(
            registry.get_by_port(5000),
            Some(&TunnelConfig::Vxlan(cfg_a))
        );
        assert_eq!(
            registry.get_by_port(5001),
            Some(&TunnelConfig::Vxlan(cfg_b))
        );
        assert_eq!(
            registry.get_by_vni(300),
            Some(&TunnelConfig::Vxlan(cfg_a))
        );
        assert_eq!(
            registry.get_by_vni(301),
            Some(&TunnelConfig::Vxlan(cfg_b))
        );
    }

    #[test]
    fn registry_rejects_invalid_tunnels_through_codec() {
        let mut registry = TunnelRegistry::new();
        let mut cfg = vxlan_v4_config();
        cfg.vni = 0x0100_0000;
        registry
            .register("bad", TunnelConfig::Vxlan(cfg))
            .unwrap();
        assert_eq!(
            registry.get("bad").unwrap().encapsulate(&inner_frame()).err(),
            Some(RouterError::InvalidHeaderLength)
        );
    }
}
