//! Persistent configuration serialization and storage abstraction.
//!
//! The persisted container is a fixed-size, `no_std`-compatible binary blob:
//!
//! ```text
//! bytes  0..4   magic "L2RT"
//! bytes  4..6   version (u16, little endian)
//! bytes  6..8   reserved/flags (u16, little endian, currently 0)
//! bytes  8..12  payload length (u32, little endian)
//! bytes 12..16  CRC-32 of payload (u32, little endian)
//! bytes 16..    UTF-8 Junos `set ...` configuration lines
//! ```

use core::fmt::{self, Write};

use crate::bridge::FdbEntry;
use crate::etherip::EtherIpTunnelConfig;
use crate::junos::{JunosConfig, JunosShell};
use crate::pipeline::WorkerStats;
use crate::routing::{ArpEntry, Ipv4Addr, Ipv4Cidr, Ipv6Cidr, NdpEntry, RouteV4, RouteV6};
use crate::shell::{InterfaceInfo, RouterControl, ShellOutput, SystemStatus};
use crate::types::{Ipv6Addr, PortId, RouterError};

/// Magic bytes identifying a persisted L2RT configuration container.
pub const CONFIG_MAGIC: [u8; 4] = *b"L2RT";
/// Current persisted configuration format version.
pub const CONFIG_VERSION: u16 = 1;
/// Size of the fixed binary container header, in bytes.
pub const CONFIG_HEADER_LEN: usize = 16;
/// Maximum total size of a persisted configuration container, in bytes.
pub const MAX_PERSISTED_BYTES: usize = 8192;

/// Errors returned by configuration persistence operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistError {
    NotFound,
    InvalidMagic,
    UnsupportedVersion,
    ChecksumMismatch,
    BufferTooSmall,
    ParseError,
    IoError,
}

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = make_crc32_table();

/// Compute the standard IEEE 802.3 CRC-32 (polynomial `0xEDB88320`).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let index = ((crc ^ byte as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[index];
    }
    !crc
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
    overflow: bool,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            len: 0,
            overflow: false,
        }
    }
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let Some(end) = self.len.checked_add(bytes.len()) else {
            self.overflow = true;
            return Err(fmt::Error);
        };
        if end > self.buf.len() {
            self.overflow = true;
            return Err(fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// Encode `config` into the binary container format in `out`.
///
/// Returns the total number of bytes written, including the fixed header.
pub fn encode_config(config: &JunosConfig, out: &mut [u8]) -> Result<usize, PersistError> {
    config.validate().map_err(|_| PersistError::ParseError)?;
    if out.len() < CONFIG_HEADER_LEN {
        return Err(PersistError::BufferTooSmall);
    }

    let max_payload = MAX_PERSISTED_BYTES - CONFIG_HEADER_LEN;
    let capacity = (out.len() - CONFIG_HEADER_LEN).min(max_payload);
    let payload_len = {
        let mut writer = SliceWriter::new(&mut out[CONFIG_HEADER_LEN..CONFIG_HEADER_LEN + capacity]);
        if config.write_set(&mut writer).is_err() || writer.overflow {
            return Err(PersistError::BufferTooSmall);
        }
        writer.len
    };

    let payload_len_u32 = payload_len as u32;
    let crc = crc32(&out[CONFIG_HEADER_LEN..CONFIG_HEADER_LEN + payload_len]);

    out[0..4].copy_from_slice(&CONFIG_MAGIC);
    out[4..6].copy_from_slice(&CONFIG_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&0u16.to_le_bytes());
    out[8..12].copy_from_slice(&payload_len_u32.to_le_bytes());
    out[12..16].copy_from_slice(&crc.to_le_bytes());

    Ok(CONFIG_HEADER_LEN + payload_len)
}

/// Decode a binary configuration container into a validated [`JunosConfig`].
pub fn decode_config(bytes: &[u8]) -> Result<JunosConfig, PersistError> {
    if bytes.is_empty() || bytes.iter().all(|&b| b == 0) {
        return Err(PersistError::NotFound);
    }
    if bytes.len() < CONFIG_HEADER_LEN {
        if bytes.len() >= 4 && bytes[0..4] != CONFIG_MAGIC {
            return Err(PersistError::InvalidMagic);
        }
        return Err(PersistError::NotFound);
    }

    if bytes[0..4] != CONFIG_MAGIC {
        return Err(PersistError::InvalidMagic);
    }

    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != CONFIG_VERSION {
        return Err(PersistError::UnsupportedVersion);
    }

    let payload_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if payload_len > MAX_PERSISTED_BYTES - CONFIG_HEADER_LEN {
        return Err(PersistError::ParseError);
    }
    let total_len = CONFIG_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(PersistError::ParseError)?;
    if bytes.len() < total_len {
        return Err(PersistError::ParseError);
    }

    let payload = &bytes[CONFIG_HEADER_LEN..total_len];
    let expected_crc = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if crc32(payload) != expected_crc {
        return Err(PersistError::ChecksumMismatch);
    }

    let text = core::str::from_utf8(payload).map_err(|_| PersistError::ParseError)?;

    let mut shell = JunosShell::new(false);
    shell.config_mode = true;
    let mut control = NoopControl;
    let mut output = ShellOutput::new();

    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(command) = line.split_whitespace().next() else {
            continue;
        };
        if !command.eq_ignore_ascii_case("set") {
            return Err(PersistError::ParseError);
        }
        let before = output.len();
        let _ = shell.execute_line(line, &mut control, &mut output);
        if output.len() != before {
            return Err(PersistError::ParseError);
        }
    }

    shell
        .candidate
        .validate()
        .map_err(|_| PersistError::ParseError)?;
    Ok(shell.candidate)
}

/// Raw byte storage backend for persisted router configuration.
pub trait ConfigStorage {
    /// Load the raw stored container into `out`, returning its length.
    fn load_raw(&self, out: &mut [u8]) -> Result<usize, PersistError>;
    /// Store a raw container.
    fn save_raw(&mut self, data: &[u8]) -> Result<(), PersistError>;
}

/// Encode `config` and save it to `storage`, returning the encoded length.
pub fn save_config<S: ConfigStorage>(
    storage: &mut S,
    config: &JunosConfig,
) -> Result<usize, PersistError> {
    let mut buf = [0u8; MAX_PERSISTED_BYTES];
    let len = encode_config(config, &mut buf)?;
    storage.save_raw(&buf[..len])?;
    Ok(len)
}

/// Load and decode a configuration from `storage`.
pub fn load_config<S: ConfigStorage>(storage: &S) -> Result<JunosConfig, PersistError> {
    let mut buf = [0u8; MAX_PERSISTED_BYTES];
    let len = storage.load_raw(&mut buf)?;
    decode_config(&buf[..len])
}

/// Fixed-capacity in-memory configuration storage for tests and simulations.
pub struct MemoryConfigStorage {
    buf: [u8; MAX_PERSISTED_BYTES],
    len: usize,
}

impl MemoryConfigStorage {
    /// Create an empty storage backend.
    pub const fn new() -> Self {
        Self {
            buf: [0u8; MAX_PERSISTED_BYTES],
            len: 0,
        }
    }

    /// View the currently stored raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Clear the stored configuration.
    pub fn clear(&mut self) {
        self.buf.fill(0);
        self.len = 0;
    }
}

impl Default for MemoryConfigStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigStorage for MemoryConfigStorage {
    fn load_raw(&self, out: &mut [u8]) -> Result<usize, PersistError> {
        if self.len == 0 {
            return Err(PersistError::NotFound);
        }
        if out.len() < self.len {
            return Err(PersistError::BufferTooSmall);
        }
        out[..self.len].copy_from_slice(&self.buf[..self.len]);
        Ok(self.len)
    }

    fn save_raw(&mut self, data: &[u8]) -> Result<(), PersistError> {
        if data.len() > MAX_PERSISTED_BYTES {
            return Err(PersistError::BufferTooSmall);
        }
        self.buf.fill(0);
        self.buf[..data.len()].copy_from_slice(data);
        self.len = data.len();
        Ok(())
    }
}

struct NoopControl;

impl RouterControl for NoopControl {
    fn status(&self) -> SystemStatus {
        SystemStatus::default()
    }

    fn interfaces(&self, _out: &mut [InterfaceInfo]) -> usize {
        0
    }

    fn fdb_snapshot(&self, _out: &mut [FdbEntry]) -> usize {
        0
    }

    fn arp_snapshot(&self, _out: &mut [ArpEntry]) -> usize {
        0
    }

    fn ndp_snapshot(&self, _out: &mut [NdpEntry]) -> usize {
        0
    }

    fn routes_v4_snapshot(&self, _out: &mut [RouteV4]) -> usize {
        0
    }

    fn routes_v6_snapshot(&self, _out: &mut [RouteV6]) -> usize {
        0
    }

    fn add_route_v4(
        &mut self,
        _dest: Ipv4Cidr,
        _next_hop: Option<Ipv4Addr>,
        _port: PortId,
        _metric: u16,
    ) -> Result<(), RouterError> {
        Ok(())
    }

    fn del_route_v4(&mut self, _dest: Ipv4Cidr) -> bool {
        false
    }

    fn add_route_v6(
        &mut self,
        _dest: Ipv6Cidr,
        _next_hop: Option<Ipv6Addr>,
        _port: PortId,
        _metric: u16,
    ) -> Result<(), RouterError> {
        Ok(())
    }

    fn del_route_v6(&mut self, _dest: Ipv6Cidr) -> bool {
        false
    }

    fn tunnel_config(&self) -> Option<(PortId, EtherIpTunnelConfig, usize, u16)> {
        None
    }

    fn worker_stats(&self, _out: &mut [WorkerStats]) -> usize {
        0
    }

    fn ping_v4(&mut self, _dst: Ipv4Addr, _count: u16, _out: &mut dyn fmt::Write) {}

    fn ping_v6(&mut self, _dst: Ipv6Addr, _count: u16, _out: &mut dyn fmt::Write) {}

    fn run_bench(&mut self, _packets: usize, _out: &mut dyn fmt::Write) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::junos::{
        BridgeDomainStanza, InterfaceConfig, IpsecStanza, TunnelKind, TunnelStanza,
        MAX_JUNOS_INTERFACES, MAX_JUNOS_STATIC_V4, MAX_JUNOS_STATIC_V6, MAX_JUNOS_TUNNELS,
    };

    fn full_config() -> JunosConfig {
        let mut config = JunosConfig::new();
        assert!(config.set_host_name("edge-router-1"));
        config.tcp_mss = 1400;

        let mut iface = InterfaceConfig::EMPTY;
        assert!(iface.set_name("ge-0/0/0"));
        iface.ipv4 = Some(Ipv4Cidr::new(Ipv4Addr::new(192, 168, 1, 1), 24));
        iface.ipv6 = Some(Ipv6Cidr::new(
            Ipv6Addr::from_segments([0x2001, 0x0db8, 0x0001, 0, 0, 0, 0, 1]),
            64,
        ));
        iface.valid = true;
        config.interfaces[0] = iface;

        let mut iface2 = InterfaceConfig::EMPTY;
        assert!(iface2.set_name("xe-0/0/1"));
        iface2.ipv4 = Some(Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 1), 30));
        iface2.valid = true;
        config.interfaces[1] = iface2;

        let mut etherip = TunnelStanza::EMPTY;
        assert!(etherip.set_name("ip6tun0"));
        etherip.kind = TunnelKind::EtherIpV6;
        etherip.local_v6 = Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10]));
        etherip.remote_v6 = Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x20]));
        etherip.mtu = 1400;
        etherip.valid = true;
        config.tunnels[0] = etherip;

        let mut vxlan4 = TunnelStanza::EMPTY;
        assert!(vxlan4.set_name("vxlan-v4"));
        vxlan4.kind = TunnelKind::Vxlan;
        vxlan4.vni = 100;
        vxlan4.local_v4 = Some(Ipv4Addr::new(192, 168, 1, 1));
        vxlan4.remote_v4 = Some(Ipv4Addr::new(192, 168, 1, 2));
        vxlan4.dst_port = 4789;
        vxlan4.mtu = 1450;
        vxlan4.valid = true;
        config.tunnels[1] = vxlan4;

        let mut vxlan6 = TunnelStanza::EMPTY;
        assert!(vxlan6.set_name("vxlan-v6"));
        vxlan6.kind = TunnelKind::Vxlan;
        vxlan6.vni = 200;
        vxlan6.local_v6 = Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x30]));
        vxlan6.remote_v6 = Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x40]));
        vxlan6.dst_port = 4790;
        vxlan6.mtu = 1500;
        vxlan6.valid = true;
        config.tunnels[2] = vxlan6;

        config.static_routes_v4[0] = (
            Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8),
            Ipv4Addr::new(192, 168, 1, 254),
            PortId(0),
            10,
        );
        config.static_routes_v4_len = 1;

        config.static_routes_v6[0] = (
            Ipv6Cidr::new(
                Ipv6Addr::from_segments([0x2001, 0x0db8, 0x0100, 0, 0, 0, 0, 0]),
                48,
            ),
            Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]),
            PortId(0),
            20,
        );
        config.static_routes_v6_len = 1;

        assert_eq!(config.interfaces.len(), MAX_JUNOS_INTERFACES);
        assert_eq!(config.tunnels.len(), MAX_JUNOS_TUNNELS);
        assert_eq!(config.static_routes_v4.len(), MAX_JUNOS_STATIC_V4);
        assert_eq!(config.static_routes_v6.len(), MAX_JUNOS_STATIC_V6);
        assert!(config.validate().is_ok());
        config
    }

    fn crc32_bitwise_reference(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= byte as u32;
            let mut bit = 0;
            while bit < 8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
                bit += 1;
            }
        }
        !crc
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0x0000_0000);
    }

    #[test]
    fn crc32_table_matches_bitwise_reference() {
        let mut data = [0u8; 512];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        assert_eq!(crc32(b"123456789"), crc32_bitwise_reference(b"123456789"));
        assert_eq!(crc32(b""), crc32_bitwise_reference(b""));
        for len in 0..=data.len() {
            assert_eq!(
                crc32(&data[..len]),
                crc32_bitwise_reference(&data[..len])
            );
        }
    }

    #[test]
    fn full_config_roundtrip() {
        let config = full_config();
        let mut buf = [0u8; MAX_PERSISTED_BYTES];
        let len = encode_config(&config, &mut buf).expect("encode");
        assert!(len > CONFIG_HEADER_LEN);
        assert_eq!(&buf[0..4], b"L2RT");
        assert_eq!(u16::from_le_bytes([buf[4], buf[5]]), CONFIG_VERSION);
        assert_eq!(&buf[6..8], &[0, 0]);

        let decoded = decode_config(&buf[..len]).expect("decode");
        assert_eq!(decoded, config);
    }

    #[test]
    fn bit_flip_detected_as_checksum_mismatch() {
        let config = full_config();
        let mut buf = [0u8; MAX_PERSISTED_BYTES];
        let len = encode_config(&config, &mut buf).expect("encode");
        buf[CONFIG_HEADER_LEN + 2] ^= 0x01;
        assert_eq!(
            decode_config(&buf[..len]),
            Err(PersistError::ChecksumMismatch)
        );
    }

    #[test]
    fn empty_and_zeroed_storage_not_found() {
        assert_eq!(decode_config(&[]), Err(PersistError::NotFound));
        let zeros = [0u8; 64];
        assert_eq!(decode_config(&zeros), Err(PersistError::NotFound));
        let storage = MemoryConfigStorage::new();
        assert_eq!(load_config(&storage), Err(PersistError::NotFound));
    }

    #[test]
    fn invalid_magic_rejected() {
        let config = full_config();
        let mut buf = [0u8; MAX_PERSISTED_BYTES];
        let len = encode_config(&config, &mut buf).expect("encode");
        buf[0] = b'X';
        assert_eq!(
            decode_config(&buf[..len]),
            Err(PersistError::InvalidMagic)
        );
    }

    #[test]
    fn unsupported_version_rejected() {
        let config = full_config();
        let mut buf = [0u8; MAX_PERSISTED_BYTES];
        let len = encode_config(&config, &mut buf).expect("encode");
        buf[4..6].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            decode_config(&buf[..len]),
            Err(PersistError::UnsupportedVersion)
        );
    }

    #[test]
    fn memory_storage_save_load_roundtrip() {
        let config = full_config();
        let mut storage = MemoryConfigStorage::new();
        let len = save_config(&mut storage, &config).expect("save");
        assert_eq!(storage.as_bytes().len(), len);
        let loaded = load_config(&storage).expect("load");
        assert_eq!(loaded, config);
    }

    #[test]
    fn autoconf_disable_and_tunnel_logical_roundtrip() {
        let mut config = JunosConfig::new();
        assert!(config.set_host_name("edge-ra"));
        let mut iface = InterfaceConfig::EMPTY;
        assert!(iface.set_name("eth0"));
        iface.ipv6_ra = true;
        iface.disabled = true;
        iface.valid = true;
        config.interfaces[0] = iface;

        let mut tunnel = TunnelStanza::EMPTY;
        assert!(tunnel.set_name("et-0/0/0"));
        tunnel.kind = TunnelKind::EtherIpV6;
        tunnel.local_v6 = Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]));
        tunnel.remote_v6 = Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 2]));
        tunnel.logical_ipv6 = Some(Ipv6Cidr::new(
            Ipv6Addr::from_segments([0xfd00, 0, 0, 0, 0, 0, 0, 1]),
            64,
        ));
        tunnel.mtu = 1400;
        tunnel.disabled = true;
        tunnel.valid = true;
        config.tunnels[0] = tunnel;

        let mut buf = [0u8; MAX_PERSISTED_BYTES];
        let len = encode_config(&config, &mut buf).expect("encode");
        let decoded = decode_config(&buf[..len]).expect("decode");
        assert_eq!(decoded, config);
        let iface = decoded.find_interface("eth0").unwrap();
        assert!(iface.ipv6_ra);
        assert!(iface.disabled);
        let tunnel = decoded.find_tunnel("et-0/0/0").unwrap();
        assert!(tunnel.disabled);
        assert_eq!(tunnel.logical_ipv6, Some(Ipv6Cidr::new(
            Ipv6Addr::from_segments([0xfd00, 0, 0, 0, 0, 0, 0, 1]),
            64,
        )));
    }

    #[test]
    fn save_and_load_preserves_ipsec_config() {
        let mut config = JunosConfig::new();
        assert!(config.set_host_name("edge-ipsec"));

        let mut tunnel = TunnelStanza::EMPTY;
        assert!(tunnel.set_name("etherip0"));
        tunnel.kind = TunnelKind::EtherIpV6;
        tunnel.local_v6 = Some(Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]));
        tunnel.remote_v6 = Some(Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]));
        tunnel.mtu = 1400;
        tunnel.valid = true;
        config.tunnels[0] = tunnel;

        let mut ipsec = IpsecStanza::EMPTY;
        assert!(ipsec.set_tunnel_name("etherip0"));
        ipsec.valid = true;
        ipsec.spi_in = 0x1122_3344;
        ipsec.spi_out = 0x5566_7788;
        ipsec.key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        ipsec.key_set = true;
        ipsec.salt = [0xa1, 0xb2, 0xc3, 0xd4];
        config.ipsec = ipsec;
        assert!(config.validate().is_ok());

        let mut storage = MemoryConfigStorage::new();
        save_config(&mut storage, &config).expect("save");
        let loaded = load_config(&storage).expect("load");
        assert_eq!(loaded, config);
        assert_eq!(loaded.ipsec.valid, true);
        assert_eq!(loaded.ipsec.spi_in, 0x1122_3344);
        assert_eq!(loaded.ipsec.spi_out, 0x5566_7788);
        assert_eq!(loaded.ipsec.key, config.ipsec.key);
        assert_eq!(loaded.ipsec.salt, [0xa1, 0xb2, 0xc3, 0xd4]);
    }

    #[test]
    fn bridge_domain_roundtrip() {
        let mut config = JunosConfig::new();
        assert!(config.set_host_name("edge-bridge"));
        let mut bd = BridgeDomainStanza::EMPTY;
        assert!(bd.set_name("br0"));
        assert!(bd.add_member("eth0").is_ok());
        assert!(bd.add_member("eth1").is_ok());
        assert!(bd.add_member("etherip0").is_ok());
        bd.valid = true;
        config.bridge_domains[0] = bd;
        assert!(config.validate().is_ok());

        let mut buf = [0u8; MAX_PERSISTED_BYTES];
        let len = encode_config(&config, &mut buf).expect("encode");
        let decoded = decode_config(&buf[..len]).expect("decode");
        assert_eq!(decoded, config);
        let decoded_bd = decoded.find_bridge_domain("br0").expect("bridge domain");
        assert_eq!(decoded_bd.member_count, 3);
        assert_eq!(decoded_bd.member(0), Some("eth0"));
        assert_eq!(decoded_bd.member(1), Some("eth1"));
        assert_eq!(decoded_bd.member(2), Some("etherip0"));
    }

    #[test]
    fn save_and_load_preserves_login_password() {
        let mut config = JunosConfig::new();
        assert!(config.set_host_name("edge-login"));
        config
            .set_login_credentials("netops", "s3cr3t-pass")
            .expect("valid login credentials");
        assert!(config.validate().is_ok());

        let mut storage = MemoryConfigStorage::new();
        save_config(&mut storage, &config).expect("save");
        assert!(!storage.as_bytes().windows(b"s3cr3t-pass".len()).any(|w| w == b"s3cr3t-pass"));
        let loaded = load_config(&storage).expect("load");
        assert_eq!(loaded, config);
        assert!(loaded.login_configured);
        assert_eq!(loaded.login_user(), "netops");
        assert_eq!(loaded.login_salt, config.login_salt);
        assert_eq!(loaded.login_hash, config.login_hash);
        assert_eq!(
            crate::ssh::hash_password(&loaded.login_salt, b"s3cr3t-pass"),
            loaded.login_hash
        );
    }
}
