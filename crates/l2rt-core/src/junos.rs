//! Juniper Junos-style hierarchical configuration and operational CLI shell.
//!
//! This module is `no_std` compatible and uses only fixed-size buffers. It
//! integrates with the router shell actions through [`crate::shell`].

use core::fmt::{self, Write};

use crate::routing::{
    Ipv4Addr, Ipv4Cidr, Ipv6Cidr, parse_ipv4, parse_ipv4_cidr, parse_ipv6, parse_ipv6_cidr,
};
use crate::shell::{
    InterfaceState, LineEditor, LineEvent, RouterControl, RouterShell, ShellAction, ShellOutput,
    SHELL_LINE_CAPACITY,
};
use crate::types::{Ipv6Addr, PortId};

/// Maximum number of configured interfaces.
pub const MAX_JUNOS_INTERFACES: usize = 8;
/// Maximum number of configured tunnels.
pub const MAX_JUNOS_TUNNELS: usize = 8;
/// Maximum number of IPv4 static routes.
pub const MAX_JUNOS_STATIC_V4: usize = 32;
/// Maximum number of IPv6 static routes.
pub const MAX_JUNOS_STATIC_V6: usize = 32;
/// Maximum number of configured bridge domains.
pub const MAX_JUNOS_BRIDGE_DOMAINS: usize = 4;
/// Maximum number of member interfaces per bridge domain.
pub const MAX_BRIDGE_MEMBERS: usize = 8;

/// Maximum length of an interface, tunnel, or bridge domain name.
pub const MAX_NAME_LEN: usize = 32;
const NAME_CAPACITY: usize = MAX_NAME_LEN;
const HIERARCHY_CAPACITY: usize = 128;
const USER_CAPACITY: usize = 32;
const MAX_TOKENS: usize = 32;
const DEFAULT_HOST_NAME: &str = "l2rt";
const DEFAULT_TCP_MSS: u16 = 1360;
const DEFAULT_ETHERIP_MTU: usize = 1280;
const DEFAULT_VXLAN_MTU: usize = 1500;
const DEFAULT_VXLAN_PORT: u16 = 4789;
const DEFAULT_PING_COUNT: u16 = 4;
const MAX_PING_COUNT: u16 = 16;
const DEFAULT_BENCH_PACKETS: usize = 1000;

fn copy_name(dst: &mut [u8; NAME_CAPACITY], dst_len: &mut usize, name: &str) -> bool {
    if name.is_empty() || name.len() > NAME_CAPACITY {
        return false;
    }
    dst.fill(0);
    dst[..name.len()].copy_from_slice(name.as_bytes());
    *dst_len = name.len();
    true
}

fn name_str(buf: &[u8; NAME_CAPACITY], len: usize) -> &str {
    let len = len.min(NAME_CAPACITY);
    core::str::from_utf8(&buf[..len]).unwrap_or("")
}

/// A configured interface address stanza.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub name: [u8; NAME_CAPACITY],
    pub name_len: usize,
    pub ipv4: Option<Ipv4Cidr>,
    pub ipv6: Option<Ipv6Cidr>,
    pub ipv6_ra: bool,
    pub disabled: bool,
    pub valid: bool,
}

impl InterfaceConfig {
    pub const EMPTY: Self = Self {
        name: [0u8; NAME_CAPACITY],
        name_len: 0,
        ipv4: None,
        ipv6: None,
        ipv6_ra: false,
        disabled: false,
        valid: false,
    };

    pub fn name(&self) -> &str {
        name_str(&self.name, self.name_len)
    }

    pub fn set_name(&mut self, name: &str) -> bool {
        copy_name(&mut self.name, &mut self.name_len, name)
    }

    pub fn state(&self) -> InterfaceState {
        if !self.valid {
            InterfaceState::Unconfigured
        } else if self.disabled {
            InterfaceState::Disabled
        } else if self.ipv4.is_some() || self.ipv6.is_some() || self.ipv6_ra {
            InterfaceState::Enabled
        } else {
            InterfaceState::Unconfigured
        }
    }
}

impl Default for InterfaceConfig {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Supported tunnel encapsulation types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelKind {
    EtherIpV6,
    Vxlan,
}

impl TunnelKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EtherIpV6 => "etherip-v6",
            Self::Vxlan => "vxlan",
        }
    }
}

/// A configured tunnel stanza.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelStanza {
    pub name: [u8; NAME_CAPACITY],
    pub name_len: usize,
    pub kind: TunnelKind,
    pub vni: u32,
    pub local_v4: Option<Ipv4Addr>,
    pub remote_v4: Option<Ipv4Addr>,
    pub local_v6: Option<Ipv6Addr>,
    pub remote_v6: Option<Ipv6Addr>,
    pub logical_ipv6: Option<Ipv6Cidr>,
    pub dst_port: u16,
    pub mtu: usize,
    pub disabled: bool,
    pub valid: bool,
}

impl TunnelStanza {
    pub const EMPTY: Self = Self {
        name: [0u8; NAME_CAPACITY],
        name_len: 0,
        kind: TunnelKind::EtherIpV6,
        vni: 0,
        local_v4: None,
        remote_v4: None,
        local_v6: None,
        remote_v6: None,
        logical_ipv6: None,
        dst_port: 0,
        mtu: 0,
        disabled: false,
        valid: false,
    };

    pub fn name(&self) -> &str {
        name_str(&self.name, self.name_len)
    }

    pub fn set_name(&mut self, name: &str) -> bool {
        copy_name(&mut self.name, &mut self.name_len, name)
    }

    pub fn state(&self) -> InterfaceState {
        if !self.valid {
            InterfaceState::Unconfigured
        } else if self.disabled {
            InterfaceState::Disabled
        } else if (self.local_v6.is_some() && self.remote_v6.is_some())
            || (self.local_v4.is_some() && self.remote_v4.is_some())
        {
            InterfaceState::Enabled
        } else {
            InterfaceState::Unconfigured
        }
    }

    fn local_display(&self) -> EndpointDisplay {
        if let Some(v6) = self.local_v6 {
            EndpointDisplay::V6(v6)
        } else if let Some(v4) = self.local_v4 {
            EndpointDisplay::V4(v4)
        } else {
            EndpointDisplay::None
        }
    }

    fn remote_display(&self) -> EndpointDisplay {
        if let Some(v6) = self.remote_v6 {
            EndpointDisplay::V6(v6)
        } else if let Some(v4) = self.remote_v4 {
            EndpointDisplay::V4(v4)
        } else {
            EndpointDisplay::None
        }
    }
}

impl Default for TunnelStanza {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// A configured bridge domain stanza.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeDomainStanza {
    pub name: [u8; NAME_CAPACITY],
    pub name_len: usize,
    pub members: [[u8; NAME_CAPACITY]; MAX_BRIDGE_MEMBERS],
    pub member_lens: [usize; MAX_BRIDGE_MEMBERS],
    pub member_count: usize,
    pub valid: bool,
}

impl BridgeDomainStanza {
    pub const EMPTY: Self = Self {
        name: [0u8; NAME_CAPACITY],
        name_len: 0,
        members: [[0u8; NAME_CAPACITY]; MAX_BRIDGE_MEMBERS],
        member_lens: [0usize; MAX_BRIDGE_MEMBERS],
        member_count: 0,
        valid: false,
    };

    pub fn name(&self) -> &str {
        name_str(&self.name, self.name_len)
    }

    pub fn set_name(&mut self, name: &str) -> bool {
        copy_name(&mut self.name, &mut self.name_len, name)
    }

    pub fn member(&self, index: usize) -> Option<&str> {
        if index >= self.member_count || index >= MAX_BRIDGE_MEMBERS {
            return None;
        }
        Some(name_str(&self.members[index], self.member_lens[index]))
    }

    pub fn has_member(&self, name: &str) -> bool {
        let count = self.member_count.min(MAX_BRIDGE_MEMBERS);
        (0..count).any(|i| self.member(i) == Some(name))
    }

    pub fn add_member(&mut self, name: &str) -> Result<(), &'static str> {
        if name.is_empty() || name.len() > NAME_CAPACITY {
            return Err("invalid bridge member name");
        }
        if self.has_member(name) {
            return Ok(());
        }
        if self.member_count >= MAX_BRIDGE_MEMBERS {
            return Err("bridge domain member table full");
        }
        let index = self.member_count;
        if !copy_name(&mut self.members[index], &mut self.member_lens[index], name) {
            return Err("invalid bridge member name");
        }
        self.member_count += 1;
        Ok(())
    }

    pub fn remove_member(&mut self, name: &str) -> bool {
        let count = self.member_count.min(MAX_BRIDGE_MEMBERS);
        let Some(index) = (0..count).find(|&i| self.member(i) == Some(name)) else {
            return false;
        };
        self.members.copy_within(index + 1..count, index);
        self.member_lens.copy_within(index + 1..count, index);
        self.members[count - 1] = [0u8; NAME_CAPACITY];
        self.member_lens[count - 1] = 0;
        self.member_count = count - 1;
        true
    }
}

impl Default for BridgeDomainStanza {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// A configured IPsec tunnel security association stanza.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpsecStanza {
    pub valid: bool,
    pub tunnel_name: [u8; MAX_NAME_LEN],
    pub tunnel_name_len: usize,
    pub spi_out: u32,
    pub spi_in: u32,
    pub key: [u8; 32],
    pub key_set: bool,
    pub salt: [u8; 4],
}

impl IpsecStanza {
    pub const EMPTY: Self = Self {
        valid: false,
        tunnel_name: [0u8; MAX_NAME_LEN],
        tunnel_name_len: 0,
        spi_out: 0,
        spi_in: 0,
        key: [0u8; 32],
        key_set: false,
        salt: [0u8; 4],
    };

    pub fn tunnel_name(&self) -> &str {
        let len = self.tunnel_name_len.min(MAX_NAME_LEN);
        core::str::from_utf8(&self.tunnel_name[..len]).unwrap_or("")
    }

    pub fn set_tunnel_name(&mut self, name: &str) -> bool {
        copy_name(&mut self.tunnel_name, &mut self.tunnel_name_len, name)
    }
}

impl Default for IpsecStanza {
    fn default() -> Self {
        Self::EMPTY
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parse a decimal `u32` or a `0x`-prefixed hexadecimal value.
pub fn parse_u32_or_hex(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() || hex.len() > 8 {
            return None;
        }
        let mut value = 0u32;
        for byte in hex.bytes() {
            let digit = hex_nibble(byte)?;
            value = (value << 4) | digit as u32;
        }
        Some(value)
    } else {
        s.parse::<u32>().ok()
    }
}

/// Parse exactly `2 * N` hexadecimal characters into `N` bytes.
///
/// An optional `0x` or `0X` prefix is accepted.
pub fn parse_hex_bytes<const N: usize>(s: &str) -> Option<[u8; N]> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if hex.len() != N * 2 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    let mut i = 0usize;
    while i < N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

/// Write bytes as lowercase hexadecimal without a prefix.
pub fn write_hex_bytes(out: &mut dyn fmt::Write, bytes: &[u8]) -> fmt::Result {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        out.write_char(DIGITS[(byte >> 4) as usize] as char)?;
        out.write_char(DIGITS[(byte & 0x0f) as usize] as char)?;
    }
    Ok(())
}

enum EndpointDisplay {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    None,
}

impl fmt::Display for EndpointDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(addr) => write!(f, "{}", addr),
            Self::V6(addr) => write!(f, "{}", addr),
            Self::None => f.write_str("-"),
        }
    }
}

type StaticRouteV4 = (Ipv4Cidr, Ipv4Addr, PortId, u16);
type StaticRouteV6 = (Ipv6Cidr, Ipv6Addr, PortId, u16);

const EMPTY_STATIC_V4: StaticRouteV4 = (
    Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0),
    Ipv4Addr::UNSPECIFIED,
    PortId(0),
    0,
);
const EMPTY_STATIC_V6: StaticRouteV6 = (
    Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 0),
    Ipv6Addr::UNSPECIFIED,
    PortId(0),
    0,
);

/// Complete hierarchical Junos-style configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JunosConfig {
    pub host_name: [u8; NAME_CAPACITY],
    pub host_name_len: usize,
    pub tcp_mss: u16,
    pub interfaces: [InterfaceConfig; MAX_JUNOS_INTERFACES],
    pub tunnels: [TunnelStanza; MAX_JUNOS_TUNNELS],
    pub static_routes_v4: [StaticRouteV4; MAX_JUNOS_STATIC_V4],
    pub static_routes_v4_len: usize,
    pub static_routes_v6: [StaticRouteV6; MAX_JUNOS_STATIC_V6],
    pub static_routes_v6_len: usize,
    pub bridge_domains: [BridgeDomainStanza; MAX_JUNOS_BRIDGE_DOMAINS],
    pub ipsec: IpsecStanza,
    pub login_configured: bool,
    pub login_user: [u8; 32],
    pub login_user_len: usize,
    pub login_salt: [u8; 8],
    pub login_hash: [u8; 32],
}

impl JunosConfig {
    pub const EMPTY: Self = Self {
        host_name: [0u8; NAME_CAPACITY],
        host_name_len: 0,
        tcp_mss: DEFAULT_TCP_MSS,
        interfaces: [InterfaceConfig::EMPTY; MAX_JUNOS_INTERFACES],
        tunnels: [TunnelStanza::EMPTY; MAX_JUNOS_TUNNELS],
        static_routes_v4: [EMPTY_STATIC_V4; MAX_JUNOS_STATIC_V4],
        static_routes_v4_len: 0,
        static_routes_v6: [EMPTY_STATIC_V6; MAX_JUNOS_STATIC_V6],
        static_routes_v6_len: 0,
        bridge_domains: [BridgeDomainStanza::EMPTY; MAX_JUNOS_BRIDGE_DOMAINS],
        ipsec: IpsecStanza::EMPTY,
        login_configured: false,
        login_user: [0u8; 32],
        login_user_len: 0,
        login_salt: [0u8; 8],
        login_hash: [0u8; 32],
    };

    pub const fn new() -> Self {
        Self::EMPTY
    }

    pub fn login_user(&self) -> &str {
        if self.login_configured && self.login_user_len > 0 && self.login_user_len <= 32 {
            core::str::from_utf8(&self.login_user[..self.login_user_len]).unwrap_or("admin")
        } else {
            "admin"
        }
    }

    pub fn set_login_credentials(&mut self, user: &str, password: &str) -> Result<(), &'static str> {
        fn valid_field(value: &str) -> bool {
            !value.is_empty()
                && value.len() <= 32
                && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
        }
        if !valid_field(user) {
            return Err("invalid login username");
        }
        if !valid_field(password) {
            return Err("invalid login password");
        }
        let salt = crate::ssh::derive_salt(user.as_bytes(), password.as_bytes());
        let hash = crate::ssh::hash_password(&salt, password.as_bytes());
        self.login_user = [0u8; 32];
        self.login_user[..user.len()].copy_from_slice(user.as_bytes());
        self.login_user_len = user.len();
        self.login_salt = salt;
        self.login_hash = hash;
        self.login_configured = true;
        Ok(())
    }

    pub fn set_login_encrypted(
        &mut self,
        user: &str,
        encrypted: &str,
    ) -> Result<(), &'static str> {
        fn valid_field(value: &str) -> bool {
            !value.is_empty()
                && value.len() <= 32
                && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
        }
        if !valid_field(user) {
            return Err("invalid login username");
        }
        let (salt, hash) = crate::ssh::parse_encrypted_password(encrypted)
            .ok_or("invalid encrypted password format")?;
        self.login_user = [0u8; 32];
        self.login_user[..user.len()].copy_from_slice(user.as_bytes());
        self.login_user_len = user.len();
        self.login_salt = salt;
        self.login_hash = hash;
        self.login_configured = true;
        Ok(())
    }

    pub fn clear_login_credentials(&mut self) {
        self.login_configured = false;
        self.login_user = [0u8; 32];
        self.login_user_len = 0;
        self.login_salt = [0u8; 8];
        self.login_hash = [0u8; 32];
    }

    pub fn host_name_str(&self) -> &str {
        name_str(&self.host_name, self.host_name_len)
    }

    pub fn set_host_name(&mut self, name: &str) -> bool {
        copy_name(&mut self.host_name, &mut self.host_name_len, name)
    }

    pub fn find_interface(&self, name: &str) -> Option<&InterfaceConfig> {
        self.interfaces
            .iter()
            .find(|iface| iface.valid && iface.name() == name)
    }

    pub fn find_tunnel(&self, name: &str) -> Option<&TunnelStanza> {
        self.tunnels
            .iter()
            .find(|tunnel| tunnel.valid && tunnel.name() == name)
    }

    pub fn find_bridge_domain(&self, name: &str) -> Option<&BridgeDomainStanza> {
        self.bridge_domains
            .iter()
            .find(|bd| bd.valid && bd.name() == name)
    }

    /// Validate all configured stanzas and fixed-table capacities.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.host_name_len == 0 || self.host_name_len > NAME_CAPACITY {
            return Err("invalid host-name");
        }
        if core::str::from_utf8(&self.host_name[..self.host_name_len]).is_err() {
            return Err("invalid host-name");
        }
        if self.tcp_mss == 0 {
            return Err("tcp-mss must be non-zero");
        }
        if self.static_routes_v4_len > MAX_JUNOS_STATIC_V4
            || self.static_routes_v6_len > MAX_JUNOS_STATIC_V6
        {
            return Err("static route table overflow");
        }

        for (i, iface) in self.interfaces.iter().enumerate() {
            if !iface.valid {
                continue;
            }
            if iface.name_len == 0 || iface.name_len > NAME_CAPACITY {
                return Err("invalid interface name");
            }
            if core::str::from_utf8(&iface.name[..iface.name_len]).is_err() {
                return Err("invalid interface name");
            }
            for other in self.interfaces.iter().skip(i + 1) {
                if other.valid && other.name() == iface.name() {
                    return Err("duplicate interface name");
                }
            }
            match iface.ipv4 {
                Some(cidr) if cidr.prefix_len > 32 => return Err("invalid IPv4 prefix"),
                _ => {}
            }
            match iface.ipv6 {
                Some(cidr) if cidr.prefix_len > 128 => return Err("invalid IPv6 prefix"),
                _ => {}
            }
            if iface.ipv4.is_none()
                && iface.ipv6.is_none()
                && !iface.ipv6_ra
                && !iface.disabled
            {
                return Err("interface has no address");
            }
        }

        for (i, tunnel) in self.tunnels.iter().enumerate() {
            if !tunnel.valid {
                continue;
            }
            if tunnel.name_len == 0 || tunnel.name_len > NAME_CAPACITY {
                return Err("invalid tunnel name");
            }
            if core::str::from_utf8(&tunnel.name[..tunnel.name_len]).is_err() {
                return Err("invalid tunnel name");
            }
            for other in self.tunnels.iter().skip(i + 1) {
                if other.valid && other.name() == tunnel.name() {
                    return Err("duplicate tunnel name");
                }
            }
            if tunnel.mtu == 0 {
                return Err("invalid tunnel mtu");
            }
            match tunnel.logical_ipv6 {
                Some(cidr) if cidr.prefix_len > 128 => return Err("invalid IPv6 prefix"),
                _ => {}
            }
            match tunnel.kind {
                TunnelKind::EtherIpV6 => {
                    if tunnel.local_v6.is_none() || tunnel.remote_v6.is_none() {
                        return Err("etherip tunnel requires IPv6 local and remote");
                    }
                }
                TunnelKind::Vxlan => {
                    let has_v4 = tunnel.local_v4.is_some() && tunnel.remote_v4.is_some();
                    let has_v6 = tunnel.local_v6.is_some() && tunnel.remote_v6.is_some();
                    if !has_v4 && !has_v6 {
                        return Err("vxlan tunnel requires local and remote endpoints");
                    }
                    if tunnel.dst_port == 0 {
                        return Err("invalid vxlan port");
                    }
                }
            }
        }

        for route in self.static_routes_v4.iter().take(self.static_routes_v4_len) {
            if route.0.prefix_len > 32 {
                return Err("invalid IPv4 route prefix");
            }
        }
        for route in self.static_routes_v6.iter().take(self.static_routes_v6_len) {
            if route.0.prefix_len > 128 {
                return Err("invalid IPv6 route prefix");
            }
        }

        for (i, bd) in self.bridge_domains.iter().enumerate() {
            if !bd.valid {
                continue;
            }
            if bd.name_len == 0 || bd.name_len > NAME_CAPACITY {
                return Err("invalid bridge domain name");
            }
            if core::str::from_utf8(&bd.name[..bd.name_len]).is_err() {
                return Err("invalid bridge domain name");
            }
            for other in self.bridge_domains.iter().skip(i + 1) {
                if other.valid && other.name() == bd.name() {
                    return Err("duplicate bridge domain name");
                }
            }
            if bd.member_count > MAX_BRIDGE_MEMBERS {
                return Err("bridge domain member table overflow");
            }
            for index in 0..bd.member_count {
                let len = bd.member_lens[index];
                if len == 0 || len > NAME_CAPACITY {
                    return Err("invalid bridge domain member name");
                }
                if core::str::from_utf8(&bd.members[index][..len]).is_err() {
                    return Err("invalid bridge domain member name");
                }
            }
        }

        if self.ipsec.valid {
            if self.find_tunnel(self.ipsec.tunnel_name()).is_none() {
                return Err("ipsec references unknown tunnel");
            }
            if self.ipsec.spi_in == 0 || self.ipsec.spi_out == 0 {
                return Err("ipsec requires non-zero spi");
            }
            if !self.ipsec.key_set {
                return Err("ipsec requires a 256-bit key");
            }
        }
        Ok(())
    }

    /// Format the configuration in hierarchical Junos brace syntax.
    pub fn write_hierarchical(&self, out: &mut dyn Write) -> fmt::Result {
        writeln!(out, "system {{")?;
        writeln!(out, "    host-name {};", self.host_name_str())?;
        if self.login_configured {
            writeln!(out, "    login {{")?;
            writeln!(out, "        user {} {{", self.login_user())?;
            writeln!(out, "            authentication {{")?;
            write!(out, "                encrypted-password \"")?;
            crate::ssh::format_encrypted_password(&self.login_salt, &self.login_hash, out)?;
            writeln!(out, "\";")?;
            writeln!(out, "            }}")?;
            writeln!(out, "        }}")?;
            writeln!(out, "    }}")?;
        }
        writeln!(out, "}}")?;

        let has_interfaces = self.interfaces.iter().any(|iface| iface.valid);
        let has_tunnels = self.tunnels.iter().any(|tunnel| tunnel.valid);
        if has_interfaces || has_tunnels {
            writeln!(out, "interfaces {{")?;
            for iface in self.interfaces.iter().filter(|iface| iface.valid) {
                writeln!(out, "    {} {{", iface.name())?;
                if iface.disabled {
                    writeln!(out, "        disable;")?;
                }
                writeln!(out, "        unit 0 {{")?;
                if let Some(cidr) = iface.ipv4 {
                    writeln!(out, "            family inet {{")?;
                    writeln!(out, "                address {};", cidr)?;
                    writeln!(out, "            }}")?;
                }
                if iface.ipv6.is_some() || iface.ipv6_ra {
                    writeln!(out, "            family inet6 {{")?;
                    if let Some(cidr) = iface.ipv6 {
                        writeln!(out, "                address {};", cidr)?;
                    }
                    if iface.ipv6_ra {
                        writeln!(out, "                autoconf;")?;
                    }
                    writeln!(out, "            }}")?;
                }
                writeln!(out, "        }}")?;
                writeln!(out, "    }}")?;
            }
            for tunnel in self.tunnels.iter().filter(|tunnel| tunnel.valid) {
                writeln!(out, "    {} {{", tunnel.name())?;
                if tunnel.disabled {
                    writeln!(out, "        disable;")?;
                }
                writeln!(out, "        unit 0 {{")?;
                writeln!(out, "            tunnel {{")?;
                writeln!(out, "                type {};", tunnel.kind.as_str())?;
                if tunnel.kind == TunnelKind::Vxlan {
                    writeln!(out, "                vni {};", tunnel.vni)?;
                }
                writeln!(out, "                local {};", tunnel.local_display())?;
                writeln!(out, "                remote {};", tunnel.remote_display())?;
                if tunnel.kind == TunnelKind::Vxlan {
                    writeln!(out, "                port {};", tunnel.dst_port)?;
                }
                writeln!(out, "                mtu {};", tunnel.mtu)?;
                writeln!(out, "            }}")?;
                if let Some(cidr) = tunnel.logical_ipv6 {
                    writeln!(out, "            family inet6 {{")?;
                    writeln!(out, "                address {};", cidr)?;
                    writeln!(out, "            }}")?;
                }
                writeln!(out, "        }}")?;
                writeln!(out, "    }}")?;
            }
            writeln!(out, "}}")?;
        }

        let has_bridge_domains = self.bridge_domains.iter().any(|bd| bd.valid);
        if has_bridge_domains {
            writeln!(out, "bridge-domains {{")?;
            for bd in self.bridge_domains.iter().filter(|bd| bd.valid) {
                writeln!(out, "    {} {{", bd.name())?;
                let count = bd.member_count.min(MAX_BRIDGE_MEMBERS);
                for index in 0..count {
                    if let Some(member) = bd.member(index) {
                        writeln!(out, "        interface {};", member)?;
                    }
                }
                writeln!(out, "    }}")?;
            }
            writeln!(out, "}}")?;
        }

        if self.static_routes_v4_len > 0 || self.static_routes_v6_len > 0 {
            writeln!(out, "routing-options {{")?;
            if self.static_routes_v4_len > 0 {
                writeln!(out, "    static {{")?;
                for (cidr, next_hop, _port, metric) in
                    self.static_routes_v4.iter().take(self.static_routes_v4_len)
                {
                    writeln!(out, "        route {} {{", cidr)?;
                    writeln!(out, "            next-hop {};", next_hop)?;
                    writeln!(out, "            metric {};", metric)?;
                    writeln!(out, "        }}")?;
                }
                writeln!(out, "    }}")?;
            }
            if self.static_routes_v6_len > 0 {
                writeln!(out, "    rib inet6.0 {{")?;
                writeln!(out, "        static {{")?;
                for (cidr, next_hop, _port, metric) in
                    self.static_routes_v6.iter().take(self.static_routes_v6_len)
                {
                    writeln!(out, "            route {} {{", cidr)?;
                    writeln!(out, "                next-hop {};", next_hop)?;
                    writeln!(out, "                metric {};", metric)?;
                    writeln!(out, "            }}")?;
                }
                writeln!(out, "        }}")?;
                writeln!(out, "    }}")?;
            }
            writeln!(out, "}}")?;
        }

        writeln!(out, "security {{")?;
        writeln!(out, "    flow {{")?;
        writeln!(out, "        tcp-mss {{")?;
        writeln!(out, "            all-tcp {{")?;
        writeln!(out, "                mss {};", self.tcp_mss)?;
        writeln!(out, "            }}")?;
        writeln!(out, "        }}")?;
        writeln!(out, "    }}")?;
        if self.ipsec.valid {
            writeln!(out, "    ipsec {{")?;
            writeln!(out, "        tunnel {} {{", self.ipsec.tunnel_name())?;
            writeln!(out, "            cipher chacha20-poly1305;")?;
            writeln!(out, "            spi-in 0x{:08x};", self.ipsec.spi_in)?;
            writeln!(out, "            spi-out 0x{:08x};", self.ipsec.spi_out)?;
            write!(out, "            key ")?;
            write_hex_bytes(out, &self.ipsec.key)?;
            writeln!(out, ";")?;
            write!(out, "            salt ")?;
            write_hex_bytes(out, &self.ipsec.salt)?;
            writeln!(out, ";")?;
            writeln!(out, "        }}")?;
            writeln!(out, "    }}")?;
        }
        writeln!(out, "}}")
    }

    /// Format the configuration as flat `set` commands.
    pub fn write_set(&self, out: &mut dyn Write) -> fmt::Result {
        writeln!(out, "set system host-name {}", self.host_name_str())?;
        if self.login_configured {
            write!(
                out,
                "set system login user {} authentication encrypted-password ",
                self.login_user()
            )?;
            crate::ssh::format_encrypted_password(&self.login_salt, &self.login_hash, out)?;
            writeln!(out)?;
        }
        for iface in self.interfaces.iter().filter(|iface| iface.valid) {
            if iface.disabled {
                writeln!(out, "set interfaces {} disable", iface.name())?;
            }
            if let Some(cidr) = iface.ipv4 {
                writeln!(
                    out,
                    "set interfaces {} unit 0 family inet address {}",
                    iface.name(),
                    cidr
                )?;
            }
            if let Some(cidr) = iface.ipv6 {
                writeln!(
                    out,
                    "set interfaces {} unit 0 family inet6 address {}",
                    iface.name(),
                    cidr
                )?;
            }
            if iface.ipv6_ra {
                writeln!(
                    out,
                    "set interfaces {} unit 0 family inet6 autoconf",
                    iface.name()
                )?;
            }
        }
        for tunnel in self.tunnels.iter().filter(|tunnel| tunnel.valid) {
            write_tunnel_set_line(out, "", tunnel)?;
            if tunnel.disabled {
                writeln!(out, "set interfaces {} disable", tunnel.name())?;
            }
            if let Some(cidr) = tunnel.logical_ipv6 {
                writeln!(
                    out,
                    "set interfaces {} unit 0 family inet6 address {}",
                    tunnel.name(),
                    cidr
                )?;
            }
        }
        for (cidr, next_hop, _port, metric) in
            self.static_routes_v4.iter().take(self.static_routes_v4_len)
        {
            writeln!(
                out,
                "set routing-options static route {} next-hop {} metric {}",
                cidr, next_hop, metric
            )?;
        }
        for (cidr, next_hop, _port, metric) in
            self.static_routes_v6.iter().take(self.static_routes_v6_len)
        {
            writeln!(
                out,
                "set routing-options rib inet6.0 static route {} next-hop {} metric {}",
                cidr, next_hop, metric
            )?;
        }
        for bd in self.bridge_domains.iter().filter(|bd| bd.valid) {
            let count = bd.member_count.min(MAX_BRIDGE_MEMBERS);
            for index in 0..count {
                if let Some(member) = bd.member(index) {
                    writeln!(
                        out,
                        "set bridge-domains {} interface {}",
                        bd.name(),
                        member
                    )?;
                }
            }
        }
        writeln!(
            out,
            "set security flow tcp-mss all-tcp mss {}",
            self.tcp_mss
        )?;
        if self.ipsec.valid {
            write_ipsec_set_lines(out, "", &self.ipsec)?;
        }
        Ok(())
    }

    /// Write a `show | compare` style diff from `self` (active) to `candidate`.
    pub fn write_diff(&self, candidate: &Self, out: &mut dyn Write) -> fmt::Result {
        if self.host_name_str() != candidate.host_name_str() {
            writeln!(
                out,
                "- set system host-name {}",
                self.host_name_str()
            )?;
            writeln!(
                out,
                "+ set system host-name {}",
                candidate.host_name_str()
            )?;
        }
        let login_same = self.login_configured == candidate.login_configured
            && (!self.login_configured
                || (self.login_user() == candidate.login_user()
                    && self.login_salt == candidate.login_salt
                    && self.login_hash == candidate.login_hash));
        if !login_same {
            if self.login_configured {
                write!(
                    out,
                    "- set system login user {} authentication encrypted-password ",
                    self.login_user()
                )?;
                crate::ssh::format_encrypted_password(
                    &self.login_salt,
                    &self.login_hash,
                    out,
                )?;
                writeln!(out)?;
            }
            if candidate.login_configured {
                write!(
                    out,
                    "+ set system login user {} authentication encrypted-password ",
                    candidate.login_user()
                )?;
                crate::ssh::format_encrypted_password(
                    &candidate.login_salt,
                    &candidate.login_hash,
                    out,
                )?;
                writeln!(out)?;
            }
        }
        if self.tcp_mss != candidate.tcp_mss {
            writeln!(
                out,
                "- set security flow tcp-mss all-tcp mss {}",
                self.tcp_mss
            )?;
            writeln!(
                out,
                "+ set security flow tcp-mss all-tcp mss {}",
                candidate.tcp_mss
            )?;
        }

        // Interfaces: removals/changes from active.
        for old in self.interfaces.iter().filter(|iface| iface.valid) {
            let new = candidate.find_interface(old.name());
            if let Some(old4) = old.ipv4 {
                if new.and_then(|iface| iface.ipv4) != Some(old4) {
                    writeln!(
                        out,
                        "- set interfaces {} unit 0 family inet address {}",
                        old.name(),
                        old4
                    )?;
                }
            }
            if let Some(old6) = old.ipv6 {
                if new.and_then(|iface| iface.ipv6) != Some(old6) {
                    writeln!(
                        out,
                        "- set interfaces {} unit 0 family inet6 address {}",
                        old.name(),
                        old6
                    )?;
                }
            }
            if old.ipv6_ra && !new.map(|iface| iface.ipv6_ra).unwrap_or(false) {
                writeln!(
                    out,
                    "- set interfaces {} unit 0 family inet6 autoconf",
                    old.name()
                )?;
            }
            if old.disabled && !new.map(|iface| iface.disabled).unwrap_or(false) {
                writeln!(out, "- set interfaces {} disable", old.name())?;
            }
        }
        // Interfaces: additions/changes in candidate.
        for new in candidate.interfaces.iter().filter(|iface| iface.valid) {
            let old = self.find_interface(new.name());
            if let Some(new4) = new.ipv4 {
                if old.and_then(|iface| iface.ipv4) != Some(new4) {
                    writeln!(
                        out,
                        "+ set interfaces {} unit 0 family inet address {}",
                        new.name(),
                        new4
                    )?;
                }
            }
            if let Some(new6) = new.ipv6 {
                if old.and_then(|iface| iface.ipv6) != Some(new6) {
                    writeln!(
                        out,
                        "+ set interfaces {} unit 0 family inet6 address {}",
                        new.name(),
                        new6
                    )?;
                }
            }
            if new.ipv6_ra && !old.map(|iface| iface.ipv6_ra).unwrap_or(false) {
                writeln!(
                    out,
                    "+ set interfaces {} unit 0 family inet6 autoconf",
                    new.name()
                )?;
            }
            if new.disabled && !old.map(|iface| iface.disabled).unwrap_or(false) {
                writeln!(out, "+ set interfaces {} disable", new.name())?;
            }
        }

        // Tunnels.
        for old in self.tunnels.iter().filter(|tunnel| tunnel.valid) {
            let same = candidate
                .find_tunnel(old.name())
                .map(|new| tunnel_equal(old, new))
                .unwrap_or(false);
            if !same {
                write_tunnel_set_line(out, "- ", old)?;
                if old.disabled {
                    writeln!(out, "- set interfaces {} disable", old.name())?;
                }
                if let Some(cidr) = old.logical_ipv6 {
                    writeln!(
                        out,
                        "- set interfaces {} unit 0 family inet6 address {}",
                        old.name(),
                        cidr
                    )?;
                }
            }
        }
        for new in candidate.tunnels.iter().filter(|tunnel| tunnel.valid) {
            let same = self
                .find_tunnel(new.name())
                .map(|old| tunnel_equal(old, new))
                .unwrap_or(false);
            if !same {
                write_tunnel_set_line(out, "+ ", new)?;
                if new.disabled {
                    writeln!(out, "+ set interfaces {} disable", new.name())?;
                }
                if let Some(cidr) = new.logical_ipv6 {
                    writeln!(
                        out,
                        "+ set interfaces {} unit 0 family inet6 address {}",
                        new.name(),
                        cidr
                    )?;
                }
            }
        }

        // IPv4 static routes.
        for old in self.static_routes_v4.iter().take(self.static_routes_v4_len) {
            let same = candidate.static_routes_v4[..candidate.static_routes_v4_len]
                .iter()
                .any(|new| new.0 == old.0 && new == old);
            if !same {
                writeln!(
                    out,
                    "- set routing-options static route {} next-hop {} metric {}",
                    old.0, old.1, old.3
                )?;
            }
        }
        for new in candidate.static_routes_v4.iter().take(candidate.static_routes_v4_len) {
            let same = self.static_routes_v4[..self.static_routes_v4_len]
                .iter()
                .any(|old| old.0 == new.0 && old == new);
            if !same {
                writeln!(
                    out,
                    "+ set routing-options static route {} next-hop {} metric {}",
                    new.0, new.1, new.3
                )?;
            }
        }

        // IPv6 static routes.
        for old in self.static_routes_v6.iter().take(self.static_routes_v6_len) {
            let same = candidate.static_routes_v6[..candidate.static_routes_v6_len]
                .iter()
                .any(|new| new.0 == old.0 && new == old);
            if !same {
                writeln!(
                    out,
                    "- set routing-options rib inet6.0 static route {} next-hop {} metric {}",
                    old.0, old.1, old.3
                )?;
            }
        }
        for new in candidate.static_routes_v6.iter().take(candidate.static_routes_v6_len) {
            let same = self.static_routes_v6[..self.static_routes_v6_len]
                .iter()
                .any(|old| old.0 == new.0 && old == new);
            if !same {
                writeln!(
                    out,
                    "+ set routing-options rib inet6.0 static route {} next-hop {} metric {}",
                    new.0, new.1, new.3
                )?;
            }
        }

        // IPsec security association.
        if self.ipsec != candidate.ipsec {
            let old = &self.ipsec;
            let new = &candidate.ipsec;
            if old.valid
                && (!new.valid || old.tunnel_name() != new.tunnel_name())
            {
                write_ipsec_set_lines(out, "- ", old)?;
            }
            if new.valid
                && (!old.valid || old.tunnel_name() != new.tunnel_name())
            {
                write_ipsec_set_lines(out, "+ ", new)?;
            } else if old.valid && new.valid && old.tunnel_name() == new.tunnel_name() {
                let name = new.tunnel_name();
                if old.spi_in != new.spi_in {
                    if old.spi_in != 0 {
                        writeln!(
                            out,
                            "- set security ipsec tunnel {} spi-in 0x{:08x}",
                            name, old.spi_in
                        )?;
                    }
                    if new.spi_in != 0 {
                        writeln!(
                            out,
                            "+ set security ipsec tunnel {} spi-in 0x{:08x}",
                            name, new.spi_in
                        )?;
                    }
                }
                if old.spi_out != new.spi_out {
                    if old.spi_out != 0 {
                        writeln!(
                            out,
                            "- set security ipsec tunnel {} spi-out 0x{:08x}",
                            name, old.spi_out
                        )?;
                    }
                    if new.spi_out != 0 {
                        writeln!(
                            out,
                            "+ set security ipsec tunnel {} spi-out 0x{:08x}",
                            name, new.spi_out
                        )?;
                    }
                }
                if old.key != new.key || old.key_set != new.key_set {
                    if old.key_set {
                        write!(out, "- set security ipsec tunnel {} key ", name)?;
                        write_hex_bytes(out, &old.key)?;
                        writeln!(out)?;
                    }
                    if new.key_set {
                        write!(out, "+ set security ipsec tunnel {} key ", name)?;
                        write_hex_bytes(out, &new.key)?;
                        writeln!(out)?;
                    }
                }
                if old.salt != new.salt {
                    write!(out, "- set security ipsec tunnel {} salt ", name)?;
                    write_hex_bytes(out, &old.salt)?;
                    writeln!(out)?;
                    write!(out, "+ set security ipsec tunnel {} salt ", name)?;
                    write_hex_bytes(out, &new.salt)?;
                    writeln!(out)?;
                }
            }
        }

        // Bridge domains.
        for old in self.bridge_domains.iter().filter(|bd| bd.valid) {
            let new = candidate.find_bridge_domain(old.name());
            let count = old.member_count.min(MAX_BRIDGE_MEMBERS);
            for index in 0..count {
                if let Some(member) = old.member(index) {
                    if !new.map(|bd| bd.has_member(member)).unwrap_or(false) {
                        writeln!(
                            out,
                            "- set bridge-domains {} interface {}",
                            old.name(),
                            member
                        )?;
                    }
                }
            }
        }
        for new in candidate.bridge_domains.iter().filter(|bd| bd.valid) {
            let old = self.find_bridge_domain(new.name());
            let count = new.member_count.min(MAX_BRIDGE_MEMBERS);
            for index in 0..count {
                if let Some(member) = new.member(index) {
                    if !old.map(|bd| bd.has_member(member)).unwrap_or(false) {
                        writeln!(
                            out,
                            "+ set bridge-domains {} interface {}",
                            new.name(),
                            member
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}

impl Default for JunosConfig {
    fn default() -> Self {
        let mut config = Self::new();
        let _ = config.set_host_name(DEFAULT_HOST_NAME);
        config
    }
}

impl fmt::Display for JunosConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_hierarchical(f)
    }
}

fn tunnel_equal(a: &TunnelStanza, b: &TunnelStanza) -> bool {
    a.name() == b.name()
        && a.kind == b.kind
        && a.vni == b.vni
        && a.local_v4 == b.local_v4
        && a.remote_v4 == b.remote_v4
        && a.local_v6 == b.local_v6
        && a.remote_v6 == b.remote_v6
        && a.logical_ipv6 == b.logical_ipv6
        && a.dst_port == b.dst_port
        && a.mtu == b.mtu
        && a.disabled == b.disabled
}

fn write_tunnel_set_line(out: &mut dyn Write, prefix: &str, tunnel: &TunnelStanza) -> fmt::Result {
    match tunnel.kind {
        TunnelKind::EtherIpV6 => writeln!(
            out,
            "{}set interfaces {} tunnel type etherip-v6 local {} remote {} mtu {}",
            prefix,
            tunnel.name(),
            tunnel.local_display(),
            tunnel.remote_display(),
            tunnel.mtu
        ),
        TunnelKind::Vxlan => writeln!(
            out,
            "{}set interfaces {} tunnel type vxlan vni {} local {} remote {} port {} mtu {}",
            prefix,
            tunnel.name(),
            tunnel.vni,
            tunnel.local_display(),
            tunnel.remote_display(),
            tunnel.dst_port,
            tunnel.mtu
        ),
    }
}

fn write_ipsec_status(ctrl: &dyn RouterControl, out: &mut ShellOutput) {
    let Some(st) = ctrl.ipsec_status() else {
        let _ = writeln!(out, "No active IPsec security association.");
        return;
    };
    let _ = writeln!(out, "cipher chacha20-poly1305");
    let _ = writeln!(out, "local {} -> remote {}", st.local_ipv6, st.remote_ipv6);
    let _ = writeln!(out, "spi-in 0x{:08x}", st.spi_in);
    let _ = writeln!(out, "spi-out 0x{:08x}", st.spi_out);
    let _ = writeln!(out, "tx_packets {}", st.tx_packets);
    let _ = writeln!(out, "rx_packets {}", st.rx_packets);
    let _ = writeln!(out, "auth_failures {}", st.auth_failures);
    let _ = writeln!(out, "replay_drops {}", st.replay_drops);
}

fn write_ipsec_set_lines(
    out: &mut dyn Write,
    prefix: &str,
    ipsec: &IpsecStanza,
) -> fmt::Result {
    let name = ipsec.tunnel_name();
    if ipsec.spi_in != 0 {
        writeln!(
            out,
            "{}set security ipsec tunnel {} spi-in 0x{:08x}",
            prefix, name, ipsec.spi_in
        )?;
    }
    if ipsec.spi_out != 0 {
        writeln!(
            out,
            "{}set security ipsec tunnel {} spi-out 0x{:08x}",
            prefix, name, ipsec.spi_out
        )?;
    }
    if ipsec.key_set {
        write!(out, "{}set security ipsec tunnel {} key ", prefix, name)?;
        write_hex_bytes(out, &ipsec.key)?;
        writeln!(out)?;
    }
    write!(out, "{}set security ipsec tunnel {} salt ", prefix, name)?;
    write_hex_bytes(out, &ipsec.salt)?;
    writeln!(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShowMode {
    Brace,
    Set,
    Compare,
}

/// Interactive Junos-style operational and configuration shell.
pub struct JunosShell {
    editor: LineEditor,
    /// Whether printable input is echoed to the output stream.
    pub echo: bool,
    user: [u8; USER_CAPACITY],
    user_len: usize,
    /// Committed, active configuration.
    pub active: JunosConfig,
    /// Candidate configuration being edited.
    pub candidate: JunosConfig,
    /// True while in configuration mode.
    pub config_mode: bool,
    hierarchy: [u8; HIERARCHY_CAPACITY],
    hierarchy_len: usize,
}

impl JunosShell {
    pub fn new(echo: bool) -> Self {
        let mut shell = Self {
            editor: LineEditor::new(),
            echo,
            user: [0u8; USER_CAPACITY],
            user_len: 0,
            active: JunosConfig::default(),
            candidate: JunosConfig::default(),
            config_mode: false,
            hierarchy: [0u8; HIERARCHY_CAPACITY],
            hierarchy_len: 0,
        };
        let _ = shell.set_user("admin");
        shell
    }

    pub fn with_user(echo: bool, user: &str) -> Self {
        let mut shell = Self::new(echo);
        let _ = shell.set_user(user);
        shell
    }

    pub fn set_user(&mut self, user: &str) -> bool {
        if user.is_empty() || user.len() > USER_CAPACITY {
            return false;
        }
        self.user.fill(0);
        self.user[..user.len()].copy_from_slice(user.as_bytes());
        self.user_len = user.len();
        true
    }

    pub fn user_str(&self) -> &str {
        let len = self.user_len.min(USER_CAPACITY);
        core::str::from_utf8(&self.user[..len]).unwrap_or("")
    }

    fn hierarchy_str(&self) -> &str {
        let len = self.hierarchy_len.min(HIERARCHY_CAPACITY);
        core::str::from_utf8(&self.hierarchy[..len]).unwrap_or("")
    }

    fn set_hierarchy(&mut self, path: &str) -> bool {
        let path = path.trim();
        if path.len() > HIERARCHY_CAPACITY {
            return false;
        }
        self.hierarchy.fill(0);
        self.hierarchy[..path.len()].copy_from_slice(path.as_bytes());
        self.hierarchy_len = path.len();
        true
    }

    /// Write the current mode-appropriate prompt.
    pub fn write_prompt(&self, out: &mut ShellOutput) {
        if self.config_mode {
            let _ = out.write_str("[edit");
            if self.hierarchy_len > 0 {
                let _ = write!(out, " {}", self.hierarchy_str());
            }
            let _ = write!(
                out,
                "]\r\n{}@{}# ",
                self.user_str(),
                self.active.host_name_str()
            );
        } else {
            let _ = write!(
                out,
                "{}@{}> ",
                self.user_str(),
                self.active.host_name_str()
            );
        }
    }

    /// Write startup banner followed by the initial prompt.
    pub fn write_banner_and_prompt(&self, out: &mut ShellOutput) {
        let _ = writeln!(out, "l2rt Junos-style CLI");
        self.write_prompt(out);
    }

    /// Feed raw terminal bytes through the line editor.
    pub fn feed_bytes(
        &mut self,
        input: &[u8],
        ctrl: &mut dyn RouterControl,
        out: &mut ShellOutput,
    ) -> ShellAction {
        let mut line = [0u8; SHELL_LINE_CAPACITY];
        for &byte in input {
            match self.editor.feed_byte(byte, self.echo, out) {
                LineEvent::None => {}
                LineEvent::Submit => {
                    let len = self.editor.take_line(&mut line);
                    let line_str = core::str::from_utf8(&line[..len]).unwrap_or("");
                    let action = self.execute_line(line_str, ctrl, out);
                    if action != ShellAction::Continue {
                        return action;
                    }
                    self.write_prompt(out);
                }
                LineEvent::Cancel => {
                    self.write_prompt(out);
                }
            }
        }
        ShellAction::Continue
    }

    /// Execute one complete command line in the current mode.
    pub fn execute_line(
        &mut self,
        line: &str,
        ctrl: &mut dyn RouterControl,
        out: &mut ShellOutput,
    ) -> ShellAction {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return ShellAction::Continue;
        }
        if self.config_mode {
            self.execute_config_line(trimmed, ctrl, out)
        } else {
            self.execute_operational_line(trimmed, ctrl, out)
        }
    }

    fn execute_operational_line(
        &mut self,
        line: &str,
        ctrl: &mut dyn RouterControl,
        out: &mut ShellOutput,
    ) -> ShellAction {
        let mut all_tokens: [&str; MAX_TOKENS] = [""; MAX_TOKENS];
        let mut count = 0usize;
        for token in line.split_whitespace() {
            if count < MAX_TOKENS {
                all_tokens[count] = token;
                count += 1;
            }
        }
        if let Some(prefix_len) = strip_trailing_question(&mut all_tokens, count) {
            if prefix_len == 0 {
                write_operational_help(out);
            } else {
                write_operational_context_help(&all_tokens[..prefix_len], out);
            }
            return ShellAction::Continue;
        }
        if count == 0 {
            return ShellAction::Continue;
        }
        let command = all_tokens[0];
        let mut tokens = all_tokens[1..count].iter().copied();

        if command.eq_ignore_ascii_case("configure") || command.eq_ignore_ascii_case("edit") {
            self.enter_config_mode(out);
            ShellAction::Continue
        } else if command.eq_ignore_ascii_case("show") {
            self.handle_operational_show(&mut tokens, ctrl, out);
            ShellAction::Continue
        } else if command.eq_ignore_ascii_case("tunnel") {
            match tokens.next() {
                Some(sub) if sub.eq_ignore_ascii_case("show") => {
                    delegate_router_command("tunnel show", ctrl, out)
                }
                Some(sub) => {
                    let _ = writeln!(out, "Unknown tunnel subcommand: {}", sub);
                }
                None => {
                    let _ = writeln!(out, "Usage: tunnel show");
                }
            }
            ShellAction::Continue
        } else if command.eq_ignore_ascii_case("ping") {
            self.handle_ping(&mut tokens, ctrl, out);
            ShellAction::Continue
        } else if command.eq_ignore_ascii_case("stats") {
            delegate_router_command("stats", ctrl, out);
            ShellAction::Continue
        } else if command.eq_ignore_ascii_case("bench") {
            self.handle_bench(&mut tokens, ctrl, out);
            ShellAction::Continue
        } else if command.eq_ignore_ascii_case("request") {
            self.handle_request(&mut tokens, ctrl, out)
        } else if command.eq_ignore_ascii_case("help") || command == "?" {
            write_operational_help(out);
            ShellAction::Continue
        } else if command.eq_ignore_ascii_case("exit") || command.eq_ignore_ascii_case("quit") {
            let _ = writeln!(out, "Goodbye.");
            ShellAction::ExitSession
        } else if command.eq_ignore_ascii_case("shutdown")
            || command.eq_ignore_ascii_case("poweroff")
        {
            let _ = writeln!(out, "Shutting down...");
            ShellAction::Shutdown
        } else {
            let _ = writeln!(
                out,
                "Unknown command: {} (type 'help' for available commands)",
                command
            );
            ShellAction::Continue
        }
    }

    fn enter_config_mode(&mut self, out: &mut ShellOutput) {
        self.config_mode = true;
        self.hierarchy.fill(0);
        self.hierarchy_len = 0;
        let _ = writeln!(out, "Entering configuration mode");
    }

    fn handle_operational_show<'a, I: Iterator<Item = &'a str>>(
        &self,
        tokens: &mut I,
        ctrl: &mut dyn RouterControl,
        out: &mut ShellOutput,
    ) {
        let Some(sub) = tokens.next() else {
            let _ = writeln!(
                out,
                "Usage: show <configuration|status|interfaces|ethernet-switching table|arp|ipv6 neighbors|route|tunnels|system statistics>"
            );
            return;
        };
        if sub.eq_ignore_ascii_case("configuration") || sub.eq_ignore_ascii_case("config") {
            let rest: [&str; MAX_TOKENS] = collect_remaining(tokens);
            let rest_len = token_len(&rest);
            match parse_show_mode(&rest[..rest_len]) {
                Ok(ShowMode::Brace) => {
                    let _ = self.active.write_hierarchical(out);
                }
                Ok(ShowMode::Set) => {
                    let _ = self.active.write_set(out);
                }
                Ok(ShowMode::Compare) => {
                    let _ = self.active.write_diff(&self.candidate, out);
                }
                Err(msg) => {
                    let _ = writeln!(out, "{}", msg);
                }
            }
            return;
        }
        if sub.eq_ignore_ascii_case("status") {
            delegate_router_command("show status", ctrl, out);
        } else if sub.eq_ignore_ascii_case("interfaces") || sub.eq_ignore_ascii_case("if") {
            delegate_router_command("show interfaces", ctrl, out);
        } else if sub.eq_ignore_ascii_case("ethernet-switching") {
            match tokens.next() {
                Some(next) if next.eq_ignore_ascii_case("table") => {
                    delegate_router_command("show mac", ctrl, out);
                }
                _ => {
                    let _ = writeln!(out, "Usage: show ethernet-switching table");
                }
            }
        } else if sub.eq_ignore_ascii_case("mac") {
            delegate_router_command("show mac", ctrl, out);
        } else if sub.eq_ignore_ascii_case("arp") {
            delegate_router_command("show arp", ctrl, out);
        } else if sub.eq_ignore_ascii_case("ipv6") {
            match tokens.next() {
                Some(next)
                    if next.eq_ignore_ascii_case("neighbors") =>
                {
                    delegate_router_command("show ndp", ctrl, out);
                }
                _ => {
                    let _ = writeln!(out, "Usage: show ipv6 neighbors");
                }
            }
        } else if sub.eq_ignore_ascii_case("ndp") {
            delegate_router_command("show ndp", ctrl, out);
        } else if sub.eq_ignore_ascii_case("route") || sub.eq_ignore_ascii_case("routes") {
            delegate_router_command("show route", ctrl, out);
        } else if sub.eq_ignore_ascii_case("tunnels") || sub.eq_ignore_ascii_case("tunnel") {
            delegate_router_command("tunnel show", ctrl, out);
        } else if sub.eq_ignore_ascii_case("system") {
            match tokens.next() {
                Some(next) if next.eq_ignore_ascii_case("statistics") => {
                    delegate_router_command("stats", ctrl, out);
                }
                _ => {
                    let _ = writeln!(out, "Usage: show system statistics");
                }
            }
        } else if sub.eq_ignore_ascii_case("security") {
            match tokens.next() {
                Some(next) if next.eq_ignore_ascii_case("ipsec") => {
                    write_ipsec_status(ctrl, out);
                }
                _ => {
                    let _ = writeln!(out, "Usage: show security ipsec");
                }
            }
        } else {
            let _ = writeln!(out, "Unknown show subcommand: {}", sub);
        }
    }

    fn handle_ping<'a, I: Iterator<Item = &'a str>>(
        &self,
        tokens: &mut I,
        ctrl: &mut dyn RouterControl,
        out: &mut ShellOutput,
    ) {
        let Some(addr_str) = tokens.next() else {
            let _ = writeln!(out, "Usage: ping <ipv4|ipv6> [count <n> | <n>]");
            return;
        };
        let mut count = DEFAULT_PING_COUNT;
        if let Some(mut token) = tokens.next() {
            if token.eq_ignore_ascii_case("count") {
                let Some(next) = tokens.next() else {
                    let _ = writeln!(out, "Missing ping count");
                    return;
                };
                token = next;
            }
            match token.parse::<u16>() {
                Ok(value) => count = value.min(MAX_PING_COUNT),
                Err(_) => {
                    let _ = writeln!(out, "Invalid ping count: {}", token);
                    return;
                }
            }
        }
        if addr_str.contains(':') {
            let Some(dst) = parse_ipv6(addr_str) else {
                let _ = writeln!(out, "Invalid IPv6 address: {}", addr_str);
                return;
            };
            ctrl.ping_v6(dst, count, out);
        } else {
            let Some(dst) = parse_ipv4(addr_str) else {
                let _ = writeln!(out, "Invalid IPv4 address: {}", addr_str);
                return;
            };
            ctrl.ping_v4(dst, count, out);
        }
    }

    fn handle_bench<'a, I: Iterator<Item = &'a str>>(
        &self,
        tokens: &mut I,
        ctrl: &mut dyn RouterControl,
        out: &mut ShellOutput,
    ) {
        let packets = match tokens.next() {
            Some(value) => match value.parse::<usize>() {
                Ok(packets) => packets,
                Err(_) => {
                    let _ = writeln!(out, "Invalid packet count: {}", value);
                    return;
                }
            },
            None => DEFAULT_BENCH_PACKETS,
        };
        ctrl.run_bench(packets, out);
    }

    fn handle_request<'a, I: Iterator<Item = &'a str>>(
        &mut self,
        tokens: &mut I,
        ctrl: &mut dyn RouterControl,
        out: &mut ShellOutput,
    ) -> ShellAction {
        let Some(system) = tokens.next() else {
            let _ = writeln!(out, "Usage: request system <bench [packets]|power-off>");
            return ShellAction::Continue;
        };
        if !system.eq_ignore_ascii_case("system") {
            let _ = writeln!(out, "Unknown request target: {}", system);
            return ShellAction::Continue;
        }
        let Some(action) = tokens.next() else {
            let _ = writeln!(out, "Usage: request system <bench [packets]|power-off>");
            return ShellAction::Continue;
        };
        if action.eq_ignore_ascii_case("bench") {
            self.handle_bench(tokens, ctrl, out);
            ShellAction::Continue
        } else if action.eq_ignore_ascii_case("power-off") {
            let _ = writeln!(out, "Shutting down...");
            ShellAction::Shutdown
        } else {
            let _ = writeln!(out, "Unknown request system action: {}", action);
            ShellAction::Continue
        }
    }

    fn execute_config_line(
        &mut self,
        line: &str,
        ctrl: &mut dyn RouterControl,
        out: &mut ShellOutput,
    ) -> ShellAction {
        let mut tokens = line.split_whitespace();
        let Some(command) = tokens.next() else {
            return ShellAction::Continue;
        };
        let rest = line[command.len()..].trim_start();

        let mut rest_tokens: [&str; MAX_TOKENS] = [""; MAX_TOKENS];
        let mut rest_count = 0usize;
        for token in rest.split_whitespace() {
            if rest_count < MAX_TOKENS {
                rest_tokens[rest_count] = token;
                rest_count += 1;
            }
        }
        let (help_cmd, help_prefix_len) = if let Some(prefix_len) =
            strip_trailing_question(&mut rest_tokens, rest_count)
        {
            (Some(command), prefix_len)
        } else if rest_count == 0 {
            if let Some(stripped) = command.strip_suffix('?') {
                if !stripped.is_empty() {
                    (Some(stripped), 0)
                } else {
                    (None, 0)
                }
            } else {
                (None, 0)
            }
        } else {
            (None, 0)
        };
        if let Some(cmd) = help_cmd {
            if cmd.eq_ignore_ascii_case("set")
                || cmd.eq_ignore_ascii_case("delete")
                || cmd.eq_ignore_ascii_case("edit")
            {
                let hlen = self.hierarchy_len.min(HIERARCHY_CAPACITY);
                let hstr = core::str::from_utf8(&self.hierarchy[..hlen]).unwrap_or("");
                let mut path: [&str; MAX_TOKENS] = [""; MAX_TOKENS];
                let mut path_len = 0usize;
                for token in hstr
                    .split_whitespace()
                    .chain(rest_tokens[..help_prefix_len].iter().copied())
                {
                    if path_len < MAX_TOKENS {
                        path[path_len] = token;
                        path_len += 1;
                    }
                }
                write_config_path_help(cmd, &path[..path_len], out);
                return ShellAction::Continue;
            }
            if cmd.eq_ignore_ascii_case("show") {
                write_config_show_help(out);
                return ShellAction::Continue;
            }
            if cmd.eq_ignore_ascii_case("commit") {
                write_config_commit_help(out);
                return ShellAction::Continue;
            }
            if cmd.eq_ignore_ascii_case("rollback") {
                write_config_rollback_help(out);
                return ShellAction::Continue;
            }
            if cmd.eq_ignore_ascii_case("run") {
                write_operational_context_help(&rest_tokens[..help_prefix_len], out);
                return ShellAction::Continue;
            }
        }

        if command.eq_ignore_ascii_case("set") {
            self.handle_config_set(rest, out);
        } else if command.eq_ignore_ascii_case("delete") {
            self.handle_config_delete(rest, out);
        } else if command.eq_ignore_ascii_case("edit") {
            if rest.is_empty() {
                let _ = self.set_hierarchy("");
            } else if !self.push_hierarchy(rest) {
                let _ = writeln!(out, "error: configuration hierarchy path too long");
            }
        } else if command.eq_ignore_ascii_case("up") {
            self.pop_hierarchy();
        } else if command.eq_ignore_ascii_case("top") {
            self.set_hierarchy("");
        } else if command.eq_ignore_ascii_case("show") {
            let rest_tokens: [&str; MAX_TOKENS] = collect_remaining(&mut tokens);
            match parse_show_mode(&rest_tokens[..token_len(&rest_tokens)]) {
                Ok(ShowMode::Brace) => {
                    let _ = self.candidate.write_hierarchical(out);
                }
                Ok(ShowMode::Set) => {
                    let _ = self.candidate.write_set(out);
                }
                Ok(ShowMode::Compare) => {
                    let _ = self.active.write_diff(&self.candidate, out);
                }
                Err(msg) => {
                    let _ = writeln!(out, "{}", msg);
                }
            }
        } else if command.eq_ignore_ascii_case("commit") {
            let sub = tokens.next();
            match sub {
                Some(arg) if arg.eq_ignore_ascii_case("check") => {
                    match self.candidate.validate() {
                        Ok(()) => {
                            let _ = writeln!(out, "configuration check succeeds");
                        }
                        Err(err) => {
                            let _ = writeln!(out, "error: {}\nconfiguration check fails", err);
                        }
                    }
                }
                Some(arg) if arg.eq_ignore_ascii_case("and-quit") => {
                    if self.commit_candidate(ctrl, out) {
                        self.config_mode = false;
                        self.set_hierarchy("");
                    }
                }
                None => {
                    self.commit_candidate(ctrl, out);
                }
                Some(arg) => {
                    let _ = writeln!(out, "Unknown commit option: {}", arg);
                }
            }
        } else if command.eq_ignore_ascii_case("rollback") {
            match tokens.next() {
                None => self.rollback(out),
                Some(arg) if arg == "0" => self.rollback(out),
                Some(arg) => {
                    let _ = writeln!(out, "error: only rollback 0 is supported (got {})", arg);
                }
            }
        } else if command.eq_ignore_ascii_case("run") {
            if rest.is_empty() {
                let _ = writeln!(out, "Usage: run <operational-command>");
            } else {
                return self.execute_operational_line(rest, ctrl, out);
            }
        } else if command.eq_ignore_ascii_case("exit")
            || command.eq_ignore_ascii_case("quit")
            || (command.eq_ignore_ascii_case("exit configuration-mode"))
        {
            let suppress_warning = command.eq_ignore_ascii_case("exit")
                && rest.eq_ignore_ascii_case("configuration-mode");
            if self.candidate != self.active && !suppress_warning {
                let _ = writeln!(
                    out,
                    "Warning: uncommitted configuration changes discarded"
                );
            }
            self.config_mode = false;
            self.set_hierarchy("");
        } else if command.eq_ignore_ascii_case("help") || command == "?" {
            write_config_help(out);
        } else {
            let _ = writeln!(
                out,
                "Unknown command: {} (type 'help' for available commands)",
                command
            );
        }
        ShellAction::Continue
    }

    fn push_hierarchy(&mut self, path: &str) -> bool {
        let current = self.hierarchy_str();
        let mut buf = [0u8; HIERARCHY_CAPACITY];
        let mut len = 0usize;
        if !current.is_empty() {
            let bytes = current.as_bytes();
            if bytes.len() > HIERARCHY_CAPACITY {
                return false;
            }
            buf[..bytes.len()].copy_from_slice(bytes);
            len = bytes.len();
        }
        for token in path.split_whitespace() {
            if len > 0 {
                if len + 1 > HIERARCHY_CAPACITY {
                    return false;
                }
                buf[len] = b' ';
                len += 1;
            }
            let bytes = token.as_bytes();
            if len + bytes.len() > HIERARCHY_CAPACITY {
                return false;
            }
            buf[len..len + bytes.len()].copy_from_slice(bytes);
            len += bytes.len();
        }
        self.hierarchy = buf;
        self.hierarchy_len = len;
        true
    }

    fn pop_hierarchy(&mut self) {
        let current = self.hierarchy_str();
        let trimmed = current.trim_end();
        let new_len = trimmed.rfind(' ').unwrap_or(0);
        self.hierarchy[new_len..].fill(0);
        self.hierarchy_len = new_len;
    }

    fn handle_config_set(&mut self, rest: &str, out: &mut ShellOutput) {
        let hlen = self.hierarchy_len.min(HIERARCHY_CAPACITY);
        let hstr = core::str::from_utf8(&self.hierarchy[..hlen]).unwrap_or("");

        let mut tokens: [&str; MAX_TOKENS] = [""; MAX_TOKENS];
        let count = match collect_config_tokens(hstr, rest, &mut tokens) {
            Ok(count) => count,
            Err(msg) => {
                let _ = writeln!(out, "{}", msg);
                return;
            }
        };
        if count == 0 {
            let _ = writeln!(out, "Usage: set <path>");
            return;
        }
        match apply_set(&mut self.candidate, &tokens[..count]) {
            Ok(()) => {}
            Err(msg) => {
                let _ = writeln!(out, "error: {}", msg);
            }
        }
    }

    fn handle_config_delete(&mut self, rest: &str, out: &mut ShellOutput) {
        let hlen = self.hierarchy_len.min(HIERARCHY_CAPACITY);
        let hstr = core::str::from_utf8(&self.hierarchy[..hlen]).unwrap_or("");

        let mut tokens: [&str; MAX_TOKENS] = [""; MAX_TOKENS];
        let count = match collect_config_tokens(hstr, rest, &mut tokens) {
            Ok(count) => count,
            Err(msg) => {
                let _ = writeln!(out, "{}", msg);
                return;
            }
        };
        if count == 0 {
            let _ = writeln!(out, "Usage: delete <path>");
            return;
        }
        match apply_delete(&mut self.candidate, &tokens[..count]) {
            Ok(()) => {}
            Err(msg) => {
                let _ = writeln!(out, "error: {}", msg);
            }
        }
    }

    fn commit_candidate(&mut self, ctrl: &mut dyn RouterControl, out: &mut ShellOutput) -> bool {
        if let Err(err) = self.candidate.validate() {
            let _ = writeln!(out, "error: {}\ncommit failed", err);
            return false;
        }
        if let Err(err) = apply_route_diff(&self.active, &self.candidate, ctrl) {
            let _ = writeln!(out, "error: commit failed: {}", err);
            return false;
        }
        self.active = self.candidate;
        let _ = writeln!(out, "commit complete");
        true
    }

    fn rollback(&mut self, out: &mut ShellOutput) {
        self.candidate = self.active;
        let _ = writeln!(out, "rollback complete");
    }
}

impl Default for JunosShell {
    fn default() -> Self {
        Self::new(true)
    }
}

fn collect_remaining<'a, I: Iterator<Item = &'a str>>(
    tokens: &mut I,
) -> [&'a str; MAX_TOKENS] {
    let mut out = [""; MAX_TOKENS];
    let mut count = 0usize;
    for tok in tokens.by_ref() {
        if count < MAX_TOKENS {
            out[count] = tok;
            count += 1;
        }
    }
    out
}

fn collect_config_tokens<'a>(
    hierarchy: &'a str,
    rest: &'a str,
    tokens: &mut [&'a str; MAX_TOKENS],
) -> Result<usize, &'static str> {
    let mut count = 0usize;
    for tok in hierarchy.split_whitespace().chain(rest.split_whitespace()) {
        if count >= MAX_TOKENS {
            return Err("error: command has too many tokens");
        }
        tokens[count] = tok;
        count += 1;
    }
    Ok(count)
}

fn token_len(tokens: &[&str]) -> usize {
    let mut len = tokens.len();
    while len > 0 && tokens[len - 1].is_empty() {
        len -= 1;
    }
    len
}

fn parse_show_mode(tokens: &[&str]) -> Result<ShowMode, &'static str> {
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok.eq_ignore_ascii_case("configuration") || tok.eq_ignore_ascii_case("config") {
            i += 1;
            continue;
        }
        if tok == "|" {
            let Some(next) = tokens.get(i + 1) else {
                return Err("error: incomplete pipe command");
            };
            if next.eq_ignore_ascii_case("compare") {
                return Ok(ShowMode::Compare);
            }
            if next.eq_ignore_ascii_case("display") {
                let Some(what) = tokens.get(i + 2) else {
                    return Err("error: incomplete display pipe");
                };
                if what.eq_ignore_ascii_case("set") {
                    return Ok(ShowMode::Set);
                }
                return Err("error: unsupported display format");
            }
            return Err("error: unsupported pipe command");
        }
        return Err("error: unsupported show argument");
    }
    Ok(ShowMode::Brace)
}

fn delegate_router_command(
    command: &str,
    ctrl: &mut dyn RouterControl,
    out: &mut ShellOutput,
) {
    let mut shell = RouterShell::new(false);
    let _ = shell.execute_line(command, ctrl, out);
}

fn find_interface_index(cfg: &JunosConfig, name: &str) -> Option<usize> {
    cfg.interfaces
        .iter()
        .position(|iface| iface.valid && iface.name() == name)
}

fn ensure_interface<'a>(
    cfg: &'a mut JunosConfig,
    name: &str,
) -> Result<&'a mut InterfaceConfig, &'static str> {
    if let Some(index) = find_interface_index(cfg, name) {
        return Ok(&mut cfg.interfaces[index]);
    }
    if name.is_empty() || name.len() > NAME_CAPACITY {
        return Err("invalid interface name");
    }
    if let Some(index) = cfg.interfaces.iter().position(|iface| !iface.valid) {
        let mut iface = InterfaceConfig::EMPTY;
        if !iface.set_name(name) {
            return Err("invalid interface name");
        }
        iface.valid = true;
        cfg.interfaces[index] = iface;
        return Ok(&mut cfg.interfaces[index]);
    }
    Err("interface table full")
}

fn apply_set(cfg: &mut JunosConfig, tokens: &[&str]) -> Result<(), &'static str> {
    if tokens.is_empty() {
        return Err("empty set path");
    }
    if tokens[0].eq_ignore_ascii_case("bridge-domains") {
        if tokens.len() == 4 && tokens[2].eq_ignore_ascii_case("interface") {
            let bd_name = tokens[1];
            let member = tokens[3];
            if let Some(index) = cfg
                .bridge_domains
                .iter()
                .position(|bd| bd.valid && bd.name() == bd_name)
            {
                cfg.bridge_domains[index].add_member(member)?;
                return Ok(());
            }
            if bd_name.is_empty() || bd_name.len() > NAME_CAPACITY {
                return Err("invalid bridge domain name");
            }
            let Some(index) = cfg.bridge_domains.iter().position(|bd| !bd.valid) else {
                return Err("bridge domain table full");
            };
            let mut bd = BridgeDomainStanza::EMPTY;
            if !bd.set_name(bd_name) {
                return Err("invalid bridge domain name");
            }
            bd.add_member(member)?;
            bd.valid = true;
            cfg.bridge_domains[index] = bd;
            return Ok(());
        }
        return Err("unsupported bridge-domains configuration");
    }

    if tokens[0].eq_ignore_ascii_case("system") {
        if tokens.len() == 3 && tokens[1].eq_ignore_ascii_case("host-name") {
            if !cfg.set_host_name(tokens[2]) {
                return Err("invalid host-name");
            }
            return Ok(());
        }
        if tokens.len() == 6
            && tokens[1].eq_ignore_ascii_case("login")
            && tokens[2].eq_ignore_ascii_case("user")
            && tokens[4].eq_ignore_ascii_case("password")
        {
            return cfg.set_login_credentials(tokens[3], tokens[5]);
        }
        if tokens.len() == 7
            && tokens[1].eq_ignore_ascii_case("login")
            && tokens[2].eq_ignore_ascii_case("user")
            && tokens[4].eq_ignore_ascii_case("authentication")
            && tokens[5].eq_ignore_ascii_case("plain-text-password")
        {
            return cfg.set_login_credentials(tokens[3], tokens[6]);
        }
        if tokens.len() == 7
            && tokens[1].eq_ignore_ascii_case("login")
            && tokens[2].eq_ignore_ascii_case("user")
            && tokens[4].eq_ignore_ascii_case("authentication")
            && tokens[5].eq_ignore_ascii_case("encrypted-password")
        {
            return cfg.set_login_encrypted(tokens[3], tokens[6]);
        }
        return Err("unsupported system configuration");
    }

    if tokens[0].eq_ignore_ascii_case("security") {
        if tokens.len() >= 2 && tokens[1].eq_ignore_ascii_case("ipsec") {
            return apply_set_ipsec(cfg, tokens);
        }
        if tokens.len() == 6
            && tokens[1].eq_ignore_ascii_case("flow")
            && tokens[2].eq_ignore_ascii_case("tcp-mss")
            && tokens[3].eq_ignore_ascii_case("all-tcp")
            && tokens[4].eq_ignore_ascii_case("mss")
        {
            let mss = tokens[5].parse::<u16>().map_err(|_| "invalid tcp mss")?;
            if mss == 0 {
                return Err("invalid tcp mss");
            }
            cfg.tcp_mss = mss;
            return Ok(());
        }
        return Err("unsupported security configuration");
    }

    if tokens[0].eq_ignore_ascii_case("interfaces") {
        if tokens.len() < 2 {
            return Err("missing interface name");
        }
        let name = tokens[1];

        if tokens.len() >= 4
            && tokens[2].eq_ignore_ascii_case("tunnel")
            && tokens[3].eq_ignore_ascii_case("type")
        {
            return apply_set_tunnel(cfg, name, tokens);
        }

        if tokens.len() == 3 && tokens[2].eq_ignore_ascii_case("disable") {
            if let Some(index) = cfg
                .tunnels
                .iter()
                .position(|tunnel| tunnel.valid && tunnel.name() == name)
            {
                cfg.tunnels[index].disabled = true;
            } else {
                ensure_interface(cfg, name)?.disabled = true;
            }
            return Ok(());
        }

        if tokens.len() == 7
            && tokens[2].eq_ignore_ascii_case("unit")
            && tokens[3] == "0"
            && tokens[4].eq_ignore_ascii_case("family")
            && tokens[5].eq_ignore_ascii_case("inet6")
            && (tokens[6].eq_ignore_ascii_case("autoconf")
                || tokens[6].eq_ignore_ascii_case("ra"))
        {
            let iface = ensure_interface(cfg, name)?;
            iface.ipv6_ra = true;
            return Ok(());
        }

        if tokens.len() == 8
            && tokens[2].eq_ignore_ascii_case("unit")
            && tokens[3] == "0"
            && tokens[4].eq_ignore_ascii_case("family")
        {
            if tokens[5].eq_ignore_ascii_case("inet")
                && tokens[6].eq_ignore_ascii_case("address")
            {
                let cidr = parse_ipv4_cidr(tokens[7]).ok_or("invalid IPv4 CIDR")?;
                let iface = ensure_interface(cfg, name)?;
                iface.ipv4 = Some(cidr);
                return Ok(());
            }
            if tokens[5].eq_ignore_ascii_case("inet6")
                && tokens[6].eq_ignore_ascii_case("address")
            {
                let cidr = parse_ipv6_cidr(tokens[7]).ok_or("invalid IPv6 CIDR")?;
                if let Some(index) = cfg
                    .tunnels
                    .iter()
                    .position(|tunnel| tunnel.valid && tunnel.name() == name)
                {
                    cfg.tunnels[index].logical_ipv6 = Some(cidr);
                    return Ok(());
                }
                let iface = ensure_interface(cfg, name)?;
                iface.ipv6 = Some(cidr);
                return Ok(());
            }
        }
        return Err("unsupported interface configuration");
    }

    if tokens[0].eq_ignore_ascii_case("routing-options") {
        if tokens.len() >= 5
            && tokens[1].eq_ignore_ascii_case("static")
            && tokens[2].eq_ignore_ascii_case("route")
        {
            let cidr = parse_ipv4_cidr(tokens[3]).ok_or("invalid IPv4 CIDR")?;
            if tokens.len() < 6 || !tokens[4].eq_ignore_ascii_case("next-hop") {
                return Err("missing next-hop");
            }
            let next_hop = parse_ipv4(tokens[5]).ok_or("invalid IPv4 next-hop")?;
            let mut metric = 0u16;
            let mut i = 6usize;
            while i < tokens.len() {
                if tokens[i].eq_ignore_ascii_case("metric") {
                    let Some(value) = tokens.get(i + 1) else {
                        return Err("missing metric value");
                    };
                    metric = value.parse::<u16>().map_err(|_| "invalid metric")?;
                    i += 2;
                } else {
                    return Err("unknown static route option");
                }
            }
            upsert_static_v4(cfg, (cidr, next_hop, PortId(0), metric))?;
            return Ok(());
        }
        if tokens.len() >= 8
            && tokens[1].eq_ignore_ascii_case("rib")
            && tokens[2].eq_ignore_ascii_case("inet6.0")
            && tokens[3].eq_ignore_ascii_case("static")
            && tokens[4].eq_ignore_ascii_case("route")
        {
            let cidr = parse_ipv6_cidr(tokens[5]).ok_or("invalid IPv6 CIDR")?;
            if tokens.len() < 8 || !tokens[6].eq_ignore_ascii_case("next-hop") {
                return Err("missing next-hop");
            }
            let next_hop = parse_ipv6(tokens[7]).ok_or("invalid IPv6 next-hop")?;
            let mut metric = 0u16;
            let mut i = 8usize;
            while i < tokens.len() {
                if tokens[i].eq_ignore_ascii_case("metric") {
                    let Some(value) = tokens.get(i + 1) else {
                        return Err("missing metric value");
                    };
                    metric = value.parse::<u16>().map_err(|_| "invalid metric")?;
                    i += 2;
                } else {
                    return Err("unknown static route option");
                }
            }
            upsert_static_v6(cfg, (cidr, next_hop, PortId(0), metric))?;
            return Ok(());
        }
        return Err("unsupported routing-options configuration");
    }
    Err("unsupported configuration path")
}

fn apply_set_ipsec(cfg: &mut JunosConfig, tokens: &[&str]) -> Result<(), &'static str> {
    if tokens.len() != 6
        || !tokens[0].eq_ignore_ascii_case("security")
        || !tokens[1].eq_ignore_ascii_case("ipsec")
        || !tokens[2].eq_ignore_ascii_case("tunnel")
    {
        return Err("unsupported security configuration");
    }
    let name = tokens[3];
    let field = tokens[4];
    let value = tokens[5];
    let mut stanza = cfg.ipsec;
    if !stanza.set_tunnel_name(name) {
        return Err("invalid ipsec tunnel name");
    }
    if field.eq_ignore_ascii_case("spi") {
        let v = parse_u32_or_hex(value).ok_or("invalid ipsec spi")?;
        if v == 0 {
            return Err("invalid ipsec spi");
        }
        stanza.spi_in = v;
        stanza.spi_out = v;
    } else if field.eq_ignore_ascii_case("spi-in") {
        let v = parse_u32_or_hex(value).ok_or("invalid ipsec spi")?;
        if v == 0 {
            return Err("invalid ipsec spi");
        }
        stanza.spi_in = v;
    } else if field.eq_ignore_ascii_case("spi-out") {
        let v = parse_u32_or_hex(value).ok_or("invalid ipsec spi")?;
        if v == 0 {
            return Err("invalid ipsec spi");
        }
        stanza.spi_out = v;
    } else if field.eq_ignore_ascii_case("key") {
        let key = parse_hex_bytes::<32>(value).ok_or("invalid ipsec key")?;
        stanza.key = key;
        stanza.key_set = true;
    } else if field.eq_ignore_ascii_case("salt") {
        let salt = parse_hex_bytes::<4>(value).ok_or("invalid ipsec salt")?;
        stanza.salt = salt;
    } else {
        return Err("unsupported security configuration");
    }
    stanza.valid = true;
    cfg.ipsec = stanza;
    Ok(())
}

fn apply_set_tunnel(
    cfg: &mut JunosConfig,
    name: &str,
    tokens: &[&str],
) -> Result<(), &'static str> {
    if tokens.len() < 5 {
        return Err("incomplete tunnel configuration");
    }
    let kind_name = tokens[4];
    let mut stanza = TunnelStanza::EMPTY;
    stanza.valid = true;
    if !stanza.set_name(name) {
        return Err("invalid tunnel name");
    }
    if let Some(index) = cfg
        .tunnels
        .iter()
        .position(|tunnel| tunnel.valid && tunnel.name() == name)
    {
        stanza.logical_ipv6 = cfg.tunnels[index].logical_ipv6;
        stanza.disabled = cfg.tunnels[index].disabled;
    }
    let mut local_set = false;
    let mut remote_set = false;

    match kind_name {
        k if k.eq_ignore_ascii_case("etherip-v6") => {
            stanza.kind = TunnelKind::EtherIpV6;
            stanza.mtu = DEFAULT_ETHERIP_MTU;
            stanza.dst_port = 0;
        }
        k if k.eq_ignore_ascii_case("vxlan") => {
            stanza.kind = TunnelKind::Vxlan;
            stanza.mtu = DEFAULT_VXLAN_MTU;
            stanza.dst_port = DEFAULT_VXLAN_PORT;
        }
        _ => return Err("unknown tunnel type"),
    }

    let mut i = 5usize;
    while i < tokens.len() {
        if tokens[i].eq_ignore_ascii_case("vni") {
                let Some(value) = tokens.get(i + 1) else {
                    return Err("missing vni value");
                };
                stanza.vni = value.parse::<u32>().map_err(|_| "invalid vni")?;
                i += 2;
        } else if tokens[i].eq_ignore_ascii_case("local") {
                let Some(value) = tokens.get(i + 1) else {
                    return Err("missing local endpoint");
                };
                if stanza.kind == TunnelKind::EtherIpV6 {
                    stanza.local_v6 = Some(parse_ipv6(value).ok_or("invalid IPv6 local")?);
                    stanza.local_v4 = None;
                } else if let Some(v6) = parse_ipv6(value) {
                    stanza.local_v6 = Some(v6);
                    stanza.local_v4 = None;
                } else {
                    stanza.local_v4 = Some(parse_ipv4(value).ok_or("invalid local address")?);
                    stanza.local_v6 = None;
                }
                local_set = true;
                i += 2;
        } else if tokens[i].eq_ignore_ascii_case("remote") {
                let Some(value) = tokens.get(i + 1) else {
                    return Err("missing remote endpoint");
                };
                if stanza.kind == TunnelKind::EtherIpV6 {
                    stanza.remote_v6 = Some(parse_ipv6(value).ok_or("invalid IPv6 remote")?);
                    stanza.remote_v4 = None;
                } else if let Some(v6) = parse_ipv6(value) {
                    stanza.remote_v6 = Some(v6);
                    stanza.remote_v4 = None;
                } else {
                    stanza.remote_v4 = Some(parse_ipv4(value).ok_or("invalid remote address")?);
                    stanza.remote_v6 = None;
                }
                remote_set = true;
                i += 2;
        } else if tokens[i].eq_ignore_ascii_case("port") {
                let Some(value) = tokens.get(i + 1) else {
                    return Err("missing port value");
                };
                stanza.dst_port = value.parse::<u16>().map_err(|_| "invalid port")?;
                i += 2;
        } else if tokens[i].eq_ignore_ascii_case("mtu") {
                let Some(value) = tokens.get(i + 1) else {
                    return Err("missing mtu value");
                };
                stanza.mtu = value.parse::<usize>().map_err(|_| "invalid mtu")?;
                if stanza.mtu == 0 {
                    return Err("invalid mtu");
                }
                i += 2;
        } else {
            return Err("unknown tunnel option");
        }
    }
    if !local_set || !remote_set {
        return Err("tunnel requires local and remote");
    }
    if stanza.kind == TunnelKind::Vxlan {
        let v4_ok = stanza.local_v4.is_some() && stanza.remote_v4.is_some();
        let v6_ok = stanza.local_v6.is_some() && stanza.remote_v6.is_some();
        if !v4_ok && !v6_ok {
            return Err("vxlan local and remote must use same address family");
        }
    }
    upsert_tunnel(cfg, &stanza)
}

fn upsert_tunnel(cfg: &mut JunosConfig, stanza: &TunnelStanza) -> Result<(), &'static str> {
    if let Some(index) = cfg
        .tunnels
        .iter()
        .position(|tunnel| tunnel.valid && tunnel.name() == stanza.name())
    {
        cfg.tunnels[index] = *stanza;
        return Ok(());
    }
    if let Some(index) = cfg.tunnels.iter().position(|tunnel| !tunnel.valid) {
        cfg.tunnels[index] = *stanza;
        return Ok(());
    }
    Err("tunnel table full")
}

fn upsert_static_v4(cfg: &mut JunosConfig, route: StaticRouteV4) -> Result<(), &'static str> {
    for existing in cfg
        .static_routes_v4
        .iter_mut()
        .take(cfg.static_routes_v4_len)
    {
        if existing.0 == route.0 {
            *existing = route;
            return Ok(());
        }
    }
    if cfg.static_routes_v4_len >= MAX_JUNOS_STATIC_V4 {
        return Err("IPv4 static route table full");
    }
    cfg.static_routes_v4[cfg.static_routes_v4_len] = route;
    cfg.static_routes_v4_len += 1;
    Ok(())
}

fn upsert_static_v6(cfg: &mut JunosConfig, route: StaticRouteV6) -> Result<(), &'static str> {
    for existing in cfg
        .static_routes_v6
        .iter_mut()
        .take(cfg.static_routes_v6_len)
    {
        if existing.0 == route.0 {
            *existing = route;
            return Ok(());
        }
    }
    if cfg.static_routes_v6_len >= MAX_JUNOS_STATIC_V6 {
        return Err("IPv6 static route table full");
    }
    cfg.static_routes_v6[cfg.static_routes_v6_len] = route;
    cfg.static_routes_v6_len += 1;
    Ok(())
}

fn apply_delete(cfg: &mut JunosConfig, tokens: &[&str]) -> Result<(), &'static str> {
    if tokens.is_empty() {
        return Err("empty delete path");
    }
    if tokens[0].eq_ignore_ascii_case("bridge-domains") {
        if tokens.len() == 2 {
            let Some(index) = cfg
                .bridge_domains
                .iter()
                .position(|bd| bd.valid && bd.name() == tokens[1])
            else {
                return Err("bridge domain not found");
            };
            cfg.bridge_domains[index] = BridgeDomainStanza::EMPTY;
            return Ok(());
        }
        if tokens.len() == 4 && tokens[2].eq_ignore_ascii_case("interface") {
            let Some(index) = cfg
                .bridge_domains
                .iter()
                .position(|bd| bd.valid && bd.name() == tokens[1])
            else {
                return Err("bridge domain not found");
            };
            if !cfg.bridge_domains[index].remove_member(tokens[3]) {
                return Err("bridge domain member not found");
            }
            if cfg.bridge_domains[index].member_count == 0 {
                cfg.bridge_domains[index] = BridgeDomainStanza::EMPTY;
            }
            return Ok(());
        }
        return Err("unsupported bridge-domains delete");
    }
    if tokens[0].eq_ignore_ascii_case("system") {
        if tokens.len() >= 2 && tokens[1].eq_ignore_ascii_case("host-name") {
            cfg.set_host_name(DEFAULT_HOST_NAME);
            return Ok(());
        }
        if tokens.len() >= 2 && tokens[1].eq_ignore_ascii_case("login") {
            if tokens.len() == 2
                || (tokens.len() == 4 && tokens[2].eq_ignore_ascii_case("user"))
            {
                cfg.clear_login_credentials();
                return Ok(());
            }
        }
        return Err("unsupported system delete");
    }
    if tokens[0].eq_ignore_ascii_case("security") {
        if tokens.len() >= 2 && tokens[1].eq_ignore_ascii_case("ipsec") {
            if tokens.len() == 2
                || (tokens.len() == 4 && tokens[2].eq_ignore_ascii_case("tunnel"))
            {
                cfg.ipsec = IpsecStanza::EMPTY;
                return Ok(());
            }
            return Err("unsupported security delete");
        }
        if tokens.len() >= 2
            && tokens[1].eq_ignore_ascii_case("flow")
            && tokens.iter().any(|t| t.eq_ignore_ascii_case("tcp-mss"))
        {
            cfg.tcp_mss = DEFAULT_TCP_MSS;
            return Ok(());
        }
        return Err("unsupported security delete");
    }
    if tokens[0].eq_ignore_ascii_case("interfaces") {
        if tokens.len() < 2 {
            return Err("missing interface name");
        }
        let name = tokens[1];

        if tokens.len() == 3 && tokens[2].eq_ignore_ascii_case("disable") {
            if let Some(index) = cfg
                .tunnels
                .iter()
                .position(|tunnel| tunnel.valid && tunnel.name() == name)
            {
                cfg.tunnels[index].disabled = false;
                return Ok(());
            }
            if let Some(index) = find_interface_index(cfg, name) {
                cfg.interfaces[index].disabled = false;
                let iface = &cfg.interfaces[index];
                if iface.ipv4.is_none()
                    && iface.ipv6.is_none()
                    && !iface.ipv6_ra
                    && !iface.disabled
                {
                    cfg.interfaces[index] = InterfaceConfig::EMPTY;
                }
                return Ok(());
            }
            return Err("interface not found");
        }

        if tokens.len() == 7
            && tokens[2].eq_ignore_ascii_case("unit")
            && tokens[3] == "0"
            && tokens[4].eq_ignore_ascii_case("family")
            && tokens[5].eq_ignore_ascii_case("inet6")
            && (tokens[6].eq_ignore_ascii_case("autoconf")
                || tokens[6].eq_ignore_ascii_case("ra"))
        {
            let Some(index) = find_interface_index(cfg, name) else {
                return Err("interface not found");
            };
            cfg.interfaces[index].ipv6_ra = false;
            let iface = &mut cfg.interfaces[index];
            if iface.ipv4.is_none()
                && iface.ipv6.is_none()
                && !iface.ipv6_ra
                && !iface.disabled
            {
                iface.valid = false;
            }
            return Ok(());
        }

        if tokens.len() == 7
            && tokens[2].eq_ignore_ascii_case("unit")
            && tokens[3] == "0"
            && tokens[4].eq_ignore_ascii_case("family")
            && tokens[5].eq_ignore_ascii_case("inet6")
            && tokens[6].eq_ignore_ascii_case("address")
        {
            if let Some(index) = cfg
                .tunnels
                .iter()
                .position(|tunnel| tunnel.valid && tunnel.name() == name)
            {
                cfg.tunnels[index].logical_ipv6 = None;
                return Ok(());
            }
        }

        let is_tunnel = tokens
            .iter()
            .skip(2)
            .any(|t| t.eq_ignore_ascii_case("tunnel"));
        if is_tunnel {
            if let Some(index) = cfg
                .tunnels
                .iter()
                .position(|tunnel| tunnel.valid && tunnel.name() == name)
            {
                cfg.tunnels[index] = TunnelStanza::EMPTY;
                return Ok(());
            }
            return Err("tunnel not found");
        }
        let mut clear_v4 = false;
        let mut clear_v6 = false;
        let mut clear_all = true;
        for token in tokens.iter().skip(2) {
            if token.eq_ignore_ascii_case("inet") {
                clear_v4 = true;
                clear_all = false;
            } else if token.eq_ignore_ascii_case("inet6") {
                clear_v6 = true;
                clear_all = false;
            } else if token.eq_ignore_ascii_case("family")
                || token.eq_ignore_ascii_case("unit")
                || token.eq_ignore_ascii_case("address")
                || *token == "0"
            {
                // Standard path words.
            } else if token.starts_with("inet") {
                // Handled above.
            }
        }
        if let Some(index) = find_interface_index(cfg, name) {
            if clear_all {
                cfg.interfaces[index] = InterfaceConfig::EMPTY;
                if let Some(tindex) = cfg
                    .tunnels
                    .iter()
                    .position(|tunnel| tunnel.valid && tunnel.name() == name)
                {
                    cfg.tunnels[tindex] = TunnelStanza::EMPTY;
                }
            } else {
                if clear_v4 {
                    cfg.interfaces[index].ipv4 = None;
                }
                if clear_v6 {
                    cfg.interfaces[index].ipv6 = None;
                }
                if cfg.interfaces[index].ipv4.is_none()
                    && cfg.interfaces[index].ipv6.is_none()
                    && !cfg.interfaces[index].ipv6_ra
                    && !cfg.interfaces[index].disabled
                {
                    cfg.interfaces[index] = InterfaceConfig::EMPTY;
                }
            }
            return Ok(());
        }
        if let Some(tindex) = cfg
            .tunnels
            .iter()
            .position(|tunnel| tunnel.valid && tunnel.name() == name)
        {
            cfg.tunnels[tindex] = TunnelStanza::EMPTY;
            return Ok(());
        }
        return Err("interface not found");
    }
    if tokens[0].eq_ignore_ascii_case("routing-options") {
        if tokens.len() >= 4
            && tokens[1].eq_ignore_ascii_case("static")
            && tokens[2].eq_ignore_ascii_case("route")
        {
            let cidr = parse_ipv4_cidr(tokens[3]).ok_or("invalid IPv4 CIDR")?;
            return delete_static_v4(cfg, cidr);
        }
        if tokens.len() >= 6
            && tokens[1].eq_ignore_ascii_case("rib")
            && tokens[2].eq_ignore_ascii_case("inet6.0")
            && tokens[3].eq_ignore_ascii_case("static")
            && tokens[4].eq_ignore_ascii_case("route")
        {
            let cidr = parse_ipv6_cidr(tokens[5]).ok_or("invalid IPv6 CIDR")?;
            return delete_static_v6(cfg, cidr);
        }
        return Err("unsupported routing-options delete");
    }
    Err("unsupported delete path")
}

fn delete_static_v4(cfg: &mut JunosConfig, cidr: Ipv4Cidr) -> Result<(), &'static str> {
    let len = cfg.static_routes_v4_len;
    let Some(index) = cfg.static_routes_v4[..len]
        .iter()
        .position(|route| route.0 == cidr)
    else {
        return Err("IPv4 static route not found");
    };
    cfg.static_routes_v4.copy_within(index + 1..len, index);
    cfg.static_routes_v4[len - 1] = EMPTY_STATIC_V4;
    cfg.static_routes_v4_len -= 1;
    Ok(())
}

fn delete_static_v6(cfg: &mut JunosConfig, cidr: Ipv6Cidr) -> Result<(), &'static str> {
    let len = cfg.static_routes_v6_len;
    let Some(index) = cfg.static_routes_v6[..len]
        .iter()
        .position(|route| route.0 == cidr)
    else {
        return Err("IPv6 static route not found");
    };
    cfg.static_routes_v6.copy_within(index + 1..len, index);
    cfg.static_routes_v6[len - 1] = EMPTY_STATIC_V6;
    cfg.static_routes_v6_len -= 1;
    Ok(())
}

fn apply_route_diff(
    active: &JunosConfig,
    candidate: &JunosConfig,
    ctrl: &mut dyn RouterControl,
) -> Result<(), &'static str> {
    // Remove IPv4 routes that disappeared or changed.
    for old in active.static_routes_v4.iter().take(active.static_routes_v4_len) {
        let same = candidate.static_routes_v4[..candidate.static_routes_v4_len]
            .iter()
            .find(|new| new.0 == old.0);
        match same {
            Some(new) if new == old => {}
            Some(_) => {
                let _ = ctrl.del_route_v4(old.0);
            }
            None => {
                let _ = ctrl.del_route_v4(old.0);
            }
        }
    }
    // Add new or changed IPv4 routes.
    for new in candidate.static_routes_v4.iter().take(candidate.static_routes_v4_len) {
        let unchanged = active.static_routes_v4[..active.static_routes_v4_len]
            .iter()
            .any(|old| old.0 == new.0 && old == new);
        if !unchanged {
            ctrl.add_route_v4(new.0, Some(new.1), new.2, new.3)
                .map_err(|_| "failed to install IPv4 static route")?;
        }
    }

    // Remove IPv6 routes that disappeared or changed.
    for old in active.static_routes_v6.iter().take(active.static_routes_v6_len) {
        let same = candidate.static_routes_v6[..candidate.static_routes_v6_len]
            .iter()
            .find(|new| new.0 == old.0);
        match same {
            Some(new) if new == old => {}
            Some(_) => {
                let _ = ctrl.del_route_v6(old.0);
            }
            None => {
                let _ = ctrl.del_route_v6(old.0);
            }
        }
    }
    // Add new or changed IPv6 routes.
    for new in candidate.static_routes_v6.iter().take(candidate.static_routes_v6_len) {
        let unchanged = active.static_routes_v6[..active.static_routes_v6_len]
            .iter()
            .any(|old| old.0 == new.0 && old == new);
        if !unchanged {
            ctrl.add_route_v6(new.0, Some(new.1), new.2, new.3)
                .map_err(|_| "failed to install IPv6 static route")?;
        }
    }
    Ok(())
}

fn strip_trailing_question<'a>(
    tokens: &mut [&'a str; MAX_TOKENS],
    len: usize,
) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let last = tokens[len - 1];
    if last == "?" {
        Some(len - 1)
    } else if let Some(stripped) = last.strip_suffix('?') {
        if stripped.is_empty() {
            Some(len - 1)
        } else {
            tokens[len - 1] = stripped;
            Some(len)
        }
    } else {
        None
    }
}

fn path_eq(path: &[&str], index: usize, keyword: &str) -> bool {
    path.get(index)
        .map_or(false, |token| token.eq_ignore_ascii_case(keyword))
}

fn write_help_line(out: &mut ShellOutput, option: &str, description: &str) {
    let _ = writeln!(out, "  {}  {}", option, description);
}

fn write_config_path_help(verb: &str, path: &[&str], out: &mut ShellOutput) {
    if path.is_empty() {
        write_help_line(out, "system", "System configuration (host-name)");
        write_help_line(out, "interfaces", "Network interfaces and tunnels");
        write_help_line(out, "routing-options", "Static routing tables (IPv4/IPv6)");
        write_help_line(out, "security", "Security flow and TCP MSS clamping");
        write_help_line(out, "bridge-domains", "L2 bridge domain configuration");
        return;
    }
    if path_eq(path, 0, "bridge-domains") {
        if path.len() == 1 {
            write_help_line(out, "<name>", "Bridge domain name (e.g. br0)");
            return;
        }
        if path.len() == 2 {
            write_help_line(
                out,
                "interface <ifname>",
                "Add interface or tunnel to bridge domain (e.g. eth0, eth1, etherip0)",
            );
            return;
        }
        if path.len() == 3 && path_eq(path, 2, "interface") {
            write_help_line(
                out,
                "<ifname>",
                "Interface or tunnel name (e.g. eth0, eth1, etherip0)",
            );
            return;
        }
        let _ = writeln!(out, "No further completions for '{}' at this path.", verb);
        return;
    }
    if path_eq(path, 0, "system") {
        if path.len() == 1 {
            write_help_line(out, "host-name <name>", "Set router hostname");
            write_help_line(out, "login", "System login credentials");
            return;
        }
        if path_eq(path, 1, "login") && path.len() == 2 {
            write_help_line(
                out,
                "user <username> password <password> | authentication plain-text-password <password> | authentication encrypted-password <hash>",
                "Configure login username and password",
            );
            return;
        }
        if path_eq(path, 1, "login") && path_eq(path, 2, "user") {
            if path.len() == 3 {
                write_help_line(out, "<username>", "Login username");
                return;
            }
            if path.len() == 4 {
                write_help_line(out, "password <password>", "Set login password");
                write_help_line(
                    out,
                    "authentication plain-text-password <password>",
                    "Set login password",
                );
                write_help_line(
                    out,
                    "authentication encrypted-password <hash>",
                    "Set encrypted login password",
                );
                return;
            }
        }
        let _ = writeln!(out, "No further completions for '{}' at this path.", verb);
        return;
    }
    if path_eq(path, 0, "interfaces") {
        if path.len() == 1 {
            write_help_line(
                out,
                "<name>",
                "Interface or tunnel name (e.g. ge-0/0/0, eth0, etherip0, vxlan0)",
            );
            return;
        }
        if path.len() == 2 {
            write_help_line(out, "unit 0", "Logical unit 0 configuration");
            write_help_line(
                out,
                "tunnel",
                "Tunnel encapsulation (type etherip-v6|vxlan ...)",
            );
            write_help_line(
                out,
                "disable",
                "Administratively disable interface or tunnel",
            );
            return;
        }
        if path_eq(path, 2, "unit") {
            if path.len() == 3 {
                write_help_line(out, "0", "Logical unit 0");
                return;
            }
            if path_eq(path, 3, "0") {
                if path.len() == 4 {
                    write_help_line(out, "family inet", "IPv4 address family");
                    write_help_line(
                        out,
                        "family inet6",
                        "IPv6 address family (static address or RA autoconf)",
                    );
                    return;
                }
                if path_eq(path, 4, "family") {
                    if path.len() == 5 {
                        write_help_line(
                            out,
                            "inet",
                            "IPv4 protocol family (address <ipv4/prefix>)",
                        );
                        write_help_line(
                            out,
                            "inet6",
                            "IPv6 protocol family (address <ipv6/prefix> | autoconf)",
                        );
                        return;
                    }
                    if path.len() == 6 && path_eq(path, 5, "inet") {
                        write_help_line(
                            out,
                            "address <ipv4/prefix>",
                            "IPv4 address (e.g. 192.168.1.1/24)",
                        );
                        return;
                    }
                    if path.len() == 6 && path_eq(path, 5, "inet6") {
                        write_help_line(
                            out,
                            "address <ipv6/prefix>",
                            "Static IPv6 address (or tunnel logical IPv6)",
                        );
                        write_help_line(
                            out,
                            "autoconf",
                            "Enable IPv6 RA/SLAAC autoconfiguration (alias: ra)",
                        );
                        return;
                    }
                }
            }
        } else if path_eq(path, 2, "tunnel") {
            if path.len() == 3 {
                write_help_line(
                    out,
                    "type etherip-v6 local <ipv6> remote <ipv6> [mtu <bytes>]",
                    "EtherIP over IPv6 tunnel",
                );
                write_help_line(
                    out,
                    "type vxlan vni <id> local <ip> remote <ip> [port <udp-port>] [mtu <bytes>]",
                    "VXLAN tunnel",
                );
                return;
            }
            if path_eq(path, 3, "type") {
                if path.len() == 4 {
                    write_help_line(
                        out,
                        "etherip-v6",
                        "EtherIP over IPv6 (local <ipv6> remote <ipv6> [mtu <bytes>])",
                    );
                    write_help_line(
                        out,
                        "vxlan",
                        "VXLAN (vni <id> local <ip> remote <ip> [port <udp-port>] [mtu <bytes>])",
                    );
                    return;
                }
                if path.len() >= 5 && path_eq(path, 4, "etherip-v6") {
                    write_help_line(out, "local <ipv6>", "Local underlay IPv6 endpoint");
                    write_help_line(out, "remote <ipv6>", "Remote underlay IPv6 endpoint");
                    write_help_line(out, "mtu <bytes>", "Tunnel MTU (default 1280)");
                    return;
                }
                if path.len() >= 5 && path_eq(path, 4, "vxlan") {
                    write_help_line(out, "vni <id>", "24-bit VXLAN Network Identifier");
                    write_help_line(out, "local <ip>", "Local underlay IPv4/IPv6 endpoint");
                    write_help_line(out, "remote <ip>", "Remote underlay IPv4/IPv6 endpoint");
                    write_help_line(
                        out,
                        "port <udp-port>",
                        "Destination UDP port (default 4789)",
                    );
                    write_help_line(out, "mtu <bytes>", "Tunnel MTU (default 1500)");
                    return;
                }
            }
        }
        let _ = writeln!(out, "No further completions for '{}' at this path.", verb);
        return;
    }
    if path_eq(path, 0, "routing-options") {
        if path.len() == 1 {
            write_help_line(out, "static", "IPv4 static routes");
            write_help_line(out, "rib inet6.0", "IPv6 routing table");
            return;
        }
        if path_eq(path, 1, "static") && path.len() == 2 {
            write_help_line(
                out,
                "route <ipv4/prefix> next-hop <ipv4> [metric <n>]",
                "IPv4 static route",
            );
            return;
        }
        if path_eq(path, 1, "rib") {
            if path.len() == 2 {
                write_help_line(out, "inet6.0", "IPv6 unicast routing table");
                return;
            }
            if path_eq(path, 2, "inet6.0") {
                if path.len() == 3 {
                    write_help_line(out, "static", "IPv6 static routes");
                    return;
                }
                if path.len() == 4 && path_eq(path, 3, "static") {
                    write_help_line(
                        out,
                        "route <ipv6/prefix> next-hop <ipv6> [metric <n>]",
                        "IPv6 static route",
                    );
                    return;
                }
            }
        }
        let _ = writeln!(out, "No further completions for '{}' at this path.", verb);
        return;
    }
    if path_eq(path, 0, "security") {
        if path.len() == 1 {
            write_help_line(out, "flow", "Flow-based options");
            write_help_line(out, "ipsec", "IPsec tunnel security association");
            return;
        }
        if path_eq(path, 1, "ipsec") {
            if path.len() == 2 {
                write_help_line(
                    out,
                    "tunnel <name>",
                    "IPsec tunnel interface name (e.g. etherip0)",
                );
                return;
            }
            if path_eq(path, 2, "tunnel") {
                if path.len() == 3 {
                    write_help_line(
                        out,
                        "<name>",
                        "IPsec tunnel interface name (e.g. etherip0)",
                    );
                    return;
                }
                if path.len() == 4 {
                    write_help_line(out, "spi <u32-or-hex>", "Set inbound and outbound SPI");
                    write_help_line(out, "spi-in <u32-or-hex>", "Set inbound SPI");
                    write_help_line(out, "spi-out <u32-or-hex>", "Set outbound SPI");
                    write_help_line(out, "key <64-hex>", "Set 256-bit encryption key");
                    write_help_line(out, "salt <8-hex>", "Set 32-bit salt");
                    return;
                }
            }
            let _ = writeln!(out, "No further completions for '{}' at this path.", verb);
            return;
        }
        if path_eq(path, 1, "flow") {
            if path.len() == 2 {
                write_help_line(out, "tcp-mss", "TCP MSS clamping");
                return;
            }
            if path_eq(path, 2, "tcp-mss") {
                if path.len() == 3 {
                    write_help_line(out, "all-tcp", "Apply to all TCP SYN segments");
                    return;
                }
                if path.len() == 4 && path_eq(path, 3, "all-tcp") {
                    write_help_line(out, "mss <bytes>", "Maximum Segment Size (e.g. 1360)");
                    return;
                }
            }
        }
        let _ = writeln!(out, "No further completions for '{}' at this path.", verb);
        return;
    }
    let _ = writeln!(out, "No further completions for '{}' at this path.", verb);
}

fn write_config_show_help(out: &mut ShellOutput) {
    write_help_line(out, "<cr>", "Show candidate configuration");
    write_help_line(
        out,
        "| display set",
        "Display candidate configuration in set format",
    );
    write_help_line(
        out,
        "| compare",
        "Show diff against active configuration",
    );
}

fn write_config_commit_help(out: &mut ShellOutput) {
    write_help_line(out, "<cr>", "Commit candidate configuration");
    write_help_line(out, "check", "Validate candidate configuration");
    write_help_line(
        out,
        "and-quit",
        "Commit and return to operational mode",
    );
}

fn write_config_rollback_help(out: &mut ShellOutput) {
    write_help_line(out, "<cr>", "Discard candidate changes");
    write_help_line(out, "0", "Roll back to previous configuration");
}

fn write_operational_context_help(path: &[&str], out: &mut ShellOutput) {
    if path.is_empty() {
        write_operational_help(out);
        return;
    }
    if path.len() == 1 && path[0].eq_ignore_ascii_case("show") {
        write_help_line(out, "configuration", "Show active configuration");
        write_help_line(out, "status", "Show system status");
        write_help_line(out, "interfaces", "Show network interfaces");
        write_help_line(out, "ethernet-switching", "Show MAC address table");
        write_help_line(out, "arp", "Show ARP cache");
        write_help_line(out, "ipv6", "Show IPv6 neighbor cache");
        write_help_line(out, "route", "Show routing tables");
        write_help_line(out, "tunnels", "Show tunnel configuration");
        write_help_line(out, "system", "Show system statistics");
        write_help_line(out, "security ipsec", "Show IPsec security association");
        return;
    }
    if path.len() == 2 && path[0].eq_ignore_ascii_case("show") {
        if path[1].eq_ignore_ascii_case("configuration")
            || path[1].eq_ignore_ascii_case("config")
        {
            write_help_line(out, "<cr>", "Show active configuration");
            write_help_line(
                out,
                "| display set",
                "Display configuration in set format",
            );
            return;
        }
        if path[1].eq_ignore_ascii_case("ethernet-switching") {
            write_help_line(out, "table", "Show MAC address table");
            return;
        }
        if path[1].eq_ignore_ascii_case("ipv6") {
            write_help_line(out, "neighbors", "Show NDP cache");
            return;
        }
        if path[1].eq_ignore_ascii_case("system") {
            write_help_line(out, "statistics", "Show worker statistics");
            return;
        }
        if path[1].eq_ignore_ascii_case("security") {
            write_help_line(out, "ipsec", "Show security ipsec status");
            return;
        }
    }
    if path.len() == 1 && path[0].eq_ignore_ascii_case("ping") {
        write_help_line(
            out,
            "<ipv4|ipv6> [count <n>|<n>]",
            "Send ICMP echo requests",
        );
        return;
    }
    if path.len() == 1 && path[0].eq_ignore_ascii_case("request") {
        write_help_line(out, "system", "System operations");
        return;
    }
    if path.len() == 2
        && path[0].eq_ignore_ascii_case("request")
        && path[1].eq_ignore_ascii_case("system")
    {
        write_help_line(out, "bench [packets]", "Run packet benchmark");
        write_help_line(out, "power-off", "Shut down router");
        return;
    }
    if path.len() == 1
        && (path[0].eq_ignore_ascii_case("configure") || path[0].eq_ignore_ascii_case("edit"))
    {
        write_help_line(out, "<cr>", "Enter configuration mode");
        return;
    }
    if path.len() >= 1
        && (path[0].eq_ignore_ascii_case("set") || path[0].eq_ignore_ascii_case("delete"))
    {
        let _ = writeln!(
            out,
            "Note: '{}' is a configuration-mode command. Run 'configure' first.",
            path[0]
        );
        write_config_path_help(path[0], &path[1..], out);
        return;
    }
    write_operational_help(out);
}

fn write_operational_help(out: &mut ShellOutput) {
    let _ = write!(
        out,
        "Commands:\n\
         \x20 help, ?                             Show this help\n\
         \x20 configure | edit                    Enter configuration mode\n\
         \x20 show configuration [| display set]  Show active configuration\n\
         \x20 show status                         Show system status\n\
         \x20 show interfaces                     Show network interfaces\n\
         \x20 show ethernet-switching table       Show MAC address table (show mac)\n\
         \x20 show arp                            Show ARP cache\n\
         \x20 show ipv6 neighbors                Show NDP cache (show ndp)\n\
         \x20 show route                          Show routing tables\n\
         \x20 show tunnels                        Show tunnel configuration\n\
         \x20 show security ipsec                 Show IPsec security association\n\
         \x20 show system statistics              Show worker statistics (stats)\n\
         \x20 ping <ipv4|ipv6> [count <n>|<n>]    Send ICMP echo requests\n\
         \x20 request system bench [packets]      Run packet benchmark\n\
         \x20 request system power-off            Shut down router\n\
         \x20 exit | quit                         Close session\n"
    );
}

fn write_config_help(out: &mut ShellOutput) {
    let _ = write!(
        out,
        "Configuration commands:\n\
         \x20 set <path> ...                 Set configuration statement\n\
         \x20 delete <path> ...              Delete configuration statement\n\
         \x20 edit <path>                    Enter configuration hierarchy\n\
         \x20 up | top                       Move up / to top of hierarchy\n\
         \x20 show [| display set | compare] Show candidate configuration/diff\n\
         \x20 commit [check]                 Commit candidate configuration\n\
         \x20 rollback [0]                   Discard candidate changes\n\
         \x20 run <operational-command>      Run operational command\n\
         \x20 exit | quit                    Return to operational mode\n"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::FdbEntry;
    use crate::etherip::EtherIpTunnelConfig;
    use crate::pipeline::WorkerStats;
    use crate::routing::{ArpEntry, NdpEntry, RouteV4, RouteV6};
    use crate::shell::{InterfaceInfo, IpsecStatusInfo, SystemStatus};
    use crate::types::{MacAddr, RouterError};

    struct MockControl {
        status: SystemStatus,
        interfaces: Vec<InterfaceInfo>,
        fdb: Vec<FdbEntry>,
        arp: Vec<ArpEntry>,
        ndp: Vec<NdpEntry>,
        routes4: Vec<RouteV4>,
        routes6: Vec<RouteV6>,
        tunnel: Option<(PortId, EtherIpTunnelConfig, usize, u16)>,
        stats: Vec<WorkerStats>,
        add_v4_calls: Vec<(Ipv4Cidr, Option<Ipv4Addr>, PortId, u16)>,
        del_v4_calls: Vec<Ipv4Cidr>,
        add_v6_calls: Vec<(Ipv6Cidr, Option<Ipv6Addr>, PortId, u16)>,
        del_v6_calls: Vec<Ipv6Cidr>,
        ping_v4_calls: Vec<(Ipv4Addr, u16)>,
        ping_v6_calls: Vec<(Ipv6Addr, u16)>,
        bench_calls: Vec<usize>,
        fail_add: bool,
        ipsec: Option<IpsecStatusInfo>,
    }

    impl MockControl {
        fn new() -> Self {
            Self {
                status: SystemStatus {
                    online_cores: 4,
                    uptime_ticks: 123_456,
                    nic_count: 2,
                    ssh_connected: true,
                    ssh_authenticated: true,
                },
                interfaces: Vec::new(),
                fdb: Vec::new(),
                arp: Vec::new(),
                ndp: Vec::new(),
                routes4: Vec::new(),
                routes6: Vec::new(),
                tunnel: None,
                stats: Vec::new(),
                add_v4_calls: Vec::new(),
                del_v4_calls: Vec::new(),
                add_v6_calls: Vec::new(),
                del_v6_calls: Vec::new(),
                ping_v4_calls: Vec::new(),
                ping_v6_calls: Vec::new(),
                bench_calls: Vec::new(),
                fail_add: false,
                ipsec: None,
            }
        }

        fn with_sample_data() -> Self {
            let mut mock = Self::new();
            let mac = MacAddr::new([0x02, 0, 0, 0, 0, 1]);
            mock.interfaces.push(InterfaceInfo {
                port: PortId(0),
                is_tunnel: false,
                state: InterfaceState::Enabled,
                mac,
                ipv4: Some(Ipv4Cidr::new(Ipv4Addr::new(192, 168, 1, 1), 24)),
                ipv6: Some(Ipv6Cidr::new(
                    Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]),
                    64,
                )),
                ipv6_ra: false,
                underlay_ipv6: None,
            });
            mock.fdb.push(FdbEntry {
                mac,
                port: PortId(0),
                last_seen_tick: 42,
                valid: true,
            });
            mock.arp.push(ArpEntry {
                ip: Ipv4Addr::new(192, 168, 1, 2),
                mac,
                last_seen_tick: 99,
                valid: true,
            });
            mock.ndp.push(NdpEntry {
                ip: Ipv6Addr::from_segments([0xfe80, 0, 0, 0, 0, 0, 0, 2]),
                mac,
                last_seen_tick: 77,
                valid: true,
            });
            mock.routes4.push(RouteV4 {
                dest: Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8),
                next_hop: Some(Ipv4Addr::new(192, 168, 1, 254)),
                port: PortId(0),
                metric: 10,
                valid: true,
            });
            mock.routes6.push(RouteV6 {
                dest: Ipv6Cidr::new(
                    Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0]),
                    64,
                ),
                next_hop: Some(Ipv6Addr::from_segments([0xfe80, 0, 0, 0, 0, 0, 0, 1])),
                port: PortId(1),
                metric: 20,
                valid: true,
            });
            mock.tunnel = Some((
                PortId(1),
                EtherIpTunnelConfig::new(
                    Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]),
                    Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 2]),
                    mac,
                    MacAddr::new([0x02, 0, 0, 0, 0, 2]),
                ),
                1280,
                1460,
            ));
            mock.stats.push(WorkerStats {
                rx_packets: 100,
                tx_packets: 90,
                encapsulated: 40,
                decapsulated: 30,
                fragmented: 5,
                reassembled: 4,
                mss_clamped: 3,
                dropped: 1,
            });
            mock
        }
    }

    fn copy_snapshot<T: Copy>(src: &[T], out: &mut [T]) -> usize {
        let count = src.len().min(out.len());
        out[..count].copy_from_slice(&src[..count]);
        count
    }

    impl RouterControl for MockControl {
        fn status(&self) -> SystemStatus {
            self.status
        }

        fn ipsec_status(&self) -> Option<IpsecStatusInfo> {
            self.ipsec
        }

        fn interfaces(&self, out: &mut [InterfaceInfo]) -> usize {
            copy_snapshot(&self.interfaces, out)
        }

        fn fdb_snapshot(&self, out: &mut [FdbEntry]) -> usize {
            copy_snapshot(&self.fdb, out)
        }

        fn arp_snapshot(&self, out: &mut [ArpEntry]) -> usize {
            copy_snapshot(&self.arp, out)
        }

        fn ndp_snapshot(&self, out: &mut [NdpEntry]) -> usize {
            copy_snapshot(&self.ndp, out)
        }

        fn routes_v4_snapshot(&self, out: &mut [RouteV4]) -> usize {
            copy_snapshot(&self.routes4, out)
        }

        fn routes_v6_snapshot(&self, out: &mut [RouteV6]) -> usize {
            copy_snapshot(&self.routes6, out)
        }

        fn add_route_v4(
            &mut self,
            dest: Ipv4Cidr,
            next_hop: Option<Ipv4Addr>,
            port: PortId,
            metric: u16,
        ) -> Result<(), RouterError> {
            self.add_v4_calls.push((dest, next_hop, port, metric));
            if self.fail_add {
                Err(RouterError::BufferFull)
            } else {
                self.routes4.push(RouteV4 {
                    dest,
                    next_hop,
                    port,
                    metric,
                    valid: true,
                });
                Ok(())
            }
        }

        fn del_route_v4(&mut self, dest: Ipv4Cidr) -> bool {
            self.del_v4_calls.push(dest);
            if let Some(pos) = self.routes4.iter().position(|route| route.dest == dest) {
                self.routes4.remove(pos);
                true
            } else {
                false
            }
        }

        fn add_route_v6(
            &mut self,
            dest: Ipv6Cidr,
            next_hop: Option<Ipv6Addr>,
            port: PortId,
            metric: u16,
        ) -> Result<(), RouterError> {
            self.add_v6_calls.push((dest, next_hop, port, metric));
            if self.fail_add {
                Err(RouterError::BufferFull)
            } else {
                self.routes6.push(RouteV6 {
                    dest,
                    next_hop,
                    port,
                    metric,
                    valid: true,
                });
                Ok(())
            }
        }

        fn del_route_v6(&mut self, dest: Ipv6Cidr) -> bool {
            self.del_v6_calls.push(dest);
            if let Some(pos) = self.routes6.iter().position(|route| route.dest == dest) {
                self.routes6.remove(pos);
                true
            } else {
                false
            }
        }

        fn tunnel_config(&self) -> Option<(PortId, EtherIpTunnelConfig, usize, u16)> {
            self.tunnel
        }

        fn worker_stats(&self, out: &mut [WorkerStats]) -> usize {
            copy_snapshot(&self.stats, out)
        }

        fn ping_v4(&mut self, dst: Ipv4Addr, count: u16, out: &mut dyn fmt::Write) {
            self.ping_v4_calls.push((dst, count));
            let _ = writeln!(out, "PING {} count={}", dst, count);
        }

        fn ping_v6(&mut self, dst: Ipv6Addr, count: u16, out: &mut dyn fmt::Write) {
            self.ping_v6_calls.push((dst, count));
            let _ = writeln!(out, "PING6 {} count={}", dst, count);
        }

        fn run_bench(&mut self, packets: usize, out: &mut dyn fmt::Write) {
            self.bench_calls.push(packets);
            let _ = writeln!(out, "BENCH packets={}", packets);
        }
    }

    fn run(
        shell: &mut JunosShell,
        line: &str,
        ctrl: &mut MockControl,
        out: &mut ShellOutput,
    ) -> ShellAction {
        out.clear();
        shell.execute_line(line, ctrl, out)
    }

    #[test]
    fn config_defaults_and_validation() {
        let cfg = JunosConfig::default();
        assert_eq!(cfg.host_name_str(), "l2rt");
        assert_eq!(cfg.tcp_mss, 1360);
        assert_eq!(MAX_JUNOS_INTERFACES, 8);
        assert_eq!(MAX_JUNOS_TUNNELS, 8);
        assert_eq!(MAX_JUNOS_STATIC_V4, 32);
        assert_eq!(MAX_JUNOS_STATIC_V6, 32);
        assert!(cfg.validate().is_ok());
        assert!(cfg.interfaces.iter().all(|iface| !iface.valid));
        assert!(cfg.tunnels.iter().all(|tunnel| !tunnel.valid));
        assert_eq!(cfg.static_routes_v4_len, 0);
        assert_eq!(cfg.static_routes_v6_len, 0);

        let text = cfg.to_string();
        assert!(text.contains("system {\n    host-name l2rt;\n}"));
        assert!(text.contains(
            "security {\n    flow {\n        tcp-mss {\n            all-tcp {\n                mss 1360;"
        ));
    }

    #[test]
    fn operational_configure_commands_and_prompts() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();
        shell.write_banner_and_prompt(&mut out);
        assert!(out.as_str().contains("l2rt Junos-style CLI"));
        assert!(out.as_str().ends_with("admin@l2rt> "));

        assert_eq!(run(&mut shell, "configure", &mut ctrl, &mut out), ShellAction::Continue);
        assert!(out.as_str().contains("Entering configuration mode"));
        assert!(shell.config_mode);

        out.clear();
        shell.write_prompt(&mut out);
        assert_eq!(out.as_str(), "[edit]\r\nadmin@l2rt# ");

        assert_eq!(run(&mut shell, "exit", &mut ctrl, &mut out), ShellAction::Continue);
        assert!(!shell.config_mode);
        assert_eq!(run(&mut shell, "edit", &mut ctrl, &mut out), ShellAction::Continue);
        assert!(shell.config_mode);
        assert!(out.as_str().contains("Entering configuration mode"));
    }

    #[test]
    fn full_configuration_workflow_and_commit_routes() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        run(&mut shell, "configure", &mut ctrl, &mut out);
        run(&mut shell, "set system host-name edge1", &mut ctrl, &mut out);
        run(
            &mut shell,
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
            &mut ctrl,
            &mut out,
        );
        run(
            &mut shell,
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
            &mut ctrl,
            &mut out,
        );
        run(
            &mut shell,
            "set interfaces ge-0/0/1 unit 0 family inet address 192.168.1.1/24",
            &mut ctrl,
            &mut out,
        );
        run(
            &mut shell,
            "set interfaces et-0/0/0 tunnel type etherip-v6 local 2001:db8::1 remote 2001:db8::2 mtu 1400",
            &mut ctrl,
            &mut out,
        );
        run(
            &mut shell,
            "set interfaces vxlan0 tunnel type vxlan vni 100 local 10.0.0.1 remote 10.0.0.2 port 4789 mtu 1450",
            &mut ctrl,
            &mut out,
        );
        run(
            &mut shell,
            "set routing-options static route 10.1.0.0/16 next-hop 192.168.1.254 metric 10",
            &mut ctrl,
            &mut out,
        );
        run(
            &mut shell,
            "set routing-options rib inet6.0 static route 2001:db8:1::/64 next-hop fe80::1 metric 20",
            &mut ctrl,
            &mut out,
        );
        run(
            &mut shell,
            "set security flow tcp-mss all-tcp mss 1340",
            &mut ctrl,
            &mut out,
        );

        assert_eq!(shell.candidate.host_name_str(), "edge1");
        assert_eq!(shell.candidate.tcp_mss, 1340);
        assert_eq!(shell.candidate.interfaces.iter().filter(|i| i.valid).count(), 2);
        assert_eq!(shell.candidate.tunnels.iter().filter(|t| t.valid).count(), 2);
        assert_eq!(shell.candidate.static_routes_v4_len, 1);
        assert_eq!(shell.candidate.static_routes_v6_len, 1);

        // Brace format show.
        run(&mut shell, "show", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("host-name edge1;"));
        assert!(text.contains("ge-0/0/0 {"));
        assert!(text.contains("address 10.0.0.1/24;"));
        assert!(text.contains("family inet6 {"));
        assert!(text.contains("address 2001:db8::1/64;"));
        assert!(text.contains("type etherip-v6;"));
        assert!(text.contains("type vxlan;"));
        assert!(text.contains("vni 100;"));
        assert!(text.contains("mtu 1450;"));
        assert!(text.contains("route 10.1.0.0/16 {"));
        assert!(text.contains("rib inet6.0 {"));
        assert!(text.contains("route 2001:db8:1::/64 {"));
        assert!(text.contains("mss 1340;"));

        // Display set format.
        run(&mut shell, "show | display set", &mut ctrl, &mut out);
        let text = out.as_str();
        for needle in [
            "set system host-name edge1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
            "set interfaces et-0/0/0 tunnel type etherip-v6 local 2001:db8::1 remote 2001:db8::2 mtu 1400",
            "set interfaces vxlan0 tunnel type vxlan vni 100 local 10.0.0.1 remote 10.0.0.2 port 4789 mtu 1450",
            "set routing-options static route 10.1.0.0/16 next-hop 192.168.1.254 metric 10",
            "set routing-options rib inet6.0 static route 2001:db8:1::/64 next-hop fe80::1 metric 20",
            "set security flow tcp-mss all-tcp mss 1340",
        ] {
            assert!(text.contains(needle), "missing set line: {needle}\n{text}");
        }

        // Compare diff.
        run(&mut shell, "show | compare", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("+ set system host-name edge1"));
        assert!(text.contains("+ set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24"));
        assert!(text.contains("+ set interfaces vxlan0 tunnel type vxlan"));
        assert!(text.contains("+ set routing-options static route 10.1.0.0/16"));
        assert!(text.contains("+ set routing-options rib inet6.0 static route 2001:db8:1::/64"));
        assert!(text.contains("+ set security flow tcp-mss all-tcp mss 1340"));
        assert!(text.contains("- set system host-name l2rt"));

        // Commit check does not apply anything.
        run(&mut shell, "commit check", &mut ctrl, &mut out);
        assert!(out.as_str().contains("configuration check succeeds"));
        assert!(ctrl.add_v4_calls.is_empty());
        assert_eq!(shell.active.host_name_str(), "l2rt");

        // Commit applies config and routes.
        run(&mut shell, "commit", &mut ctrl, &mut out);
        assert!(out.as_str().contains("commit complete"));
        assert_eq!(shell.active.host_name_str(), "edge1");
        assert_eq!(shell.active.static_routes_v4_len, 1);
        assert_eq!(ctrl.add_v4_calls.len(), 1);
        let (dest, next_hop, port, metric) = ctrl.add_v4_calls[0];
        assert_eq!(dest, Ipv4Cidr::new(Ipv4Addr::new(10, 1, 0, 0), 16));
        assert_eq!(next_hop, Some(Ipv4Addr::new(192, 168, 1, 254)));
        assert_eq!(port, PortId(0));
        assert_eq!(metric, 10);
        assert_eq!(ctrl.add_v6_calls.len(), 1);
        let (dest6, next_hop6, port6, metric6) = ctrl.add_v6_calls[0];
        assert_eq!(
            dest6,
            Ipv6Cidr::new(
                Ipv6Addr::from_segments([0x2001, 0x0db8, 1, 0, 0, 0, 0, 0]),
                64
            )
        );
        assert_eq!(
            next_hop6,
            Some(Ipv6Addr::from_segments([0xfe80, 0, 0, 0, 0, 0, 0, 1]))
        );
        assert_eq!(port6, PortId(0));
        assert_eq!(metric6, 20);

        // Clean compare after commit.
        run(&mut shell, "show | compare", &mut ctrl, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn delete_rollback_and_route_removal() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        run(&mut shell, "configure", &mut ctrl, &mut out);
        run(
            &mut shell,
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
            &mut ctrl,
            &mut out,
        );
        run(
            &mut shell,
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
            &mut ctrl,
            &mut out,
        );
        run(
            &mut shell,
            "set routing-options static route 10.9.0.0/16 next-hop 10.0.0.2 metric 5",
            &mut ctrl,
            &mut out,
        );
        run(
            &mut shell,
            "set routing-options rib inet6.0 static route 2001:db8:9::/64 next-hop fe80::2",
            &mut ctrl,
            &mut out,
        );
        run(&mut shell, "set system host-name temp", &mut ctrl, &mut out);
        run(&mut shell, "commit", &mut ctrl, &mut out);
        assert_eq!(ctrl.routes4.len(), 1);
        assert_eq!(ctrl.routes6.len(), 1);

        // Delete statements and commit removals.
        run(
            &mut shell,
            "delete interfaces ge-0/0/0 unit 0 family inet address",
            &mut ctrl,
            &mut out,
        );
        assert!(shell.candidate.find_interface("ge-0/0/0").unwrap().ipv4.is_none());
        assert!(shell.candidate.find_interface("ge-0/0/0").unwrap().ipv6.is_some());
        run(
            &mut shell,
            "delete routing-options static route 10.9.0.0/16",
            &mut ctrl,
            &mut out,
        );
        run(
            &mut shell,
            "delete routing-options rib inet6.0 static route 2001:db8:9::/64",
            &mut ctrl,
            &mut out,
        );
        run(&mut shell, "delete system host-name", &mut ctrl, &mut out);
        assert_eq!(shell.candidate.host_name_str(), "l2rt");
        assert_eq!(shell.candidate.static_routes_v4_len, 0);
        assert_eq!(shell.candidate.static_routes_v6_len, 0);

        run(&mut shell, "show | compare", &mut ctrl, &mut out);
        assert!(out.as_str().contains("- set system host-name temp"));
        assert!(out.as_str().contains("+ set system host-name l2rt"));
        assert!(out.as_str().contains("- set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24"));
        assert!(out.as_str().contains("- set routing-options static route 10.9.0.0/16"));

        run(&mut shell, "commit", &mut ctrl, &mut out);
        assert_eq!(ctrl.del_v4_calls, vec![Ipv4Cidr::new(Ipv4Addr::new(10, 9, 0, 0), 16)]);
        assert_eq!(ctrl.del_v6_calls.len(), 1);
        assert!(ctrl.routes4.is_empty());
        assert!(ctrl.routes6.is_empty());

        // Rollback discards uncommitted changes.
        run(&mut shell, "set system host-name scratch", &mut ctrl, &mut out);
        run(&mut shell, "rollback 0", &mut ctrl, &mut out);
        assert!(out.as_str().contains("rollback"));
        assert_eq!(shell.candidate, shell.active);
        assert_eq!(shell.candidate.host_name_str(), "l2rt");

        run(&mut shell, "set system host-name again", &mut ctrl, &mut out);
        run(&mut shell, "rollback", &mut ctrl, &mut out);
        assert_eq!(shell.candidate, shell.active);
    }

    #[test]
    fn edit_up_top_relative_paths() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        run(&mut shell, "configure", &mut ctrl, &mut out);
        run(&mut shell, "edit interfaces", &mut ctrl, &mut out);
        assert_eq!(shell.hierarchy_str(), "interfaces");

        run(
            &mut shell,
            "set ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
            &mut ctrl,
            &mut out,
        );
        assert!(shell.candidate.find_interface("ge-0/0/0").is_some());

        run(&mut shell, "edit ge-0/0/0", &mut ctrl, &mut out);
        assert_eq!(shell.hierarchy_str(), "interfaces ge-0/0/0");
        run(
            &mut shell,
            "set unit 0 family inet6 address 2001:db8::1/64",
            &mut ctrl,
            &mut out,
        );
        let iface = shell.candidate.find_interface("ge-0/0/0").unwrap();
        assert!(iface.ipv4.is_some());
        assert!(iface.ipv6.is_some());

        out.clear();
        shell.write_prompt(&mut out);
        assert_eq!(out.as_str(), "[edit interfaces ge-0/0/0]\r\nadmin@l2rt# ");

        run(&mut shell, "up", &mut ctrl, &mut out);
        assert_eq!(shell.hierarchy_str(), "interfaces");
        run(&mut shell, "up", &mut ctrl, &mut out);
        assert_eq!(shell.hierarchy_str(), "");
        run(&mut shell, "up", &mut ctrl, &mut out);
        assert_eq!(shell.hierarchy_str(), "");

        run(&mut shell, "edit routing-options", &mut ctrl, &mut out);
        run(
            &mut shell,
            "set static route 10.2.0.0/16 next-hop 192.168.1.1 metric 3",
            &mut ctrl,
            &mut out,
        );
        assert_eq!(shell.candidate.static_routes_v4_len, 1);

        run(&mut shell, "top", &mut ctrl, &mut out);
        assert_eq!(shell.hierarchy_str(), "");
        run(&mut shell, "edit system", &mut ctrl, &mut out);
        run(&mut shell, "set host-name relhost", &mut ctrl, &mut out);
        assert_eq!(shell.candidate.host_name_str(), "relhost");
        run(&mut shell, "delete host-name", &mut ctrl, &mut out);
        assert_eq!(shell.candidate.host_name_str(), "l2rt");
    }

    #[test]
    fn run_operational_commands_from_config_mode() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::with_sample_data();
        let mut out = ShellOutput::new();

        run(&mut shell, "configure", &mut ctrl, &mut out);
        assert!(shell.config_mode);
        run(&mut shell, "run show status", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"));
        assert!(shell.config_mode);

        run(&mut shell, "run show interfaces", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Port 0 (lan)"));
        assert!(shell.config_mode);

        run(&mut shell, "run show configuration | display set", &mut ctrl, &mut out);
        assert!(out.as_str().contains("set system host-name l2rt"));
        assert!(shell.config_mode);
    }

    #[test]
    fn operational_show_aliases_and_commands() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::with_sample_data();
        let mut out = ShellOutput::new();

        run(&mut shell, "show status", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"));
        run(&mut shell, "show ethernet-switching table", &mut ctrl, &mut out);
        assert!(out.as_str().contains("02:00:00:00:00:01"));
        run(&mut shell, "show mac", &mut ctrl, &mut out);
        assert!(out.as_str().contains("02:00:00:00:00:01"));
        run(&mut shell, "show arp", &mut ctrl, &mut out);
        assert!(out.as_str().contains("192.168.1.2"));
        run(&mut shell, "show ipv6 neighbors", &mut ctrl, &mut out);
        assert!(out.as_str().contains("fe80::2"));
        run(&mut shell, "show ndp", &mut ctrl, &mut out);
        assert!(out.as_str().contains("fe80::2"));
        run(&mut shell, "show route", &mut ctrl, &mut out);
        assert!(out.as_str().contains("IPv4 routes:"));
        run(&mut shell, "show tunnels", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Tunnel port 1"));
        run(&mut shell, "tunnel show", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Tunnel port 1"));
        run(&mut shell, "show system statistics", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Worker 0"));
        run(&mut shell, "stats", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Worker 0"));

        run(&mut shell, "show configuration", &mut ctrl, &mut out);
        assert!(out.as_str().contains("host-name l2rt;"));
        run(&mut shell, "show configuration | display set", &mut ctrl, &mut out);
        assert!(out.as_str().contains("set system host-name l2rt"));

        run(&mut shell, "ping 192.168.1.2 count 3", &mut ctrl, &mut out);
        assert!(out.as_str().contains("PING 192.168.1.2 count=3"));
        assert_eq!(ctrl.ping_v4_calls[0], (Ipv4Addr::new(192, 168, 1, 2), 3));
        run(&mut shell, "ping 2001:db8::1 2", &mut ctrl, &mut out);
        assert!(out.as_str().contains("PING6 2001:db8::1 count=2"));

        run(&mut shell, "request system bench 250", &mut ctrl, &mut out);
        assert_eq!(ctrl.bench_calls, vec![250]);
        run(&mut shell, "bench", &mut ctrl, &mut out);
        assert_eq!(ctrl.bench_calls, vec![250, 1000]);

        run(&mut shell, "help", &mut ctrl, &mut out);
        assert!(out.as_str().contains("show configuration"));
        run(&mut shell, "?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Commands:"));

        assert_eq!(run(&mut shell, "request system power-off", &mut ctrl, &mut out), ShellAction::Shutdown);
        assert_eq!(run(&mut shell, "shutdown", &mut ctrl, &mut out), ShellAction::Shutdown);
        assert_eq!(run(&mut shell, "poweroff", &mut ctrl, &mut out), ShellAction::Shutdown);

        assert_eq!(run(&mut shell, "exit", &mut ctrl, &mut out), ShellAction::ExitSession);
        assert_eq!(run(&mut shell, "quit", &mut ctrl, &mut out), ShellAction::ExitSession);
    }

    #[test]
    fn config_errors_and_validation_failures() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        run(&mut shell, "configure", &mut ctrl, &mut out);
        run(&mut shell, "set system host-name", &mut ctrl, &mut out);
        assert!(out.as_str().contains("unsupported system configuration"));
        run(&mut shell, "set interfaces ge-0/0/0 unit 0 family inet address bad", &mut ctrl, &mut out);
        assert!(out.as_str().contains("invalid IPv4 CIDR"));
        run(&mut shell, "set interfaces et-0/0/0 tunnel type etherip-v6 local 10.0.0.1 remote 10.0.0.2", &mut ctrl, &mut out);
        assert!(out.as_str().contains("invalid IPv6 local"));
        run(&mut shell, "set interfaces vxlan0 tunnel type vxlan vni 5 local 10.0.0.1 remote 2001:db8::2", &mut ctrl, &mut out);
        assert!(out.as_str().contains("same address family"));
        run(&mut shell, "set security flow tcp-mss all-tcp mss nope", &mut ctrl, &mut out);
        assert!(out.as_str().contains("invalid tcp mss"));
        run(&mut shell, "set routing-options static route 10.0.0.0/8 next-hop bad", &mut ctrl, &mut out);
        assert!(out.as_str().contains("invalid IPv4 next-hop"));
        run(&mut shell, "delete routing-options static route 10.0.0.0/8", &mut ctrl, &mut out);
        assert!(out.as_str().contains("not found"));
        run(&mut shell, "bogus", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Unknown command"));
        run(&mut shell, "help", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Configuration commands"));

        // Injected invalid candidate fails commit check and commit.
        shell.candidate.tcp_mss = 0;
        run(&mut shell, "commit check", &mut ctrl, &mut out);
        assert!(out.as_str().contains("configuration check fails"));
        run(&mut shell, "commit", &mut ctrl, &mut out);
        assert!(out.as_str().contains("commit failed"));
        shell.candidate = shell.active;

        ctrl.fail_add = true;
        run(&mut shell, "set routing-options static route 10.7.0.0/16 next-hop 10.0.0.1", &mut ctrl, &mut out);
        run(&mut shell, "commit", &mut ctrl, &mut out);
        assert!(out.as_str().contains("commit failed"));
        assert_eq!(shell.active.static_routes_v4_len, 0);
    }

    #[test]
    fn exit_config_uncommitted_warning_and_exit_configuration_mode() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        run(&mut shell, "configure", &mut ctrl, &mut out);
        run(&mut shell, "set system host-name changed", &mut ctrl, &mut out);
        run(&mut shell, "exit", &mut ctrl, &mut out);
        assert!(out.as_str().contains("uncommitted"));
        assert!(!shell.config_mode);

        run(&mut shell, "configure", &mut ctrl, &mut out);
        run(&mut shell, "set system host-name changed", &mut ctrl, &mut out);
        run(&mut shell, "exit configuration-mode", &mut ctrl, &mut out);
        assert!(!shell.config_mode);
    }

    #[test]
    fn feed_bytes_editing_prompt_and_config_mode() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        let action = shell.feed_bytes(b"show status\r\n", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Continue);
        let text = out.as_str();
        assert!(text.starts_with("show status\r\n"));
        assert!(text.contains("Online cores: 4"));
        assert!(text.ends_with("admin@l2rt> "));

        out.clear();
        let action = shell.feed_bytes(b"configure\r", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Continue);
        assert!(out.as_str().contains("Entering configuration mode"));
        assert!(out.as_str().ends_with("[edit]\r\nadmin@l2rt# "));

        // Split CRLF must not execute an empty line.
        out.clear();
        shell.feed_bytes(b"\n", &mut ctrl, &mut out);
        assert!(out.is_empty());

        // Backspace/delete editing.
        out.clear();
        shell.feed_bytes(
            b"set system host-name fooX\x08\x7fbar\r",
            &mut ctrl,
            &mut out,
        );
        assert!(out.as_str().contains("\x08 \x08"));
        assert_eq!(shell.candidate.host_name_str(), "fobar");

        // Ctrl-C cancels line and emits config prompt.
        out.clear();
        shell.feed_bytes(b"garbage\x03set system host-name ok\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("^C\r\n"));
        assert!(out.as_str().ends_with("[edit]\r\nadmin@l2rt# "));
        assert_eq!(shell.candidate.host_name_str(), "ok");

        // Exit from config returns to operational prompt in feed_bytes.
        out.clear();
        shell.feed_bytes(b"exit\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("uncommitted"));
        assert!(out.as_str().ends_with("admin@l2rt> "));

        // Operational exit ends session without another prompt.
        out.clear();
        let action = shell.feed_bytes(b"exit\r", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::ExitSession);
        assert!(!out.as_str().ends_with("admin@l2rt> "));

        // No-echo mode and shutdown action.
        let mut quiet = JunosShell::with_user(false, "ops");
        out.clear();
        let action = quiet.feed_bytes(b"show status\r", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Continue);
        assert!(!out.as_str().starts_with("show status"));
        assert!(out.as_str().contains("Online cores: 4"));
        assert!(out.as_str().ends_with("ops@l2rt> "));
        out.clear();
        let action = quiet.feed_bytes(b"request system power-off\r", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Shutdown);
    }

    #[test]
    fn interface_autoconf_disable_and_states() {
        let mut cfg = JunosConfig::new();
        assert_eq!(InterfaceConfig::EMPTY.state(), InterfaceState::Unconfigured);

        apply_set(
            &mut cfg,
            &["interfaces", "eth0", "unit", "0", "family", "inet6", "autoconf"],
        )
        .unwrap();
        let iface = cfg.find_interface("eth0").unwrap();
        assert!(iface.ipv6_ra);
        assert_eq!(iface.state(), InterfaceState::Enabled);

        apply_delete(
            &mut cfg,
            &["interfaces", "eth0", "unit", "0", "family", "inet6", "autoconf"],
        )
        .unwrap();
        assert!(cfg.find_interface("eth0").is_none());

        // `ra` is accepted as an alias for `autoconf`.
        apply_set(
            &mut cfg,
            &["interfaces", "eth0", "unit", "0", "family", "inet6", "ra"],
        )
        .unwrap();
        assert!(cfg.find_interface("eth0").unwrap().ipv6_ra);
        apply_delete(
            &mut cfg,
            &["interfaces", "eth0", "unit", "0", "family", "inet6", "ra"],
        )
        .unwrap();
        assert!(cfg.find_interface("eth0").is_none());

        apply_set(&mut cfg, &["interfaces", "eth0", "unit", "0", "family", "inet", "address", "10.0.0.1/24"]).unwrap();
        assert_eq!(
            cfg.find_interface("eth0").unwrap().state(),
            InterfaceState::Enabled
        );
        apply_set(&mut cfg, &["interfaces", "eth0", "disable"]).unwrap();
        assert!(cfg.find_interface("eth0").unwrap().disabled);
        assert_eq!(
            cfg.find_interface("eth0").unwrap().state(),
            InterfaceState::Disabled
        );
        apply_delete(&mut cfg, &["interfaces", "eth0", "disable"]).unwrap();
        assert!(!cfg.find_interface("eth0").unwrap().disabled);
        assert_eq!(
            cfg.find_interface("eth0").unwrap().state(),
            InterfaceState::Enabled
        );
    }

    #[test]
    fn tunnel_underlay_and_logical_ipv6_with_disable() {
        let mut cfg = JunosConfig::new();
        apply_set(
            &mut cfg,
            &[
                "interfaces",
                "et-0/0/0",
                "tunnel",
                "type",
                "etherip-v6",
                "local",
                "2001:db8::1",
                "remote",
                "2001:db8::2",
                "mtu",
                "1400",
            ],
        )
        .unwrap();
        apply_set(
            &mut cfg,
            &[
                "interfaces",
                "et-0/0/0",
                "unit",
                "0",
                "family",
                "inet6",
                "address",
                "fd00::1/64",
            ],
        )
        .unwrap();
        apply_set(&mut cfg, &["interfaces", "et-0/0/0", "disable"]).unwrap();

        let tunnel = cfg.find_tunnel("et-0/0/0").unwrap();
        assert_eq!(
            tunnel.local_v6,
            Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]))
        );
        assert_eq!(
            tunnel.logical_ipv6,
            Some(Ipv6Cidr::new(
                Ipv6Addr::from_segments([0xfd00, 0, 0, 0, 0, 0, 0, 1]),
                64
            ))
        );
        assert!(tunnel.disabled);
        assert_eq!(tunnel.state(), InterfaceState::Disabled);
        assert!(cfg.find_interface("et-0/0/0").is_none());

        let mut hierarchical = String::new();
        cfg.write_hierarchical(&mut hierarchical).unwrap();
        assert!(hierarchical.contains("        disable;"));
        assert!(hierarchical.contains("address fd00::1/64;"));
        assert!(hierarchical.contains("local 2001:db8::1;"));

        let mut set_text = String::new();
        cfg.write_set(&mut set_text).unwrap();
        let tunnel_line = set_text.find("set interfaces et-0/0/0 tunnel type etherip-v6").unwrap();
        let logical_line = set_text
            .find("set interfaces et-0/0/0 unit 0 family inet6 address fd00::1/64")
            .unwrap();
        assert!(tunnel_line < logical_line);
        assert!(set_text.contains("set interfaces et-0/0/0 disable"));

        // Updating tunnel parameters preserves logical IPv6 and disabled.
        apply_set(
            &mut cfg,
            &[
                "interfaces",
                "et-0/0/0",
                "tunnel",
                "type",
                "etherip-v6",
                "local",
                "2001:db8::3",
                "remote",
                "2001:db8::4",
                "mtu",
                "1500",
            ],
        )
        .unwrap();
        let tunnel = cfg.find_tunnel("et-0/0/0").unwrap();
        assert!(tunnel.disabled);
        assert!(tunnel.logical_ipv6.is_some());
        assert_eq!(
            tunnel.local_v6,
            Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 3]))
        );

        apply_delete(
            &mut cfg,
            &[
                "interfaces",
                "et-0/0/0",
                "unit",
                "0",
                "family",
                "inet6",
                "address",
            ],
        )
        .unwrap();
        assert!(cfg.find_tunnel("et-0/0/0").unwrap().logical_ipv6.is_none());
        apply_delete(&mut cfg, &["interfaces", "et-0/0/0", "disable"]).unwrap();
        let tunnel = cfg.find_tunnel("et-0/0/0").unwrap();
        assert!(!tunnel.disabled);
        assert_eq!(tunnel.state(), InterfaceState::Enabled);
    }

    #[test]
    fn config_mode_context_help_paths() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();
        run(&mut shell, "configure", &mut ctrl, &mut out);

        run(&mut shell, "set ?", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("system"));
        assert!(text.contains("interfaces"));
        assert!(text.contains("routing-options"));
        assert!(text.contains("security"));
        assert!(!text.contains("Unknown command"));

        run(&mut shell, "set interfaces ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("<name>"));
        assert!(out.as_str().contains("ge-0/0/0"));

        run(&mut shell, "set interfaces eth0 ?", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("unit 0"));
        assert!(text.contains("tunnel"));
        assert!(text.contains("disable"));

        run(
            &mut shell,
            "set interfaces eth0 unit 0 family inet6 ?",
            &mut ctrl,
            &mut out,
        );
        let text = out.as_str();
        assert!(text.contains("address <ipv6/prefix>"));
        assert!(text.contains("autoconf"));

        run(
            &mut shell,
            "set interfaces etherip0 tunnel type ?",
            &mut ctrl,
            &mut out,
        );
        let text = out.as_str();
        assert!(text.contains("etherip-v6"));
        assert!(text.contains("vxlan"));

        run(
            &mut shell,
            "set interfaces etherip0 tunnel type etherip-v6 ?",
            &mut ctrl,
            &mut out,
        );
        let text = out.as_str();
        assert!(text.contains("local <ipv6>"));
        assert!(text.contains("remote <ipv6>"));
        assert!(text.contains("mtu <bytes>"));

        run(&mut shell, "set routing-options ?", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("static"));
        assert!(text.contains("rib inet6.0"));

        run(&mut shell, "set security ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("flow"));

        // Keywords are matched case-insensitively.
        run(&mut shell, "SET INTERFACES ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("<name>"));
    }

    #[test]
    fn config_mode_hierarchy_aware_context_help() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();
        run(&mut shell, "configure", &mut ctrl, &mut out);
        run(&mut shell, "edit interfaces eth0", &mut ctrl, &mut out);

        run(&mut shell, "set ?", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("unit 0"));
        assert!(text.contains("tunnel"));
        assert!(text.contains("disable"));

        run(&mut shell, "delete ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("unit 0"));

        run(&mut shell, "up", &mut ctrl, &mut out);
        run(&mut shell, "set ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("<name>"));
    }

    #[test]
    fn operational_and_config_context_help_commands() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        run(&mut shell, "show ?", &mut ctrl, &mut out);
        let text = out.as_str();
        for sub in [
            "configuration",
            "status",
            "interfaces",
            "ethernet-switching",
            "arp",
            "ipv6",
            "route",
            "tunnels",
            "system",
        ] {
            assert!(text.contains(sub), "missing show completion {sub}");
        }

        run(&mut shell, "show configuration ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("<cr>"));
        assert!(out.as_str().contains("| display set"));

        run(&mut shell, "show ethernet-switching ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("table"));

        run(&mut shell, "show ipv6 ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("neighbors"));

        run(&mut shell, "show system ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("statistics"));

        run(&mut shell, "ping ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("<ipv4|ipv6>"));

        run(&mut shell, "request ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("system"));

        run(&mut shell, "request system ?", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("bench [packets]"));
        assert!(text.contains("power-off"));

        run(&mut shell, "configure ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("<cr>"));
        assert!(out.as_str().contains("Enter configuration mode"));
        assert!(!shell.config_mode);

        run(&mut shell, "edit ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Enter configuration mode"));
        assert!(!shell.config_mode);

        run(&mut shell, "configure", &mut ctrl, &mut out);
        assert!(shell.config_mode);

        run(&mut shell, "show ?", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("<cr>"));
        assert!(text.contains("| display set"));
        assert!(text.contains("| compare"));

        run(&mut shell, "commit ?", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("<cr>"));
        assert!(text.contains("check"));
        assert!(text.contains("and-quit"));

        run(&mut shell, "rollback ?", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("<cr>"));
        assert!(text.contains("0"));

        run(&mut shell, "run ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Commands:"));

        run(&mut shell, "run show ?", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("configuration"));
        assert!(text.contains("ethernet-switching"));

        run(&mut shell, "edit ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("system"));
        assert!(out.as_str().contains("interfaces"));
    }

    #[test]
    fn feed_bytes_arrows_midline_editing() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        // Left/Right mid-line insertion.
        shell.feed_bytes(b"shw\x1b[Do\x1b[C status\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());

        // Mid-line Backspace: Home, move right 4, delete 'X' before 'w'.
        out.clear();
        shell.feed_bytes(
            b"shoXw status\x01\x1b[C\x1b[C\x1b[C\x1b[C\x08\r",
            &mut ctrl,
            &mut out,
        );
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());

        // Delete (ESC [ 3 ~), Home (ESC [ H), End (ESC [ F).
        out.clear();
        shell.feed_bytes(b"Xshow status\x1b[H\x1b[3~\x1b[F\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());

        // Ctrl-A Home and Ctrl-E End.
        out.clear();
        shell.feed_bytes(b"how status\x01s\x05\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());
    }

    #[test]
    fn feed_bytes_history_and_ss3_arrows() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        shell.feed_bytes(b"show status\r", &mut ctrl, &mut out);
        shell.feed_bytes(b"stats\r", &mut ctrl, &mut out);
        out.clear();

        // Draft "help": Up twice recalls "show status", Down recalls "stats".
        shell.feed_bytes(b"help\x1b[A\x1b[A\x1b[B\r", &mut ctrl, &mut out);
        assert!(
            out.as_str().contains("No worker statistics."),
            "output: {}",
            out.as_str()
        );

        // Down again restores the draft text.
        out.clear();
        shell.feed_bytes(b"help\x1b[A\x1b[A\x1b[B\x1b[B\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Commands:"), "output: {}", out.as_str());

        // SS3 arrows on a fresh shell: Up twice (ESC O A), Down (ESC O B).
        let mut ss3 = JunosShell::new(true);
        ss3.feed_bytes(b"show status\r", &mut ctrl, &mut out);
        ss3.feed_bytes(b"stats\r", &mut ctrl, &mut out);
        out.clear();
        ss3.feed_bytes(b"\x1bOA\x1bOA\x1bOB\r", &mut ctrl, &mut out);
        assert!(
            out.as_str().contains("No worker statistics."),
            "output: {}",
            out.as_str()
        );

        // SS3 Left/Right/Home/End (ESC O D/C/H/F).
        out.clear();
        ss3.feed_bytes(b"shw\x1bODo\x1bOC status\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());
        out.clear();
        ss3.feed_bytes(b"how status\x1bOHs\x1bOF\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());
    }

    fn bridge_config() -> JunosConfig {
        let mut cfg = JunosConfig::new();
        assert!(cfg.set_host_name("edge"));
        apply_set(
            &mut cfg,
            &["bridge-domains", "br0", "interface", "eth0"],
        )
        .unwrap();
        apply_set(
            &mut cfg,
            &["bridge-domains", "br0", "interface", "eth1"],
        )
        .unwrap();
        apply_set(
            &mut cfg,
            &["bridge-domains", "br0", "interface", "etherip0"],
        )
        .unwrap();
        cfg
    }

    #[test]
    fn bridge_domains_set_delete_and_validation() {
        let mut cfg = bridge_config();
        let bd = cfg.find_bridge_domain("br0").unwrap();
        assert_eq!(bd.member_count, 3);
        assert!(bd.has_member("eth0"));
        assert_eq!(bd.member(1), Some("eth1"));
        assert!(cfg.validate().is_ok());

        // Duplicate member is deduplicated.
        apply_set(&mut cfg, &["bridge-domains", "br0", "interface", "eth0"]).unwrap();
        assert_eq!(cfg.find_bridge_domain("br0").unwrap().member_count, 3);

        // Member removal keeps the bridge domain while members remain.
        apply_delete(
            &mut cfg,
            &["bridge-domains", "br0", "interface", "eth1"],
        )
        .unwrap();
        let bd = cfg.find_bridge_domain("br0").unwrap();
        assert_eq!(bd.member_count, 2);
        assert!(!bd.has_member("eth1"));

        // Removing the last member clears the bridge domain entry.
        apply_delete(
            &mut cfg,
            &["bridge-domains", "br0", "interface", "eth0"],
        )
        .unwrap();
        apply_delete(
            &mut cfg,
            &["bridge-domains", "br0", "interface", "etherip0"],
        )
        .unwrap();
        assert!(cfg.find_bridge_domain("br0").is_none());

        // Whole bridge domain deletion.
        apply_set(&mut cfg, &["bridge-domains", "br1", "interface", "eth2"]).unwrap();
        apply_delete(&mut cfg, &["bridge-domains", "br1"]).unwrap();
        assert!(cfg.find_bridge_domain("br1").is_none());

        // Duplicate bridge domain names fail validation.
        let mut dup = JunosConfig::new();
        assert!(dup.set_host_name("edge"));
        for (i, slot) in dup.bridge_domains.iter_mut().take(2).enumerate() {
            let mut bd = BridgeDomainStanza::EMPTY;
            assert!(bd.set_name("br0"));
            assert!(bd.add_member(if i == 0 { "eth0" } else { "eth1" }).is_ok());
            bd.valid = true;
            *slot = bd;
        }
        assert_eq!(dup.validate(), Err("duplicate bridge domain name"));
    }

    #[test]
    fn bridge_domains_hierarchical_set_and_diff() {
        let cfg = bridge_config();

        let mut hierarchical = String::new();
        cfg.write_hierarchical(&mut hierarchical).unwrap();
        assert!(hierarchical.contains("bridge-domains {"));
        assert!(hierarchical.contains("    br0 {"));
        assert!(hierarchical.contains("        interface eth0;"));
        assert!(hierarchical.contains("        interface eth1;"));
        assert!(hierarchical.contains("        interface etherip0;"));

        let mut set_text = String::new();
        cfg.write_set(&mut set_text).unwrap();
        assert!(set_text.contains("set bridge-domains br0 interface eth0"));
        assert!(set_text.contains("set bridge-domains br0 interface eth1"));
        assert!(set_text.contains("set bridge-domains br0 interface etherip0"));

        let mut candidate = cfg;
        apply_delete(
            &mut candidate,
            &["bridge-domains", "br0", "interface", "eth1"],
        )
        .unwrap();
        apply_set(
            &mut candidate,
            &["bridge-domains", "br0", "interface", "eth2"],
        )
        .unwrap();
        let mut diff = String::new();
        cfg.write_diff(&candidate, &mut diff).unwrap();
        assert!(diff.contains("- set bridge-domains br0 interface eth1"));
        assert!(diff.contains("+ set bridge-domains br0 interface eth2"));
        assert!(!diff.contains("set bridge-domains br0 interface eth0"));
    }

    #[test]
    fn bridge_domains_context_help() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();
        run(&mut shell, "configure", &mut ctrl, &mut out);

        out.clear();
        run(&mut shell, "set bridge-domains ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("<name>"));
        assert!(out.as_str().contains("Bridge domain name (e.g. br0)"));

        out.clear();
        run(&mut shell, "set bridge-domains br0 ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("interface <ifname>"));
        assert!(out.as_str().contains("Add interface or tunnel to bridge domain"));

        out.clear();
        run(&mut shell, "set bridge-domains br0 interface ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("<ifname>"));
        assert!(out.as_str().contains("Interface or tunnel name"));

        out.clear();
        run(&mut shell, "set ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("bridge-domains"));
        assert!(out.as_str().contains("L2 bridge domain configuration"));
    }

    #[test]
    fn ipsec_set_delete_validate_and_show() {
        const KEY_HEX: &str =
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        assert_eq!(parse_u32_or_hex("0x10"), Some(16));
        assert_eq!(parse_u32_or_hex("42"), Some(42));
        assert_eq!(parse_u32_or_hex("0x"), None);
        assert_eq!(parse_u32_or_hex("0x100000000"), None);
        assert_eq!(parse_hex_bytes::<4>("01020304"), Some([1, 2, 3, 4]));
        assert_eq!(parse_hex_bytes::<2>("0xAABB"), Some([0xaa, 0xbb]));
        assert_eq!(parse_hex_bytes::<2>("AAB"), None);
        let mut hex = String::new();
        write_hex_bytes(&mut hex, &[0x00, 0xab, 0xff]).unwrap();
        assert_eq!(hex, "00abff");

        let mut cfg = JunosConfig::new();
        assert!(cfg.set_host_name("edge"));
        apply_set(
            &mut cfg,
            &["security", "ipsec", "tunnel", "etherip0", "spi-in", "0x11223344"],
        )
        .unwrap();
        apply_set(
            &mut cfg,
            &["security", "ipsec", "tunnel", "etherip0", "spi-out", "0x22334455"],
        )
        .unwrap();
        assert_eq!(cfg.validate(), Err("ipsec references unknown tunnel"));

        apply_set(
            &mut cfg,
            &[
                "interfaces",
                "etherip0",
                "tunnel",
                "type",
                "etherip-v6",
                "local",
                "2001:db8::1",
                "remote",
                "2001:db8::2",
            ],
        )
        .unwrap();
        assert_eq!(cfg.validate(), Err("ipsec requires a 256-bit key"));

        apply_set(
            &mut cfg,
            &["security", "ipsec", "tunnel", "etherip0", "key", KEY_HEX],
        )
        .unwrap();
        apply_set(
            &mut cfg,
            &[
                "security",
                "ipsec",
                "tunnel",
                "etherip0",
                "salt",
                "a1b2c3d4",
            ],
        )
        .unwrap();
        assert!(cfg.ipsec.key_set);
        assert!(cfg.validate().is_ok());

        assert!(
            apply_set(
                &mut cfg,
                &["security", "ipsec", "tunnel", "etherip0", "spi", "0"],
            )
            .is_err()
        );
        apply_set(
            &mut cfg,
            &["security", "ipsec", "tunnel", "etherip0", "spi", "0x12345678"],
        )
        .unwrap();
        assert_eq!(cfg.ipsec.spi_in, 0x1234_5678);
        assert_eq!(cfg.ipsec.spi_out, 0x1234_5678);
        assert_eq!(cfg.ipsec.salt, [0xa1, 0xb2, 0xc3, 0xd4]);

        let mut hierarchical = String::new();
        cfg.write_hierarchical(&mut hierarchical).unwrap();
        assert!(hierarchical.contains("    ipsec {"));
        assert!(hierarchical.contains("        tunnel etherip0 {"));
        assert!(hierarchical.contains("            cipher chacha20-poly1305;"));
        assert!(hierarchical.contains("            spi-in 0x12345678;"));
        assert!(hierarchical.contains("            spi-out 0x12345678;"));
        assert!(hierarchical.contains(&format!("            key {};", KEY_HEX)));
        assert!(hierarchical.contains("            salt a1b2c3d4;"));

        let mut set_text = String::new();
        cfg.write_set(&mut set_text).unwrap();
        assert!(set_text.contains("set security ipsec tunnel etherip0 spi-in 0x12345678"));
        assert!(set_text.contains("set security ipsec tunnel etherip0 spi-out 0x12345678"));
        assert!(set_text.contains(&format!(
            "set security ipsec tunnel etherip0 key {}",
            KEY_HEX
        )));
        assert!(set_text.contains("set security ipsec tunnel etherip0 salt a1b2c3d4"));

        let mut base = cfg;
        base.ipsec = IpsecStanza::EMPTY;
        let mut diff = String::new();
        base.write_diff(&cfg, &mut diff).unwrap();
        assert!(diff.contains("+ set security ipsec tunnel etherip0 spi-in 0x12345678"));
        assert!(diff.contains("+ set security ipsec tunnel etherip0 key "));
        assert!(diff.contains("+ set security ipsec tunnel etherip0 salt a1b2c3d4"));

        let mut changed = cfg;
        changed.ipsec.salt = [0x01, 0x02, 0x03, 0x04];
        let mut diff = String::new();
        cfg.write_diff(&changed, &mut diff).unwrap();
        assert!(diff.contains("- set security ipsec tunnel etherip0 salt a1b2c3d4"));
        assert!(diff.contains("+ set security ipsec tunnel etherip0 salt 01020304"));
        assert!(!diff.contains("spi-in"));
        assert!(!diff.contains(" key "));

        apply_delete(&mut cfg, &["security", "ipsec"]).unwrap();
        assert_eq!(cfg.ipsec, IpsecStanza::EMPTY);
        assert!(cfg.validate().is_ok());

        apply_set(
            &mut cfg,
            &["security", "ipsec", "tunnel", "etherip0", "spi", "99"],
        )
        .unwrap();
        apply_delete(&mut cfg, &["security", "ipsec", "tunnel", "etherip0"]).unwrap();
        assert_eq!(cfg.ipsec, IpsecStanza::EMPTY);

        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();
        run(&mut shell, "show security ipsec", &mut ctrl, &mut out);
        assert!(out.as_str().contains("No active IPsec security association."));

        ctrl.ipsec = Some(IpsecStatusInfo {
            spi_out: 0x2233_4455,
            spi_in: 0x1122_3344,
            local_ipv6: Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]),
            remote_ipv6: Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]),
            tx_packets: 100,
            rx_packets: 200,
            auth_failures: 3,
            replay_drops: 4,
        });
        run(&mut shell, "show security ipsec", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("chacha20-poly1305"));
        assert!(text.contains("2001:db8::1 -> remote 2001:db8::2"));
        assert!(text.contains("spi-in 0x11223344"));
        assert!(text.contains("spi-out 0x22334455"));
        assert!(text.contains("tx_packets 100"));
        assert!(text.contains("rx_packets 200"));
        assert!(text.contains("auth_failures 3"));
        assert!(text.contains("replay_drops 4"));
    }

    #[test]
    fn ipsec_context_help() {
        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        run(&mut shell, "show ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("security ipsec"));
        run(&mut shell, "show security ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("ipsec"));

        run(&mut shell, "configure", &mut ctrl, &mut out);
        run(&mut shell, "set security ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("flow"));
        assert!(out.as_str().contains("ipsec"));
        run(&mut shell, "set security ipsec ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("tunnel <name>"));
        run(
            &mut shell,
            "set security ipsec tunnel etherip0 ?",
            &mut ctrl,
            &mut out,
        );
        let text = out.as_str();
        for option in ["spi", "spi-in", "spi-out", "key", "salt"] {
            assert!(text.contains(option), "missing ipsec completion {option}");
        }
        run(&mut shell, "delete security ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("ipsec"));
    }

    #[test]
    fn system_login_password_set_delete_and_help() {
        let mut cfg = JunosConfig::default();
        assert_eq!(cfg.login_user(), "admin");
        assert!(cfg.login_configured == false);
        assert_eq!(cfg.set_login_credentials("", "secret"), Err("invalid login username"));
        assert_eq!(cfg.set_login_credentials("ops", ""), Err("invalid login password"));
        assert_eq!(cfg.set_login_credentials("bad user", "secret"), Err("invalid login username"));
        assert_eq!(cfg.set_login_credentials("ops", "bad pass"), Err("invalid login password"));
        assert_eq!(
            cfg.set_login_credentials(&"a".repeat(33), "secret"),
            Err("invalid login username")
        );

        apply_set(
            &mut cfg,
            &["system", "login", "user", "ops", "password", "s3cret"],
        )
        .unwrap();
        assert!(cfg.login_configured);
        assert_eq!(cfg.login_user(), "ops");
        assert_eq!(
            crate::ssh::hash_password(&cfg.login_salt, b"s3cret"),
            cfg.login_hash
        );

        let mut hierarchical = String::new();
        cfg.write_hierarchical(&mut hierarchical).unwrap();
        assert!(!hierarchical.contains("s3cret"));
        assert!(hierarchical.contains("encrypted-password \"$5$"));
        assert!(hierarchical.contains("\";"));

        let mut set_text = String::new();
        cfg.write_set(&mut set_text).unwrap();
        assert!(!set_text.contains("s3cret"));
        assert!(set_text.contains("set system login user ops authentication encrypted-password $5$"));
        let encrypted = set_text
            .lines()
            .find_map(|line| line.split("encrypted-password ").nth(1))
            .expect("encrypted password in set output");
        let (salt, hash) =
            crate::ssh::parse_encrypted_password(encrypted).expect("valid encrypted password");
        assert_eq!((salt, hash), (cfg.login_salt, cfg.login_hash));
        assert_eq!(crate::ssh::hash_password(&salt, b"s3cret"), hash);

        let mut changed = cfg;
        apply_set(
            &mut changed,
            &[
                "system",
                "login",
                "user",
                "netops",
                "authentication",
                "plain-text-password",
                "pw456",
            ],
        )
        .unwrap();
        assert_eq!(changed.login_user(), "netops");
        assert_eq!(
            crate::ssh::hash_password(&changed.login_salt, b"pw456"),
            changed.login_hash
        );

        let mut diff = String::new();
        cfg.write_diff(&changed, &mut diff).unwrap();
        assert!(diff.contains("- set system login user ops authentication encrypted-password $5$"));
        assert!(diff.contains("+ set system login user netops authentication encrypted-password $5$"));
        assert!(!diff.contains("s3cret"));
        assert!(!diff.contains("pw456"));

        apply_delete(&mut cfg, &["system", "login", "user", "ops"]).unwrap();
        assert!(!cfg.login_configured);
        assert_eq!(cfg.login_user(), "admin");

        apply_set(
            &mut cfg,
            &["system", "login", "user", "ops", "password", "secret"],
        )
        .unwrap();
        apply_delete(&mut cfg, &["system", "login"]).unwrap();
        assert!(!cfg.login_configured);
        let mut cleared = String::new();
        changed.write_diff(&cfg, &mut cleared).unwrap();
        assert!(cleared.contains("- set system login user netops authentication encrypted-password $5$"));
        assert!(!cleared.contains("+ set system login"));

        let mut unchanged = JunosConfig::default();
        apply_set(
            &mut unchanged,
            &[
                "system",
                "login",
                "user",
                "ops",
                "authentication",
                "encrypted-password",
                encrypted,
            ],
        )
        .unwrap();
        assert_eq!((unchanged.login_salt, unchanged.login_hash), (salt, hash));
        assert_eq!(
            unchanged.set_login_encrypted("ops", "$5$bad"),
            Err("invalid encrypted password format")
        );

        let mut shell = JunosShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();
        run(&mut shell, "configure", &mut ctrl, &mut out);
        run(&mut shell, "set system ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("host-name"));
        assert!(out.as_str().contains("login"));
        run(&mut shell, "set system login ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("user <username> password <password>"));
        assert!(out.as_str().contains("authentication plain-text-password"));
        run(
            &mut shell,
            "set system login user netops ?",
            &mut ctrl,
            &mut out,
        );
        assert!(out.as_str().contains("password <password>"));
        assert!(out.as_str().contains("authentication plain-text-password"));
        assert!(out.as_str().contains("authentication encrypted-password"));
        run(&mut shell, "delete system ?", &mut ctrl, &mut out);
        assert!(out.as_str().contains("login"));
    }
}
