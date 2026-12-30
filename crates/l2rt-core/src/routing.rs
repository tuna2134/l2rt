//! IPv4/IPv6 Routing Table (LPM) and ARP/NDP Neighbor Table.
//!
//! Everything in this module is fixed-size and works in `#![no_std]` without
//! any heap allocation.

use crate::types::{Ipv6Addr, MacAddr, PortId, RouterError};

/// Maximum number of IPv4 routes in the fixed-size routing table.
pub const MAX_IPV4_ROUTES: usize = 64;
/// Maximum number of IPv6 routes in the fixed-size routing table.
pub const MAX_IPV6_ROUTES: usize = 64;
/// Maximum number of ARP entries in the fixed-size neighbor table.
pub const MAX_ARP_ENTRIES: usize = 64;
/// Maximum number of NDP entries in the fixed-size neighbor table.
pub const MAX_NDP_ENTRIES: usize = 64;

/// A simple IPv4 address represented as four network-order octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ipv4Addr(pub [u8; 4]);

impl Ipv4Addr {
    pub const UNSPECIFIED: Self = Self([0, 0, 0, 0]);
    pub const BROADCAST: Self = Self([255, 255, 255, 255]);

    #[inline]
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self([a, b, c, d])
    }

    #[inline]
    pub const fn from_octets(octets: [u8; 4]) -> Self {
        Self(octets)
    }

    #[inline]
    pub const fn octets(&self) -> [u8; 4] {
        self.0
    }

    #[inline]
    pub const fn is_unspecified(&self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    #[inline]
    pub const fn is_broadcast(&self) -> bool {
        self.0[0] == 255 && self.0[1] == 255 && self.0[2] == 255 && self.0[3] == 255
    }

    #[inline]
    pub const fn is_multicast(&self) -> bool {
        (self.0[0] & 0xF0) == 0xE0
    }

    #[inline]
    pub const fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }

    #[inline]
    pub const fn from_u32(value: u32) -> Self {
        Self(value.to_be_bytes())
    }

    /// Parse a dotted-decimal IPv4 address.
    #[inline]
    pub fn parse(s: &str) -> Option<Self> {
        parse_ipv4(s)
    }
}

impl core::fmt::Display for Ipv4Addr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

impl core::str::FromStr for Ipv4Addr {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_ipv4(s).ok_or(())
    }
}

impl core::fmt::Display for Ipv6Addr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let segs = ipv6_segments(self);
        let mut best_start = 0usize;
        let mut best_len = 0usize;
        let mut i = 0usize;
        while i < 8 {
            if segs[i] == 0 {
                let start = i;
                while i < 8 && segs[i] == 0 {
                    i += 1;
                }
                let len = i - start;
                if len > best_len {
                    best_start = start;
                    best_len = len;
                }
            } else {
                i += 1;
            }
        }
        if best_len < 2 {
            best_len = 0;
        }

        let mut idx = 0usize;
        while idx < 8 {
            if best_len > 0 && idx == best_start {
                write!(f, "::")?;
                idx += best_len;
                if idx >= 8 {
                    break;
                }
            } else {
                let after_compression = best_len > 0 && idx == best_start + best_len;
                if idx > 0 && !after_compression {
                    write!(f, ":")?;
                }
                write!(f, "{:x}", segs[idx])?;
                idx += 1;
            }
        }
        Ok(())
    }
}

impl core::str::FromStr for Ipv6Addr {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_ipv6(s).ok_or(())
    }
}

fn ipv6_segments(addr: &Ipv6Addr) -> [u16; 8] {
    let b = addr.0;
    [
        u16::from_be_bytes([b[0], b[1]]),
        u16::from_be_bytes([b[2], b[3]]),
        u16::from_be_bytes([b[4], b[5]]),
        u16::from_be_bytes([b[6], b[7]]),
        u16::from_be_bytes([b[8], b[9]]),
        u16::from_be_bytes([b[10], b[11]]),
        u16::from_be_bytes([b[12], b[13]]),
        u16::from_be_bytes([b[14], b[15]]),
    ]
}

/// An IPv4 CIDR prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    #[inline]
    pub const fn new(addr: Ipv4Addr, prefix_len: u8) -> Self {
        Self { addr, prefix_len }
    }

    #[inline]
    pub const fn matches(&self, ip: Ipv4Addr) -> bool {
        if self.prefix_len > 32 {
            return false;
        }
        let bits = self.prefix_len as usize;
        let full = bits / 8;
        let rem = bits % 8;
        let mut i = 0usize;
        while i < full {
            if self.addr.0[i] != ip.0[i] {
                return false;
            }
            i += 1;
        }
        if rem != 0 {
            let mask = 0xFFu8 << (8 - rem);
            if (self.addr.0[full] & mask) != (ip.0[full] & mask) {
                return false;
            }
        }
        true
    }
}

impl core::fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

/// An IPv6 CIDR prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Cidr {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
}

impl Ipv6Cidr {
    #[inline]
    pub const fn new(addr: Ipv6Addr, prefix_len: u8) -> Self {
        Self { addr, prefix_len }
    }

    #[inline]
    pub const fn matches(&self, ip: Ipv6Addr) -> bool {
        if self.prefix_len > 128 {
            return false;
        }
        let bits = self.prefix_len as usize;
        let full = bits / 8;
        let rem = bits % 8;
        let mut i = 0usize;
        while i < full {
            if self.addr.0[i] != ip.0[i] {
                return false;
            }
            i += 1;
        }
        if rem != 0 {
            let mask = 0xFFu8 << (8 - rem);
            if (self.addr.0[full] & mask) != (ip.0[full] & mask) {
                return false;
            }
        }
        true
    }
}

impl core::fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

/// Parse a dotted-decimal IPv4 address.
pub fn parse_ipv4(s: &str) -> Option<Ipv4Addr> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut out = [0u8; 4];
    let mut octet = 0usize;
    let mut value: u16 = 0;
    let mut digits = 0usize;

    for &b in bytes {
        if b == b'.' {
            if digits == 0 || octet >= 3 {
                return None;
            }
            out[octet] = value as u8;
            octet += 1;
            value = 0;
            digits = 0;
        } else if b.is_ascii_digit() {
            if digits > 0 && value == 0 {
                // Reject leading zeroes like "01".
                return None;
            }
            if digits >= 3 {
                return None;
            }
            value = value * 10 + (b - b'0') as u16;
            if value > 255 {
                return None;
            }
            digits += 1;
        } else {
            return None;
        }
    }

    if digits == 0 || octet != 3 {
        return None;
    }
    out[3] = value as u8;
    Some(Ipv4Addr(out))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_ipv6_part(part: &str, out: &mut [u16; 8], start: usize) -> Option<usize> {
    if part.is_empty() {
        return Some(0);
    }
    let mut count = 0usize;
    for token in part.split(':') {
        if token.is_empty() || token.len() > 4 {
            return None;
        }
        let mut value: u16 = 0;
        for b in token.bytes() {
            value = (value << 4) | hex_val(b)? as u16;
        }
        if start + count >= 8 {
            return None;
        }
        out[start + count] = value;
        count += 1;
    }
    Some(count)
}

/// Parse an IPv6 address. Supports standard hex groups and `::` compression.
pub fn parse_ipv6(s: &str) -> Option<Ipv6Addr> {
    if s.is_empty() {
        return None;
    }
    let mut iter = s.split("::");
    let first = iter.next()?;
    let second = iter.next();
    if iter.next().is_some() {
        return None;
    }

    let mut segs = [0u16; 8];
    if let Some(right) = second {
        let left_count = parse_ipv6_part(first, &mut segs, 0)?;
        let mut right_segs = [0u16; 8];
        let right_count = parse_ipv6_part(right, &mut right_segs, 0)?;
        if left_count + right_count >= 8 {
            return None;
        }
        let right_start = 8 - right_count;
        let mut i = 0usize;
        while i < right_count {
            segs[right_start + i] = right_segs[i];
            i += 1;
        }
    } else {
        let count = parse_ipv6_part(first, &mut segs, 0)?;
        if count != 8 {
            return None;
        }
    }

    let mut bytes = [0u8; 16];
    let mut i = 0usize;
    while i < 8 {
        let be = segs[i].to_be_bytes();
        bytes[i * 2] = be[0];
        bytes[i * 2 + 1] = be[1];
        i += 1;
    }
    Some(Ipv6Addr(bytes))
}

fn parse_prefix_len(s: &str, max: u8) -> Option<u8> {
    if s.is_empty() || s.len() > 3 {
        return None;
    }
    if s.len() > 1 && s.as_bytes()[0] == b'0' {
        return None;
    }
    let mut value: u16 = 0;
    for &b in s.as_bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (b - b'0') as u16;
    }
    if value > max as u16 {
        return None;
    }
    Some(value as u8)
}

/// Parse an IPv4 CIDR string such as `"192.168.1.0/24"`.
pub fn parse_ipv4_cidr(s: &str) -> Option<Ipv4Cidr> {
    let (addr, prefix) = s.split_once('/')?;
    let addr = parse_ipv4(addr)?;
    let prefix_len = parse_prefix_len(prefix, 32)?;
    Some(Ipv4Cidr { addr, prefix_len })
}

/// Parse an IPv6 CIDR string such as `"2001:db8::/64"`.
pub fn parse_ipv6_cidr(s: &str) -> Option<Ipv6Cidr> {
    let (addr, prefix) = s.split_once('/')?;
    let addr = parse_ipv6(addr)?;
    let prefix_len = parse_prefix_len(prefix, 128)?;
    Some(Ipv6Cidr { addr, prefix_len })
}

/// A fixed-size IPv4 route entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteV4 {
    pub dest: Ipv4Cidr,
    pub next_hop: Option<Ipv4Addr>,
    pub port: PortId,
    pub metric: u16,
    pub valid: bool,
}

impl RouteV4 {
    pub const EMPTY: Self = Self {
        dest: Ipv4Cidr {
            addr: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
        },
        next_hop: None,
        port: PortId(0),
        metric: 0,
        valid: false,
    };
}

/// A fixed-size IPv6 route entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteV6 {
    pub dest: Ipv6Cidr,
    pub next_hop: Option<Ipv6Addr>,
    pub port: PortId,
    pub metric: u16,
    pub valid: bool,
}

impl RouteV6 {
    pub const EMPTY: Self = Self {
        dest: Ipv6Cidr {
            addr: Ipv6Addr::UNSPECIFIED,
            prefix_len: 0,
        },
        next_hop: None,
        port: PortId(0),
        metric: 0,
        valid: false,
    };
}

/// Fixed-capacity IPv4/IPv6 longest-prefix-match routing table.
#[derive(Debug, Clone)]
pub struct RoutingTable {
    v4: [RouteV4; MAX_IPV4_ROUTES],
    v6: [RouteV6; MAX_IPV6_ROUTES],
}

impl RoutingTable {
    pub const fn new() -> Self {
        Self {
            v4: [RouteV4::EMPTY; MAX_IPV4_ROUTES],
            v6: [RouteV6::EMPTY; MAX_IPV6_ROUTES],
        }
    }

    pub fn add_v4(
        &mut self,
        dest: Ipv4Cidr,
        next_hop: Option<Ipv4Addr>,
        port: PortId,
        metric: u16,
    ) -> Result<(), RouterError> {
        if dest.prefix_len > 32 {
            return Err(RouterError::InvalidHeaderLength);
        }
        for route in self.v4.iter_mut() {
            if route.valid && route.dest == dest {
                // Keep the best metric for duplicate destination entries.
                if metric <= route.metric {
                    route.next_hop = next_hop;
                    route.port = port;
                    route.metric = metric;
                }
                return Ok(());
            }
        }
        for route in self.v4.iter_mut() {
            if !route.valid {
                *route = RouteV4 {
                    dest,
                    next_hop,
                    port,
                    metric,
                    valid: true,
                };
                return Ok(());
            }
        }
        Err(RouterError::BufferFull)
    }

    pub fn del_v4(&mut self, dest: Ipv4Cidr) -> bool {
        let mut removed = false;
        for route in self.v4.iter_mut() {
            if route.valid && route.dest == dest {
                route.valid = false;
                removed = true;
            }
        }
        removed
    }

    /// Longest-prefix-match lookup for IPv4. Ties on prefix length are broken
    /// by the lowest metric.
    pub fn lookup_v4(&self, dst: Ipv4Addr) -> Option<RouteV4> {
        let mut best: Option<RouteV4> = None;
        for route in self.v4.iter() {
            if !route.valid || !route.dest.matches(dst) {
                continue;
            }
            match best {
                None => best = Some(*route),
                Some(cur) => {
                    if route.dest.prefix_len > cur.dest.prefix_len
                        || (route.dest.prefix_len == cur.dest.prefix_len
                            && route.metric < cur.metric)
                    {
                        best = Some(*route);
                    }
                }
            }
        }
        best
    }

    pub fn add_v6(
        &mut self,
        dest: Ipv6Cidr,
        next_hop: Option<Ipv6Addr>,
        port: PortId,
        metric: u16,
    ) -> Result<(), RouterError> {
        if dest.prefix_len > 128 {
            return Err(RouterError::InvalidHeaderLength);
        }
        for route in self.v6.iter_mut() {
            if route.valid && route.dest == dest {
                // Keep the best metric for duplicate destination entries.
                if metric <= route.metric {
                    route.next_hop = next_hop;
                    route.port = port;
                    route.metric = metric;
                }
                return Ok(());
            }
        }
        for route in self.v6.iter_mut() {
            if !route.valid {
                *route = RouteV6 {
                    dest,
                    next_hop,
                    port,
                    metric,
                    valid: true,
                };
                return Ok(());
            }
        }
        Err(RouterError::BufferFull)
    }

    pub fn del_v6(&mut self, dest: Ipv6Cidr) -> bool {
        let mut removed = false;
        for route in self.v6.iter_mut() {
            if route.valid && route.dest == dest {
                route.valid = false;
                removed = true;
            }
        }
        removed
    }

    /// Longest-prefix-match lookup for IPv6. Ties on prefix length are broken
    /// by the lowest metric.
    pub fn lookup_v6(&self, dst: Ipv6Addr) -> Option<RouteV6> {
        let mut best: Option<RouteV6> = None;
        for route in self.v6.iter() {
            if !route.valid || !route.dest.matches(dst) {
                continue;
            }
            match best {
                None => best = Some(*route),
                Some(cur) => {
                    if route.dest.prefix_len > cur.dest.prefix_len
                        || (route.dest.prefix_len == cur.dest.prefix_len
                            && route.metric < cur.metric)
                    {
                        best = Some(*route);
                    }
                }
            }
        }
        best
    }

    pub fn iter_v4(&self) -> impl Iterator<Item = &RouteV4> {
        self.v4.iter().filter(|r| r.valid)
    }

    pub fn iter_v6(&self) -> impl Iterator<Item = &RouteV6> {
        self.v6.iter().filter(|r| r.valid)
    }

    pub fn snapshot_v4(&self) -> [RouteV4; MAX_IPV4_ROUTES] {
        self.v4
    }

    pub fn snapshot_v6(&self) -> [RouteV6; MAX_IPV6_ROUTES] {
        self.v6
    }
}

impl Default for RoutingTable {
    fn default() -> Self {
        Self::new()
    }
}

/// A fixed-size ARP neighbor entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    pub last_seen_tick: u64,
    pub valid: bool,
}

impl ArpEntry {
    pub const EMPTY: Self = Self {
        ip: Ipv4Addr::UNSPECIFIED,
        mac: MacAddr::ZERO,
        last_seen_tick: 0,
        valid: false,
    };
}

/// A fixed-size NDP neighbor entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdpEntry {
    pub ip: Ipv6Addr,
    pub mac: MacAddr,
    pub last_seen_tick: u64,
    pub valid: bool,
}

impl NdpEntry {
    pub const EMPTY: Self = Self {
        ip: Ipv6Addr::UNSPECIFIED,
        mac: MacAddr::ZERO,
        last_seen_tick: 0,
        valid: false,
    };
}

/// Fixed-capacity ARP/NDP neighbor cache with snooping support.
#[derive(Debug, Clone)]
pub struct NeighborTable {
    arp: [ArpEntry; MAX_ARP_ENTRIES],
    ndp: [NdpEntry; MAX_NDP_ENTRIES],
    aging_ticks: u64,
}

impl NeighborTable {
    pub const fn new(aging_ticks: u64) -> Self {
        Self {
            arp: [ArpEntry::EMPTY; MAX_ARP_ENTRIES],
            ndp: [NdpEntry::EMPTY; MAX_NDP_ENTRIES],
            aging_ticks,
        }
    }

    pub fn update_arp(&mut self, ip: Ipv4Addr, mac: MacAddr, now_tick: u64) {
        // Update an existing entry first.
        for entry in self.arp.iter_mut() {
            if entry.valid && entry.ip == ip {
                entry.mac = mac;
                entry.last_seen_tick = now_tick;
                entry.valid = true;
                return;
            }
        }
        // Otherwise use a free slot.
        for entry in self.arp.iter_mut() {
            if !entry.valid {
                *entry = ArpEntry {
                    ip,
                    mac,
                    last_seen_tick: now_tick,
                    valid: true,
                };
                return;
            }
        }
        // Table full: evict the oldest entry.
        let mut oldest = 0usize;
        for i in 1..MAX_ARP_ENTRIES {
            if self.arp[i].last_seen_tick < self.arp[oldest].last_seen_tick {
                oldest = i;
            }
        }
        self.arp[oldest] = ArpEntry {
            ip,
            mac,
            last_seen_tick: now_tick,
            valid: true,
        };
    }

    pub fn lookup_arp(&self, ip: Ipv4Addr) -> Option<MacAddr> {
        self.arp
            .iter()
            .find(|e| e.valid && e.ip == ip)
            .map(|e| e.mac)
    }

    pub fn snapshot_arp(&self) -> [ArpEntry; MAX_ARP_ENTRIES] {
        self.arp
    }

    pub fn update_ndp(&mut self, ip: Ipv6Addr, mac: MacAddr, now_tick: u64) {
        for entry in self.ndp.iter_mut() {
            if entry.valid && entry.ip == ip {
                entry.mac = mac;
                entry.last_seen_tick = now_tick;
                entry.valid = true;
                return;
            }
        }
        for entry in self.ndp.iter_mut() {
            if !entry.valid {
                *entry = NdpEntry {
                    ip,
                    mac,
                    last_seen_tick: now_tick,
                    valid: true,
                };
                return;
            }
        }
        let mut oldest = 0usize;
        for i in 1..MAX_NDP_ENTRIES {
            if self.ndp[i].last_seen_tick < self.ndp[oldest].last_seen_tick {
                oldest = i;
            }
        }
        self.ndp[oldest] = NdpEntry {
            ip,
            mac,
            last_seen_tick: now_tick,
            valid: true,
        };
    }

    pub fn lookup_ndp(&self, ip: Ipv6Addr) -> Option<MacAddr> {
        self.ndp
            .iter()
            .find(|e| e.valid && e.ip == ip)
            .map(|e| e.mac)
    }

    pub fn snapshot_ndp(&self) -> [NdpEntry; MAX_NDP_ENTRIES] {
        self.ndp
    }

    /// Expire entries that have not been seen for at least `aging_ticks`.
    pub fn age_out(&mut self, now_tick: u64) {
        for entry in self.arp.iter_mut() {
            if entry.valid && now_tick.saturating_sub(entry.last_seen_tick) >= self.aging_ticks {
                entry.valid = false;
            }
        }
        for entry in self.ndp.iter_mut() {
            if entry.valid && now_tick.saturating_sub(entry.last_seen_tick) >= self.aging_ticks {
                entry.valid = false;
            }
        }
    }

    fn snoop_arp(&mut self, arp: &[u8], now_tick: u64) {
        if arp.len() < 28 {
            return;
        }
        let htype = u16::from_be_bytes([arp[0], arp[1]]);
        let ptype = u16::from_be_bytes([arp[2], arp[3]]);
        let hlen = arp[4];
        let plen = arp[5];
        let op = u16::from_be_bytes([arp[6], arp[7]]);
        if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 || (op != 1 && op != 2) {
            return;
        }
        let sha = MacAddr([arp[8], arp[9], arp[10], arp[11], arp[12], arp[13]]);
        let spa = Ipv4Addr([arp[14], arp[15], arp[16], arp[17]]);
        if sha.is_zero() || sha.is_multicast() || spa.is_unspecified() {
            return;
        }
        self.update_arp(spa, sha, now_tick);
    }

    fn snoop_ndp(&mut self, ip_packet: &[u8], now_tick: u64) {
        if ip_packet.len() < 40 {
            return;
        }
        if (ip_packet[0] >> 4) != 6 || ip_packet[6] != 58 {
            return;
        }
        let payload_len = u16::from_be_bytes([ip_packet[4], ip_packet[5]]) as usize;
        let icmp_start = 40usize;
        if ip_packet.len() < icmp_start + 24 || payload_len < 24 {
            return;
        }
        let end = core::cmp::min(ip_packet.len(), icmp_start + payload_len);
        if end < icmp_start + 24 {
            return;
        }
        let icmp = &ip_packet[icmp_start..end];
        let msg_type = icmp[0];
        if msg_type != 135 && msg_type != 136 {
            return;
        }
        let src = Ipv6Addr([
            ip_packet[8], ip_packet[9], ip_packet[10], ip_packet[11],
            ip_packet[12], ip_packet[13], ip_packet[14], ip_packet[15],
            ip_packet[16], ip_packet[17], ip_packet[18], ip_packet[19],
            ip_packet[20], ip_packet[21], ip_packet[22], ip_packet[23],
        ]);
        let target = Ipv6Addr([
            icmp[8], icmp[9], icmp[10], icmp[11],
            icmp[12], icmp[13], icmp[14], icmp[15],
            icmp[16], icmp[17], icmp[18], icmp[19],
            icmp[20], icmp[21], icmp[22], icmp[23],
        ]);

        let mut mac: Option<MacAddr> = None;
        let mut off = 24usize;
        while off + 2 <= icmp.len() {
            let opt_type = icmp[off];
            let opt_len = icmp[off + 1] as usize;
            if opt_len == 0 {
                break;
            }
            let opt_bytes = match opt_len.checked_mul(8) {
                Some(v) => v,
                None => break,
            };
            if off + opt_bytes > icmp.len() {
                break;
            }
            if (opt_type == 1 || opt_type == 2) && opt_bytes >= 8 {
                let candidate = MacAddr([
                    icmp[off + 2], icmp[off + 3], icmp[off + 4],
                    icmp[off + 5], icmp[off + 6], icmp[off + 7],
                ]);
                mac = Some(candidate);
                break;
            }
            off += opt_bytes;
        }

        let Some(mac) = mac else {
            return;
        };
        if mac.is_zero() || mac.is_multicast() {
            return;
        }
        if msg_type == 135 {
            if src != Ipv6Addr::UNSPECIFIED {
                self.update_ndp(src, mac, now_tick);
            }
        } else if target != Ipv6Addr::UNSPECIFIED {
            self.update_ndp(target, mac, now_tick);
        }
    }

    /// Inspect an Ethernet frame for ARP (EtherType 0x0806) and IPv6
    /// ICMPv6 NDP Neighbor Solicitation/Advertisement (Next Header 58) with
    /// a Source/Target Link-Layer Address option (type 1 or 2), updating the
    /// neighbor table accordingly.
    pub fn snoop_eth_frame(&mut self, frame: &[u8], now_tick: u64) {
        if frame.len() < 14 {
            return;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            0x0806 => self.snoop_arp(&frame[14..], now_tick),
            0x86DD => self.snoop_ndp(&frame[14..], now_tick),
            _ => {}
        }
    }
}

impl Default for NeighborTable {
    fn default() -> Self {
        Self::new(300_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_parse_and_display() {
        assert_eq!(parse_ipv4("192.168.1.1"), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(parse_ipv4("0.0.0.0"), Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(parse_ipv4("255.255.255.255"), Some(Ipv4Addr::BROADCAST));
        assert_eq!(parse_ipv4("1.2.3"), None);
        assert_eq!(parse_ipv4("1.2.3.4.5"), None);
        assert_eq!(parse_ipv4("256.0.0.1"), None);
        assert_eq!(parse_ipv4("1.2.3.-1"), None);
        assert_eq!(parse_ipv4("1.2..3"), None);
        assert_eq!(parse_ipv4("01.2.3.4"), None);
        assert_eq!(parse_ipv4(""), None);
    }

    #[test]
    fn ipv4_display() {
        let mut s = String::new();
        use core::fmt::Write;
        write!(&mut s, "{}", Ipv4Addr::new(10, 20, 30, 40)).unwrap();
        write!(&mut s, " {} ", parse_ipv4_cidr("172.16.0.0/12").unwrap()).unwrap();
        assert_eq!(s, "10.20.30.40 172.16.0.0/12 ");
    }

    #[test]
    fn ipv6_parse_variants() {
        let loopback = parse_ipv6("::1").unwrap();
        let mut exp = [0u8; 16];
        exp[15] = 1;
        assert_eq!(loopback, Ipv6Addr(exp));

        assert_eq!(parse_ipv6("::"), Some(Ipv6Addr::UNSPECIFIED));

        let full = parse_ipv6("2001:db8:0:0:0:0:0:1").unwrap();
        let compressed = parse_ipv6("2001:db8::1").unwrap();
        assert_eq!(full, compressed);
        assert_eq!(compressed.0[0..2], [0x20, 0x01]);
        assert_eq!(compressed.0[2..4], [0x0d, 0xb8]);
        assert_eq!(compressed.0[14..16], [0x00, 0x01]);

        let fe80 = parse_ipv6("fe80::1").unwrap();
        assert_eq!(fe80.0[0..2], [0xfe, 0x80]);
        assert_eq!(fe80.0[15], 1);

        assert_eq!(parse_ipv6("1:2:3:4:5:6:7:8").map(|a| a.0[15]), Some(8));
        assert_eq!(parse_ipv6("1:2:3:4:5:6:7"), None);
        assert_eq!(parse_ipv6("1::2::3"), None);
        assert_eq!(parse_ipv6("1:2:3:4:5:6:7:8:9"), None);
        assert_eq!(parse_ipv6("1:2:3:4:5:6:7:gg"), None);
        assert_eq!(parse_ipv6(":1:2:3:4:5:6:7:8"), None);
        assert_eq!(parse_ipv6("1:2:3:4:5:6:7:8:"), None);
        assert_eq!(parse_ipv6(""), None);
    }

    #[test]
    fn ipv6_cidr_parse_and_match() {
        let cidr = parse_ipv6_cidr("2001:db8::/32").unwrap();
        assert!(cidr.matches(parse_ipv6("2001:db8:1234::5").unwrap()));
        assert!(!cidr.matches(parse_ipv6("2001:db9::1").unwrap()));
        let host = parse_ipv6_cidr("2001:db8::1/128").unwrap();
        assert!(host.matches(parse_ipv6("2001:db8::1").unwrap()));
        assert!(!host.matches(parse_ipv6("2001:db8::2").unwrap()));
        let all = parse_ipv6_cidr("::/0").unwrap();
        assert!(all.matches(parse_ipv6("ffff::1").unwrap()));
        assert_eq!(parse_ipv6_cidr("2001:db8::/129"), None);
        assert_eq!(parse_ipv6_cidr("2001:db8::"), None);
    }

    #[test]
    fn ipv4_cidr_matching() {
        let cidr = parse_ipv4_cidr("10.0.0.0/8").unwrap();
        assert!(cidr.matches(parse_ipv4("10.1.2.3").unwrap()));
        assert!(!cidr.matches(parse_ipv4("11.0.0.1").unwrap()));
        let odd = parse_ipv4_cidr("192.168.1.0/25").unwrap();
        assert!(odd.matches(parse_ipv4("192.168.1.127").unwrap()));
        assert!(!odd.matches(parse_ipv4("192.168.1.128").unwrap()));
        let zero = parse_ipv4_cidr("0.0.0.0/0").unwrap();
        assert!(zero.matches(parse_ipv4("8.8.8.8").unwrap()));
        let host = parse_ipv4_cidr("1.2.3.4/32").unwrap();
        assert!(host.matches(parse_ipv4("1.2.3.4").unwrap()));
        assert!(!host.matches(parse_ipv4("1.2.3.5").unwrap()));
        assert_eq!(parse_ipv4_cidr("1.2.3.4/33"), None);
        assert_eq!(parse_ipv4_cidr("1.2.3.4/"), None);
    }

    #[test]
    fn routing_lpm_v4_and_metric() {
        let mut rt = RoutingTable::new();
        let p1 = PortId(1);
        let p2 = PortId(2);
        rt.add_v4(parse_ipv4_cidr("0.0.0.0/0").unwrap(), Some(Ipv4Addr::new(10, 0, 0, 1)), p1, 100).unwrap();
        rt.add_v4(parse_ipv4_cidr("10.0.0.0/8").unwrap(), None, p1, 50).unwrap();
        rt.add_v4(parse_ipv4_cidr("10.1.0.0/16").unwrap(), None, p2, 20).unwrap();
        // Same prefix, lower metric wins.
        rt.add_v4(parse_ipv4_cidr("10.1.0.0/16").unwrap(), None, p2, 5).unwrap();
        assert_eq!(rt.lookup_v4(parse_ipv4("8.8.8.8").unwrap()).unwrap().port, p1);
        assert_eq!(rt.lookup_v4(parse_ipv4("10.2.3.4").unwrap()).unwrap().dest.prefix_len, 8);
        let lpm = rt.lookup_v4(parse_ipv4("10.1.2.3").unwrap()).unwrap();
        assert_eq!(lpm.dest.prefix_len, 16);
        assert_eq!(lpm.metric, 5);
        assert!(rt.del_v4(parse_ipv4_cidr("10.1.0.0/16").unwrap()));
        assert_eq!(rt.lookup_v4(parse_ipv4("10.1.2.3").unwrap()).unwrap().dest.prefix_len, 8);
        assert!(!rt.del_v4(parse_ipv4_cidr("192.0.2.0/24").unwrap()));
    }

    #[test]
    fn routing_lpm_v6_and_tie_break() {
        let mut rt = RoutingTable::new();
        let p = PortId(7);
        let default = parse_ipv6_cidr("::/0").unwrap();
        let p64 = parse_ipv6_cidr("2001:db8::/64").unwrap();
        let p128 = parse_ipv6_cidr("2001:db8::1/128").unwrap();
        rt.add_v6(default, None, PortId(1), 10).unwrap();
        rt.add_v6(p64, None, p, 20).unwrap();
        rt.add_v6(p128, None, PortId(9), 1).unwrap();

        let dst = parse_ipv6("2001:db8::1").unwrap();
        assert_eq!(rt.lookup_v6(dst).unwrap().port, PortId(9));
        let dst2 = parse_ipv6("2001:db8::2").unwrap();
        let r = rt.lookup_v6(dst2).unwrap();
        assert_eq!(r.dest.prefix_len, 64);
        assert_eq!(r.port, p);

        // Two routes with the same prefix length but different metrics:
        // overwrite exact destination to test lookup, using a distinct /64.
        let other = parse_ipv6_cidr("2001:db8:1::/64").unwrap();
        rt.add_v6(other, None, PortId(3), 30).unwrap();
        rt.add_v6(other, None, PortId(4), 4).unwrap();
        let r2 = rt.lookup_v6(parse_ipv6("2001:db8:1::abcd").unwrap()).unwrap();
        assert_eq!(r2.port, PortId(4));
        assert_eq!(r2.metric, 4);

        assert_eq!(rt.iter_v6().count(), 4);
        let snap = rt.snapshot_v6();
        assert_eq!(snap.iter().filter(|r| r.valid).count(), 4);
        assert!(rt.del_v6(p64));
        assert_eq!(rt.lookup_v6(dst2).unwrap().dest.prefix_len, 0);
    }

    #[test]
    fn neighbor_arp_update_lookup_age() {
        let mut nt = NeighborTable::new(100);
        let ip = Ipv4Addr::new(192, 168, 1, 10);
        let mac = MacAddr([0x02, 0, 0, 0, 0, 0x10]);
        nt.update_arp(ip, mac, 50);
        assert_eq!(nt.lookup_arp(ip), Some(mac));
        nt.age_out(149);
        assert_eq!(nt.lookup_arp(ip), Some(mac));
        nt.age_out(150);
        assert_eq!(nt.lookup_arp(ip), None);
    }

    #[test]
    fn neighbor_ndp_update_lookup_age() {
        let mut nt = NeighborTable::new(1000);
        let ip = parse_ipv6("fe80::10").unwrap();
        let mac = MacAddr([0x02, 0, 0, 0, 0, 0x20]);
        nt.update_ndp(ip, mac, 10);
        assert_eq!(nt.lookup_ndp(ip), Some(mac));
        nt.age_out(500);
        assert_eq!(nt.lookup_ndp(ip), Some(mac));
        nt.age_out(1010);
        assert_eq!(nt.lookup_ndp(ip), None);
    }

    fn arp_frame(op: u16, sha: [u8; 6], spa: [u8; 4], tha: [u8; 6], tpa: [u8; 4]) -> [u8; 42] {
        let mut f = [0u8; 42];
        f[0..6].copy_from_slice(&[0xff; 6]);
        f[6..12].copy_from_slice(&sha);
        f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        f[14..16].copy_from_slice(&1u16.to_be_bytes());
        f[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        f[18] = 6;
        f[19] = 4;
        f[20..22].copy_from_slice(&op.to_be_bytes());
        f[22..28].copy_from_slice(&sha);
        f[28..32].copy_from_slice(&spa);
        f[32..38].copy_from_slice(&tha);
        f[38..42].copy_from_slice(&tpa);
        f
    }

    #[test]
    fn snoop_arp_request_and_reply() {
        let mut nt = NeighborTable::new(1000);
        let mac = [0x02, 0, 0, 0, 0, 1];
        let spa = [10, 0, 0, 1];
        let frame = arp_frame(1, mac, spa, [0; 6], [10, 0, 0, 2]);
        nt.snoop_eth_frame(&frame, 77);
        assert_eq!(
            nt.lookup_arp(Ipv4Addr(spa)),
            Some(MacAddr(mac))
        );
        // Reply operation also updates the sender.
        let mac2 = [0x02, 0, 0, 0, 0, 2];
        let frame2 = arp_frame(2, mac2, [10, 0, 0, 2], mac, spa);
        nt.snoop_eth_frame(&frame2, 88);
        assert_eq!(
            nt.lookup_arp(Ipv4Addr([10, 0, 0, 2])),
            Some(MacAddr(mac2))
        );
        // Malformed/short frames are ignored.
        nt.snoop_eth_frame(&[0u8; 10], 99);
    }

    fn ndp_frame(msg_type: u8, src: Ipv6Addr, target: Ipv6Addr, mac: [u8; 6]) -> [u8; 86] {
        let mut f = [0u8; 86];
        f[0..6].copy_from_slice(&[0x33, 0x33, 0xff, 0, 0, 1]);
        f[6..12].copy_from_slice(&mac);
        f[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
        let ip = &mut f[14..54];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&32u16.to_be_bytes());
        ip[6] = 58;
        ip[7] = 255;
        ip[8..24].copy_from_slice(&src.0);
        ip[24..40].copy_from_slice(&target.0);
        let icmp = &mut f[54..86];
        icmp[0] = msg_type;
        icmp[8..24].copy_from_slice(&target.0);
        icmp[24] = if msg_type == 135 { 1 } else { 2 };
        icmp[25] = 1;
        icmp[26..32].copy_from_slice(&mac);
        f
    }

    #[test]
    fn snoop_ndp_ns_and_na() {
        let mut nt = NeighborTable::new(1000);
        let sender = parse_ipv6("fe80::1").unwrap();
        let target = parse_ipv6("fe80::2").unwrap();
        let mac = [0x02, 0, 0, 0, 0, 0x22];
        let ns = ndp_frame(135, sender, target, mac);
        nt.snoop_eth_frame(&ns, 10);
        assert_eq!(nt.lookup_ndp(sender), Some(MacAddr(mac)));

        let mac2 = [0x02, 0, 0, 0, 0, 0x33];
        let na = ndp_frame(136, target, target, mac2);
        nt.snoop_eth_frame(&na, 20);
        assert_eq!(nt.lookup_ndp(target), Some(MacAddr(mac2)));
        assert_eq!(nt.snapshot_ndp().iter().filter(|e| e.valid).count(), 2);
    }
}
