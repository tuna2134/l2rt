//! smoltcp-based TCP/IP (IPv4/IPv6), ARP, NDP, ICMP Ping stack.
//!
//! All storage is fixed-size and statically borrowed so this module works in
//! `#![no_std]` builds without heap allocation.

use crate::checksum::{finalize_checksum, ipv4_header_checksum, ones_complement_sum};
use crate::routing::{Ipv4Addr, Ipv4Cidr, Ipv6Cidr, NeighborTable, RoutingTable};
use crate::types::{Ipv6Addr, MacAddr, PacketBuf, PortId, RouterError, MAX_PACKET_SIZE};
use smoltcp::iface::{Config, Interface, PollResult, Route, SocketHandle, SocketSet, SocketStorage};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{icmp, tcp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr,
    IpAddress, IpCidr, Ipv4Address, Ipv6Address,
};

/// Number of received frames the ring PHY can buffer.
pub const RX_QUEUE_DEPTH: usize = 16;
/// Number of transmitted frames the ring PHY can buffer.
pub const TX_QUEUE_DEPTH: usize = 16;
/// SSH listener port.
pub const SSH_PORT: u16 = 22;
/// Static TCP receive buffer size.
pub const TCP_RX_BUFFER_SIZE: usize = 4096;
/// Static TCP transmit buffer size.
pub const TCP_TX_BUFFER_SIZE: usize = 4096;
/// Static ICMP receive payload buffer size.
pub const ICMP_RX_BUFFER_SIZE: usize = 1024;
/// Static ICMP transmit payload buffer size.
pub const ICMP_TX_BUFFER_SIZE: usize = 1024;
/// Maximum number of queued ICMP packets per direction.
pub const ICMP_META_COUNT: usize = 8;
/// Default ICMP identifier used for the bound ping socket.
pub const DEFAULT_PING_IDENT: u16 = 0x1234;
/// Default neighbor aging period in ticks.
pub const DEFAULT_AGING_TICKS: u64 = 300_000;
/// Number of outstanding ping requests tracked.
pub const MAX_PENDING_PINGS: usize = 8;
/// Number of ping replies ready to be polled.
pub const MAX_PENDING_REPLIES: usize = 8;

struct PacketQueue<const N: usize> {
    entries: [PacketBuf; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<const N: usize> PacketQueue<N> {
    const fn new() -> Self {
        Self {
            entries: [const { PacketBuf::new() }; N],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn push(&mut self, packet: PacketBuf) -> bool {
        if self.len >= N {
            return false;
        }
        // Only the active `len` bytes of the packet are meaningful; avoid
        // copying the unused 2 KiB tail of the fixed-size buffer.
        self.entries[self.tail].copy_from_packet(&packet);
        self.tail = (self.tail + 1) % N;
        self.len += 1;
        true
    }

    #[inline]
    fn push_slice(&mut self, bytes: &[u8]) -> bool {
        if self.len >= N || bytes.len() > MAX_PACKET_SIZE {
            return false;
        }
        if self.entries[self.tail].set_from_slice(bytes).is_err() {
            return false;
        }
        self.tail = (self.tail + 1) % N;
        self.len += 1;
        true
    }

    #[inline]
    fn pop_into(&mut self, out: &mut PacketBuf) -> bool {
        if self.len == 0 {
            return false;
        }
        out.copy_from_packet(&self.entries[self.head]);
        self.head = (self.head + 1) % N;
        self.len -= 1;
        true
    }

    fn pop(&mut self) -> Option<PacketBuf> {
        if self.len == 0 {
            return None;
        }
        let packet = self.entries[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(packet)
    }

    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn is_full(&self) -> bool {
        self.len >= N
    }
}

/// Fixed-size RX/TX ring device implementing `smoltcp::phy::Device`.
pub struct RingPhyDevice {
    rx: PacketQueue<RX_QUEUE_DEPTH>,
    tx: PacketQueue<TX_QUEUE_DEPTH>,
}

impl RingPhyDevice {
    pub const fn new() -> Self {
        Self {
            rx: PacketQueue::new(),
            tx: PacketQueue::new(),
        }
    }

    /// Enqueue an incoming Ethernet frame for smoltcp to consume.
    pub fn push_rx(&mut self, frame: &[u8]) -> bool {
        if frame.is_empty() || frame.len() > MAX_PACKET_SIZE {
            return false;
        }
        self.rx.push_slice(frame)
    }

    /// Enqueue an outgoing Ethernet frame.
    pub fn push_tx(&mut self, frame: &[u8]) -> bool {
        if frame.is_empty() || frame.len() > MAX_PACKET_SIZE {
            return false;
        }
        self.tx.push_slice(frame)
    }

    /// Dequeue the next outgoing Ethernet frame.
    pub fn pop_tx(&mut self) -> Option<PacketBuf> {
        self.tx.pop()
    }

    /// Dequeue the next outgoing Ethernet frame into `out`, copying only its
    /// active bytes.
    fn pop_tx_into(&mut self, out: &mut PacketBuf) -> bool {
        self.tx.pop_into(out)
    }

    /// Number of frames queued for ingress.
    pub fn rx_len(&self) -> usize {
        self.rx.len()
    }

    /// Number of frames queued for egress.
    pub fn tx_len(&self) -> usize {
        self.tx.len()
    }
}

impl Default for RingPhyDevice {
    fn default() -> Self {
        Self::new()
    }
}

/// RX token returned by `RingPhyDevice`.
pub struct RingRxToken {
    packet: PacketBuf,
}

impl RxToken for RingRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.packet.as_slice())
    }
}

/// TX token returned by `RingPhyDevice`.
pub struct RingTxToken<'a> {
    queue: &'a mut PacketQueue<TX_QUEUE_DEPTH>,
}

impl TxToken for RingTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = PacketBuf::new();
        let capped = len.min(MAX_PACKET_SIZE);
        let result = f(&mut packet.data[..capped]);
        packet.len = capped;
        let _ = self.queue.push(packet);
        result
    }
}

impl Device for RingPhyDevice {
    type RxToken<'a>
        = RingRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = RingTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx.is_empty() || self.tx.is_full() {
            return None;
        }
        let packet = self.rx.pop()?;
        Some((
            RingRxToken { packet },
            RingTxToken {
                queue: &mut self.tx,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if self.tx.is_full() {
            return None;
        }
        Some(RingTxToken {
            queue: &mut self.tx,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps.max_burst_size = Some(TX_QUEUE_DEPTH);
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

/// Configuration for a [`ManagementStack`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackConfig {
    pub mac: MacAddr,
    pub ipv4: Ipv4Cidr,
    pub ipv6: Ipv6Cidr,
    /// Explicit link-local address; when `None`, an EUI-64 address derived from
    /// `mac` is used.
    pub link_local: Option<Ipv6Addr>,
    pub gateway_v4: Option<Ipv4Addr>,
    pub gateway_v6: Option<Ipv6Addr>,
    pub ping_ident: u16,
    pub aging_ticks: u64,
    /// Whether IPv6 Router Advertisements are accepted for SLAAC autoconfiguration.
    pub ipv6_ra_autoconf: bool,
}

impl StackConfig {
    pub const fn new(mac: MacAddr, ipv4: Ipv4Cidr, ipv6: Ipv6Cidr) -> Self {
        Self {
            mac,
            ipv4,
            ipv6,
            link_local: None,
            gateway_v4: None,
            gateway_v6: None,
            ping_ident: DEFAULT_PING_IDENT,
            aging_ticks: DEFAULT_AGING_TICKS,
            ipv6_ra_autoconf: true,
        }
    }

    /// Create a configuration with no static IPv4 or IPv6 addresses. The link-local
    /// IPv6 address is still derived from `mac`, and IPv6 RA/SLAAC autoconfiguration
    /// is enabled.
    pub const fn unconfigured(mac: MacAddr) -> Self {
        Self {
            mac,
            ipv4: Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0),
            ipv6: Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 0),
            link_local: None,
            gateway_v4: None,
            gateway_v6: None,
            ping_ident: DEFAULT_PING_IDENT,
            aging_ticks: DEFAULT_AGING_TICKS,
            ipv6_ra_autoconf: true,
        }
    }

    pub const fn with_ipv6_ra_autoconf(mut self, enabled: bool) -> Self {
        self.ipv6_ra_autoconf = enabled;
        self
    }

    pub const fn with_gateway_v4(mut self, gateway: Ipv4Addr) -> Self {
        self.gateway_v4 = Some(gateway);
        self
    }

    pub const fn with_gateway_v6(mut self, gateway: Ipv6Addr) -> Self {
        self.gateway_v6 = Some(gateway);
        self
    }

    pub const fn with_link_local(mut self, addr: Ipv6Addr) -> Self {
        self.link_local = Some(addr);
        self
    }

    pub const fn with_ping_ident(mut self, ident: u16) -> Self {
        self.ping_ident = ident;
        self
    }

    pub const fn with_aging_ticks(mut self, ticks: u64) -> Self {
        self.aging_ticks = ticks;
        self
    }
}

/// Compute the standard EUI-64 based link-local address (`fe80::/64`) for a MAC.
pub fn link_local_from_mac(mac: MacAddr) -> Ipv6Addr {
    let m = mac.0;
    Ipv6Addr([
        0xfe,
        0x80,
        0,
        0,
        0,
        0,
        0,
        0,
        m[0] ^ 0x02,
        m[1],
        m[2],
        0xff,
        0xfe,
        m[3],
        m[4],
        m[5],
    ])
}

/// Static storage backing all smoltcp socket buffers for one stack.
///
/// The lifetime parameter is tied to the borrow handed to [`ManagementStack::new`].
pub struct StackStorage<'a> {
    tcp_rx: [u8; TCP_RX_BUFFER_SIZE],
    tcp_tx: [u8; TCP_TX_BUFFER_SIZE],
    icmp_rx_payload: [u8; ICMP_RX_BUFFER_SIZE],
    icmp_tx_payload: [u8; ICMP_TX_BUFFER_SIZE],
    icmp_rx_meta: [icmp::PacketMetadata; ICMP_META_COUNT],
    icmp_tx_meta: [icmp::PacketMetadata; ICMP_META_COUNT],
    socket_storage: [SocketStorage<'a>; 2],
}

impl<'a> StackStorage<'a> {
    pub const fn new() -> Self {
        Self {
            tcp_rx: [0u8; TCP_RX_BUFFER_SIZE],
            tcp_tx: [0u8; TCP_TX_BUFFER_SIZE],
            icmp_rx_payload: [0u8; ICMP_RX_BUFFER_SIZE],
            icmp_tx_payload: [0u8; ICMP_TX_BUFFER_SIZE],
            icmp_rx_meta: [icmp::PacketMetadata::EMPTY; ICMP_META_COUNT],
            icmp_tx_meta: [icmp::PacketMetadata::EMPTY; ICMP_META_COUNT],
            socket_storage: [SocketStorage::EMPTY, SocketStorage::EMPTY],
        }
    }
}

impl Default for StackStorage<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of a completed ICMP echo request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PingReply {
    pub is_ipv6: bool,
    pub src_v4: [u8; 4],
    pub src_v6: [u8; 16],
    pub ident: u16,
    pub seq: u16,
    pub rtt_ms: u32,
}

#[derive(Debug, Clone, Copy)]
struct PendingPing {
    valid: bool,
    is_ipv6: bool,
    dst_v4: [u8; 4],
    dst_v6: [u8; 16],
    ident: u16,
    seq: u16,
    sent_ms: i64,
}

impl PendingPing {
    const EMPTY: Self = Self {
        valid: false,
        is_ipv6: false,
        dst_v4: [0; 4],
        dst_v6: [0; 16],
        ident: 0,
        seq: 0,
        sent_ms: 0,
    };
}

#[derive(Debug, Clone, Copy)]
struct PendingReply {
    valid: bool,
    reply: PingReply,
    sent_ms: i64,
}

impl PendingReply {
    const EMPTY: Self = Self {
        valid: false,
        reply: PingReply {
            is_ipv6: false,
            src_v4: [0; 4],
            src_v6: [0; 16],
            ident: 0,
            seq: 0,
            rtt_ms: 0,
        },
        sent_ms: 0,
    };
}

/// A small management stack (SSH TCP listener on port 22 + ICMP ping)
/// running on top of smoltcp with fixed-size buffers.
pub struct ManagementStack<'a> {
    iface: Interface,
    device: RingPhyDevice,
    sockets: SocketSet<'a>,
    tcp_handle: SocketHandle,
    icmp_handle: SocketHandle,
    routing: RoutingTable,
    neighbors: NeighborTable,
    config: StackConfig,
    link_local: Ipv6Addr,
    assigned_v6: Ipv6Addr,
    ra_autoconf_enabled: bool,
    ra_ipv6: Option<Ipv6Cidr>,
    ra_router: Option<Ipv6Addr>,
    pending_pings: [PendingPing; MAX_PENDING_PINGS],
    next_ping_slot: usize,
    pending_replies: [PendingReply; MAX_PENDING_REPLIES],
    next_reply_slot: usize,
}

fn smoltcp_v4(addr: Ipv4Addr) -> Ipv4Address {
    Ipv4Address::new(addr.0[0], addr.0[1], addr.0[2], addr.0[3])
}

fn smoltcp_v6(addr: Ipv6Addr) -> Ipv6Address {
    Ipv6Address::from(addr.0)
}

fn is_link_local_v6(addr: Ipv6Addr) -> bool {
    addr.0[0] == 0xfe && (addr.0[1] & 0xc0) == 0x80
}

impl<'a> ManagementStack<'a> {
    /// Create a stack using externally owned fixed socket storage.
    pub fn new(storage: &'a mut StackStorage<'a>, config: StackConfig) -> Self {
        let StackStorage {
            tcp_rx,
            tcp_tx,
            icmp_rx_payload,
            icmp_tx_payload,
            icmp_rx_meta,
            icmp_tx_meta,
            socket_storage,
        } = storage;

        let link_local = config
            .link_local
            .unwrap_or_else(|| link_local_from_mac(config.mac));
        let configured_v6_unspecified = config.ipv6.addr == Ipv6Addr::UNSPECIFIED;
        let assigned_v6 = if configured_v6_unspecified {
            link_local
        } else {
            config.ipv6.addr
        };
        let v6_prefix = if configured_v6_unspecified {
            64u8
        } else {
            config.ipv6.prefix_len.min(128)
        };

        let mut device = RingPhyDevice::new();
        let mut iface_config = Config::new(HardwareAddress::Ethernet(EthernetAddress(config.mac.0)));
        iface_config.random_seed = 0x4c32_5254_0000_0001u64
            ^ u64::from_be_bytes([
                0,
                0,
                config.mac.0[0],
                config.mac.0[1],
                config.mac.0[2],
                config.mac.0[3],
                config.mac.0[4],
                config.mac.0[5],
            ]);
        let mut iface = Interface::new(iface_config, &mut device, Instant::from_millis(0));

        let v4_prefix = config.ipv4.prefix_len.min(32);
        iface.update_ip_addrs(|addrs| {
            if config.ipv4.addr != Ipv4Addr::UNSPECIFIED {
                let _ = addrs.push(IpCidr::Ipv4(smoltcp::wire::Ipv4Cidr::new(
                    smoltcp_v4(config.ipv4.addr),
                    v4_prefix,
                )));
            }
            let _ = addrs.push(IpCidr::Ipv6(smoltcp::wire::Ipv6Cidr::new(
                smoltcp_v6(assigned_v6),
                v6_prefix,
            )));
        });
        // The smoltcp build has only two address slots (IPv4 + one IPv6), so
        // enable AnyIP to also accept the link-local address (and the other
        // family address) on the wire.
        iface.set_any_ip(true);

        if let Some(gw) = config.gateway_v4 {
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(smoltcp_v4(gw));
        }
        if let Some(gw) = config.gateway_v6 {
            let _ = iface
                .routes_mut()
                .add_default_ipv6_route(smoltcp_v6(gw));
        }

        let mut tcp_socket = tcp::Socket::new(
            tcp::SocketBuffer::new(&mut tcp_rx[..]),
            tcp::SocketBuffer::new(&mut tcp_tx[..]),
        );
        let _ = tcp_socket.listen(SSH_PORT);

        let mut icmp_socket = icmp::Socket::new(
            icmp::PacketBuffer::new(&mut icmp_rx_meta[..], &mut icmp_rx_payload[..]),
            icmp::PacketBuffer::new(&mut icmp_tx_meta[..], &mut icmp_tx_payload[..]),
        );
        let _ = icmp_socket.bind(icmp::Endpoint::Ident(config.ping_ident));

        let mut sockets = SocketSet::new(&mut socket_storage[..]);
        let tcp_handle = sockets.add(tcp_socket);
        let icmp_handle = sockets.add(icmp_socket);

        Self {
            iface,
            device,
            sockets,
            tcp_handle,
            icmp_handle,
            routing: RoutingTable::new(),
            neighbors: NeighborTable::new(config.aging_ticks),
            config,
            link_local,
            assigned_v6,
            ra_autoconf_enabled: config.ipv6_ra_autoconf,
            ra_ipv6: None,
            ra_router: None,
            pending_pings: [PendingPing::EMPTY; MAX_PENDING_PINGS],
            next_ping_slot: 0,
            pending_replies: [PendingReply::EMPTY; MAX_PENDING_REPLIES],
            next_reply_slot: 0,
        }
    }

    pub fn mac(&self) -> MacAddr {
        self.config.mac
    }

    pub fn ipv4_addr(&self) -> Ipv4Addr {
        self.config.ipv4.addr
    }

    pub fn ipv6_addr(&self) -> Ipv6Addr {
        self.config.ipv6.addr
    }

    /// The effective link-local IPv6 address (explicit or derived from MAC).
    pub fn link_local_ipv6(&self) -> Ipv6Addr {
        self.link_local
    }

    pub fn ipv6_ra_autoconf(&self) -> bool {
        self.ra_autoconf_enabled
    }

    pub fn set_ipv6_ra_autoconf(&mut self, enabled: bool) {
        self.ra_autoconf_enabled = enabled;
        if !enabled {
            self.ra_ipv6 = None;
            if self.ra_router.take().is_some() {
                self.iface.routes_mut().remove_default_ipv6_route();
                self.routing
                    .del_v6(Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 0));
            }
            self.sync_iface_addrs();
        }
    }

    pub fn ra_ipv6(&self) -> Option<Ipv6Cidr> {
        self.ra_ipv6
    }

    pub fn ra_router(&self) -> Option<Ipv6Addr> {
        self.ra_router
    }

    /// Resolve the Ethernet MAC of the next hop for an IPv6 destination.
    ///
    /// Prefers a direct NDP entry for the destination, then a route's next
    /// hop, then the learned Router Advertisement router, then the configured
    /// IPv6 gateway.
    pub fn resolve_ipv6_nexthop_mac(&self, dst: Ipv6Addr) -> Option<MacAddr> {
        if let Some(mac) = self.neighbors.lookup_ndp(dst) {
            return Some(mac);
        }
        if let Some(route) = self.routing.lookup_v6(dst) {
            if let Some(nh) = route.next_hop {
                if let Some(mac) = self.neighbors.lookup_ndp(nh) {
                    return Some(mac);
                }
            }
        }
        if let Some(router) = self.ra_router {
            if let Some(mac) = self.neighbors.lookup_ndp(router) {
                return Some(mac);
            }
        }
        if let Some(gw) = self.config.gateway_v6 {
            if let Some(mac) = self.neighbors.lookup_ndp(gw) {
                return Some(mac);
            }
        }
        None
    }

    pub fn effective_ipv4(&self) -> Option<Ipv4Cidr> {
        if self.config.ipv4.addr != Ipv4Addr::UNSPECIFIED && self.config.ipv4.prefix_len > 0 {
            Some(self.config.ipv4)
        } else {
            None
        }
    }

    pub fn effective_ipv6(&self) -> Option<Ipv6Cidr> {
        if self.config.ipv6.addr != Ipv6Addr::UNSPECIFIED && self.config.ipv6.prefix_len > 0 {
            Some(self.config.ipv6)
        } else {
            self.ra_ipv6
        }
    }

    pub fn set_ipv4(&mut self, cidr: Option<Ipv4Cidr>) {
        self.config.ipv4 =
            cidr.unwrap_or_else(|| Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0));
        self.sync_iface_addrs();
    }

    pub fn set_ipv6(&mut self, cidr: Option<Ipv6Cidr>) {
        self.config.ipv6 =
            cidr.unwrap_or_else(|| Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 0));
        self.sync_iface_addrs();
    }

    fn sync_iface_addrs(&mut self) {
        let (assigned_v6, v6_prefix) = if self.config.ipv6.addr != Ipv6Addr::UNSPECIFIED {
            (
                self.config.ipv6.addr,
                self.config.ipv6.prefix_len.min(128),
            )
        } else if let Some(ra) = self.ra_ipv6 {
            (ra.addr, ra.prefix_len.min(128))
        } else {
            (self.link_local, 64u8)
        };
        self.assigned_v6 = assigned_v6;
        let v4 = if self.config.ipv4.addr != Ipv4Addr::UNSPECIFIED {
            Some((
                self.config.ipv4.addr,
                self.config.ipv4.prefix_len.min(32),
            ))
        } else {
            None
        };
        self.iface.update_ip_addrs(|addrs| {
            addrs.clear();
            if let Some((addr, prefix)) = v4 {
                let _ = addrs.push(IpCidr::Ipv4(smoltcp::wire::Ipv4Cidr::new(
                    smoltcp_v4(addr),
                    prefix,
                )));
            }
            let _ = addrs.push(IpCidr::Ipv6(smoltcp::wire::Ipv6Cidr::new(
                smoltcp_v6(assigned_v6),
                v6_prefix,
            )));
        });
    }

    pub fn routing(&self) -> &RoutingTable {
        &self.routing
    }

    pub fn routing_mut(&mut self) -> &mut RoutingTable {
        &mut self.routing
    }

    pub fn routing_table(&self) -> &RoutingTable {
        &self.routing
    }

    pub fn routing_table_mut(&mut self) -> &mut RoutingTable {
        &mut self.routing
    }

    pub fn neighbors(&self) -> &NeighborTable {
        &self.neighbors
    }

    pub fn neighbors_mut(&mut self) -> &mut NeighborTable {
        &mut self.neighbors
    }

    pub fn neighbor_table(&self) -> &NeighborTable {
        &self.neighbors
    }

    pub fn neighbor_table_mut(&mut self) -> &mut NeighborTable {
        &mut self.neighbors
    }

    /// Number of frames currently queued for smoltcp ingress.
    pub fn rx_pending(&self) -> usize {
        self.device.rx_len()
    }

    /// Number of frames currently queued for egress.
    pub fn tx_pending(&self) -> usize {
        self.device.tx_len()
    }

    /// Feed an Ethernet frame into the stack. The frame is also snooped into
    /// the ARP/NDP neighbor table before being queued for smoltcp.
    pub fn push_rx_frame(&mut self, frame: &[u8], now_tick: u64) -> bool {
        self.neighbors.snoop_eth_frame(frame, now_tick);
        self.handle_router_advertisement(frame, now_tick);
        self.handle_icmp_echo(frame);
        self.proxy_ndp_solicit(frame);
        self.device.push_rx(frame)
    }

    /// Pop the next Ethernet frame produced by the stack.
    pub fn pop_tx_frame(&mut self) -> Option<PacketBuf> {
        self.device.pop_tx()
    }

    /// Pop the next Ethernet frame into `out`, replacing it with only the
    /// frame's active bytes. Returns `false` if no frame is queued.
    pub fn pop_tx_frame_into(&mut self, out: &mut PacketBuf) -> bool {
        self.device.pop_tx_into(out)
    }

    /// Poll the interface and sockets. Returns true if any work/state changed.
    pub fn poll(&mut self, now_ms: i64) -> bool {
        let before_rx = self.device.rx_len();
        let before_tx = self.device.tx_len();
        let now = Instant::from_millis(now_ms.max(0));
        let poll_result = self.iface.poll(now, &mut self.device, &mut self.sockets);

        let mut changed = matches!(poll_result, PollResult::SocketStateChanged);

        // Explicitly drive the SSH listener socket back to Listening:
        // - CloseWait: the peer sent FIN; close our side so the socket can
        //   finish closing instead of lingering open forever.
        // - TimeWait: a single-socket listener must not stay blocked for
        //   2*MSL after a server-initiated close; reset and re-listen now.
        // - Closed: re-listen on port 22.
        let mut close_wait_closed = false;
        {
            let tcp_socket = self.sockets.get_mut::<tcp::Socket>(self.tcp_handle);
            match tcp_socket.state() {
                tcp::State::CloseWait => {
                    tcp_socket.close();
                    close_wait_closed = true;
                    changed = true;
                }
                tcp::State::TimeWait => {
                    tcp_socket.abort();
                    let _ = tcp_socket.listen(SSH_PORT);
                    changed = true;
                }
                tcp::State::Closed => {
                    let _ = tcp_socket.listen(SSH_PORT);
                    changed = true;
                }
                _ => {}
            }
        }
        if close_wait_closed {
            // Queue and emit the server's FIN/ACK immediately in this poll.
            let poll_result = self.iface.poll(now, &mut self.device, &mut self.sockets);
            if matches!(poll_result, PollResult::SocketStateChanged) {
                changed = true;
            }
        }

        // Keep the ICMP socket's receive ring drained; ping replies are also
        // captured directly by the raw frame snooper so that any identifier is
        // supported.
        let icmp_socket = self.sockets.get_mut::<icmp::Socket>(self.icmp_handle);
        while icmp_socket.recv().is_ok() {}

        changed || before_rx != self.device.rx_len() || before_tx != self.device.tx_len()
    }

    fn ensure_direct_route_v4(&mut self, dst: Ipv4Addr) {
        if self.config.gateway_v4.is_some() || self.config.ipv4.matches(dst) {
            return;
        }
        let cidr = IpCidr::Ipv4(smoltcp::wire::Ipv4Cidr::new(smoltcp_v4(dst), 32));
        self.install_route(cidr, IpAddress::Ipv4(smoltcp_v4(dst)));
    }

    fn ensure_direct_route_v6(&mut self, dst: Ipv6Addr) {
        let direct = is_link_local_v6(dst)
            || (self.config.gateway_v6.is_none() && !self.config.ipv6.matches(dst));
        if !direct {
            return;
        }
        let cidr = IpCidr::Ipv6(smoltcp::wire::Ipv6Cidr::new(smoltcp_v6(dst), 128));
        self.install_route(cidr, IpAddress::Ipv6(smoltcp_v6(dst)));
    }

    fn install_route(&mut self, cidr: IpCidr, via: IpAddress) {
        self.iface.routes_mut().update(|routes| {
            if let Some(existing) = routes.iter_mut().find(|route| route.cidr == cidr) {
                existing.via_router = via;
                return;
            }
            if routes.is_full() {
                // Evict a previous host route if one exists to avoid growing
                // the table forever.
                if let Some(pos) = routes
                    .iter()
                    .position(|r| r.cidr.prefix_len() == 32 || r.cidr.prefix_len() == 128)
                {
                    routes.remove(pos);
                }
            }
            let _ = routes.push(Route {
                cidr,
                via_router: via,
                preferred_until: None,
                expires_at: None,
            });
        });
    }

    fn record_pending_ping(
        &mut self,
        is_ipv6: bool,
        dst_v4: [u8; 4],
        dst_v6: [u8; 16],
        ident: u16,
        seq: u16,
        now_ms: i64,
    ) {
        for entry in self.pending_pings.iter_mut() {
            if entry.valid
                && entry.is_ipv6 == is_ipv6
                && entry.ident == ident
                && entry.seq == seq
            {
                entry.dst_v4 = dst_v4;
                entry.dst_v6 = dst_v6;
                entry.sent_ms = now_ms;
                return;
            }
        }
        let idx = if let Some(pos) = self.pending_pings.iter().position(|p| !p.valid) {
            pos
        } else {
            let pos = self.next_ping_slot;
            self.next_ping_slot = (self.next_ping_slot + 1) % MAX_PENDING_PINGS;
            pos
        };
        self.pending_pings[idx] = PendingPing {
            valid: true,
            is_ipv6,
            dst_v4,
            dst_v6,
            ident,
            seq,
            sent_ms: now_ms,
        };
    }

    fn enqueue_reply(&mut self, reply: PingReply, sent_ms: i64) {
        let idx = if let Some(pos) = self.pending_replies.iter().position(|r| !r.valid) {
            pos
        } else {
            let pos = self.next_reply_slot;
            self.next_reply_slot = (self.next_reply_slot + 1) % MAX_PENDING_REPLIES;
            pos
        };
        self.pending_replies[idx] = PendingReply {
            valid: true,
            reply,
            sent_ms,
        };
    }

    /// Send an ICMPv4 echo request.
    pub fn send_ping_ipv4(
        &mut self,
        dst: [u8; 4],
        ident: u16,
        seq: u16,
        now_ms: i64,
    ) -> Result<(), RouterError> {
        let dst_addr = Ipv4Addr(dst);
        if dst_addr.is_unspecified() {
            return Err(RouterError::AddressMismatch);
        }
        self.ensure_direct_route_v4(dst_addr);

        let payload = *b"l2rtping";
        let repr = Icmpv4Repr::EchoRequest {
            ident,
            seq_no: seq,
            data: &payload,
        };
        let len = repr.buffer_len();
        let mut buf = [0u8; 32];
        {
            let mut packet = Icmpv4Packet::new_unchecked(&mut buf[..len]);
            repr.emit(&mut packet, &ChecksumCapabilities::default());
        }
        let dst_ip = IpAddress::Ipv4(smoltcp_v4(dst_addr));
        let socket = self.sockets.get_mut::<icmp::Socket>(self.icmp_handle);
        socket
            .send_slice(&buf[..len], dst_ip)
            .map_err(|_| RouterError::BufferFull)?;
        self.record_pending_ping(false, dst, [0u8; 16], ident, seq, now_ms);
        Ok(())
    }

    /// Send an ICMPv6 echo request.
    pub fn send_ping_ipv6(
        &mut self,
        dst: [u8; 16],
        ident: u16,
        seq: u16,
        now_ms: i64,
    ) -> Result<(), RouterError> {
        let dst_addr = Ipv6Addr(dst);
        if dst_addr == Ipv6Addr::UNSPECIFIED {
            return Err(RouterError::AddressMismatch);
        }
        self.ensure_direct_route_v6(dst_addr);

        let payload = *b"l2rtping";
        let repr = Icmpv6Repr::EchoRequest {
            ident,
            seq_no: seq,
            data: &payload,
        };
        let len = repr.buffer_len();
        let src_ip = smoltcp_v6(self.assigned_v6);
        let dst_ip = smoltcp_v6(dst_addr);
        let mut buf = [0u8; 32];
        {
            let mut packet = Icmpv6Packet::new_unchecked(&mut buf[..len]);
            repr.emit(
                &src_ip,
                &dst_ip,
                &mut packet,
                &ChecksumCapabilities::default(),
            );
        }
        let socket = self.sockets.get_mut::<icmp::Socket>(self.icmp_handle);
        socket
            .send_slice(&buf[..len], IpAddress::Ipv6(dst_ip))
            .map_err(|_| RouterError::BufferFull)?;
        self.record_pending_ping(true, [0u8; 4], dst, ident, seq, now_ms);
        Ok(())
    }

    /// Poll for the next completed ping reply.
    pub fn poll_ping_reply(&mut self, now_ms: i64) -> Option<PingReply> {
        for idx in 0..MAX_PENDING_REPLIES {
            if self.pending_replies[idx].valid {
                let entry = self.pending_replies[idx];
                self.pending_replies[idx].valid = false;
                let delta = now_ms.saturating_sub(entry.sent_ms);
                let mut reply = entry.reply;
                reply.rtt_ms = if delta > 0 {
                    delta.min(u32::MAX as i64) as u32
                } else {
                    0
                };
                return Some(reply);
            }
        }
        None
    }

    fn find_and_complete_pending(&mut self, info: &EchoInfo) {
        let reply = PingReply {
            is_ipv6: info.is_ipv6,
            src_v4: info.src_v4,
            src_v6: info.src_v6,
            ident: info.ident,
            seq: info.seq,
            rtt_ms: 0,
        };
        for entry in self.pending_pings.iter_mut() {
            if !entry.valid
                || entry.is_ipv6 != info.is_ipv6
                || entry.ident != info.ident
                || entry.seq != info.seq
            {
                continue;
            }
            let src_matches = if info.is_ipv6 {
                entry.dst_v6 == info.src_v6
            } else {
                entry.dst_v4 == info.src_v4
            };
            if !src_matches {
                continue;
            }
            let sent_ms = entry.sent_ms;
            entry.valid = false;
            self.enqueue_reply(reply, sent_ms);
            return;
        }
    }

    fn handle_icmp_echo(&mut self, frame: &[u8]) {
        let Some(info) = parse_echo_frame(frame) else {
            return;
        };
        if info.msg_type == 0 || info.msg_type == 129 {
            self.find_and_complete_pending(&info);
        } else if info.msg_type == 8 || info.msg_type == 128 {
            let mut reply = [0u8; MAX_PACKET_SIZE];
            if let Some(len) = build_echo_reply(frame, &info, self.config.mac.0, &mut reply) {
                self.device.push_tx(&reply[..len]);
            }
        }
    }

    /// Send an ICMPv6 Router Solicitation (Type 133) to the all-routers
    /// multicast address `ff02::2`.
    pub fn send_router_solicitation(&mut self) -> bool {
        let mut frame = [0u8; 70];
        // Ethernet header.
        frame[0..6].copy_from_slice(&[0x33, 0x33, 0x00, 0x00, 0x00, 0x02]);
        frame[6..12].copy_from_slice(&self.config.mac.0);
        frame[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());

        let dst_v6: [u8; 16] = [
            0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x02,
        ];
        let src_v6 = self.link_local.0;

        // IPv6 header.
        let ip = &mut frame[14..54];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&16u16.to_be_bytes());
        ip[6] = 58;
        ip[7] = 255;
        ip[8..24].copy_from_slice(&src_v6);
        ip[24..40].copy_from_slice(&dst_v6);

        // ICMPv6 Router Solicitation with Source Link-Layer Address option.
        let icmp = &mut frame[54..70];
        icmp[0] = 133;
        icmp[1] = 0;
        icmp[2] = 0;
        icmp[3] = 0;
        icmp[4..8].copy_from_slice(&[0, 0, 0, 0]);
        icmp[8] = 1; // Source Link-Layer Address option
        icmp[9] = 1; // Length in units of 8 bytes
        icmp[10..16].copy_from_slice(&self.config.mac.0);
        let csum = icmpv6_checksum(&src_v6, &dst_v6, icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());

        self.device.push_tx(&frame)
    }

    fn handle_router_advertisement(&mut self, frame: &[u8], now_tick: u64) {
        if !self.ra_autoconf_enabled {
            return;
        }
        if frame.len() < 14 + 40 + 16 {
            return;
        }
        if u16::from_be_bytes([frame[12], frame[13]]) != 0x86DD {
            return;
        }
        let ip = &frame[14..];
        if (ip[0] >> 4) != 6 || ip[6] != 58 || ip[7] != 255 {
            return;
        }
        let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
        if payload_len < 16 || 14 + 40 + payload_len > frame.len() {
            return;
        }
        let mut src_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&ip[8..24]);
        let mut dst_bytes = [0u8; 16];
        dst_bytes.copy_from_slice(&ip[24..40]);
        let router_src = Ipv6Addr::new(src_bytes);
        if !is_link_local_v6(router_src) {
            return;
        }
        let icmp = &ip[40..40 + payload_len];
        if icmp[0] != 134 || icmp[1] != 0 {
            return;
        }
        if icmpv6_checksum(&src_bytes, &dst_bytes, icmp) != 0 {
            return;
        }
        let router_lifetime = u16::from_be_bytes([icmp[6], icmp[7]]);

        let mut saw_slla = false;
        let mut off = 16usize;
        while off + 2 <= icmp.len() {
            let opt_type = icmp[off];
            let opt_units = icmp[off + 1] as usize;
            if opt_units == 0 {
                break;
            }
            let opt_len = opt_units * 8;
            if off + opt_len > icmp.len() {
                break;
            }
            if opt_type == 1 && opt_len >= 8 {
                saw_slla = true;
                let mut mac_bytes = [0u8; 6];
                mac_bytes.copy_from_slice(&icmp[off + 2..off + 8]);
                self.neighbors.update_ndp(
                    router_src,
                    MacAddr::new(mac_bytes),
                    now_tick,
                );
            } else if opt_type == 3 && opt_len >= 32 {
                let prefix_len = icmp[off + 2];
                let flags = icmp[off + 3];
                let valid_lifetime = u32::from_be_bytes([
                    icmp[off + 4],
                    icmp[off + 5],
                    icmp[off + 6],
                    icmp[off + 7],
                ]);
                let prefix_bytes = &icmp[off + 16..off + 32];
                let is_link_local_prefix =
                    prefix_bytes[0] == 0xfe && (prefix_bytes[1] & 0xc0) == 0x80;
                let is_multicast_prefix = prefix_bytes[0] == 0xff;
                if (flags & 0x40) != 0
                    && prefix_len == 64
                    && valid_lifetime > 0
                    && !is_link_local_prefix
                    && !is_multicast_prefix
                {
                    let mut slaac_bytes = [0u8; 16];
                    slaac_bytes[0..8].copy_from_slice(&prefix_bytes[0..8]);
                    slaac_bytes[8..16].copy_from_slice(&self.link_local.0[8..16]);
                    self.ra_ipv6 =
                        Some(Ipv6Cidr::new(Ipv6Addr::new(slaac_bytes), 64));
                    self.sync_iface_addrs();
                }
            }
            off += opt_len;
        }
        if !saw_slla && frame.len() >= 14 {
            let src_mac = MacAddr::new([
                frame[6], frame[7], frame[8], frame[9], frame[10], frame[11],
            ]);
            if !src_mac.is_zero() && !src_mac.is_multicast() {
                self.neighbors
                    .update_ndp(router_src, src_mac, now_tick);
            }
        }

        if router_lifetime > 0 {
            self.ra_router = Some(router_src);
            let _ = self
                .iface
                .routes_mut()
                .add_default_ipv6_route(smoltcp_v6(router_src));
            let _ = self.routing.add_v6(
                Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 0),
                Some(router_src),
                PortId(0),
                100,
            );
        } else if self.ra_router == Some(router_src) {
            self.ra_router = None;
            self.iface.routes_mut().remove_default_ipv6_route();
            self.routing
                .del_v6(Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 0));
        }
    }

    fn proxy_ndp_solicit(&mut self, frame: &[u8]) {
        if self.link_local == self.assigned_v6 {
            return;
        }
        // A proxied neighbor advertisement is always exactly 14 + 40 + 32 bytes.
        let mut reply = [0u8; 86];
        if let Some(len) =
            build_ndp_na(frame, self.config.mac.0, self.link_local, &mut reply)
        {
            self.device.push_tx(&reply[..len]);
        }
    }

    /// Establish the management TCP connection from this stack as client.
    pub fn ssh_connect_v4(
        &mut self,
        dst: [u8; 4],
        dst_port: u16,
        local_port: u16,
    ) -> Result<(), RouterError> {
        let dst_addr = Ipv4Addr(dst);
        if dst_addr.is_unspecified() || dst_port == 0 || local_port == 0 {
            return Err(RouterError::AddressMismatch);
        }
        self.ensure_direct_route_v4(dst_addr);
        let remote = smoltcp::wire::IpEndpoint::new(
            IpAddress::Ipv4(smoltcp_v4(dst_addr)),
            dst_port,
        );
        let tcp_socket = self.sockets.get_mut::<tcp::Socket>(self.tcp_handle);
        if tcp_socket.is_open() {
            tcp_socket.abort();
        }
        tcp_socket
            .connect(self.iface.context(), remote, local_port)
            .map_err(|_| RouterError::AddressMismatch)
    }

    /// Establish the management TCP connection over IPv6 from this stack.
    pub fn ssh_connect_v6(
        &mut self,
        dst: [u8; 16],
        dst_port: u16,
        local_port: u16,
    ) -> Result<(), RouterError> {
        let dst_addr = Ipv6Addr(dst);
        if dst_addr == Ipv6Addr::UNSPECIFIED || dst_port == 0 || local_port == 0 {
            return Err(RouterError::AddressMismatch);
        }
        self.ensure_direct_route_v6(dst_addr);
        let remote = smoltcp::wire::IpEndpoint::new(
            IpAddress::Ipv6(smoltcp_v6(dst_addr)),
            dst_port,
        );
        let tcp_socket = self.sockets.get_mut::<tcp::Socket>(self.tcp_handle);
        if tcp_socket.is_open() {
            tcp_socket.abort();
        }
        tcp_socket
            .connect(self.iface.context(), remote, local_port)
            .map_err(|_| RouterError::AddressMismatch)
    }

    pub fn ssh_is_connected(&self) -> bool {
        let tcp_socket = self.sockets.get::<tcp::Socket>(self.tcp_handle);
        matches!(tcp_socket.state(), tcp::State::Established)
    }

    pub fn ssh_recv(&mut self, buf: &mut [u8]) -> usize {
        if buf.is_empty() {
            return 0;
        }
        let tcp_socket = self.sockets.get_mut::<tcp::Socket>(self.tcp_handle);
        match tcp_socket.recv_slice(buf) {
            Ok(n) => n,
            Err(_) => 0,
        }
    }

    pub fn ssh_send(&mut self, data: &[u8]) -> usize {
        if data.is_empty() {
            return 0;
        }
        let tcp_socket = self.sockets.get_mut::<tcp::Socket>(self.tcp_handle);
        match tcp_socket.send_slice(data) {
            Ok(n) => n,
            Err(_) => 0,
        }
    }

    pub fn ssh_close(&mut self) {
        let tcp_socket = self.sockets.get_mut::<tcp::Socket>(self.tcp_handle);
        tcp_socket.close();
    }

    /// Force-reset the SSH socket and immediately re-listen on port 22.
    pub fn ssh_abort(&mut self) {
        let tcp_socket = self.sockets.get_mut::<tcp::Socket>(self.tcp_handle);
        tcp_socket.abort();
        let _ = tcp_socket.listen(SSH_PORT);
    }
}

struct EchoInfo {
    is_ipv6: bool,
    eth_src: [u8; 6],
    src_v4: [u8; 4],
    dst_v4: [u8; 4],
    src_v6: [u8; 16],
    dst_v6: [u8; 16],
    msg_type: u8,
    ident: u16,
    seq: u16,
    ip_header_len: usize,
    icmp_offset: usize,
    icmp_len: usize,
}

fn parse_echo_frame(frame: &[u8]) -> Option<EchoInfo> {
    if frame.len() < 14 {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let eth_src: [u8; 6] = frame[6..12].try_into().ok()?;

    match ethertype {
        0x0800 => {
            if frame.len() < 14 + 20 {
                return None;
            }
            let ip = &frame[14..];
            if (ip[0] >> 4) != 4 {
                return None;
            }
            let ihl = (ip[0] & 0x0f) as usize * 4;
            if ihl < 20 || ip.len() < ihl + 8 || ip[9] != 1 {
                return None;
            }
            let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
            let avail = core::cmp::min(ip.len(), total_len);
            if avail < ihl + 8 {
                return None;
            }
            let icmp = &ip[ihl..avail];
            let msg_type = icmp[0];
            if (msg_type != 0 && msg_type != 8) || icmp[1] != 0 {
                return None;
            }
            Some(EchoInfo {
                is_ipv6: false,
                eth_src,
                src_v4: ip[12..16].try_into().ok()?,
                dst_v4: ip[16..20].try_into().ok()?,
                src_v6: [0; 16],
                dst_v6: [0; 16],
                msg_type,
                ident: u16::from_be_bytes([icmp[4], icmp[5]]),
                seq: u16::from_be_bytes([icmp[6], icmp[7]]),
                ip_header_len: ihl,
                icmp_offset: 14 + ihl,
                icmp_len: icmp.len(),
            })
        }
        0x86DD => {
            if frame.len() < 14 + 40 + 8 {
                return None;
            }
            let ip = &frame[14..];
            if (ip[0] >> 4) != 6 || ip[6] != 58 {
                return None;
            }
            let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
            if payload_len < 8 || ip.len() < 40 + 8 {
                return None;
            }
            let avail = core::cmp::min(ip.len(), 40 + payload_len);
            if avail < 40 + 8 {
                return None;
            }
            let icmp = &ip[40..avail];
            let msg_type = icmp[0];
            if (msg_type != 128 && msg_type != 129) || icmp[1] != 0 {
                return None;
            }
            Some(EchoInfo {
                is_ipv6: true,
                eth_src,
                src_v4: [0; 4],
                dst_v4: [0; 4],
                src_v6: ip[8..24].try_into().ok()?,
                dst_v6: ip[24..40].try_into().ok()?,
                msg_type,
                ident: u16::from_be_bytes([icmp[4], icmp[5]]),
                seq: u16::from_be_bytes([icmp[6], icmp[7]]),
                ip_header_len: 40,
                icmp_offset: 14 + 40,
                icmp_len: icmp.len(),
            })
        }
        _ => None,
    }
}

fn icmpv6_checksum(src: &[u8; 16], dst: &[u8; 16], icmp: &[u8]) -> u16 {
    let mut sum = ones_complement_sum(src);
    sum += ones_complement_sum(dst);
    let len = icmp.len() as u32;
    sum += (len >> 16) & 0xffff;
    sum += len & 0xffff;
    // Three zero bytes followed by next header = 58 (ICMPv6).
    sum += 58;
    sum += ones_complement_sum(icmp);
    finalize_checksum(sum)
}

fn build_echo_reply(
    frame: &[u8],
    info: &EchoInfo,
    my_mac: [u8; 6],
    out: &mut [u8],
) -> Option<usize> {
    if frame.len() < info.icmp_offset + info.icmp_len {
        return None;
    }
    let icmp_len = info.icmp_len;
    if info.is_ipv6 {
        let total = 14 + 40 + icmp_len;
        if total > out.len() {
            return None;
        }
        out[0..6].copy_from_slice(&info.eth_src);
        out[6..12].copy_from_slice(&my_mac);
        out[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
        let ip = &mut out[14..54];
        ip.fill(0);
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
        ip[6] = 58;
        ip[7] = 64;
        ip[8..24].copy_from_slice(&info.dst_v6);
        ip[24..40].copy_from_slice(&info.src_v6);
        let icmp = &mut out[54..54 + icmp_len];
        icmp.copy_from_slice(&frame[info.icmp_offset..info.icmp_offset + icmp_len]);
        icmp[0] = 129;
        icmp[1] = 0;
        icmp[2] = 0;
        icmp[3] = 0;
        let csum = icmpv6_checksum(&info.dst_v6, &info.src_v6, icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        Some(total)
    } else {
        let ip_hdr_len = info.ip_header_len;
        if ip_hdr_len < 20 {
            return None;
        }
        let total = 14 + ip_hdr_len + icmp_len;
        if total > out.len() {
            return None;
        }
        out[0..6].copy_from_slice(&info.eth_src);
        out[6..12].copy_from_slice(&my_mac);
        out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        out[14..14 + ip_hdr_len].copy_from_slice(&frame[14..14 + ip_hdr_len]);
        let ip = &mut out[14..14 + ip_hdr_len];
        ip[2..4].copy_from_slice(&((ip_hdr_len + icmp_len) as u16).to_be_bytes());
        ip[6..8].copy_from_slice(&0u16.to_be_bytes());
        ip[8] = 64;
        ip[10] = 0;
        ip[11] = 0;
        ip[12..16].copy_from_slice(&info.dst_v4);
        ip[16..20].copy_from_slice(&info.src_v4);
        let csum = ipv4_header_checksum(ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());

        let icmp = &mut out[14 + ip_hdr_len..14 + ip_hdr_len + icmp_len];
        icmp.copy_from_slice(&frame[info.icmp_offset..info.icmp_offset + icmp_len]);
        icmp[0] = 0;
        icmp[1] = 0;
        icmp[2] = 0;
        icmp[3] = 0;
        let csum = finalize_checksum(ones_complement_sum(icmp));
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        Some(total)
    }
}

fn build_ndp_na(
    frame: &[u8],
    my_mac: [u8; 6],
    target: Ipv6Addr,
    out: &mut [u8],
) -> Option<usize> {
    if frame.len() < 14 + 40 + 24 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x86DD {
        return None;
    }
    let ip = &frame[14..];
    if (ip[0] >> 4) != 6 || ip[6] != 58 || ip[7] != 255 {
        return None;
    }
    let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let avail = core::cmp::min(ip.len(), 40 + payload_len);
    if avail < 40 + 24 {
        return None;
    }
    let icmp = &ip[40..avail];
    if icmp[0] != 135 || icmp[1] != 0 {
        return None;
    }
    if &icmp[8..24] != &target.0 {
        return None;
    }
    let source_ip: [u8; 16] = ip[8..24].try_into().ok()?;
    if source_ip == [0u8; 16] {
        return None;
    }

    let total = 14 + 40 + 32;
    if total > out.len() {
        return None;
    }
    out[0..6].copy_from_slice(&frame[6..12]);
    out[6..12].copy_from_slice(&my_mac);
    out[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());

    let reply_ip = &mut out[14..54];
    reply_ip.fill(0);
    reply_ip[0] = 0x60;
    reply_ip[4..6].copy_from_slice(&32u16.to_be_bytes());
    reply_ip[6] = 58;
    reply_ip[7] = 255;
    reply_ip[8..24].copy_from_slice(&target.0);
    reply_ip[24..40].copy_from_slice(&source_ip);

    let na = &mut out[54..86];
    na.fill(0);
    na[0] = 136;
    na[1] = 0;
    na[4] = 0x60; // Solicited | Override
    na[8..24].copy_from_slice(&target.0);
    na[24] = 2; // Target Link-Layer Address option
    na[25] = 1; // Length in units of 8 bytes
    na[26..32].copy_from_slice(&my_mac);

    let csum = icmpv6_checksum(&target.0, &source_ip, na);
    na[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{parse_ipv4, parse_ipv4_cidr, parse_ipv6_cidr};

    const MAC_A: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    const MAC_B: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);

    fn config_a() -> StackConfig {
        StackConfig::new(
            MAC_A,
            parse_ipv4_cidr("10.0.0.1/24").unwrap(),
            parse_ipv6_cidr("2001:db8::1/64").unwrap(),
        )
    }

    fn config_b() -> StackConfig {
        StackConfig::new(
            MAC_B,
            parse_ipv4_cidr("10.0.0.2/24").unwrap(),
            parse_ipv6_cidr("2001:db8::2/64").unwrap(),
        )
    }

    fn pump(a: &mut ManagementStack<'_>, b: &mut ManagementStack<'_>, now_ms: i64, tick: u64) {
        for _ in 0..128 {
            let mut progress = false;
            progress |= a.poll(now_ms);
            progress |= b.poll(now_ms);

            let a_tx = a.pop_tx_frame();
            if let Some(frame) = a_tx {
                progress |= b.push_rx_frame(frame.as_slice(), tick);
            }
            let b_tx = b.pop_tx_frame();
            if let Some(frame) = b_tx {
                progress |= a.push_rx_frame(frame.as_slice(), tick);
            }

            if !progress && a_tx.is_none() && b_tx.is_none() {
                break;
            }
        }
    }

    fn pump_steps(
        a: &mut ManagementStack<'_>,
        b: &mut ManagementStack<'_>,
        start_ms: i64,
        steps: usize,
    ) {
        let mut now = start_ms;
        for _ in 0..steps {
            pump(a, b, now, now as u64);
            now += 10;
        }
    }

    fn build_ra(
        out: &mut [u8],
        eth_dst: [u8; 6],
        eth_src: [u8; 6],
        src_v6: [u8; 16],
        hop_limit: u8,
        router_lifetime: u16,
        options: &[u8],
    ) -> usize {
        let icmp_len = 16 + options.len();
        let total = 14 + 40 + icmp_len;
        out[..total].fill(0);
        out[0..6].copy_from_slice(&eth_dst);
        out[6..12].copy_from_slice(&eth_src);
        out[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
        let ip = &mut out[14..54];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
        ip[6] = 58;
        ip[7] = hop_limit;
        ip[8..24].copy_from_slice(&src_v6);
        ip[24..40].copy_from_slice(&[
            0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01,
        ]);
        let icmp = &mut out[54..54 + icmp_len];
        icmp[0] = 134;
        icmp[1] = 0;
        icmp[4] = 64;
        icmp[6..8].copy_from_slice(&router_lifetime.to_be_bytes());
        icmp[16..16 + options.len()].copy_from_slice(options);
        let dst = [
            0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01,
        ];
        let csum = icmpv6_checksum(&src_v6, &dst, icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        total
    }

    fn pio_option(prefix: [u8; 16], prefix_len: u8, flags: u8, valid_lifetime: u32) -> [u8; 32] {
        let mut opt = [0u8; 32];
        opt[0] = 3;
        opt[1] = 4;
        opt[2] = prefix_len;
        opt[3] = flags;
        opt[4..8].copy_from_slice(&valid_lifetime.to_be_bytes());
        opt[16..32].copy_from_slice(&prefix);
        opt
    }

    fn sllao_option(mac: [u8; 6]) -> [u8; 8] {
        let mut opt = [0u8; 8];
        opt[0] = 1;
        opt[1] = 1;
        opt[2..8].copy_from_slice(&mac);
        opt
    }

    fn ra_slaac_addr(prefix: [u8; 16], mac: MacAddr) -> Ipv6Addr {
        let ll = link_local_from_mac(mac);
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&prefix[0..8]);
        bytes[8..16].copy_from_slice(&ll.0[8..16]);
        Ipv6Addr::new(bytes)
    }

    #[test]
    fn router_solicitation_frame_format() {
        let mut storage = StackStorage::new();
        let mut stack = ManagementStack::new(&mut storage, StackConfig::unconfigured(MAC_A));
        assert!(stack.send_router_solicitation());
        let packet = stack.pop_tx_frame().expect("expected RS frame");
        let frame = packet.as_slice();
        assert_eq!(frame.len(), 70);
        assert_eq!(&frame[0..6], &[0x33, 0x33, 0x00, 0x00, 0x00, 0x02]);
        assert_eq!(&frame[6..12], &MAC_A.0);
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), 0x86DD);
        let ip = &frame[14..54];
        assert_eq!(ip[0] >> 4, 6);
        assert_eq!(u16::from_be_bytes([ip[4], ip[5]]), 16);
        assert_eq!(ip[6], 58);
        assert_eq!(ip[7], 255);
        let ll = link_local_from_mac(MAC_A);
        assert_eq!(&ip[8..24], &ll.0);
        let dst = [
            0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x02,
        ];
        assert_eq!(&ip[24..40], &dst);
        let icmp = &frame[54..70];
        assert_eq!(icmp[0], 133);
        assert_eq!(icmp[1], 0);
        assert_eq!(&icmp[4..8], &[0, 0, 0, 0]);
        assert_eq!(icmp[8], 1);
        assert_eq!(icmp[9], 1);
        assert_eq!(&icmp[10..16], &MAC_A.0);
        let mut zeroed = [0u8; 16];
        zeroed.copy_from_slice(icmp);
        zeroed[2] = 0;
        zeroed[3] = 0;
        let csum = icmpv6_checksum(&ll.0, &dst, &zeroed);
        assert_eq!(u16::from_be_bytes([icmp[2], icmp[3]]), csum);
    }

    #[test]
    fn router_advertisement_slaac_and_default_route() {
        let mut storage = StackStorage::new();
        let mut stack = ManagementStack::new(&mut storage, StackConfig::unconfigured(MAC_A));
        assert_eq!(stack.effective_ipv4(), None);
        assert_eq!(stack.effective_ipv6(), None);
        assert_eq!(stack.ra_ipv6(), None);
        assert_eq!(stack.ra_router(), None);

        let router_ll: [u8; 16] = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0, 0, 0xff, 0xfe, 0, 0, 0x02,
        ];
        let prefix: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let pio = pio_option(prefix, 64, 0x40, 3600);
        let sllao = sllao_option(MAC_B.0);
        let mut opts = [0u8; 40];
        opts[0..8].copy_from_slice(&sllao);
        opts[8..40].copy_from_slice(&pio);
        let mut frame = [0u8; 128];
        let len = build_ra(
            &mut frame,
            MAC_A.0,
            MAC_B.0,
            router_ll,
            255,
            1800,
            &opts,
        );
        assert!(stack.push_rx_frame(&frame[..len], 100));

        let expected_addr = ra_slaac_addr(prefix, MAC_A);
        let expected = Ipv6Cidr::new(expected_addr, 64);
        assert_eq!(stack.ra_ipv6(), Some(expected));
        assert_eq!(stack.effective_ipv6(), Some(expected));
        assert_eq!(stack.ra_router(), Some(Ipv6Addr::new(router_ll)));
        assert_eq!(
            stack.neighbors().lookup_ndp(Ipv6Addr::new(router_ll)),
            Some(MAC_B)
        );
        let probe = Ipv6Addr::new([
            0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
        ]);
        let route = stack
            .routing()
            .lookup_v6(probe)
            .expect("expected default IPv6 route");
        assert_eq!(route.dest, Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 0));
        assert_eq!(route.next_hop, Some(Ipv6Addr::new(router_ll)));
    }

    #[test]
    fn resolve_ipv6_nexthop_mac_off_link_via_ra_router() {
        let router_ll: [u8; 16] = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0, 0, 0xff, 0xfe, 0, 0, 0x02,
        ];
        let prefix: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let off_link = Ipv6Addr::new([
            0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
        ]);

        // RA with SLLA option: resolve via the SLLA-advertised router MAC.
        let mut storage = StackStorage::new();
        let mut stack = ManagementStack::new(&mut storage, StackConfig::unconfigured(MAC_A));
        let pio = pio_option(prefix, 64, 0x40, 3600);
        let sllao = sllao_option(MAC_B.0);
        let mut opts = [0u8; 40];
        opts[0..8].copy_from_slice(&sllao);
        opts[8..40].copy_from_slice(&pio);
        let mut frame = [0u8; 128];
        let len = build_ra(&mut frame, MAC_A.0, MAC_B.0, router_ll, 255, 1800, &opts);
        assert!(stack.push_rx_frame(&frame[..len], 100));
        assert_eq!(stack.ra_router(), Some(Ipv6Addr::new(router_ll)));
        assert_eq!(stack.resolve_ipv6_nexthop_mac(off_link), Some(MAC_B));

        // RA without SLLA option: fall back to the Ethernet source MAC.
        let mut storage_b = StackStorage::new();
        let mut stack_b = ManagementStack::new(&mut storage_b, StackConfig::unconfigured(MAC_A));
        let opts_no_slla = pio;
        let len = build_ra(
            &mut frame,
            MAC_A.0,
            MAC_B.0,
            router_ll,
            255,
            1800,
            &opts_no_slla,
        );
        assert!(stack_b.push_rx_frame(&frame[..len], 100));
        assert_eq!(stack_b.ra_router(), Some(Ipv6Addr::new(router_ll)));
        assert_eq!(stack_b.resolve_ipv6_nexthop_mac(off_link), Some(MAC_B));
    }

    #[test]
    fn resolve_ipv6_nexthop_mac_on_link_from_ndp() {
        let mut storage = StackStorage::new();
        let mut stack = ManagementStack::new(&mut storage, config_a());
        let on_link = Ipv6Addr::new([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
        ]);
        assert_eq!(stack.resolve_ipv6_nexthop_mac(on_link), None);
        stack.neighbors_mut().update_ndp(on_link, MAC_B, 100);
        assert_eq!(stack.resolve_ipv6_nexthop_mac(on_link), Some(MAC_B));
    }

    #[test]
    fn router_advertisement_rejects_invalid_fields() {
        let router_ll: [u8; 16] = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0, 0, 0xff, 0xfe, 0, 0, 0x02,
        ];
        let bad_src: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let prefix: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let mut storage = StackStorage::new();
        let mut stack = ManagementStack::new(&mut storage, StackConfig::unconfigured(MAC_A));
        let mut frame = [0u8; 128];

        // hop_limit != 255
        let pio = pio_option(prefix, 64, 0x40, 3600);
        let sllao = sllao_option(MAC_B.0);
        let mut opts = [0u8; 40];
        opts[0..8].copy_from_slice(&sllao);
        opts[8..40].copy_from_slice(&pio);
        let len = build_ra(
            &mut frame, MAC_A.0, MAC_B.0, router_ll, 64, 1800, &opts,
        );
        let _ = stack.push_rx_frame(&frame[..len], 100);
        assert_eq!(stack.ra_ipv6(), None);
        assert_eq!(stack.ra_router(), None);

        // non-link-local source
        let len = build_ra(
            &mut frame, MAC_A.0, MAC_B.0, bad_src, 255, 1800, &opts,
        );
        let _ = stack.push_rx_frame(&frame[..len], 100);
        assert_eq!(stack.ra_ipv6(), None);
        assert_eq!(stack.ra_router(), None);

        // A flag unset
        let no_a = pio_option(prefix, 64, 0x00, 3600);
        opts[8..40].copy_from_slice(&no_a);
        let len = build_ra(
            &mut frame, MAC_A.0, MAC_B.0, router_ll, 255, 1800, &opts,
        );
        let _ = stack.push_rx_frame(&frame[..len], 100);
        assert_eq!(stack.ra_ipv6(), None);
        assert_eq!(stack.effective_ipv6(), None);

        // prefix_len != 64
        let bad_len = pio_option(prefix, 48, 0x40, 3600);
        opts[8..40].copy_from_slice(&bad_len);
        let len = build_ra(
            &mut frame, MAC_A.0, MAC_B.0, router_ll, 255, 1800, &opts,
        );
        let _ = stack.push_rx_frame(&frame[..len], 100);
        assert_eq!(stack.ra_ipv6(), None);
        assert_eq!(stack.effective_ipv6(), None);
    }

    #[test]
    fn router_advertisement_disable_autoconf() {
        let router_ll: [u8; 16] = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0, 0, 0xff, 0xfe, 0, 0, 0x02,
        ];
        let prefix: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let pio = pio_option(prefix, 64, 0x40, 3600);
        let sllao = sllao_option(MAC_B.0);
        let mut opts = [0u8; 40];
        opts[0..8].copy_from_slice(&sllao);
        opts[8..40].copy_from_slice(&pio);
        let mut frame = [0u8; 128];
        let len = build_ra(
            &mut frame, MAC_A.0, MAC_B.0, router_ll, 255, 1800, &opts,
        );

        let mut storage = StackStorage::new();
        let mut stack = ManagementStack::new(&mut storage, StackConfig::unconfigured(MAC_A));
        assert!(stack.ipv6_ra_autoconf());
        assert!(stack.push_rx_frame(&frame[..len], 100));
        assert!(stack.ra_ipv6().is_some());
        assert!(stack.ra_router().is_some());

        stack.set_ipv6_ra_autoconf(false);
        assert!(!stack.ipv6_ra_autoconf());
        assert_eq!(stack.ra_ipv6(), None);
        assert_eq!(stack.ra_router(), None);
        assert_eq!(stack.effective_ipv6(), None);

        assert!(stack.push_rx_frame(&frame[..len], 200));
        assert_eq!(stack.ra_ipv6(), None);
        assert_eq!(stack.ra_router(), None);

        // Builder disables RA from the start.
        let mut storage2 = StackStorage::new();
        let mut stack2 = ManagementStack::new(
            &mut storage2,
            StackConfig::unconfigured(MAC_A).with_ipv6_ra_autoconf(false),
        );
        assert!(!stack2.ipv6_ra_autoconf());
        assert!(stack2.push_rx_frame(&frame[..len], 100));
        assert_eq!(stack2.ra_ipv6(), None);
    }

    #[test]
    fn router_advertisement_zero_lifetime_clears_router() {
        let router_ll: [u8; 16] = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0, 0, 0xff, 0xfe, 0, 0, 0x02,
        ];
        let prefix: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let pio = pio_option(prefix, 64, 0x40, 3600);
        let sllao = sllao_option(MAC_B.0);
        let mut opts = [0u8; 40];
        opts[0..8].copy_from_slice(&sllao);
        opts[8..40].copy_from_slice(&pio);
        let mut frame = [0u8; 128];
        let len = build_ra(
            &mut frame, MAC_A.0, MAC_B.0, router_ll, 255, 1800, &opts,
        );

        let mut storage = StackStorage::new();
        let mut stack = ManagementStack::new(&mut storage, StackConfig::unconfigured(MAC_A));
        assert!(stack.push_rx_frame(&frame[..len], 100));
        assert_eq!(stack.ra_router(), Some(Ipv6Addr::new(router_ll)));
        let probe = Ipv6Addr::new([
            0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
        ]);
        assert!(stack.routing().lookup_v6(probe).is_some());

        let len = build_ra(&mut frame, MAC_A.0, MAC_B.0, router_ll, 255, 0, &[]);
        assert!(stack.push_rx_frame(&frame[..len], 200));
        assert_eq!(stack.ra_router(), None);
        assert!(stack.routing().lookup_v6(probe).is_none());
    }

    #[test]
    fn link_local_derivation() {
        let addr = link_local_from_mac(MAC_A);
        assert_eq!(addr.0[0..2], [0xfe, 0x80]);
        assert_eq!(addr.0[8..16], [0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x00, 0x01]);
    }

    #[test]
    fn ipv4_arp_and_ping_round_trip() {
        let mut storage_a = StackStorage::new();
        let mut storage_b = StackStorage::new();
        let mut a = ManagementStack::new(&mut storage_a, config_a());
        let mut b = ManagementStack::new(&mut storage_b, config_b());

        a.send_ping_ipv4([10, 0, 0, 2], 0x1234, 7, 100)
            .unwrap();

        let mut reply = None;
        for step in 0..200 {
            let now = 100 + step * 10;
            pump(&mut a, &mut b, now, now as u64);
            if let Some(r) = a.poll_ping_reply(now) {
                reply = Some(r);
                break;
            }
        }
        let reply = reply.expect("expected ping reply");
        assert!(!reply.is_ipv6);
        assert_eq!(reply.src_v4, [10, 0, 0, 2]);
        assert_eq!(reply.ident, 0x1234);
        assert_eq!(reply.seq, 7);

        assert_eq!(
            a.neighbors().lookup_arp(Ipv4Addr([10, 0, 0, 2])),
            Some(MAC_B)
        );
        assert_eq!(
            b.neighbors().lookup_arp(Ipv4Addr([10, 0, 0, 1])),
            Some(MAC_A)
        );
    }

    #[test]
    fn ipv6_ndp_and_ping_round_trip() {
        let mut storage_a = StackStorage::new();
        let mut storage_b = StackStorage::new();
        let mut a = ManagementStack::new(&mut storage_a, config_a());
        let mut b = ManagementStack::new(&mut storage_b, config_b());

        let dst = Ipv6Addr([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        a.send_ping_ipv6(dst.0, 0x2222, 3, 1000).unwrap();

        let mut reply = None;
        for step in 0..200 {
            let now = 1000 + step * 10;
            pump(&mut a, &mut b, now, now as u64);
            if let Some(r) = a.poll_ping_reply(now) {
                reply = Some(r);
                break;
            }
        }
        let reply = reply.expect("expected IPv6 ping reply");
        assert!(reply.is_ipv6);
        assert_eq!(reply.src_v6, dst.0);
        assert_eq!(reply.ident, 0x2222);
        assert_eq!(reply.seq, 3);

        assert_eq!(a.neighbors().lookup_ndp(dst), Some(MAC_B));
        let src = parse_ipv6_cidr("2001:db8::1/64").unwrap().addr;
        assert_eq!(b.neighbors().lookup_ndp(src), Some(MAC_A));
    }

    #[test]
    fn ipv6_link_local_ping_via_proxy() {
        let mut storage_a = StackStorage::new();
        let mut storage_b = StackStorage::new();
        let mut a = ManagementStack::new(&mut storage_a, config_a());
        let mut b = ManagementStack::new(&mut storage_b, config_b());
        let dst = b.link_local_ipv6();
        assert_eq!(a.neighbors().lookup_ndp(dst), None);

        a.send_ping_ipv6(dst.0, 0x3333, 1, 2000).unwrap();
        let mut reply = None;
        for step in 0..200 {
            let now = 2000 + step * 10;
            pump(&mut a, &mut b, now, now as u64);
            if let Some(r) = a.poll_ping_reply(now) {
                reply = Some(r);
                break;
            }
        }
        let reply = reply.expect("expected link-local ping reply");
        assert!(reply.is_ipv6);
        assert_eq!(reply.src_v6, dst.0);
        assert_eq!(a.neighbors().lookup_ndp(dst), Some(MAC_B));
    }

    #[test]
    fn tcp_ssh_listener_ipv6_connection() {
        let mut storage_a = StackStorage::new();
        let mut storage_b = StackStorage::new();
        let mut a = ManagementStack::new(&mut storage_a, config_a());
        let mut b = ManagementStack::new(&mut storage_b, config_b());
        let dst = Ipv6Addr([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        a.ssh_connect_v6(dst.0, SSH_PORT, 40001).unwrap();
        let mut connected = false;
        for step in 0..300 {
            let now = 5000 + step * 10;
            pump(&mut a, &mut b, now, now as u64);
            if a.ssh_is_connected() && b.ssh_is_connected() {
                connected = true;
                break;
            }
        }
        assert!(connected, "IPv6 TCP handshake did not complete");
        let msg = b"v6 ssh";
        assert_eq!(a.ssh_send(msg), msg.len());
        let mut got = [0u8; 16];
        let mut n = 0usize;
        for step in 0..50 {
            let now = 10000 + step * 10;
            pump(&mut a, &mut b, now, now as u64);
            n = b.ssh_recv(&mut got);
            if n == msg.len() {
                break;
            }
        }
        assert_eq!(&got[..n], msg);
    }

    #[test]
    fn tcp_ssh_listener_connection_and_bidirectional_data() {
        let mut storage_a = StackStorage::new();
        let mut storage_b = StackStorage::new();
        let mut a = ManagementStack::new(&mut storage_a, config_a());
        let mut b = ManagementStack::new(&mut storage_b, config_b());

        a.ssh_connect_v4([10, 0, 0, 2], SSH_PORT, 40000).unwrap();

        let mut connected = false;
        for step in 0..300 {
            let now = 3000 + step * 10;
            pump(&mut a, &mut b, now, now as u64);
            if a.ssh_is_connected() && b.ssh_is_connected() {
                connected = true;
                break;
            }
        }
        assert!(connected, "TCP handshake did not complete");

        let request = b"hello ssh server";
        assert_eq!(a.ssh_send(request), request.len());
        let mut got = [0u8; 64];
        let mut n = 0usize;
        for step in 0..50 {
            let now = 10000 + step * 10;
            pump(&mut a, &mut b, now, now as u64);
            n = b.ssh_recv(&mut got);
            if n == request.len() {
                break;
            }
        }
        assert_eq!(&got[..n], request);

        let response = b"hello ssh client, ack";
        assert_eq!(b.ssh_send(response), response.len());
        let mut got2 = [0u8; 64];
        let mut n2 = 0usize;
        for step in 0..50 {
            let now = 20000 + step * 10;
            pump(&mut a, &mut b, now, now as u64);
            n2 = a.ssh_recv(&mut got2);
            if n2 == response.len() {
                break;
            }
        }
        assert_eq!(&got2[..n2], response);

        a.ssh_close();
        pump_steps(&mut a, &mut b, 30000, 30);
        b.ssh_close();
        pump_steps(&mut a, &mut b, 30300, 100);
        // The closed client socket should automatically return to listening.
        // Sending a fresh connection from B proves both listeners are active.
        b.ssh_connect_v4([10, 0, 0, 1], SSH_PORT, 41000).unwrap();
        let mut reconnected = false;
        for step in 0..300 {
            let now = 40000 + step * 10;
            pump(&mut a, &mut b, now, now as u64);
            if a.ssh_is_connected() && b.ssh_is_connected() {
                reconnected = true;
                break;
            }
        }
        assert!(reconnected, "auto re-listen after close did not work");

        // Basic route table accessor smoke test.
        let _ = a.routing();
        let _ = b.neighbors();
        let _ = parse_ipv4("127.0.0.1").unwrap();
    }

    #[test]
    fn ssh_server_accepts_reconnection_after_client_close() {
        let mut storage_client = StackStorage::new();
        let mut storage_server = StackStorage::new();
        let mut client = ManagementStack::new(&mut storage_client, config_a());
        let mut server = ManagementStack::new(&mut storage_server, config_b());

        client
            .ssh_connect_v4([10, 0, 0, 2], SSH_PORT, 40001)
            .unwrap();
        let mut connected = false;
        for step in 0..300 {
            let now = 5000 + step * 10;
            pump(&mut client, &mut server, now, now as u64);
            if client.ssh_is_connected() && server.ssh_is_connected() {
                connected = true;
                break;
            }
        }
        assert!(connected, "initial handshake failed");

        let msg = b"first connection";
        assert_eq!(client.ssh_send(msg), msg.len());
        let mut got = [0u8; 64];
        let mut n = 0usize;
        for step in 0..50 {
            let now = 10000 + step * 10;
            pump(&mut client, &mut server, now, now as u64);
            n = server.ssh_recv(&mut got);
            if n == msg.len() {
                break;
            }
        }
        assert_eq!(&got[..n], msg);
        // Let the server's ACK for the data flush before closing.
        pump_steps(&mut client, &mut server, 15000, 10);

        // Client closes its side (sends FIN). Server must close its side and
        // return to Listening on port 22.
        client.ssh_close();
        pump_steps(&mut client, &mut server, 20000, 50);
        assert!(
            !server.ssh_is_connected(),
            "server did not return to listening after client close"
        );

        // A second client connection from a new ephemeral port must succeed.
        client
            .ssh_connect_v4([10, 0, 0, 2], SSH_PORT, 40002)
            .unwrap();
        let mut reconnected = false;
        for step in 0..300 {
            let now = 30000 + step * 10;
            pump(&mut client, &mut server, now, now as u64);
            if client.ssh_is_connected() && server.ssh_is_connected() {
                reconnected = true;
                break;
            }
        }
        assert!(reconnected, "reconnection after client close failed");

        let msg2 = b"second connection";
        assert_eq!(client.ssh_send(msg2), msg2.len());
        let mut got2 = [0u8; 64];
        let mut n2 = 0usize;
        for step in 0..50 {
            let now = 40000 + step * 10;
            pump(&mut client, &mut server, now, now as u64);
            n2 = server.ssh_recv(&mut got2);
            if n2 == msg2.len() {
                break;
            }
        }
        assert_eq!(&got2[..n2], msg2);
    }

    #[test]
    fn ssh_server_accepts_reconnection_after_server_close() {
        let mut storage_client = StackStorage::new();
        let mut storage_server = StackStorage::new();
        let mut client = ManagementStack::new(&mut storage_client, config_a());
        let mut server = ManagementStack::new(&mut storage_server, config_b());

        client
            .ssh_connect_v4([10, 0, 0, 2], SSH_PORT, 40010)
            .unwrap();
        let mut connected = false;
        for step in 0..300 {
            let now = 5000 + step * 10;
            pump(&mut client, &mut server, now, now as u64);
            if client.ssh_is_connected() && server.ssh_is_connected() {
                connected = true;
                break;
            }
        }
        assert!(connected, "initial handshake failed");

        // Server initiates close. The single listener socket must not remain
        // stuck in TimeWait for 2*MSL.
        server.ssh_close();
        pump_steps(&mut client, &mut server, 20000, 100);
        assert!(
            !server.ssh_is_connected(),
            "server did not return to listening after server close"
        );

        client
            .ssh_connect_v4([10, 0, 0, 2], SSH_PORT, 40011)
            .unwrap();
        let mut reconnected = false;
        for step in 0..300 {
            let now = 30000 + step * 10;
            pump(&mut client, &mut server, now, now as u64);
            if client.ssh_is_connected() && server.ssh_is_connected() {
                reconnected = true;
                break;
            }
        }
        assert!(reconnected, "reconnection after server close failed");

        let msg = b"after server close";
        assert_eq!(client.ssh_send(msg), msg.len());
        let mut got = [0u8; 64];
        let mut n = 0usize;
        for step in 0..50 {
            let now = 40000 + step * 10;
            pump(&mut client, &mut server, now, now as u64);
            n = server.ssh_recv(&mut got);
            if n == msg.len() {
                break;
            }
        }
        assert_eq!(&got[..n], msg);
    }
}
