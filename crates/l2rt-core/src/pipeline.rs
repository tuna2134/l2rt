//! Multi-core L2 Tunnel Router data-plane pipeline for `no_std` environments.
//!
//! The pipeline combines:
//! - a fixed-size L2 learning bridge,
//! - TCP MSS clamping,
//! - EtherIP over IPv6 encapsulation/decapsulation,
//! - IPv6 fragmentation/reassembly,
//! - lock-free SPSC queues and per-worker contexts for multi-core forwarding.

use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use crate::bridge::{L2Bridge, MAX_BRIDGE_PORTS};
use crate::etherip::{self, EtherIpTunnelConfig};
use crate::fragment::{
    self, ReassemblyTable, MAX_FRAGMENTS_PER_PACKET,
};
use crate::mss;
use crate::types::{
    PacketBuf, PortId, RouterError, ETHERTYPE_IPV6, ETH_HEADER_LEN, IPPROTO_IPV6_FRAG,
    IPV6_HEADER_LEN,
};

/// Maximum number of router ports (LAN and tunnel).
pub const MAX_ROUTER_PORTS: usize = 16;

/// Maximum number of egress packets emitted by a single `process_packet` call.
pub const MAX_TX_BATCH: usize = 32;

/// Simple spinlock suitable for bare-metal multi-core synchronization.
///
/// The lock uses an `AtomicBool` flag and `core::hint::spin_loop()`. It is
/// unsafe to use it from interrupt context unless interrupts are disabled
/// around critical sections.
pub struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: access to `data` is serialized by the `locked` flag. `T: Send`
// ensures it is sound to move/shared values between cores.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    /// Create a new unlocked spinlock containing `value`.
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    /// Acquire the lock, spinning until it is available.
    #[inline]
    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        loop {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return SpinLockGuard { lock: self };
            }
            while self.locked.load(Ordering::Relaxed) {
                spin_loop();
            }
        }
    }

    /// Try to acquire the lock without spinning.
    #[inline]
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(SpinLockGuard { lock: self })
        } else {
            None
        }
    }

    /// Consume the lock and return the protected value.
    #[inline]
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }

    /// Get a mutable reference without locking (requires exclusive access).
    #[inline]
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

/// RAII guard returned by [`SpinLock::lock`].
pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: the guard holds the lock, so no other mutable reference to
        // `data` exists.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds the lock, so no other reference to `data`
        // exists.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

/// Unit of work transferred from an RX queue to a worker core.
#[derive(Debug, Clone, Copy)]
pub struct PacketWork {
    pub ingress_port: PortId,
    pub packet: PacketBuf,
    pub tick: u64,
}

/// Align a value to a 64-byte cache line to avoid false sharing between cores.
#[repr(align(64))]
pub struct CachePadded<T>(pub T);

/// Lock-free single-producer single-consumer ring buffer of [`PacketWork`].
///
/// `head` is owned by the producer and `tail` is owned by the consumer. Both
/// are monotonically increasing counters; slot indices are taken modulo `N`.
/// The two counters live on separate cache lines to eliminate false sharing.
pub struct SpscRing<const N: usize> {
    slots: UnsafeCell<[MaybeUninit<PacketWork>; N]>,
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
}

// SAFETY: the producer only writes the slot at `head % N` and publishes it with
// a Release store to `head`; the consumer only reads the slot at `tail % N`
// after an Acquire load of `head`, and publishes the free slot with a Release
// store to `tail`. Therefore the producer and consumer never access the same
// slot concurrently.
unsafe impl<const N: usize> Sync for SpscRing<N> {}

impl<const N: usize> SpscRing<N> {
    /// Create an empty ring buffer.
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: UnsafeCell::new([const { MaybeUninit::uninit() }; N]),
            head: CachePadded(AtomicUsize::new(0)),
            tail: CachePadded(AtomicUsize::new(0)),
        }
    }

    /// Push an item from the producer side.
    ///
    /// Returns `Err(item)` when the ring is full. This is `no_std` and never
    /// allocates.
    #[inline]
    pub fn push(&self, item: PacketWork) -> Result<(), PacketWork> {
        if N == 0 {
            return Err(item);
        }
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.tail.0.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= N {
            return Err(item);
        }

        let index = head % N;
        // SAFETY: the ring is not full, so this slot is free. Use raw pointer
        // indexing so we never materialize a &mut reference to the whole array
        // while the consumer reads another slot.
        unsafe {
            let base = self.slots.get() as *mut MaybeUninit<PacketWork>;
            base.add(index).write(MaybeUninit::new(item));
        }
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Push as many items as fit, publishing them with a single Release store.
    ///
    /// Returns the number of items pushed.
    pub fn push_batch(&self, items: &[PacketWork]) -> usize {
        if N == 0 || items.is_empty() {
            return 0;
        }
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.tail.0.load(Ordering::Acquire);
        let used = head.wrapping_sub(tail);
        if used >= N {
            return 0;
        }
        let free = N - used;
        let count = items.len().min(free);
        if count == 0 {
            return 0;
        }

        // SAFETY: these slots are free (as published by the consumer's tail
        // store) and the single producer owns them. The Release store to head
        // below publishes all writes before the consumer can observe them.
        unsafe {
            let base = self.slots.get() as *mut MaybeUninit<PacketWork>;
            for (i, item) in items.iter().take(count).enumerate() {
                let index = head.wrapping_add(i) % N;
                base.add(index).write(MaybeUninit::new(*item));
            }
        }
        self.head
            .0
            .store(head.wrapping_add(count), Ordering::Release);
        count
    }

    /// Pop an item from the consumer side, or `None` when empty.
    #[inline]
    pub fn pop(&self) -> Option<PacketWork> {
        if N == 0 {
            return None;
        }
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        if tail == head {
            return None;
        }

        let index = tail % N;
        // SAFETY: `tail != head` and the Release/Acquire pair on `head`
        // guarantees the producer has initialized this slot. Use raw pointer
        // indexing to avoid aliasing with concurrent producer writes.
        let item = unsafe {
            let base = self.slots.get() as *const MaybeUninit<PacketWork>;
            base.add(index).read().assume_init()
        };
        self.tail.0.store(tail.wrapping_add(1), Ordering::Release);
        Some(item)
    }

    /// Pop up to `out.len()` items, publishing slots with a single Release store.
    ///
    /// Returns the number of items popped.
    pub fn pop_batch(&self, out: &mut [PacketWork]) -> usize {
        if N == 0 || out.is_empty() {
            return 0;
        }
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        let available = head.wrapping_sub(tail);
        if available == 0 {
            return 0;
        }
        let count = available.min(N).min(out.len());
        if count == 0 {
            return 0;
        }

        // SAFETY: the producer published all `count` slots with its Release
        // store to head, which pairs with our Acquire load above. The single
        // consumer owns these slots until the Release store to tail below.
        unsafe {
            let base = self.slots.get() as *const MaybeUninit<PacketWork>;
            for (i, slot) in out.iter_mut().take(count).enumerate() {
                let index = tail.wrapping_add(i) % N;
                *slot = base.add(index).read().assume_init();
            }
        }
        self.tail
            .0
            .store(tail.wrapping_add(count), Ordering::Release);
        count
    }

    /// Number of queued items.
    #[inline]
    pub fn len(&self) -> usize {
        let head = self.head.0.load(Ordering::Acquire);
        let tail = self.tail.0.load(Ordering::Acquire);
        let len = head.wrapping_sub(tail);
        if len > N { 0 } else { len }
    }

    /// Return true if the ring currently contains no items.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<const N: usize> Default for SpscRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;
const FNV_PRIME: u32 = 0x0100_0193;

#[inline]
fn fnv1a(mut hash: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[inline]
fn finalize_hash(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x7feb_352d);
    h ^= h >> 15;
    h = h.wrapping_mul(0x846c_a68b);
    h ^ (h >> 16)
}

/// Hash an Ethernet frame to a flow hash for RSS / worker-core selection.
///
/// For IPv6 frames (EtherType `0x86DD`) only the source and destination IPv6
/// addresses are hashed. All fragments (and the reassembled packet) of an IPv6
/// packet therefore always map to the same worker core. For all other frames,
/// the destination MAC, source MAC, and EtherType are hashed.
pub fn flow_hash(eth_frame: &[u8]) -> u32 {
    if eth_frame.len() >= ETH_HEADER_LEN
        && u16::from_be_bytes([eth_frame[12], eth_frame[13]]) == ETHERTYPE_IPV6
        && eth_frame.len() >= ETH_HEADER_LEN + IPV6_HEADER_LEN
    {
        let ipv6 = &eth_frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV6_HEADER_LEN];
        let h = fnv1a(FNV_OFFSET_BASIS, &ipv6[8..24]);
        let h = fnv1a(h, &ipv6[24..40]);
        return finalize_hash(h);
    }

    let header_len = eth_frame.len().min(ETH_HEADER_LEN);
    finalize_hash(fnv1a(FNV_OFFSET_BASIS, &eth_frame[..header_len]))
}

/// Select a worker core index in `0..num_workers` from an Ethernet frame.
#[inline]
pub fn select_worker(eth_frame: &[u8], num_workers: usize) -> usize {
    if num_workers == 0 {
        return 0;
    }
    (flow_hash(eth_frame) as usize) % num_workers
}

/// Kind of a router port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    Lan,
    EtherIpTunnel(EtherIpTunnelConfig),
}

/// Pipeline configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterConfig {
    pub max_mss: u16,
    pub tunnel_mtu: usize,
    pub fdb_aging_ticks: u64,
    pub reassembly_timeout_ticks: u64,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            max_mss: 1460,
            tunnel_mtu: 1280,
            fdb_aging_ticks: 300,
            reassembly_timeout_ticks: 1000,
        }
    }
}

/// A packet scheduled for transmission on an egress port.
#[derive(Debug, Clone, Copy, Default)]
pub struct TxPacket {
    pub egress_port: PortId,
    pub packet: PacketBuf,
}

/// Per-worker statistics counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkerStats {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub encapsulated: u64,
    pub decapsulated: u64,
    pub fragmented: u64,
    pub reassembled: u64,
    pub mss_clamped: u64,
    pub dropped: u64,
}

type PortEntry = Option<(PortId, PortKind)>;

/// Shared state accessed by all worker cores.
pub struct SharedRouterState {
    pub config: RouterConfig,
    pub bridge: SpinLock<L2Bridge>,
    port_kinds: SpinLock<[PortEntry; MAX_ROUTER_PORTS]>,
    pub next_frag_id: AtomicU32,
}

impl SharedRouterState {
    /// Create shared router state with the given configuration.
    pub const fn new(config: RouterConfig) -> Self {
        Self {
            config,
            bridge: SpinLock::new(L2Bridge::new(config.fdb_aging_ticks)),
            port_kinds: SpinLock::new([None; MAX_ROUTER_PORTS]),
            next_frag_id: AtomicU32::new(1),
        }
    }

    fn register_port(&self, port: PortId, kind: PortKind) -> Result<(), RouterError> {
        let mut ports = self.port_kinds.lock();
        let mut existing = None;
        let mut free = None;
        for (i, slot) in ports.iter().enumerate() {
            match slot {
                Some((p, _)) if *p == port => {
                    existing = Some(i);
                    break;
                }
                None if free.is_none() => free = Some(i),
                _ => {}
            }
        }
        let slot_index = match existing.or(free) {
            Some(i) => i,
            None => return Err(RouterError::BufferFull),
        };
        self.bridge.lock().add_port(port)?;
        ports[slot_index] = Some((port, kind));
        Ok(())
    }

    /// Register a LAN port.
    pub fn add_lan_port(&self, port: PortId) -> Result<(), RouterError> {
        self.register_port(port, PortKind::Lan)
    }

    /// Register an EtherIP tunnel port.
    pub fn add_tunnel_port(
        &self,
        port: PortId,
        cfg: EtherIpTunnelConfig,
    ) -> Result<(), RouterError> {
        self.register_port(port, PortKind::EtherIpTunnel(cfg))
    }

    /// Look up the kind/configuration of a registered port.
    pub fn port_kind(&self, port: PortId) -> Option<PortKind> {
        let ports = self.port_kinds.lock();
        for slot in ports.iter() {
            if let Some((p, kind)) = slot {
                if *p == port {
                    return Some(*kind);
                }
            }
        }
        None
    }

    /// Allocate the next IPv6 fragment identification value.
    #[inline]
    pub fn next_frag_id(&self) -> u32 {
        self.next_frag_id.fetch_add(1, Ordering::Relaxed)
    }
}

/// Per-CPU worker state. Each worker owns its reassembly table and counters.
pub struct WorkerContext {
    pub worker_id: usize,
    pub reassembly: ReassemblyTable,
    pub stats: WorkerStats,
}

impl WorkerContext {
    /// Create a worker context with the given reassembly timeout.
    pub const fn new(worker_id: usize, reassembly_timeout_ticks: u64) -> Self {
        Self {
            worker_id,
            reassembly: ReassemblyTable::new(reassembly_timeout_ticks),
            stats: WorkerStats {
                rx_packets: 0,
                tx_packets: 0,
                encapsulated: 0,
                decapsulated: 0,
                fragmented: 0,
                reassembled: 0,
                mss_clamped: 0,
                dropped: 0,
            },
        }
    }

    /// Create a worker context using the shared router's reassembly timeout.
    pub fn for_router(worker_id: usize, shared: &SharedRouterState) -> Self {
        Self::new(worker_id, shared.config.reassembly_timeout_ticks)
    }

    /// Process one Ethernet frame received on `ingress_port`.
    ///
    /// Emitted packets are written into `tx_out` and the number of emitted
    /// packets is returned. A tunnel fragment that is still awaiting
    /// reassembly completes successfully with zero transmitted packets.
    pub fn process_packet(
        &mut self,
        shared: &SharedRouterState,
        ingress_port: PortId,
        frame: &[u8],
        now_tick: u64,
        tx_out: &mut [TxPacket; MAX_TX_BATCH],
    ) -> Result<usize, RouterError> {
        self.stats.rx_packets += 1;
        match self.process_frame_inner(
            shared,
            ingress_port,
            frame,
            now_tick,
            &mut tx_out[..],
        ) {
            Ok(count) => {
                self.stats.tx_packets += count as u64;
                Ok(count)
            }
            Err(err) => {
                self.stats.dropped += 1;
                Err(err)
            }
        }
    }

    /// Process a burst of queued packets, emitting into `tx_out`.
    ///
    /// Packets that cannot be processed (or whose output does not fit) are
    /// counted as dropped while the rest of the burst continues. Returns the
    /// total number of tx packets emitted.
    pub fn process_batch(
        &mut self,
        shared: &SharedRouterState,
        works: &[PacketWork],
        tx_out: &mut [TxPacket],
    ) -> usize {
        let mut total = 0usize;
        for work in works {
            self.stats.rx_packets += 1;
            match self.process_work_inner(shared, work, &mut tx_out[total..]) {
                Ok(count) => {
                    self.stats.tx_packets += count as u64;
                    total += count;
                }
                Err(_) => {
                    self.stats.dropped += 1;
                }
            }
        }
        total
    }

    fn process_frame_inner(
        &mut self,
        shared: &SharedRouterState,
        ingress_port: PortId,
        frame: &[u8],
        now_tick: u64,
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        let kind = shared
            .port_kind(ingress_port)
            .ok_or(RouterError::InvalidEtherType)?;

        match kind {
            PortKind::Lan => {
                let packet = PacketBuf::from_slice(frame)?;
                self.process_lan_packet(shared, ingress_port, packet, now_tick, tx_out)
            }
            PortKind::EtherIpTunnel(cfg) => {
                self.process_tunnel_frame(shared, ingress_port, cfg, frame, now_tick, tx_out)
            }
        }
    }

    fn process_work_inner(
        &mut self,
        shared: &SharedRouterState,
        work: &PacketWork,
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        let kind = shared
            .port_kind(work.ingress_port)
            .ok_or(RouterError::InvalidEtherType)?;

        match kind {
            PortKind::Lan => {
                // The work item already owns a PacketBuf, avoid an extra copy.
                self.process_lan_packet(
                    shared,
                    work.ingress_port,
                    work.packet,
                    work.tick,
                    tx_out,
                )
            }
            PortKind::EtherIpTunnel(cfg) => self.process_tunnel_frame(
                shared,
                work.ingress_port,
                cfg,
                work.packet.as_slice(),
                work.tick,
                tx_out,
            ),
        }
    }

    fn process_lan_packet(
        &mut self,
        shared: &SharedRouterState,
        ingress_port: PortId,
        mut packet: PacketBuf,
        now_tick: u64,
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        if mss::clamp_tcp_mss_in_eth_frame(packet.as_mut_slice(), shared.config.max_mss)? {
            self.stats.mss_clamped += 1;
        }
        self.forward_packet(shared, ingress_port, packet, now_tick, tx_out)
    }

    fn process_tunnel_frame(
        &mut self,
        shared: &SharedRouterState,
        ingress_port: PortId,
        cfg: EtherIpTunnelConfig,
        frame: &[u8],
        now_tick: u64,
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        if frame.len() < ETH_HEADER_LEN {
            return Err(RouterError::PacketTooShort);
        }
        let ether_type = u16::from_be_bytes([frame[12], frame[13]]);
        if ether_type != ETHERTYPE_IPV6 {
            return Err(RouterError::InvalidEtherType);
        }

        let ipv6_slice = &frame[ETH_HEADER_LEN..];
        let was_fragmented = ipv6_slice.len() > 6 && ipv6_slice[6] == IPPROTO_IPV6_FRAG;

        let complete = match self.reassembly.insert_fragment(ipv6_slice, now_tick)? {
            Some(packet) => packet,
            None => return Ok(0),
        };
        if was_fragmented {
            self.stats.reassembled += 1;
        }

        let decapsulated = etherip::decapsulate_ipv6_packet(
            complete.as_slice(),
            Some(cfg.local_ipv6),
            Some(cfg.remote_ipv6),
        )?;
        self.stats.decapsulated += 1;

        let mut inner = PacketBuf::from_slice(decapsulated.inner_frame)?;
        if mss::clamp_tcp_mss_in_eth_frame(inner.as_mut_slice(), shared.config.max_mss)? {
            self.stats.mss_clamped += 1;
        }

        self.forward_packet(shared, ingress_port, inner, now_tick, tx_out)
    }

    fn forward_packet(
        &mut self,
        shared: &SharedRouterState,
        ingress_port: PortId,
        packet: PacketBuf,
        now_tick: u64,
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        let mut egress_ports = [PortId(0); MAX_BRIDGE_PORTS];
        let egress_count = {
            let mut bridge = shared.bridge.lock();
            let decision = bridge.process_frame(ingress_port, packet.as_slice(), now_tick)?;
            bridge.egress_ports(ingress_port, decision, &mut egress_ports)
        };

        let mut out_count = 0usize;
        for &egress_port in egress_ports.iter().take(egress_count) {
            let kind = match shared.port_kind(egress_port) {
                Some(kind) => kind,
                None => continue,
            };

            match kind {
                PortKind::Lan => {
                    if out_count >= tx_out.len() {
                        return Err(RouterError::BufferFull);
                    }
                    tx_out[out_count] = TxPacket {
                        egress_port,
                        packet,
                    };
                    out_count += 1;
                }
                PortKind::EtherIpTunnel(cfg) => {
                    let encapsulated = etherip::encapsulate_ipv6(packet.as_slice(), &cfg)?;
                    self.stats.encapsulated += 1;

                    let outer_ipv6_len = encapsulated.len.saturating_sub(ETH_HEADER_LEN);
                    if outer_ipv6_len > shared.config.tunnel_mtu {
                        let mut fragments = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
                        let count = fragment::fragment_eth_ipv6_frame(
                            encapsulated.as_slice(),
                            shared.config.tunnel_mtu,
                            shared.next_frag_id(),
                            &mut fragments,
                        )?;
                        self.stats.fragmented += 1;
                        for fragment in fragments.iter().take(count) {
                            if out_count >= tx_out.len() {
                                return Err(RouterError::BufferFull);
                            }
                            tx_out[out_count] = TxPacket {
                                egress_port,
                                packet: *fragment,
                            };
                            out_count += 1;
                        }
                    } else {
                        if out_count >= tx_out.len() {
                            return Err(RouterError::BufferFull);
                        }
                        tx_out[out_count] = TxPacket {
                            egress_port,
                            packet: encapsulated,
                        };
                        out_count += 1;
                    }
                }
            }
        }
        Ok(out_count)
    }
}

// Ensure the shared state can actually be shared across cores.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SpinLock<L2Bridge>>();
    assert_send_sync::<SharedRouterState>();
    assert_send_sync::<SpscRing<8>>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum;
    use crate::types::{
        Ipv6Addr, MacAddr, ETHERTYPE_IPV4, IPPROTO_TCP, MAX_PACKET_SIZE,
    };

    const LAN_A: PortId = PortId(1);
    const TUN_A: PortId = PortId(2);
    const TUN_B: PortId = PortId(1);
    const LAN_B: PortId = PortId(2);

    const HOST_A_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x0A]);
    const HOST_B_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x0B]);

    const ROUTER_A_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0xA1]);
    const ROUTER_B_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0xB2]);
    const ROUTER_A_IP: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    const ROUTER_B_IP: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);

    fn tunnel_a_to_b() -> EtherIpTunnelConfig {
        EtherIpTunnelConfig::new(ROUTER_A_IP, ROUTER_B_IP, ROUTER_A_MAC, ROUTER_B_MAC)
    }

    fn tunnel_b_to_a() -> EtherIpTunnelConfig {
        EtherIpTunnelConfig::new(ROUTER_B_IP, ROUTER_A_IP, ROUTER_B_MAC, ROUTER_A_MAC)
    }

    fn build_ipv4_tcp_syn_frame(mss: u16, payload_len: usize) -> std::vec::Vec<u8> {
        let tcp_header_len = 24usize; // 20-byte header + 4-byte MSS option.
        let ip_len = 20usize;
        let mut frame =
            std::vec![0u8; ETH_HEADER_LEN + ip_len + tcp_header_len + payload_len];

        frame[0..6].copy_from_slice(&HOST_B_MAC.0);
        frame[6..12].copy_from_slice(&HOST_A_MAC.0);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

        let src_ip = [10u8, 0, 0, 1];
        let dst_ip = [10u8, 0, 0, 2];
        {
            let ip = &mut frame[ETH_HEADER_LEN..ETH_HEADER_LEN + ip_len];
            ip[0] = 0x45;
            ip[1] = 0;
            let total_len = (ip_len + tcp_header_len + payload_len) as u16;
            ip[2..4].copy_from_slice(&total_len.to_be_bytes());
            ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
            ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            ip[8] = 64;
            ip[9] = IPPROTO_TCP;
            ip[12..16].copy_from_slice(&src_ip);
            ip[16..20].copy_from_slice(&dst_ip);
            let csum = checksum::ipv4_header_checksum(ip);
            ip[10..12].copy_from_slice(&csum.to_be_bytes());
        }

        let tcp_off = ETH_HEADER_LEN + ip_len;
        {
            let tcp = &mut frame[tcp_off..];
            tcp[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
            tcp[2..4].copy_from_slice(&0x5678u16.to_be_bytes());
            tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
            tcp[8..12].copy_from_slice(&0u32.to_be_bytes());
            tcp[12] = 0x60; // data offset = 6 (24 bytes)
            tcp[13] = 0x02; // SYN
            tcp[14..16].copy_from_slice(&0x7210u16.to_be_bytes());
            tcp[16..18].copy_from_slice(&0u16.to_be_bytes());
            tcp[18..20].copy_from_slice(&0u16.to_be_bytes());
            tcp[20] = 2; // MSS option kind
            tcp[21] = 4; // MSS option length
            tcp[22..24].copy_from_slice(&mss.to_be_bytes());
            for (i, byte) in tcp[24..].iter_mut().enumerate() {
                *byte = (i % 251) as u8;
            }
            let csum = checksum::tcp_checksum_ipv4(src_ip, dst_ip, tcp);
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        }

        frame
    }

    fn build_ipv6_flow_frame(flow: u32, seq: u32) -> std::vec::Vec<u8> {
        let src = Ipv6Addr::from_segments([
            0x2001,
            0xdb8,
            0,
            0,
            0,
            0,
            (flow >> 16) as u16,
            (flow & 0xFFFF) as u16 + 1,
        ]);
        let dst = Ipv6Addr::from_segments([
            0x2001,
            0xdb8,
            0,
            0,
            0,
            0,
            (flow >> 16) as u16,
            (flow & 0xFFFF) as u16 + 2,
        ]);
        let payload_len = 16usize;
        let mut frame = std::vec![0u8; ETH_HEADER_LEN + IPV6_HEADER_LEN + payload_len];
        frame[0..6].copy_from_slice(&MacAddr::BROADCAST.0);
        frame[6..12].copy_from_slice(&HOST_A_MAC.0);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

        let ipv6 = &mut frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV6_HEADER_LEN];
        ipv6[0] = 0x60;
        ipv6[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        ipv6[6] = 17; // UDP: ignored by MSS clamping.
        ipv6[7] = 64;
        ipv6[8..24].copy_from_slice(&src.0);
        ipv6[24..40].copy_from_slice(&dst.0);

        let payload = &mut frame[ETH_HEADER_LEN + IPV6_HEADER_LEN..];
        payload[0..4].copy_from_slice(&seq.to_be_bytes());
        payload[4..8].copy_from_slice(&flow.to_be_bytes());
        frame
    }

    fn work(port: PortId, frame: &[u8], tick: u64) -> PacketWork {
        PacketWork {
            ingress_port: port,
            packet: PacketBuf::from_slice(frame).unwrap(),
            tick,
        }
    }

    #[test]
    fn spinlock_mutual_exclusion_and_try_lock() {
        let lock = SpinLock::new(41u32);
        assert!(lock.try_lock().is_some());
        {
            let mut guard = lock.lock();
            *guard += 1;
            assert!(lock.try_lock().is_none());
        }
        assert_eq!(*lock.lock(), 42);
        assert!(lock.try_lock().is_some());
    }

    #[test]
    fn spsc_ring_fifo_full_empty_and_wraparound() {
        let ring: SpscRing<4> = SpscRing::new();
        assert!(ring.is_empty());
        assert_eq!(ring.len(), 0);
        assert!(ring.pop().is_none());

        let frame = build_ipv6_flow_frame(0, 0);
        for i in 0..4u64 {
            assert!(ring.push(work(LAN_A, &frame, i)).is_ok());
        }
        assert_eq!(ring.len(), 4);
        assert!(!ring.is_empty());
        let extra = work(LAN_A, &frame, 99);
        assert!(ring.push(extra).is_err());

        for i in 0..4u64 {
            let item = ring.pop().expect("item present");
            assert_eq!(item.tick, i);
        }
        assert!(ring.pop().is_none());
        assert_eq!(ring.len(), 0);

        // Exercise wraparound many times.
        for round in 0..20u64 {
            let sent = work(LAN_A, &frame, round);
            ring.push(sent).unwrap();
            let got = ring.pop().unwrap();
            assert_eq!(got.tick, round);
        }
    }

    #[test]
    fn flow_hash_ipv6_depends_only_on_addresses_and_is_fragment_stable() {
        let flow = 7u32;
        let a = build_ipv6_flow_frame(flow, 1);
        let b = build_ipv6_flow_frame(flow, 999);
        assert_eq!(flow_hash(&a), flow_hash(&b));
        assert_eq!(select_worker(&a, 7), select_worker(&b, 7));

        let other = build_ipv6_flow_frame(flow + 1, 1);
        assert_ne!(flow_hash(&a), flow_hash(&other));

        // Fragment a large IPv6/Ethernet frame and make sure all fragments map
        // to the same worker.
        let src = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10]);
        let dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20]);
        let payload_len = 1500usize;
        let mut frame = std::vec![0u8; ETH_HEADER_LEN + IPV6_HEADER_LEN + payload_len];
        frame[0..6].copy_from_slice(&ROUTER_B_MAC.0);
        frame[6..12].copy_from_slice(&ROUTER_A_MAC.0);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
        {
            let ipv6 = &mut frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV6_HEADER_LEN];
            ipv6[0] = 0x60;
            ipv6[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            ipv6[6] = 97; // EtherIP
            ipv6[7] = 64;
            ipv6[8..24].copy_from_slice(&src.0);
            ipv6[24..40].copy_from_slice(&dst.0);
        }
        for (i, byte) in frame[ETH_HEADER_LEN + IPV6_HEADER_LEN..]
            .iter_mut()
            .enumerate()
        {
            *byte = (i % 251) as u8;
        }

        let mut fragments = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
        let count =
            fragment::fragment_eth_ipv6_frame(&frame, 1280, 0xCAFE_BABE, &mut fragments).unwrap();
        assert!(count > 1);
        let expected_hash = flow_hash(fragments[0].as_slice());
        let expected_worker = select_worker(fragments[0].as_slice(), 4);
        for fragment in fragments.iter().take(count) {
            assert_eq!(flow_hash(fragment.as_slice()), expected_hash);
            assert_eq!(select_worker(fragment.as_slice(), 4), expected_worker);
        }
        // Reassembling removes the fragment header but still preserves the flow.
        assert_eq!(flow_hash(&frame), expected_hash);
    }

    #[test]
    fn flow_hash_non_ipv6_uses_mac_header_and_ignores_payload() {
        let mut frame = std::vec![0u8; ETH_HEADER_LEN + 32];
        frame[0..6].copy_from_slice(&HOST_B_MAC.0);
        frame[6..12].copy_from_slice(&HOST_A_MAC.0);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let h0 = flow_hash(&frame);
        frame[ETH_HEADER_LEN..].fill(0xAA);
        assert_eq!(flow_hash(&frame), h0);

        frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert_ne!(flow_hash(&frame), h0);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        frame[0] ^= 0x01;
        assert_ne!(flow_hash(&frame), h0);
        assert_eq!(select_worker(&frame, 0), 0);
        assert!(select_worker(&frame, 4) < 4);
    }

    #[test]
    fn end_to_end_lan_tunnel_fragment_reassemble_lan() {
        let config_a = RouterConfig {
            max_mss: 1360,
            tunnel_mtu: 1280,
            fdb_aging_ticks: 300,
            reassembly_timeout_ticks: 1000,
        };
        let config_b = RouterConfig {
            max_mss: 1360,
            tunnel_mtu: 1280,
            fdb_aging_ticks: 300,
            reassembly_timeout_ticks: 1000,
        };

        let shared_a = SharedRouterState::new(config_a);
        let shared_b = SharedRouterState::new(config_b);
        shared_a.add_lan_port(LAN_A).unwrap();
        shared_a
            .add_tunnel_port(TUN_A, tunnel_a_to_b())
            .unwrap();
        shared_b
            .add_tunnel_port(TUN_B, tunnel_b_to_a())
            .unwrap();
        shared_b.add_lan_port(LAN_B).unwrap();

        let mut worker_a = WorkerContext::for_router(0, &shared_a);
        let mut worker_b = WorkerContext::for_router(0, &shared_b);
        let mut tx_a = [TxPacket::default(); MAX_TX_BATCH];
        let mut tx_b = [TxPacket::default(); MAX_TX_BATCH];

        // Build an IPv4 TCP SYN with MSS 1460 and a large payload so that the
        // encapsulated outer IPv6 packet exceeds the 1280-byte tunnel MTU.
        let original = build_ipv4_tcp_syn_frame(1460, 1400);

        let emitted_a = worker_a
            .process_packet(&shared_a, LAN_A, &original, 1, &mut tx_a)
            .unwrap();
        assert!(emitted_a >= 2, "expected fragmentation, got {emitted_a}");
        assert_eq!(worker_a.stats.rx_packets, 1);
        assert_eq!(worker_a.stats.mss_clamped, 1);
        assert_eq!(worker_a.stats.encapsulated, 1);
        assert_eq!(worker_a.stats.fragmented, 1);
        assert_eq!(worker_a.stats.tx_packets, emitted_a as u64);
        assert_eq!(worker_a.stats.dropped, 0);

        let mut delivered: std::vec::Vec<std::vec::Vec<u8>> = std::vec::Vec::new();
        for (i, tx) in tx_a.iter().take(emitted_a).enumerate() {
            assert_eq!(tx.egress_port, TUN_A);
            let emitted_b = worker_b
                .process_packet(
                    &shared_b,
                    TUN_B,
                    tx.packet.as_slice(),
                    10 + i as u64,
                    &mut tx_b,
                )
                .unwrap();
            if i + 1 < emitted_a {
                assert_eq!(emitted_b, 0, "reassembly should still be waiting");
            }
            for out in tx_b.iter().take(emitted_b) {
                assert_eq!(out.egress_port, LAN_B);
                delivered.push(out.packet.as_slice().to_vec());
            }
        }

        assert_eq!(delivered.len(), 1);
        assert_eq!(worker_b.stats.rx_packets, emitted_a as u64);
        assert_eq!(worker_b.stats.reassembled, 1);
        assert_eq!(worker_b.stats.decapsulated, 1);
        assert_eq!(worker_b.stats.mss_clamped, 0);
        assert_eq!(worker_b.stats.tx_packets, 1);
        assert_eq!(worker_b.stats.dropped, 0);

        // The delivered frame must be the original frame with only the MSS
        // option clamped (and its TCP checksum updated).
        let mut expected = original.clone();
        assert_eq!(
            mss::clamp_tcp_mss_in_eth_frame(&mut expected, config_a.max_mss),
            Ok(true)
        );
        assert_eq!(delivered[0], expected);

        let tcp_off = ETH_HEADER_LEN + 20;
        assert_eq!(
            u16::from_be_bytes([delivered[0][tcp_off + 22], delivered[0][tcp_off + 23]]),
            1360
        );
    }

    #[test]
    fn tunnel_ingress_rejects_bad_frames_and_errors_are_dropped() {
        let config = RouterConfig {
            max_mss: 1460,
            tunnel_mtu: 1280,
            fdb_aging_ticks: 300,
            reassembly_timeout_ticks: 100,
        };
        let shared = SharedRouterState::new(config);
        shared
            .add_tunnel_port(TUN_B, tunnel_b_to_a())
            .unwrap();
        shared.add_lan_port(LAN_B).unwrap();
        let mut worker = WorkerContext::for_router(0, &shared);
        let mut tx = [TxPacket::default(); MAX_TX_BATCH];

        // Too-short frame.
        assert_eq!(
            worker.process_packet(&shared, TUN_B, &[0u8; ETH_HEADER_LEN - 1], 1, &mut tx),
            Err(RouterError::PacketTooShort)
        );
        // Wrong EtherType.
        let mut bad_eth = std::vec![0u8; ETH_HEADER_LEN + IPV6_HEADER_LEN];
        bad_eth[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        assert_eq!(
            worker.process_packet(&shared, TUN_B, &bad_eth, 2, &mut tx),
            Err(RouterError::InvalidEtherType)
        );
        // Correct EtherType, but truncated IPv6 header.
        bad_eth[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
        assert_eq!(
            worker.process_packet(
                &shared,
                TUN_B,
                &bad_eth[..ETH_HEADER_LEN + 4],
                3,
                &mut tx
            ),
            Err(RouterError::PacketTooShort)
        );
        assert_eq!(worker.stats.rx_packets, 3);
        assert_eq!(worker.stats.dropped, 3);
        assert_eq!(worker.stats.tx_packets, 0);
    }

    #[test]
    fn lan_broadcast_floods_and_non_syn_passes_through() {
        let config = RouterConfig {
            max_mss: 1400,
            tunnel_mtu: 1500,
            fdb_aging_ticks: 100,
            reassembly_timeout_ticks: 100,
        };
        let shared = SharedRouterState::new(config);
        let port1 = PortId(1);
        let port2 = PortId(2);
        let port3 = PortId(3);
        shared.add_lan_port(port1).unwrap();
        shared.add_lan_port(port2).unwrap();
        shared.add_lan_port(port3).unwrap();

        let mut worker = WorkerContext::for_router(0, &shared);
        let mut tx = [TxPacket::default(); MAX_TX_BATCH];
        let frame = build_ipv4_tcp_syn_frame(1460, 20);

        let n = worker
            .process_packet(&shared, port1, &frame, 5, &mut tx)
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(worker.stats.mss_clamped, 1);
        assert_eq!(tx[0].egress_port, port2);
        assert_eq!(tx[1].egress_port, port3);
        let mut expected = frame.clone();
        assert_eq!(
            mss::clamp_tcp_mss_in_eth_frame(&mut expected, config.max_mss),
            Ok(true)
        );
        for packet in tx.iter().take(n) {
            assert_eq!(packet.packet.as_slice(), &expected[..]);
        }
    }

    #[test]
    fn multi_core_workers_spsc_flow_affinity_and_zero_loss() {
        const WORKERS: usize = 4;
        const PER_FLOW: usize = 32;

        let config = RouterConfig {
            max_mss: 1460,
            tunnel_mtu: 1500,
            fdb_aging_ticks: 1000,
            reassembly_timeout_ticks: 1000,
        };
        let shared = SharedRouterState::new(config);
        let ingress = PortId(1);
        let egress = PortId(2);
        shared.add_lan_port(ingress).unwrap();
        shared.add_lan_port(egress).unwrap();

        let in_rings: std::vec::Vec<std::boxed::Box<SpscRing<128>>> = (0..WORKERS)
            .map(|_| std::boxed::Box::new(SpscRing::new()))
            .collect();
        let out_rings: std::vec::Vec<std::boxed::Box<SpscRing<128>>> = (0..WORKERS)
            .map(|_| std::boxed::Box::new(SpscRing::new()))
            .collect();

        // Pick one flow per worker so every core processes real traffic.
        let mut expected_per_worker = [0usize; WORKERS];
        let mut covered = [false; WORKERS];
        let mut flows_found = 0usize;
        let mut flow_id = 0u32;
        while flows_found < WORKERS {
            assert!(flow_id < 10_000, "could not find flows for all workers");
            let probe = build_ipv6_flow_frame(flow_id, 0);
            let worker = select_worker(&probe, WORKERS);
            if !covered[worker] {
                covered[worker] = true;
                flows_found += 1;
                for seq in 0..PER_FLOW as u32 {
                    let frame = build_ipv6_flow_frame(flow_id, seq);
                    assert_eq!(select_worker(&frame, WORKERS), worker);
                    in_rings[worker]
                        .push(work(ingress, &frame, seq as u64))
                        .unwrap();
                    expected_per_worker[worker] += 1;
                }
            }
            flow_id += 1;
        }

        let stats = std::thread::scope(|scope| {
            let mut handles = std::vec::Vec::new();
            for worker_id in 0..WORKERS {
                let in_ring = &in_rings[worker_id];
                let out_ring = &out_rings[worker_id];
                let shared_ref = &shared;
                handles.push(scope.spawn(move || {
                    let mut ctx = WorkerContext::for_router(worker_id, shared_ref);
                    let mut tx = [TxPacket::default(); MAX_TX_BATCH];
                    while let Some(item) = in_ring.pop() {
                        let n = ctx
                            .process_packet(
                                shared_ref,
                                item.ingress_port,
                                item.packet.as_slice(),
                                item.tick,
                                &mut tx,
                            )
                            .unwrap();
                        for packet in tx.iter().take(n) {
                            out_ring
                                .push(PacketWork {
                                    ingress_port: packet.egress_port,
                                    packet: packet.packet,
                                    tick: item.tick,
                                })
                                .unwrap();
                        }
                    }
                    ctx.stats
                }));
            }

            let mut stats = [WorkerStats::default(); WORKERS];
            for (i, handle) in handles.into_iter().enumerate() {
                stats[i] = handle.join().unwrap();
            }
            stats
        });

        let total_expected: usize = expected_per_worker.iter().sum();
        assert_eq!(total_expected, WORKERS * PER_FLOW);
        let mut total_out = 0usize;
        for worker_id in 0..WORKERS {
            assert_eq!(expected_per_worker[worker_id], PER_FLOW);
            assert_eq!(stats[worker_id].rx_packets, PER_FLOW as u64);
            assert_eq!(stats[worker_id].tx_packets, PER_FLOW as u64);
            assert_eq!(stats[worker_id].dropped, 0);
            assert!(in_rings[worker_id].is_empty());

            let mut out_count = 0usize;
            while let Some(item) = out_rings[worker_id].pop() {
                assert_eq!(item.ingress_port, egress);
                assert_eq!(select_worker(item.packet.as_slice(), WORKERS), worker_id);
                assert!(item.packet.len <= MAX_PACKET_SIZE);
                out_count += 1;
            }
            assert_eq!(out_count, PER_FLOW);
            assert!(out_rings[worker_id].is_empty());
            total_out += out_count;
        }
        assert_eq!(total_out, total_expected);
    }
    #[test]
    fn spsc_ring_batch_wraparound_and_partial_fill() {
        const CAP: usize = 4;
        let ring: SpscRing<CAP> = SpscRing::new();
        let frame = build_ipv6_flow_frame(0, 0);
        let mk = |tick: u64| work(LAN_A, &frame, tick);
        let items = [mk(0), mk(1), mk(2), mk(3), mk(4), mk(5)];

        // Partial push into an empty ring.
        assert_eq!(ring.push_batch(&items[..3]), 3);
        assert_eq!(ring.len(), 3);

        // Only one slot remains, so the next batch is partially accepted.
        assert_eq!(ring.push_batch(&items[3..]), 1);
        assert_eq!(ring.len(), CAP);
        assert_eq!(ring.push_batch(&items[..1]), 0);

        let mut out = [mk(99); CAP];
        assert_eq!(ring.pop_batch(&mut out[..2]), 2);
        assert_eq!(out[0].tick, 0);
        assert_eq!(out[1].tick, 1);
        assert_eq!(ring.len(), 2);

        // Push more to force slot wraparound (head/tail now span multiple laps).
        assert_eq!(ring.push_batch(&items[4..6]), 2);
        assert_eq!(ring.len(), CAP);
        let n = ring.pop_batch(&mut out);
        assert_eq!(n, CAP);
        let ticks: [u64; CAP] = [out[0].tick, out[1].tick, out[2].tick, out[3].tick];
        assert_eq!(ticks, [2, 3, 4, 5]);
        assert_eq!(ring.pop_batch(&mut out), 0);
        assert!(ring.is_empty());

        // Partial pop when fewer items are available than the output buffer.
        assert_eq!(ring.push_batch(&items[..2]), 2);
        let mut small = [mk(77); 1];
        assert_eq!(ring.pop_batch(&mut small), 1);
        assert_eq!(small[0].tick, 0);
        let mut big = [mk(88); 3];
        assert_eq!(ring.pop_batch(&mut big), 1);
        assert_eq!(big[0].tick, 1);
        assert!(ring.is_empty());

        // Degenerate inputs are handled without changing state.
        assert_eq!(ring.push_batch(&[]), 0);
        assert_eq!(ring.pop_batch(&mut []), 0);
        assert_eq!(ring.pop_batch(&mut out), 0);

        // Zero-capacity ring always rejects.
        let zero: SpscRing<0> = SpscRing::new();
        assert_eq!(zero.push_batch(&items), 0);
        assert_eq!(zero.pop_batch(&mut out), 0);
        assert!(zero.pop().is_none());
    }

    #[test]
    fn multi_core_batch_forwarding_throughput() {
        const WORKERS: usize = 4;
        const PER_WORKER: usize = 1024;
        const RING_CAP: usize = 256;
        const BATCH: usize = 16;

        let config = RouterConfig {
            max_mss: 1460,
            tunnel_mtu: 1500,
            fdb_aging_ticks: 1_000_000,
            reassembly_timeout_ticks: 1000,
        };
        let shared = SharedRouterState::new(config);
        let ingress = PortId(1);
        let egress = PortId(2);
        shared.add_lan_port(ingress).unwrap();
        shared.add_lan_port(egress).unwrap();

        let in_rings: std::vec::Vec<std::boxed::Box<SpscRing<RING_CAP>>> = (0..WORKERS)
            .map(|_| std::boxed::Box::new(SpscRing::new()))
            .collect();

        // Find one IPv6 flow for each worker.
        let mut flows = [0u32; WORKERS];
        let mut covered = [false; WORKERS];
        let mut found = 0usize;
        let mut flow_id = 0u32;
        while found < WORKERS {
            assert!(flow_id < 100_000, "could not find flows for all workers");
            let worker = select_worker(&build_ipv6_flow_frame(flow_id, 0), WORKERS);
            if !covered[worker] {
                covered[worker] = true;
                flows[worker] = flow_id;
                found += 1;
            }
            flow_id += 1;
        }

        let results = std::thread::scope(|scope| {
            let mut handles = std::vec::Vec::new();
            for worker_id in 0..WORKERS {
                let in_ring = &in_rings[worker_id];
                let shared_ref = &shared;
                handles.push(scope.spawn(move || {
                    let mut ctx = WorkerContext::for_router(worker_id, shared_ref);
                    let dummy = PacketWork {
                        ingress_port: ingress,
                        packet: PacketBuf::new(),
                        tick: 0,
                    };
                    let mut in_buf = [dummy; BATCH];
                    let mut tx = [TxPacket::default(); BATCH];
                    let mut processed = 0usize;
                    let mut verified = 0usize;
                    while processed < PER_WORKER {
                        let popped = in_ring.pop_batch(&mut in_buf);
                        if popped == 0 {
                            core::hint::spin_loop();
                            continue;
                        }
                        let emitted =
                            ctx.process_batch(shared_ref, &in_buf[..popped], &mut tx);
                        for packet in tx[..emitted].iter() {
                            assert_eq!(packet.egress_port, egress);
                            assert_eq!(
                                select_worker(packet.packet.as_slice(), WORKERS),
                                worker_id
                            );
                            verified += 1;
                        }
                        processed += popped;
                    }
                    (ctx.stats, verified)
                }));
            }

            // Producer side: feed each worker in burst batches via push_batch.
            for worker in 0..WORKERS {
                let mut seq = 0usize;
                while seq < PER_WORKER {
                    let remaining = BATCH.min(PER_WORKER - seq);
                    let mut batch = std::vec::Vec::with_capacity(remaining);
                    for _ in 0..remaining {
                        let frame = build_ipv6_flow_frame(flows[worker], seq as u32);
                        assert_eq!(select_worker(&frame, WORKERS), worker);
                        batch.push(work(ingress, &frame, seq as u64));
                        seq += 1;
                    }
                    let mut offset = 0usize;
                    while offset < batch.len() {
                        let pushed = in_rings[worker].push_batch(&batch[offset..]);
                        if pushed == 0 {
                            std::thread::yield_now();
                        } else {
                            offset += pushed;
                        }
                    }
                }
            }

            let mut results = [(WorkerStats::default(), 0usize); WORKERS];
            for (i, handle) in handles.into_iter().enumerate() {
                results[i] = handle.join().unwrap();
            }
            results
        });

        let mut total_verified = 0usize;
        for worker_id in 0..WORKERS {
            let (stats, verified) = results[worker_id];
            assert_eq!(stats.rx_packets, PER_WORKER as u64);
            assert_eq!(stats.tx_packets, PER_WORKER as u64);
            assert_eq!(stats.dropped, 0);
            assert_eq!(verified, PER_WORKER);
            assert!(in_rings[worker_id].is_empty());
            total_verified += verified;
        }
        assert_eq!(total_verified, WORKERS * PER_WORKER);
    }
}