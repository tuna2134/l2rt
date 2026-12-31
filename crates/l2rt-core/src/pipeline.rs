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
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering};

use crate::bridge::{L2Bridge, MAX_BRIDGE_PORTS};
use crate::etherip::{self, EtherIpTunnelConfig};
use crate::fragment::{
    self, ReassemblyTable, MAX_FRAGMENTS_PER_PACKET,
};
use crate::mss;
use crate::ipsec::{self, EspSaConfig, EspSaState, EspStats, IPPROTO_ESP};
use crate::tunnel::{L2TunnelCodec, TunnelConfig};
use crate::types::{
    PacketBuf, PortId, RouterError, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETH_HEADER_LEN,
    IPPROTO_IPV6_FRAG, IPV6_HEADER_LEN, MAX_PACKET_SIZE,
};
use crate::vxlan::VxlanTunnelConfig;

/// Maximum number of router ports (LAN and tunnel).
pub const MAX_ROUTER_PORTS: usize = 16;

/// Maximum number of egress packets emitted by a single `process_packet` call.
pub const MAX_TX_BATCH: usize = 32;

/// Maximum number of consecutive LAN frames resolved under one bridge lock.
const LAN_BATCH_CHUNK: usize = 16;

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

const EMPTY_WORK: PacketWork = PacketWork {
    ingress_port: PortId(0),
    packet: PacketBuf::new(),
    tick: 0,
};

/// Copy only the active fields and packet bytes from `src` into `dst`.
///
/// # Safety
/// `src` and `dst` must be valid, properly aligned, non-overlapping pointers
/// to initialized `PacketWork` values. The destination remains fully
/// initialized because only fields and active bytes of an already-initialized
/// slot are overwritten.
unsafe fn copy_work_slot(dst: *mut PacketWork, src: *const PacketWork) {
    // SAFETY: The caller guarantees `src` and `dst` are valid, aligned,
    // non-overlapping pointers to initialized `PacketWork` values. We read
    // individual fields from `src`, write them into `dst`, and copy only the
    // active `len` packet bytes (clamped to `MAX_PACKET_SIZE`), leaving the
    // destination's unused tail bytes untouched.
    unsafe {
        let ingress_port = core::ptr::addr_of!((*src).ingress_port).read();
        let tick = core::ptr::addr_of!((*src).tick).read();
        let len = core::ptr::addr_of!((*src).packet.len)
            .read()
            .min(MAX_PACKET_SIZE);
        core::ptr::addr_of_mut!((*dst).ingress_port).write(ingress_port);
        core::ptr::addr_of_mut!((*dst).tick).write(tick);
        core::ptr::addr_of_mut!((*dst).packet.len).write(len);
        let src_data = core::ptr::addr_of!((*src).packet.data) as *const u8;
        let dst_data = core::ptr::addr_of_mut!((*dst).packet.data) as *mut u8;
        core::ptr::copy_nonoverlapping(src_data, dst_data, len);
    }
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
    slots: UnsafeCell<[PacketWork; N]>,
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
    /// Producer-local snapshot of `tail`, avoiding a cross-core Acquire load
    /// unless the cached snapshot indicates the ring is full.
    cached_tail: CachePadded<UnsafeCell<usize>>,
    /// Consumer-local snapshot of `head`, avoiding a cross-core Acquire load
    /// unless the cached snapshot indicates the ring is empty.
    cached_head: CachePadded<UnsafeCell<usize>>,
}

// SAFETY: the producer only writes the slot at `head % N` and publishes it with
// a Release store to `head`; the consumer only reads the slot at `tail % N`
// after an Acquire load of `head`, and publishes the free slot with a Release
// store to `tail`. Therefore the producer and consumer never access the same
// slot concurrently. `cached_tail` is exclusively accessed by the producer and
// `cached_head` is exclusively accessed by the consumer, so neither is shared
// mutably across cores.
unsafe impl<const N: usize> Sync for SpscRing<N> {}

impl<const N: usize> SpscRing<N> {
    /// Create an empty ring buffer.
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: UnsafeCell::new([EMPTY_WORK; N]),
            head: CachePadded(AtomicUsize::new(0)),
            tail: CachePadded(AtomicUsize::new(0)),
            cached_tail: CachePadded(UnsafeCell::new(0)),
            cached_head: CachePadded(UnsafeCell::new(0)),
        }
    }

    /// Push an item from the producer side.
    ///
    /// Returns `Err(item)` when the ring is full. This is `no_std` and never
    /// allocates.
    #[inline(always)]
    pub fn push(&self, item: PacketWork) -> Result<(), PacketWork> {
        if N == 0 {
            return Err(item);
        }
        let head = self.head.0.load(Ordering::Relaxed);
        // SAFETY: only the single producer accesses `cached_tail`.
        let mut tail = unsafe { *self.cached_tail.0.get() };
        if head.wrapping_sub(tail) >= N {
            // The cached snapshot says the ring may be full; refresh it from
            // the consumer-owned tail with an Acquire load.
            tail = self.tail.0.load(Ordering::Acquire);
            // SAFETY: only the single producer accesses `cached_tail`.
            unsafe {
                *self.cached_tail.0.get() = tail;
            }
            if head.wrapping_sub(tail) >= N {
                return Err(item);
            }
        }

        let index = head % N;
        // SAFETY: the ring is not full, so this slot is free. Use raw pointer
        // indexing so we never materialize a &mut reference to the whole array
        // while the consumer reads another slot. `copy_work_slot` only writes
        // the active fields and bytes into the already-initialized slot.
        unsafe {
            let base = self.slots.get() as *mut PacketWork;
            copy_work_slot(base.add(index), core::ptr::addr_of!(item));
        }
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Push as many items as fit, publishing them with a single Release store.
    ///
    /// Returns the number of items pushed.
    #[inline]
    pub fn push_batch(&self, items: &[PacketWork]) -> usize {
        if N == 0 || items.is_empty() {
            return 0;
        }
        let head = self.head.0.load(Ordering::Relaxed);
        // SAFETY: only the single producer accesses `cached_tail`.
        let mut tail = unsafe { *self.cached_tail.0.get() };
        let mut free = N.saturating_sub(head.wrapping_sub(tail));
        if free < items.len() {
            tail = self.tail.0.load(Ordering::Acquire);
            // SAFETY: only the single producer accesses `cached_tail`.
            unsafe {
                *self.cached_tail.0.get() = tail;
            }
            free = N.saturating_sub(head.wrapping_sub(tail));
            if free == 0 {
                return 0;
            }
        }
        let count = items.len().min(free);
        if count == 0 {
            return 0;
        }

        // SAFETY: these slots are free (as published by the consumer's tail
        // store) and the single producer owns them. The Release store to head
        // below publishes all writes before the consumer can observe them.
        // `copy_work_slot` writes only active fields and bytes into each
        // already-initialized slot.
        unsafe {
            let base = self.slots.get() as *mut PacketWork;
            let src = items.as_ptr();
            for i in 0..count {
                let index = head.wrapping_add(i) % N;
                copy_work_slot(base.add(index), src.add(i));
            }
        }
        self.head
            .0
            .store(head.wrapping_add(count), Ordering::Release);
        count
    }

    /// Pop an item from the consumer side, or `None` when empty.
    #[inline(always)]
    pub fn pop(&self) -> Option<PacketWork> {
        if N == 0 {
            return None;
        }
        let tail = self.tail.0.load(Ordering::Relaxed);
        // SAFETY: only the single consumer accesses `cached_head`.
        let mut head = unsafe { *self.cached_head.0.get() };
        if tail == head {
            // The cached snapshot says the ring may be empty; refresh it from
            // the producer-owned head with an Acquire load.
            head = self.head.0.load(Ordering::Acquire);
            // SAFETY: only the single consumer accesses `cached_head`.
            unsafe {
                *self.cached_head.0.get() = head;
            }
            if tail == head {
                return None;
            }
        }

        let index = tail % N;
        // SAFETY: `tail != head` and the Release/Acquire pair on `head`
        // guarantees the producer has published this slot. Every slot is always
        // fully initialized (`EMPTY_WORK` at construction, and `copy_work_slot`
        // preserves initialization), so reading the value directly is sound.
        let item = unsafe {
            let base = self.slots.get() as *const PacketWork;
            base.add(index).read()
        };
        self.tail.0.store(tail.wrapping_add(1), Ordering::Release);
        Some(item)
    }

    /// Pop up to `out.len()` items, publishing slots with a single Release store.
    ///
    /// Returns the number of items popped.
    #[inline]
    pub fn pop_batch(&self, out: &mut [PacketWork]) -> usize {
        if N == 0 || out.is_empty() {
            return 0;
        }
        let mut tail = self.tail.0.load(Ordering::Relaxed);
        // SAFETY: only the single consumer accesses `cached_head`.
        let mut head = unsafe { *self.cached_head.0.get() };
        let mut copied = 0usize;
        loop {
            let mut available = head.wrapping_sub(tail);
            if available == 0 {
                // The cached snapshot indicates the ring is empty; refresh it
                // from the producer-owned head with an Acquire load.
                head = self.head.0.load(Ordering::Acquire);
                // SAFETY: only the single consumer accesses `cached_head`.
                unsafe {
                    *self.cached_head.0.get() = head;
                }
                available = head.wrapping_sub(tail);
                if available == 0 {
                    break;
                }
            }
            let remaining = out.len() - copied;
            let count = available.min(N).min(remaining);
            if count == 0 {
                break;
            }

            // SAFETY: the producer published all `count` slots with its Release
            // store to head, which pairs with our Acquire load above. The single
            // consumer owns these slots until the Release store to tail below.
            // `copy_work_slot` copies only the active fields and bytes into the
            // already-initialized destination `out` slots.
            unsafe {
                let base = self.slots.get() as *const PacketWork;
                let dst = out.as_mut_ptr();
                for i in 0..count {
                    let index = tail.wrapping_add(i) % N;
                    copy_work_slot(dst.add(copied + i), base.add(index));
                }
            }
            tail = tail.wrapping_add(count);
            copied += count;
            if copied == out.len() {
                break;
            }
        }
        if copied > 0 {
            self.tail.0.store(tail, Ordering::Release);
        }
        copied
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

const FNV_PRIME: u32 = 0x0100_0193;
const WORD_HASH_MUL: u64 = 0x9E37_79B9_7F4A_7C15;
const WORD_HASH_BASIS: u64 = 0xCBF2_9CE4_8422_2325;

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

/// Hash a byte slice using 64-bit word mixing for full 8-byte chunks and the
/// byte-wise FNV loop for any short tail.
#[inline]
fn hash_bytes_words(bytes: &[u8]) -> u32 {
    let mut h = WORD_HASH_BASIS;
    let mut i = 0usize;
    while i + 8 <= bytes.len() {
        let word = u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
        h ^= word;
        h = h.rotate_left(27).wrapping_mul(WORD_HASH_MUL);
        i += 8;
    }
    let folded = (h ^ (h >> 32)) as u32;
    finalize_hash(fnv1a(folded, &bytes[i..]))
}

/// Hash an Ethernet frame to a flow hash for RSS / worker-core selection.
///
/// For IPv6 frames (EtherType `0x86DD`) only the source and destination IPv6
/// addresses are hashed. All fragments (and the reassembled packet) of an IPv6
/// packet therefore always map to the same worker core. For all other frames,
/// the destination MAC, source MAC, and EtherType are hashed.
#[inline(always)]
pub fn flow_hash(eth_frame: &[u8]) -> u32 {
    if eth_frame.len() >= ETH_HEADER_LEN
        && u16::from_be_bytes([eth_frame[12], eth_frame[13]]) == ETHERTYPE_IPV6
        && eth_frame.len() >= ETH_HEADER_LEN + IPV6_HEADER_LEN
    {
        let ipv6 = &eth_frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV6_HEADER_LEN];
        return hash_bytes_words(&ipv6[8..40]);
    }

    let header_len = eth_frame.len().min(ETH_HEADER_LEN);
    hash_bytes_words(&eth_frame[..header_len])
}

/// Select a worker core index in `0..num_workers` from an Ethernet frame.
#[inline(always)]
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
    /// Legacy EtherIP tunnel port kept for backward compatibility.
    EtherIpTunnel(EtherIpTunnelConfig),
    /// Generic extensible L2 tunnel port (EtherIP, VXLAN, and future codecs).
    Tunnel(TunnelConfig),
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

#[inline]
fn lookup_port_kind(
    snapshot: &[PortEntry; MAX_ROUTER_PORTS],
    port: PortId,
) -> Option<PortKind> {
    for slot in snapshot.iter() {
        if let Some((p, kind)) = slot {
            if *p == port {
                return Some(*kind);
            }
        }
    }
    None
}

/// Validate and trim a non-fragmented IPv6 packet exactly as
/// `ReassemblyTable::insert_fragment` does for the pass-through path.
#[inline]
fn trim_nonfragment_ipv6(ipv6_packet: &[u8]) -> Result<&[u8], RouterError> {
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
    let trimmed = &ipv6_packet[..ipv6_end];
    if trimmed.len() > MAX_PACKET_SIZE {
        return Err(RouterError::PacketTooLarge);
    }
    Ok(trimmed)
}

/// Shared state accessed by all worker cores.
pub struct SharedRouterState {
    pub config: RouterConfig,
    pub bridge: SpinLock<L2Bridge>,
    port_kinds: SpinLock<[PortEntry; MAX_ROUTER_PORTS]>,
    pub next_frag_id: AtomicU32,
    pub ipsec: SpinLock<Option<EspSaState>>,
    tunnel_mtu: AtomicUsize,
    max_mss: AtomicU16,
}

impl SharedRouterState {
    /// Create shared router state with the given configuration.
    pub const fn new(config: RouterConfig) -> Self {
        Self {
            config,
            bridge: SpinLock::new(L2Bridge::new(config.fdb_aging_ticks)),
            port_kinds: SpinLock::new([None; MAX_ROUTER_PORTS]),
            next_frag_id: AtomicU32::new(1),
            ipsec: SpinLock::new(None),
            tunnel_mtu: AtomicUsize::new(config.tunnel_mtu),
            max_mss: AtomicU16::new(config.max_mss),
        }
    }

    /// Return the current dynamic tunnel MTU.
    #[inline]
    pub fn tunnel_mtu(&self) -> usize {
        self.tunnel_mtu.load(Ordering::Relaxed)
    }

    /// Update the dynamic tunnel MTU, clamped to at least the IPv6 minimum.
    pub fn set_tunnel_mtu(&self, mtu: usize) {
        self.tunnel_mtu.store(mtu.max(1280), Ordering::Relaxed);
    }

    /// Return the current dynamic TCP MSS clamp value.
    #[inline]
    pub fn max_mss(&self) -> u16 {
        self.max_mss.load(Ordering::Relaxed)
    }

    /// Update the dynamic TCP MSS clamp value, clamped to at least 536.
    pub fn set_max_mss(&self, mss: u16) {
        self.max_mss.store(mss.max(536), Ordering::Relaxed);
    }

    /// Install or clear the IPsec ESP security association for this router.
    ///
    /// If an identical SA configuration is already active, preserves the
    /// existing sequence counter, replay window, and statistics to avoid
    /// nonce reuse or anti-replay drops across unrelated config commits.
    pub fn set_ipsec_sa(&self, config: Option<EspSaConfig>) {
        let mut guard = self.ipsec.lock();
        match (guard.as_ref(), config) {
            (Some(existing), Some(new_cfg)) if existing.config == new_cfg => {}
            (_, Some(new_cfg)) => *guard = Some(EspSaState::new(new_cfg)),
            (_, None) => *guard = None,
        }
    }

    /// Return the configured ESP SA and its statistics, if any.
    pub fn ipsec_status(&self) -> Option<(EspSaConfig, EspStats)> {
        self.ipsec
            .lock()
            .as_ref()
            .map(|sa| (sa.config, sa.stats))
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

    /// Register a VXLAN tunnel port.
    pub fn add_vxlan_port(
        &self,
        port: PortId,
        cfg: VxlanTunnelConfig,
    ) -> Result<(), RouterError> {
        self.register_port(port, PortKind::Tunnel(TunnelConfig::Vxlan(cfg)))
    }

    /// Register a generic L2 tunnel port backed by any [`L2TunnelCodec`].
    pub fn add_generic_tunnel_port(
        &self,
        port: PortId,
        cfg: TunnelConfig,
    ) -> Result<(), RouterError> {
        self.register_port(port, PortKind::Tunnel(cfg))
    }

    /// Remove a port from both the port registry and the L2 bridge (also
    /// invalidating any FDB entries learned on that port).
    pub fn remove_port(&self, port: PortId) {
        let mut ports = self.port_kinds.lock();
        for slot in ports.iter_mut() {
            if matches!(slot, Some((p, _)) if *p == port) {
                *slot = None;
            }
        }
        self.bridge.lock().remove_port(port);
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
    frag_scratch: [PacketBuf; MAX_FRAGMENTS_PER_PACKET],
    lan_scratch: [PacketBuf; LAN_BATCH_CHUNK],
    inner_scratch: PacketBuf,
    encap_scratch: PacketBuf,
    esp_scratch: PacketBuf,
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
            frag_scratch: [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET],
            lan_scratch: [PacketBuf::new(); LAN_BATCH_CHUNK],
            inner_scratch: PacketBuf::new(),
            encap_scratch: PacketBuf::new(),
            esp_scratch: PacketBuf::new(),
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
        let snapshot = *shared.port_kinds.lock();
        self.stats.rx_packets += 1;
        match self.process_frame_inner(
            shared,
            &snapshot,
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
    /// counted as dropped while the rest of the burst continues. Consecutive
    /// LAN frames are amortized under a single bridge lock (up to
    /// [`LAN_BATCH_CHUNK`] frames at a time); MSS clamping happens before the
    /// lock and encapsulation/fragmentation/emission happens after releasing
    /// it. Returns the total number of tx packets emitted.
    pub fn process_batch(
        &mut self,
        shared: &SharedRouterState,
        works: &[PacketWork],
        tx_out: &mut [TxPacket],
    ) -> usize {
        // Take one snapshot of the port table for the whole batch so the hot
        // path avoids repeatedly acquiring the global port lock.
        let port_snapshot = *shared.port_kinds.lock();
        let mut total = 0usize;
        let mut index = 0usize;
        while index < works.len() {
            let is_lan = matches!(
                lookup_port_kind(&port_snapshot, works[index].ingress_port),
                Some(PortKind::Lan)
            );
            if is_lan {
                let start = index;
                index += 1;
                while index < works.len()
                    && index - start < LAN_BATCH_CHUNK
                    && matches!(
                        lookup_port_kind(&port_snapshot, works[index].ingress_port),
                        Some(PortKind::Lan)
                    )
                {
                    index += 1;
                }
                total += self.process_lan_work_batch(
                    shared,
                    &works[start..index],
                    &port_snapshot,
                    &mut tx_out[total..],
                );
                continue;
            }

            self.stats.rx_packets += 1;
            match self.process_work_inner(
                shared,
                &port_snapshot,
                &works[index],
                &mut tx_out[total..],
            ) {
                Ok(count) => {
                    self.stats.tx_packets += count as u64;
                    total += count;
                }
                Err(_) => {
                    self.stats.dropped += 1;
                }
            }
            index += 1;
        }
        total
    }

    fn process_lan_work_batch(
        &mut self,
        shared: &SharedRouterState,
        works: &[PacketWork],
        port_snapshot: &[PortEntry; MAX_ROUTER_PORTS],
        tx_out: &mut [TxPacket],
    ) -> usize {
        let batch_len = works.len().min(LAN_BATCH_CHUNK);
        if batch_len == 0 {
            return 0;
        }

        let mut valid = [false; LAN_BATCH_CHUNK];
        let mut used_scratch = [false; LAN_BATCH_CHUNK];
        let mut ingress_ports = [PortId(0); LAN_BATCH_CHUNK];
        let mut ticks = [0u64; LAN_BATCH_CHUNK];
        let mut egress_ports = [[PortId(0); MAX_BRIDGE_PORTS]; LAN_BATCH_CHUNK];
        let mut egress_counts = [0usize; LAN_BATCH_CHUNK];

        let mut any_valid = false;
        for i in 0..batch_len {
            let work = &works[i];
            self.stats.rx_packets += 1;
            match mss::inspect_tcp_mss_in_eth_frame(
                work.packet.as_slice(),
                shared.max_mss(),
            ) {
                Ok(false) => {
                    used_scratch[i] = false;
                    ingress_ports[i] = work.ingress_port;
                    ticks[i] = work.tick;
                    valid[i] = true;
                    any_valid = true;
                }
                Ok(true) => {
                    self.lan_scratch[i].copy_from_packet(&work.packet);
                    let _ = mss::clamp_tcp_mss_in_eth_frame(
                        self.lan_scratch[i].as_mut_slice(),
                        shared.max_mss(),
                    );
                    self.stats.mss_clamped += 1;
                    used_scratch[i] = true;
                    ingress_ports[i] = work.ingress_port;
                    ticks[i] = work.tick;
                    valid[i] = true;
                    any_valid = true;
                }
                Err(_) => {
                    self.stats.dropped += 1;
                }
            }
        }
        if !any_valid {
            return 0;
        }

        {
            let mut bridge = shared.bridge.lock();
            for i in 0..batch_len {
                if !valid[i] {
                    continue;
                }
                let decision = {
                    let packet = if used_scratch[i] {
                        &self.lan_scratch[i]
                    } else {
                        &works[i].packet
                    };
                    match bridge.process_frame(ingress_ports[i], packet.as_slice(), ticks[i]) {
                        Ok(decision) => decision,
                        Err(_) => {
                            valid[i] = false;
                            self.stats.dropped += 1;
                            continue;
                        }
                    }
                };
                egress_counts[i] =
                    bridge.egress_ports(ingress_ports[i], decision, &mut egress_ports[i]);
            }
        }

        let mut total = 0usize;
        for i in 0..batch_len {
            if !valid[i] {
                continue;
            }
            let packet = if used_scratch[i] {
                &self.lan_scratch[i]
            } else {
                &works[i].packet
            };
            match Self::emit_packet_to_ports(
                &mut self.stats,
                &mut self.encap_scratch,
                &mut self.esp_scratch,
                &mut self.frag_scratch,
                shared,
                packet.as_slice(),
                &egress_ports[i][..egress_counts[i]],
                port_snapshot,
                &mut tx_out[total..],
            ) {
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
        port_snapshot: &[PortEntry; MAX_ROUTER_PORTS],
        ingress_port: PortId,
        frame: &[u8],
        now_tick: u64,
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        let kind = lookup_port_kind(port_snapshot, ingress_port)
            .ok_or(RouterError::InvalidEtherType)?;

        match kind {
            PortKind::Lan => self.forward_inner_frame(
                shared,
                port_snapshot,
                ingress_port,
                frame,
                now_tick,
                tx_out,
            ),
            PortKind::EtherIpTunnel(cfg) => self.process_tunnel_frame(
                shared,
                port_snapshot,
                ingress_port,
                cfg,
                frame,
                now_tick,
                tx_out,
            ),
            PortKind::Tunnel(cfg) => self.process_generic_tunnel_frame(
                shared,
                port_snapshot,
                ingress_port,
                cfg,
                frame,
                now_tick,
                tx_out,
            ),
        }
    }

    fn process_work_inner(
        &mut self,
        shared: &SharedRouterState,
        port_snapshot: &[PortEntry; MAX_ROUTER_PORTS],
        work: &PacketWork,
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        let kind = lookup_port_kind(port_snapshot, work.ingress_port)
            .ok_or(RouterError::InvalidEtherType)?;

        match kind {
            PortKind::Lan => self.forward_inner_frame(
                shared,
                port_snapshot,
                work.ingress_port,
                work.packet.as_slice(),
                work.tick,
                tx_out,
            ),
            PortKind::EtherIpTunnel(cfg) => self.process_tunnel_frame(
                shared,
                port_snapshot,
                work.ingress_port,
                cfg,
                work.packet.as_slice(),
                work.tick,
                tx_out,
            ),
            PortKind::Tunnel(cfg) => self.process_generic_tunnel_frame(
                shared,
                port_snapshot,
                work.ingress_port,
                cfg,
                work.packet.as_slice(),
                work.tick,
                tx_out,
            ),
        }
    }

    /// Forward a decapsulated/LAN inner Ethernet frame, avoiding a scratch copy
    /// unless TCP MSS clamping actually needs to modify the frame.
    fn forward_inner_frame(
        &mut self,
        shared: &SharedRouterState,
        port_snapshot: &[PortEntry; MAX_ROUTER_PORTS],
        ingress_port: PortId,
        frame: &[u8],
        now_tick: u64,
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        if mss::inspect_tcp_mss_in_eth_frame(frame, shared.max_mss())? {
            self.inner_scratch.set_from_slice(frame)?;
            if mss::clamp_tcp_mss_in_eth_frame(
                self.inner_scratch.as_mut_slice(),
                shared.max_mss(),
            )? {
                self.stats.mss_clamped += 1;
            }
            Self::forward_packet(
                &mut self.stats,
                &mut self.encap_scratch,
                &mut self.esp_scratch,
                &mut self.frag_scratch,
                shared,
                port_snapshot,
                ingress_port,
                self.inner_scratch.as_slice(),
                now_tick,
                tx_out,
            )
        } else {
            Self::forward_packet(
                &mut self.stats,
                &mut self.encap_scratch,
                &mut self.esp_scratch,
                &mut self.frag_scratch,
                shared,
                port_snapshot,
                ingress_port,
                frame,
                now_tick,
                tx_out,
            )
        }
    }

    fn process_tunnel_frame(
        &mut self,
        shared: &SharedRouterState,
        port_snapshot: &[PortEntry; MAX_ROUTER_PORTS],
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

        let ipsec_active = {
            let guard = shared.ipsec.lock();
            matches!(
                guard.as_ref(),
                Some(sa) if sa.config.local_ipv6 == cfg.local_ipv6 && sa.config.remote_ipv6 == cfg.remote_ipv6
            )
        };

        let ipv6_slice = &frame[ETH_HEADER_LEN..];
        let is_fragment = ipv6_slice.len() > 6 && ipv6_slice[6] == IPPROTO_IPV6_FRAG;

        if is_fragment {
            if !self
                .reassembly
                .insert_fragment_into(ipv6_slice, now_tick, &mut self.encap_scratch)?
            {
                return Ok(0);
            }
            self.stats.reassembled += 1;
            let is_esp = self.encap_scratch.len >= IPV6_HEADER_LEN
                && self.encap_scratch.as_slice()[6] == IPPROTO_ESP;
            if is_esp {
                Self::decrypt_esp_ipv6(
                    shared,
                    &cfg,
                    self.encap_scratch.as_slice(),
                    &mut self.esp_scratch,
                )?;
                return self.forward_decrypted_esp_ipv6(
                    shared,
                    port_snapshot,
                    ingress_port,
                    &cfg,
                    now_tick,
                    tx_out,
                );
            }
            if ipsec_active {
                return Err(RouterError::InvalidProtocol);
            }
            let decapsulated = etherip::decapsulate_ipv6_packet(
                self.encap_scratch.as_slice(),
                Some(cfg.local_ipv6),
                Some(cfg.remote_ipv6),
            )?;
            self.stats.decapsulated += 1;
            let needs_clamp = mss::inspect_tcp_mss_in_eth_frame(
                decapsulated.inner_frame,
                shared.max_mss(),
            )?;
            self.inner_scratch
                .set_from_slice(decapsulated.inner_frame)?;
            if needs_clamp
                && mss::clamp_tcp_mss_in_eth_frame(
                    self.inner_scratch.as_mut_slice(),
                    shared.max_mss(),
                )?
            {
                self.stats.mss_clamped += 1;
            }

            Self::forward_packet(
                &mut self.stats,
                &mut self.encap_scratch,
                &mut self.esp_scratch,
                &mut self.frag_scratch,
                shared,
                port_snapshot,
                ingress_port,
                self.inner_scratch.as_slice(),
                now_tick,
                tx_out,
            )
        } else {
            let ipv6_trimmed = trim_nonfragment_ipv6(ipv6_slice)?;
            if ipv6_trimmed.len() >= IPV6_HEADER_LEN
                && ipv6_trimmed[6] == IPPROTO_ESP
            {
                Self::decrypt_esp_ipv6(
                    shared,
                    &cfg,
                    ipv6_trimmed,
                    &mut self.esp_scratch,
                )?;
                return self.forward_decrypted_esp_ipv6(
                    shared,
                    port_snapshot,
                    ingress_port,
                    &cfg,
                    now_tick,
                    tx_out,
                );
            }
            if ipsec_active {
                return Err(RouterError::InvalidProtocol);
            }
            let decapsulated = etherip::decapsulate_ipv6_packet(
                ipv6_trimmed,
                Some(cfg.local_ipv6),
                Some(cfg.remote_ipv6),
            )?;
            self.stats.decapsulated += 1;
            self.forward_inner_frame(
                shared,
                port_snapshot,
                ingress_port,
                decapsulated.inner_frame,
                now_tick,
                tx_out,
            )
        }
    }

    fn decrypt_esp_ipv6(
        shared: &SharedRouterState,
        cfg: &EtherIpTunnelConfig,
        ipv6_pkt: &[u8],
        esp_scratch: &mut PacketBuf,
    ) -> Result<(), RouterError> {
        let mut guard = shared.ipsec.lock();
        match guard.as_mut() {
            Some(sa)
                if sa.config.local_ipv6 == cfg.local_ipv6
                    && sa.config.remote_ipv6 == cfg.remote_ipv6 =>
            {
                ipsec::decapsulate_ipv6_packet_into(ipv6_pkt, sa, esp_scratch)
            }
            _ => Err(RouterError::InvalidProtocol),
        }
    }

    fn forward_decrypted_esp_ipv6(
        &mut self,
        shared: &SharedRouterState,
        port_snapshot: &[PortEntry; MAX_ROUTER_PORTS],
        ingress_port: PortId,
        cfg: &EtherIpTunnelConfig,
        now_tick: u64,
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        let decapsulated = etherip::decapsulate_ipv6_packet(
            self.esp_scratch.as_slice(),
            Some(cfg.local_ipv6),
            Some(cfg.remote_ipv6),
        )?;
        self.stats.decapsulated += 1;
        let needs_clamp = mss::inspect_tcp_mss_in_eth_frame(
            decapsulated.inner_frame,
            shared.max_mss(),
        )?;
        self.inner_scratch
            .set_from_slice(decapsulated.inner_frame)?;
        if needs_clamp
            && mss::clamp_tcp_mss_in_eth_frame(
                self.inner_scratch.as_mut_slice(),
                shared.max_mss(),
            )?
        {
            self.stats.mss_clamped += 1;
        }

        Self::forward_packet(
            &mut self.stats,
            &mut self.encap_scratch,
            &mut self.esp_scratch,
            &mut self.frag_scratch,
            shared,
            port_snapshot,
            ingress_port,
            self.inner_scratch.as_slice(),
            now_tick,
            tx_out,
        )
    }

    fn process_generic_tunnel_frame(
        &mut self,
        shared: &SharedRouterState,
        port_snapshot: &[PortEntry; MAX_ROUTER_PORTS],
        ingress_port: PortId,
        cfg: TunnelConfig,
        frame: &[u8],
        now_tick: u64,
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        if frame.len() < ETH_HEADER_LEN {
            return Err(RouterError::PacketTooShort);
        }
        let ether_type = u16::from_be_bytes([frame[12], frame[13]]);
        match ether_type {
            ETHERTYPE_IPV6 => {
                let ipv6_slice = &frame[ETH_HEADER_LEN..];
                let is_fragment =
                    ipv6_slice.len() > 6 && ipv6_slice[6] == IPPROTO_IPV6_FRAG;
                if is_fragment {
                    if !self.reassembly.insert_fragment_into(
                        ipv6_slice,
                        now_tick,
                        &mut self.encap_scratch,
                    )? {
                        return Ok(0);
                    }
                    self.stats.reassembled += 1;
                    let decapsulated =
                        cfg.decapsulate_ipv6_payload(self.encap_scratch.as_slice())?;
                    self.stats.decapsulated += 1;
                    let needs_clamp = mss::inspect_tcp_mss_in_eth_frame(
                        decapsulated,
                        shared.max_mss(),
                    )?;
                    self.inner_scratch.set_from_slice(decapsulated)?;
                    if needs_clamp
                        && mss::clamp_tcp_mss_in_eth_frame(
                            self.inner_scratch.as_mut_slice(),
                            shared.max_mss(),
                        )?
                    {
                        self.stats.mss_clamped += 1;
                    }

                    Self::forward_packet(
                        &mut self.stats,
                        &mut self.encap_scratch,
                        &mut self.esp_scratch,
                        &mut self.frag_scratch,
                        shared,
                        port_snapshot,
                        ingress_port,
                        self.inner_scratch.as_slice(),
                        now_tick,
                        tx_out,
                    )
                } else {
                    let ipv6_trimmed = trim_nonfragment_ipv6(ipv6_slice)?;
                    let decapsulated = cfg.decapsulate_ipv6_payload(ipv6_trimmed)?;
                    self.stats.decapsulated += 1;
                    self.forward_inner_frame(
                        shared,
                        port_snapshot,
                        ingress_port,
                        decapsulated,
                        now_tick,
                        tx_out,
                    )
                }
            }
            ETHERTYPE_IPV4 => {
                let decapsulated = cfg.decapsulate_eth(frame)?;
                self.stats.decapsulated += 1;
                self.forward_inner_frame(
                    shared,
                    port_snapshot,
                    ingress_port,
                    decapsulated,
                    now_tick,
                    tx_out,
                )
            }
            _ => Err(RouterError::InvalidEtherType),
        }
    }

    fn forward_packet(
        stats: &mut WorkerStats,
        encap_scratch: &mut PacketBuf,
        esp_scratch: &mut PacketBuf,
        frag_scratch: &mut [PacketBuf; MAX_FRAGMENTS_PER_PACKET],
        shared: &SharedRouterState,
        port_snapshot: &[PortEntry; MAX_ROUTER_PORTS],
        ingress_port: PortId,
        frame: &[u8],
        now_tick: u64,
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        let mut egress_ports = [PortId(0); MAX_BRIDGE_PORTS];
        let egress_count = {
            let mut bridge = shared.bridge.lock();
            let decision = bridge.process_frame(ingress_port, frame, now_tick)?;
            bridge.egress_ports(ingress_port, decision, &mut egress_ports)
        };

        Self::emit_packet_to_ports(
            stats,
            encap_scratch,
            esp_scratch,
            frag_scratch,
            shared,
            frame,
            &egress_ports[..egress_count],
            port_snapshot,
            tx_out,
        )
    }

    fn emit_packet_to_ports(
        stats: &mut WorkerStats,
        encap_scratch: &mut PacketBuf,
        esp_scratch: &mut PacketBuf,
        frag_scratch: &mut [PacketBuf; MAX_FRAGMENTS_PER_PACKET],
        shared: &SharedRouterState,
        frame: &[u8],
        egress_ports: &[PortId],
        port_snapshot: &[PortEntry; MAX_ROUTER_PORTS],
        tx_out: &mut [TxPacket],
    ) -> Result<usize, RouterError> {
        let mut out_count = 0usize;
        for &egress_port in egress_ports {
            let kind = match lookup_port_kind(port_snapshot, egress_port) {
                Some(kind) => kind,
                None => continue,
            };
            Self::emit_to_egress(
                stats,
                encap_scratch,
                esp_scratch,
                frag_scratch,
                shared,
                egress_port,
                kind,
                frame,
                tx_out,
                &mut out_count,
            )?;
        }
        Ok(out_count)
    }

    fn emit_to_egress(
        stats: &mut WorkerStats,
        encap_scratch: &mut PacketBuf,
        esp_scratch: &mut PacketBuf,
        frag_scratch: &mut [PacketBuf; MAX_FRAGMENTS_PER_PACKET],
        shared: &SharedRouterState,
        egress_port: PortId,
        kind: PortKind,
        frame: &[u8],
        tx_out: &mut [TxPacket],
        out_count: &mut usize,
    ) -> Result<(), RouterError> {
        match kind {
            PortKind::Lan => {
                if *out_count >= tx_out.len() {
                    return Err(RouterError::BufferFull);
                }
                tx_out[*out_count].egress_port = egress_port;
                tx_out[*out_count].packet.set_from_slice(frame)?;
                *out_count += 1;
                Ok(())
            }
            PortKind::EtherIpTunnel(cfg) => {
                let mut ipsec_guard = shared.ipsec.lock();
                let ipsec_match = matches!(
                    ipsec_guard.as_ref(),
                    Some(sa) if sa.config.local_ipv6 == cfg.local_ipv6 && sa.config.remote_ipv6 == cfg.remote_ipv6
                );
                if ipsec_match {
                    etherip::encapsulate_ipv6_into(frame, &cfg, encap_scratch)?;
                    ipsec::encapsulate_ipv6_eth_into(
                        encap_scratch.as_slice(),
                        ipsec_guard.as_mut().unwrap(),
                        esp_scratch,
                    )?;
                    drop(ipsec_guard);
                    stats.encapsulated += 1;
                    let outer_ipv6_len =
                        esp_scratch.len.saturating_sub(ETH_HEADER_LEN);
                    if outer_ipv6_len <= shared.tunnel_mtu() {
                        if *out_count >= tx_out.len() {
                            return Err(RouterError::BufferFull);
                        }
                        tx_out[*out_count].egress_port = egress_port;
                        tx_out[*out_count].packet.copy_from_packet(esp_scratch);
                        *out_count += 1;
                        Ok(())
                    } else {
                        Self::emit_outer_tunnel_packet(
                            stats,
                            frag_scratch,
                            shared,
                            egress_port,
                            esp_scratch,
                            true,
                            tx_out,
                            out_count,
                        )
                    }
                } else {
                    drop(ipsec_guard);
                    let outer_ipv6_len =
                        IPV6_HEADER_LEN + etherip::ETHERIP_HEADER_LEN + frame.len();
                    if outer_ipv6_len <= shared.tunnel_mtu() {
                        if *out_count >= tx_out.len() {
                            etherip::encapsulate_ipv6_into(frame, &cfg, encap_scratch)?;
                            stats.encapsulated += 1;
                            return Err(RouterError::BufferFull);
                        }
                        let slot = &mut tx_out[*out_count];
                        etherip::encapsulate_ipv6_into(frame, &cfg, &mut slot.packet)?;
                        slot.egress_port = egress_port;
                        *out_count += 1;
                        stats.encapsulated += 1;
                        Ok(())
                    } else {
                        etherip::encapsulate_ipv6_into(frame, &cfg, encap_scratch)?;
                        stats.encapsulated += 1;
                        Self::emit_outer_tunnel_packet(
                            stats,
                            frag_scratch,
                            shared,
                            egress_port,
                            encap_scratch,
                            true,
                            tx_out,
                            out_count,
                        )
                    }
                }
            }
            PortKind::Tunnel(cfg) => {
                let outer_ipv6_len = cfg
                    .overhead_bytes()
                    .saturating_sub(ETH_HEADER_LEN)
                    .saturating_add(frame.len());
                if !cfg.encapsulates_ipv6() || outer_ipv6_len <= shared.tunnel_mtu() {
                    if *out_count >= tx_out.len() {
                        cfg.encapsulate_into(frame, encap_scratch)?;
                        stats.encapsulated += 1;
                        return Err(RouterError::BufferFull);
                    }
                    let slot = &mut tx_out[*out_count];
                    cfg.encapsulate_into(frame, &mut slot.packet)?;
                    slot.egress_port = egress_port;
                    *out_count += 1;
                    stats.encapsulated += 1;
                    Ok(())
                } else {
                    cfg.encapsulate_into(frame, encap_scratch)?;
                    stats.encapsulated += 1;
                    Self::emit_outer_tunnel_packet(
                        stats,
                        frag_scratch,
                        shared,
                        egress_port,
                        encap_scratch,
                        cfg.encapsulates_ipv6(),
                        tx_out,
                        out_count,
                    )
                }
            }
        }
    }

    fn emit_outer_tunnel_packet(
        stats: &mut WorkerStats,
        frag_scratch: &mut [PacketBuf; MAX_FRAGMENTS_PER_PACKET],
        shared: &SharedRouterState,
        egress_port: PortId,
        encapsulated: &PacketBuf,
        outer_is_ipv6: bool,
        tx_out: &mut [TxPacket],
        out_count: &mut usize,
    ) -> Result<(), RouterError> {
        let outer_ipv6_len = encapsulated.len.saturating_sub(ETH_HEADER_LEN);
        if outer_is_ipv6 && outer_ipv6_len > shared.tunnel_mtu() {
            let count = fragment::fragment_eth_ipv6_frame(
                encapsulated.as_slice(),
                shared.tunnel_mtu(),
                shared.next_frag_id(),
                frag_scratch,
            )?;
            stats.fragmented += 1;
            for fragment in frag_scratch.iter().take(count) {
                if *out_count >= tx_out.len() {
                    return Err(RouterError::BufferFull);
                }
                tx_out[*out_count].egress_port = egress_port;
                tx_out[*out_count].packet.copy_from_packet(fragment);
                *out_count += 1;
            }
        } else {
            if *out_count >= tx_out.len() {
                return Err(RouterError::BufferFull);
            }
            tx_out[*out_count].egress_port = egress_port;
            tx_out[*out_count].packet.copy_from_packet(encapsulated);
            *out_count += 1;
        }
        Ok(())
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
        Ipv6Addr, MacAddr, ETHERTYPE_IPV4, ETHERTYPE_VLAN, IPPROTO_ETHERIP, IPPROTO_TCP,
        MAX_PACKET_SIZE,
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
    fn in_place_helpers_match_allocating_equivalents() {
        // Fragment reassembly into an existing buffer matches insert_fragment
        // for both fragmented and non-fragmented IPv6 packets.
        let mut ipv6_vec = std::vec![0u8; IPV6_HEADER_LEN + 20];
        ipv6_vec[0] = 0x60;
        ipv6_vec[4..6].copy_from_slice(&20u16.to_be_bytes());
        ipv6_vec[6] = 17;
        ipv6_vec[7] = 64;
        for (i, byte) in ipv6_vec[IPV6_HEADER_LEN..].iter_mut().enumerate() {
            *byte = i as u8 + 1;
        }
        let ipv6 = ipv6_vec.as_slice();
        let mut fragments = [PacketBuf::new(); MAX_FRAGMENTS_PER_PACKET];
        let count = fragment::fragment_ipv6_packet(ipv6, 56, 0x1234, &mut fragments).unwrap();
        assert!(count > 1);

        let mut ref_table = ReassemblyTable::new(100);
        let mut into_table = ReassemblyTable::new(100);
        for (i, fragment) in fragments.iter().take(count).enumerate() {
            let expected = ref_table
                .insert_fragment(fragment.as_slice(), 10 + i as u64)
                .unwrap();
            let mut out = PacketBuf::new();
            out.data.fill(0x5A);
            let complete = into_table
                .insert_fragment_into(fragment.as_slice(), 10 + i as u64, &mut out)
                .unwrap();
            match expected {
                Some(packet) => {
                    assert!(complete);
                    assert_eq!(out.as_slice(), packet.as_slice());
                }
                None => assert!(!complete),
            }
        }

        let mut ref_table = ReassemblyTable::new(100);
        let mut into_table = ReassemblyTable::new(100);
        let expected = ref_table.insert_fragment(ipv6, 1).unwrap().unwrap();
        let mut out = PacketBuf::new();
        out.data.fill(0x5A);
        assert!(into_table.insert_fragment_into(ipv6, 1, &mut out).unwrap());
        assert_eq!(out.as_slice(), expected.as_slice());

        // EtherIP, VXLAN, and generic tunnel in-place encapsulation match.
        let inner = build_ipv4_tcp_syn_frame(1460, 20);
        let etherip_cfg = tunnel_a_to_b();
        let v4_cfg = VxlanTunnelConfig::new_ipv4(
            0x123456,
            [192, 0, 2, 1],
            [192, 0, 2, 2],
            HOST_A_MAC,
            HOST_B_MAC,
        );
        let v6_cfg = VxlanTunnelConfig::new_ipv6(
            0x654321,
            ROUTER_A_IP,
            ROUTER_B_IP,
            HOST_A_MAC,
            HOST_B_MAC,
        );

        let mut out = PacketBuf::new();
        out.data.fill(0x5A);
        etherip::encapsulate_ipv6_into(&inner, &etherip_cfg, &mut out).unwrap();
        let expected = etherip::encapsulate_ipv6(&inner, &etherip_cfg).unwrap();
        assert_eq!(out.as_slice(), expected.as_slice());

        let mut out = PacketBuf::new();
        out.data.fill(0x5A);
        crate::vxlan::encapsulate_vxlan_into(&inner, &v4_cfg, &mut out).unwrap();
        let expected = crate::vxlan::encapsulate_vxlan(&inner, &v4_cfg).unwrap();
        assert_eq!(out.as_slice(), expected.as_slice());

        let configs = [
            TunnelConfig::EtherIpV6(etherip_cfg),
            TunnelConfig::Vxlan(v4_cfg),
            TunnelConfig::Vxlan(v6_cfg),
        ];
        for cfg in configs {
            let expected = cfg.encapsulate(&inner).unwrap();
            let mut out = PacketBuf::new();
            out.data.fill(0x5A);
            cfg.encapsulate_into(&inner, &mut out).unwrap();
            assert_eq!(out.as_slice(), expected.as_slice());
        }
    }

    #[test]
    fn spsc_ring_batch_preserves_exact_packets_across_wraparound() {
        const CAP: usize = 4;
        let ring: SpscRing<CAP> = SpscRing::new();
        let frames = [
            build_ipv4_tcp_syn_frame(1460, 4),
            build_ipv4_tcp_syn_frame(1460, 17),
            build_ipv6_flow_frame(9, 1),
            build_ipv4_tcp_syn_frame(1000, 0),
            build_ipv6_flow_frame(42, 7),
            build_ipv4_tcp_syn_frame(1460, 100),
        ];
        let work_at = |i: usize| PacketWork {
            ingress_port: PortId(i as u16),
            packet: PacketBuf::from_slice(&frames[i]).unwrap(),
            tick: 100 + i as u64,
        };
        let items = [
            work_at(0),
            work_at(1),
            work_at(2),
            work_at(3),
            work_at(4),
            work_at(5),
        ];
        let mut out = [PacketWork {
            ingress_port: PortId(0),
            packet: PacketBuf::new(),
            tick: 0,
        }; CAP];

        assert_eq!(ring.push_batch(&items[..3]), 3);
        assert_eq!(ring.push_batch(&items[3..]), 1);
        assert_eq!(ring.pop_batch(&mut out[..2]), 2);
        for (slot, idx) in out[..2].iter().zip(0..2) {
            assert_eq!(slot.tick, items[idx].tick);
            assert_eq!(slot.ingress_port, items[idx].ingress_port);
            assert_eq!(slot.packet.as_slice(), frames[idx].as_slice());
        }

        // Force wraparound and drain the full ring, verifying exact contents.
        assert_eq!(ring.push_batch(&items[4..]), 2);
        assert_eq!(ring.pop_batch(&mut out), CAP);
        for (slot, idx) in out.iter().zip(2..6) {
            assert_eq!(slot.tick, items[idx].tick);
            assert_eq!(slot.ingress_port, items[idx].ingress_port);
            assert_eq!(slot.packet.as_slice(), frames[idx].as_slice());
        }
        assert!(ring.is_empty());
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

    fn insert_vlan_tag(frame: &[u8], tci: u16) -> std::vec::Vec<u8> {
        assert!(frame.len() >= ETH_HEADER_LEN);
        let mut tagged = std::vec::Vec::with_capacity(frame.len() + 4);
        tagged.extend_from_slice(&frame[..12]);
        tagged.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
        tagged.extend_from_slice(&tci.to_be_bytes());
        tagged.extend_from_slice(&frame[12..]);
        tagged
    }

    #[test]
    fn etherip_vlan_tagged_inner_frame_roundtrip() {
        let config = RouterConfig {
            max_mss: 1460,
            tunnel_mtu: 1500,
            fdb_aging_ticks: 300,
            reassembly_timeout_ticks: 1000,
        };
        let shared_a = SharedRouterState::new(config);
        let shared_b = SharedRouterState::new(config);
        shared_a.add_lan_port(LAN_A).unwrap();
        shared_a
            .add_generic_tunnel_port(TUN_A, TunnelConfig::EtherIpV6(tunnel_a_to_b()))
            .unwrap();
        assert_eq!(
            shared_a.port_kind(TUN_A),
            Some(PortKind::Tunnel(TunnelConfig::EtherIpV6(tunnel_a_to_b())))
        );
        shared_b
            .add_generic_tunnel_port(TUN_B, TunnelConfig::EtherIpV6(tunnel_b_to_a()))
            .unwrap();
        shared_b.add_lan_port(LAN_B).unwrap();

        let mut worker_a = WorkerContext::for_router(0, &shared_a);
        let mut worker_b = WorkerContext::for_router(0, &shared_b);
        let mut tx_a = [TxPacket::default(); MAX_TX_BATCH];
        let mut tx_b = [TxPacket::default(); MAX_TX_BATCH];

        let base = build_ipv4_tcp_syn_frame(1460, 32);
        let tagged = insert_vlan_tag(&base, 0x0123);
        assert_eq!(&tagged[12..14], &ETHERTYPE_VLAN.to_be_bytes());
        assert_eq!(&tagged[16..18], &ETHERTYPE_IPV4.to_be_bytes());

        let emitted_a = worker_a
            .process_packet(&shared_a, LAN_A, &tagged, 1, &mut tx_a)
            .unwrap();
        assert_eq!(emitted_a, 1);
        assert_eq!(tx_a[0].egress_port, TUN_A);
        assert_eq!(worker_a.stats.encapsulated, 1);
        assert_eq!(worker_a.stats.fragmented, 0);
        assert_eq!(worker_a.stats.dropped, 0);

        let emitted_b = worker_b
            .process_packet(&shared_b, TUN_B, tx_a[0].packet.as_slice(), 2, &mut tx_b)
            .unwrap();
        assert_eq!(emitted_b, 1);
        assert_eq!(tx_b[0].egress_port, LAN_B);
        assert_eq!(worker_b.stats.decapsulated, 1);
        assert_eq!(worker_b.stats.dropped, 0);

        let delivered = tx_b[0].packet.as_slice();
        assert_eq!(delivered, &tagged[..]);
        assert_eq!(&delivered[12..14], &ETHERTYPE_VLAN.to_be_bytes());
        assert_eq!(&delivered[14..16], &0x0123u16.to_be_bytes());
        assert_eq!(&delivered[16..18], &ETHERTYPE_IPV4.to_be_bytes());
    }

    #[test]
    fn etherip_ipv6_large_frame_out_of_order_reassembly_and_mss_clamp() {
        let config_a = RouterConfig {
            max_mss: 1460,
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
            .add_generic_tunnel_port(TUN_A, TunnelConfig::EtherIpV6(tunnel_a_to_b()))
            .unwrap();
        shared_b
            .add_generic_tunnel_port(TUN_B, TunnelConfig::EtherIpV6(tunnel_b_to_a()))
            .unwrap();
        shared_b.add_lan_port(LAN_B).unwrap();

        let mut worker_a = WorkerContext::for_router(0, &shared_a);
        let mut worker_b = WorkerContext::for_router(0, &shared_b);
        let mut tx_a = [TxPacket::default(); MAX_TX_BATCH];
        let mut tx_b = [TxPacket::default(); MAX_TX_BATCH];

        // Total inner Ethernet frame length is 14 + 20 + 24 + 1422 = 1480B.
        let original = build_ipv4_tcp_syn_frame(1460, 1422);
        assert_eq!(original.len(), 1480);

        let emitted_a = worker_a
            .process_packet(&shared_a, LAN_A, &original, 1, &mut tx_a)
            .unwrap();
        assert!(emitted_a >= 2, "expected IPv6 fragmentation, got {emitted_a}");
        assert_eq!(worker_a.stats.encapsulated, 1);
        assert_eq!(worker_a.stats.fragmented, 1);
        assert_eq!(worker_a.stats.dropped, 0);
        for tx in tx_a.iter().take(emitted_a) {
            assert_eq!(tx.egress_port, TUN_A);
        }

        // Deliver fragments out of order: last fragment first, first fragment last.
        let mut delivered: std::vec::Vec<std::vec::Vec<u8>> = std::vec::Vec::new();
        for step in 0..emitted_a {
            let fragment_index = emitted_a - 1 - step;
            let emitted_b = worker_b
                .process_packet(
                    &shared_b,
                    TUN_B,
                    tx_a[fragment_index].packet.as_slice(),
                    100 + step as u64,
                    &mut tx_b,
                )
                .unwrap();
            if step + 1 < emitted_a {
                assert_eq!(emitted_b, 0, "reassembly should still be waiting");
            }
            for out in tx_b.iter().take(emitted_b) {
                assert_eq!(out.egress_port, LAN_B);
                delivered.push(out.packet.as_slice().to_vec());
            }
        }

        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].len(), 1480);
        assert_eq!(worker_b.stats.reassembled, 1);
        assert_eq!(worker_b.stats.decapsulated, 1);
        assert_eq!(worker_b.stats.mss_clamped, 1);
        assert_eq!(worker_b.stats.rx_packets, emitted_a as u64);
        assert_eq!(worker_b.stats.dropped, 0);

        let mut expected = original.clone();
        assert_eq!(
            mss::clamp_tcp_mss_in_eth_frame(&mut expected, config_b.max_mss),
            Ok(true)
        );
        assert_eq!(delivered[0], expected);
        let tcp_off = ETH_HEADER_LEN + 20;
        assert_eq!(
            u16::from_be_bytes([
                delivered[0][tcp_off + 22],
                delivered[0][tcp_off + 23]
            ]),
            1360
        );
    }

    const ROUTER_B_VXLAN_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0xBE]);
    const ROUTER_C_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0xC3]);
    const ROUTER_B_UNDERLAY_V4: [u8; 4] = [192, 0, 2, 1];
    const ROUTER_C_UNDERLAY_V4: [u8; 4] = [192, 0, 2, 2];
    const ROUTER_B_UNDERLAY_V6: Ipv6Addr =
        Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xB1]);
    const ROUTER_C_UNDERLAY_V6: Ipv6Addr =
        Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xC1]);

    fn run_cross_protocol_bridge(use_ipv6_underlay: bool) {
        const VNI: u32 = 0x12345;
        let b_to_c = if use_ipv6_underlay {
            VxlanTunnelConfig::new_ipv6(
                VNI,
                ROUTER_B_UNDERLAY_V6,
                ROUTER_C_UNDERLAY_V6,
                ROUTER_B_VXLAN_MAC,
                ROUTER_C_MAC,
            )
        } else {
            VxlanTunnelConfig::new_ipv4(
                VNI,
                ROUTER_B_UNDERLAY_V4,
                ROUTER_C_UNDERLAY_V4,
                ROUTER_B_VXLAN_MAC,
                ROUTER_C_MAC,
            )
        };
        let c_to_b = if use_ipv6_underlay {
            VxlanTunnelConfig::new_ipv6(
                VNI,
                ROUTER_C_UNDERLAY_V6,
                ROUTER_B_UNDERLAY_V6,
                ROUTER_C_MAC,
                ROUTER_B_VXLAN_MAC,
            )
        } else {
            VxlanTunnelConfig::new_ipv4(
                VNI,
                ROUTER_C_UNDERLAY_V4,
                ROUTER_B_UNDERLAY_V4,
                ROUTER_C_MAC,
                ROUTER_B_VXLAN_MAC,
            )
        };

        let config = RouterConfig {
            max_mss: 1460,
            tunnel_mtu: 1500,
            fdb_aging_ticks: 1000,
            reassembly_timeout_ticks: 1000,
        };
        let shared_a = SharedRouterState::new(config);
        let shared_b = SharedRouterState::new(config);
        let shared_c = SharedRouterState::new(config);

        let b_etherip = TUN_B;
        let b_vxlan = LAN_B;
        let c_vxlan = PortId(1);
        let c_lan = PortId(2);

        shared_a.add_lan_port(LAN_A).unwrap();
        shared_a
            .add_generic_tunnel_port(TUN_A, TunnelConfig::EtherIpV6(tunnel_a_to_b()))
            .unwrap();
        shared_b
            .add_generic_tunnel_port(b_etherip, TunnelConfig::EtherIpV6(tunnel_b_to_a()))
            .unwrap();
        shared_b.add_vxlan_port(b_vxlan, b_to_c).unwrap();
        assert_eq!(
            shared_b.port_kind(b_vxlan),
            Some(PortKind::Tunnel(TunnelConfig::Vxlan(b_to_c)))
        );
        shared_c.add_vxlan_port(c_vxlan, c_to_b).unwrap();
        shared_c.add_lan_port(c_lan).unwrap();

        let mut worker_a = WorkerContext::for_router(0, &shared_a);
        let mut worker_b = WorkerContext::for_router(0, &shared_b);
        let mut worker_c = WorkerContext::for_router(0, &shared_c);
        let mut tx_a = [TxPacket::default(); MAX_TX_BATCH];
        let mut tx_b = [TxPacket::default(); MAX_TX_BATCH];
        let mut tx_c = [TxPacket::default(); MAX_TX_BATCH];

        let original = build_ipv4_tcp_syn_frame(1460, 64);
        let emitted_a = worker_a
            .process_packet(&shared_a, LAN_A, &original, 10, &mut tx_a)
            .unwrap();
        assert_eq!(emitted_a, 1);
        assert_eq!(tx_a[0].egress_port, TUN_A);
        let emitted_b = worker_b
            .process_packet(
                &shared_b,
                b_etherip,
                tx_a[0].packet.as_slice(),
                20,
                &mut tx_b,
            )
            .unwrap();
        assert_eq!(emitted_b, 1);
        assert_eq!(tx_b[0].egress_port, b_vxlan);
        let emitted_c = worker_c
            .process_packet(
                &shared_c,
                c_vxlan,
                tx_b[0].packet.as_slice(),
                30,
                &mut tx_c,
            )
            .unwrap();
        assert_eq!(emitted_c, 1);
        assert_eq!(tx_c[0].egress_port, c_lan);
        assert_eq!(tx_c[0].packet.as_slice(), &original[..]);

        // Reply frame in the reverse direction; swap MACs and tweak payload.
        let mut reply = original.clone();
        reply[0..6].copy_from_slice(&HOST_A_MAC.0);
        reply[6..12].copy_from_slice(&HOST_B_MAC.0);
        let last = reply.len() - 1;
        reply[last] ^= 0x5A;

        let emitted_c_rev = worker_c
            .process_packet(&shared_c, c_lan, &reply, 40, &mut tx_c)
            .unwrap();
        assert_eq!(emitted_c_rev, 1);
        assert_eq!(tx_c[0].egress_port, c_vxlan);
        let emitted_b_rev = worker_b
            .process_packet(
                &shared_b,
                b_vxlan,
                tx_c[0].packet.as_slice(),
                50,
                &mut tx_b,
            )
            .unwrap();
        assert_eq!(emitted_b_rev, 1);
        assert_eq!(tx_b[0].egress_port, b_etherip);
        let emitted_a_rev = worker_a
            .process_packet(&shared_a, TUN_A, tx_b[0].packet.as_slice(), 60, &mut tx_a)
            .unwrap();
        assert_eq!(emitted_a_rev, 1);
        assert_eq!(tx_a[0].egress_port, LAN_A);
        assert_eq!(tx_a[0].packet.as_slice(), &reply[..]);

        // MAC learning is consistent across all heterogeneous tunnel ports.
        assert_eq!(
            shared_a.bridge.lock().lookup(HOST_A_MAC, 60),
            Some(LAN_A)
        );
        assert_eq!(
            shared_a.bridge.lock().lookup(HOST_B_MAC, 60),
            Some(TUN_A)
        );
        assert_eq!(
            shared_b.bridge.lock().lookup(HOST_A_MAC, 60),
            Some(b_etherip)
        );
        assert_eq!(
            shared_b.bridge.lock().lookup(HOST_B_MAC, 60),
            Some(b_vxlan)
        );
        assert_eq!(
            shared_c.bridge.lock().lookup(HOST_A_MAC, 60),
            Some(c_vxlan)
        );
        assert_eq!(
            shared_c.bridge.lock().lookup(HOST_B_MAC, 60),
            Some(c_lan)
        );

        assert_eq!(worker_a.stats.encapsulated, 1);
        assert_eq!(worker_a.stats.decapsulated, 1);
        assert_eq!(worker_a.stats.dropped, 0);
        assert_eq!(worker_b.stats.encapsulated, 2);
        assert_eq!(worker_b.stats.decapsulated, 2);
        assert_eq!(worker_b.stats.dropped, 0);
        assert_eq!(worker_c.stats.encapsulated, 1);
        assert_eq!(worker_c.stats.decapsulated, 1);
        assert_eq!(worker_c.stats.dropped, 0);
    }

    #[test]
    fn process_batch_matches_per_packet_for_mixed_lan_and_tunnel() {
        let config = RouterConfig {
            max_mss: 1460,
            tunnel_mtu: 1500,
            fdb_aging_ticks: 300,
            reassembly_timeout_ticks: 1000,
        };
        let origin = SharedRouterState::new(config);
        origin.add_lan_port(LAN_A).unwrap();
        origin
            .add_tunnel_port(TUN_A, tunnel_a_to_b())
            .unwrap();
        let mut origin_worker = WorkerContext::for_router(0, &origin);
        let mut origin_tx = [TxPacket::default(); MAX_TX_BATCH];
        let lan_frame = build_ipv4_tcp_syn_frame(1460, 32);
        let emitted = origin_worker
            .process_packet(&origin, LAN_A, &lan_frame, 1, &mut origin_tx)
            .unwrap();
        assert_eq!(emitted, 1);
        let tunnel_frame = origin_tx[0].packet;

        let batch_shared = SharedRouterState::new(config);
        batch_shared
            .add_tunnel_port(TUN_B, tunnel_b_to_a())
            .unwrap();
        batch_shared.add_lan_port(LAN_B).unwrap();
        let single_shared = SharedRouterState::new(config);
        single_shared
            .add_tunnel_port(TUN_B, tunnel_b_to_a())
            .unwrap();
        single_shared.add_lan_port(LAN_B).unwrap();

        let works = [
            work(LAN_B, &lan_frame, 10),
            work(LAN_B, &lan_frame, 11),
            PacketWork {
                ingress_port: TUN_B,
                packet: tunnel_frame,
                tick: 12,
            },
        ];

        let mut batch_worker = WorkerContext::for_router(0, &batch_shared);
        let mut batch_tx = [TxPacket::default(); MAX_TX_BATCH];
        let batch_count = batch_worker.process_batch(&batch_shared, &works, &mut batch_tx);

        let mut single_worker = WorkerContext::for_router(0, &single_shared);
        let mut single_tx = [TxPacket::default(); MAX_TX_BATCH];
        let mut single_count = 0usize;
        let mut step_tx = [TxPacket::default(); MAX_TX_BATCH];
        for item in &works {
            let step_count = single_worker
                .process_packet(
                    &single_shared,
                    item.ingress_port,
                    item.packet.as_slice(),
                    item.tick,
                    &mut step_tx,
                )
                .unwrap();
            for packet in step_tx.iter().take(step_count) {
                single_tx[single_count] = *packet;
                single_count += 1;
            }
        }

        assert_eq!(batch_count, single_count);
        assert!(batch_count > 0);
        for i in 0..batch_count {
            assert_eq!(batch_tx[i].egress_port, single_tx[i].egress_port);
            assert_eq!(
                batch_tx[i].packet.as_slice(),
                single_tx[i].packet.as_slice()
            );
        }
        assert_eq!(batch_worker.stats, single_worker.stats);
    }

    #[test]
    fn cross_protocol_l2_bridge_etherip_to_vxlan_ipv4_and_ipv6() {
        run_cross_protocol_bridge(false);
        run_cross_protocol_bridge(true);
    }

    fn build_eth_ipv4_udp_frame(total_len: usize) -> std::vec::Vec<u8> {
        assert!(total_len >= ETH_HEADER_LEN + 20);
        let mut frame = std::vec![0u8; total_len];
        frame[0..6].copy_from_slice(&HOST_B_MAC.0);
        frame[6..12].copy_from_slice(&HOST_A_MAC.0);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let ip_len = total_len - ETH_HEADER_LEN;
        let ip = &mut frame[ETH_HEADER_LEN..ETH_HEADER_LEN + 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
        for (i, byte) in frame[ETH_HEADER_LEN + 20..].iter_mut().enumerate() {
            *byte = ((i * 7 + 3) % 251) as u8;
        }
        frame
    }

    #[test]
    fn etherip_ipsec_esp_roundtrip_and_fragmentation() {
        let config = RouterConfig {
            max_mss: 1460,
            tunnel_mtu: 1280,
            fdb_aging_ticks: 300,
            reassembly_timeout_ticks: 1000,
        };
        let shared_a = SharedRouterState::new(config);
        let shared_b = SharedRouterState::new(config);
        shared_a.add_lan_port(LAN_A).unwrap();
        shared_a.add_tunnel_port(TUN_A, tunnel_a_to_b()).unwrap();
        shared_b.add_tunnel_port(TUN_B, tunnel_b_to_a()).unwrap();
        shared_b.add_lan_port(LAN_B).unwrap();

        let key = [0x42u8; 32];
        let salt = [0x24u8; 4];
        let sa_a = EspSaConfig::symmetric(0x1234, key, salt, ROUTER_A_IP, ROUTER_B_IP);
        let sa_b = EspSaConfig::symmetric(0x1234, key, salt, ROUTER_B_IP, ROUTER_A_IP);
        shared_a.set_ipsec_sa(Some(sa_a));
        shared_b.set_ipsec_sa(Some(sa_b));

        let mut worker_a = WorkerContext::for_router(0, &shared_a);
        let mut worker_b = WorkerContext::for_router(0, &shared_b);
        let mut tx_a = [TxPacket::default(); MAX_TX_BATCH];
        let mut tx_b = [TxPacket::default(); MAX_TX_BATCH];

        // Small frame: unfragmented ESP transport-mode packet.
        let small = build_eth_ipv4_udp_frame(64);
        let emitted_a = worker_a
            .process_packet(&shared_a, LAN_A, &small, 1, &mut tx_a)
            .unwrap();
        assert_eq!(emitted_a, 1);
        assert_eq!(tx_a[0].egress_port, TUN_A);
        let small_esp = tx_a[0].packet.as_slice();
        assert_eq!(
            u16::from_be_bytes([small_esp[12], small_esp[13]]),
            ETHERTYPE_IPV6
        );
        assert_eq!(small_esp[ETH_HEADER_LEN + 6], IPPROTO_ESP);
        let emitted_b = worker_b
            .process_packet(&shared_b, TUN_B, small_esp, 2, &mut tx_b)
            .unwrap();
        assert_eq!(emitted_b, 1);
        assert_eq!(tx_b[0].egress_port, LAN_B);
        assert_eq!(tx_b[0].packet.as_slice(), &small[..]);

        // 1450-byte frame: ESP-protected outer IPv6 packet must be fragmented.
        let large = build_eth_ipv4_udp_frame(1450);
        let emitted_a = worker_a
            .process_packet(&shared_a, LAN_A, &large, 10, &mut tx_a)
            .unwrap();
        assert!(
            emitted_a >= 2,
            "expected fragmentation of ESP packet, got {emitted_a}"
        );
        for tx in tx_a.iter().take(emitted_a) {
            assert_eq!(tx.egress_port, TUN_A);
            let fragment = tx.packet.as_slice();
            assert_eq!(fragment[ETH_HEADER_LEN + 6], IPPROTO_IPV6_FRAG);
            assert_eq!(
                fragment[ETH_HEADER_LEN + IPV6_HEADER_LEN],
                IPPROTO_ESP
            );
        }

        let mut delivered: std::vec::Vec<std::vec::Vec<u8>> = std::vec::Vec::new();
        for (i, tx) in tx_a.iter().take(emitted_a).enumerate() {
            let emitted_b = worker_b
                .process_packet(
                    &shared_b,
                    TUN_B,
                    tx.packet.as_slice(),
                    20 + i as u64,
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
        assert_eq!(delivered[0], large);
        assert_eq!(worker_a.stats.fragmented, 1);
        assert_eq!(worker_b.stats.reassembled, 1);
        assert_eq!(worker_a.stats.dropped, 0);
        assert_eq!(worker_b.stats.dropped, 0);

        let (cfg_a, stats_a) = shared_a.ipsec_status().expect("SA A configured");
        assert_eq!(cfg_a, sa_a);
        assert_eq!(stats_a.tx_packets, 2);
        let (cfg_b, stats_b) = shared_b.ipsec_status().expect("SA B configured");
        assert_eq!(cfg_b, sa_b);
        assert_eq!(stats_b.rx_packets, 2);
    }

    #[test]
    fn etherip_ipsec_rejects_plaintext_downgrade() {
        let config = RouterConfig {
            max_mss: 1460,
            tunnel_mtu: 1280,
            fdb_aging_ticks: 300,
            reassembly_timeout_ticks: 1000,
        };
        let shared_b = SharedRouterState::new(config);
        shared_b
            .add_tunnel_port(TUN_B, tunnel_b_to_a())
            .unwrap();
        shared_b.add_lan_port(LAN_B).unwrap();
        let sa_b = EspSaConfig::symmetric(
            0x1234,
            [0x42u8; 32],
            [0x24u8; 4],
            ROUTER_B_IP,
            ROUTER_A_IP,
        );
        shared_b.set_ipsec_sa(Some(sa_b));

        let inner = build_eth_ipv4_udp_frame(64);
        let plaintext = etherip::encapsulate_ipv6(&inner, &tunnel_a_to_b()).unwrap();
        assert_eq!(
            plaintext.as_slice()[ETH_HEADER_LEN + 6],
            IPPROTO_ETHERIP
        );

        let mut worker_b = WorkerContext::for_router(0, &shared_b);
        let mut tx_b = [TxPacket::default(); MAX_TX_BATCH];
        let result = worker_b.process_packet(
            &shared_b,
            TUN_B,
            plaintext.as_slice(),
            1,
            &mut tx_b,
        );
        assert_eq!(result, Err(RouterError::InvalidProtocol));
        assert_eq!(worker_b.stats.dropped, 1);
    }
}