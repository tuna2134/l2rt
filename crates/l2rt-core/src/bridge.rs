//! IEEE 802.1D-style L2 Bridge for `no_std` environments.
//!
//! Uses fixed-size arrays only: no heap allocation, no `std`.

use crate::types::{MacAddr, PortId, RouterError, ETH_HEADER_LEN};

/// Number of buckets in the set-associative forwarding database (FDB).
pub const FDB_BUCKETS: usize = 256;

/// Number of ways (entries) per FDB bucket.
pub const FDB_WAYS: usize = 4;

/// Maximum number of entries in the forwarding database (FDB).
pub const MAX_FDB_ENTRIES: usize = FDB_BUCKETS * FDB_WAYS;

/// Maximum number of bridge ports.
pub const MAX_BRIDGE_PORTS: usize = 16;

/// A single forwarding database entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdbEntry {
    pub mac: MacAddr,
    pub port: PortId,
    pub last_seen_tick: u64,
    pub valid: bool,
}

/// Forwarding decision for a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardDecision {
    /// Send only to the specified egress port.
    Unicast(PortId),
    /// Flood to all ports except the ingress port.
    Flood,
    /// Drop the frame (e.g. hairpin / same-port forwarding).
    Drop,
}

const EMPTY_FDB_ENTRY: FdbEntry = FdbEntry {
    mac: MacAddr::ZERO,
    port: PortId(0),
    last_seen_tick: 0,
    valid: false,
};

/// Fast inline FNV-1a + multiply hash of a MAC address, reduced modulo the
/// number of FDB buckets.
#[inline]
fn hash_mac_bucket(mac: MacAddr) -> usize {
    let mut hash = 0x811c_9dc5u32;
    let bytes = mac.0;
    hash ^= bytes[0] as u32;
    hash = hash.wrapping_mul(0x0100_0193);
    hash ^= bytes[1] as u32;
    hash = hash.wrapping_mul(0x0100_0193);
    hash ^= bytes[2] as u32;
    hash = hash.wrapping_mul(0x0100_0193);
    hash ^= bytes[3] as u32;
    hash = hash.wrapping_mul(0x0100_0193);
    hash ^= bytes[4] as u32;
    hash = hash.wrapping_mul(0x0100_0193);
    hash ^= bytes[5] as u32;
    hash = hash.wrapping_mul(0x0100_0193);
    // Final multiply-xorshift mix so the low bucket bits depend on all bits.
    hash ^= hash >> 16;
    hash = hash.wrapping_mul(0x7feb_352d);
    hash ^= hash >> 15;
    (hash as usize) % FDB_BUCKETS
}

/// IEEE 802.1D-style L2 learning bridge with fixed-size state.
#[derive(Debug, Clone)]
pub struct L2Bridge {
    ports: [Option<PortId>; MAX_BRIDGE_PORTS],
    /// Flat set-associative table: `FDB_BUCKETS` buckets of `FDB_WAYS` ways.
    fdb: [FdbEntry; MAX_FDB_ENTRIES],
    aging_ticks: u64,
}

impl L2Bridge {
    /// Create a new bridge with the given FDB aging threshold in ticks.
    pub const fn new(aging_ticks: u64) -> Self {
        Self {
            ports: [None; MAX_BRIDGE_PORTS],
            fdb: [EMPTY_FDB_ENTRY; MAX_FDB_ENTRIES],
            aging_ticks,
        }
    }

    /// Register a port. Duplicate registration is ignored.
    pub fn add_port(&mut self, port: PortId) -> Result<(), RouterError> {
        let mut free_index = None;
        for (i, slot) in self.ports.iter().enumerate() {
            match *slot {
                Some(existing) if existing == port => return Ok(()),
                None if free_index.is_none() => free_index = Some(i),
                _ => {}
            }
        }
        match free_index {
            Some(i) => {
                self.ports[i] = Some(port);
                Ok(())
            }
            None => Err(RouterError::BufferFull),
        }
    }

    /// Remove a port and invalidate all FDB entries learned on it.
    pub fn remove_port(&mut self, port: PortId) {
        for slot in self.ports.iter_mut() {
            if *slot == Some(port) {
                *slot = None;
            }
        }
        for entry in self.fdb.iter_mut() {
            if entry.valid && entry.port == port {
                entry.valid = false;
            }
        }
    }

    /// Returns true if `entry` has aged out at `now_tick`.
    #[inline]
    fn is_expired(aging_ticks: u64, entry: &FdbEntry, now_tick: u64) -> bool {
        now_tick.saturating_sub(entry.last_seen_tick) > aging_ticks
    }

    /// Returns true if the MAC address may be learned as a source.
    #[inline]
    fn is_learnable(mac: MacAddr) -> bool {
        !mac.is_multicast() && !mac.is_broadcast() && !mac.is_zero()
    }

    #[inline]
    fn bucket_base(bucket: usize) -> usize {
        bucket * FDB_WAYS
    }

    /// Learn a source MAC address on an ingress port at `now_tick`.
    pub fn learn(&mut self, src_mac: MacAddr, ingress_port: PortId, now_tick: u64) {
        if !Self::is_learnable(src_mac) {
            return;
        }

        let base = Self::bucket_base(hash_mac_bucket(src_mac));
        let bucket = &mut self.fdb[base..base + FDB_WAYS];

        // Update an existing valid entry (supports MAC move).
        for entry in bucket.iter_mut() {
            if entry.valid && entry.mac == src_mac {
                entry.port = ingress_port;
                entry.last_seen_tick = now_tick;
                return;
            }
        }

        // Find an invalid or expired slot within this bucket.
        for entry in bucket.iter_mut() {
            if !entry.valid || Self::is_expired(self.aging_ticks, entry, now_tick) {
                *entry = FdbEntry {
                    mac: src_mac,
                    port: ingress_port,
                    last_seen_tick: now_tick,
                    valid: true,
                };
                return;
            }
        }

        // Bucket full: evict the oldest entry (LRU by last_seen_tick) in it.
        let mut oldest_idx = 0usize;
        let mut oldest_tick = bucket[0].last_seen_tick;
        for (i, entry) in bucket.iter().enumerate().skip(1) {
            if entry.last_seen_tick < oldest_tick {
                oldest_tick = entry.last_seen_tick;
                oldest_idx = i;
            }
        }
        bucket[oldest_idx] = FdbEntry {
            mac: src_mac,
            port: ingress_port,
            last_seen_tick: now_tick,
            valid: true,
        };
    }

    /// Look up the egress port for `dst_mac`, ignoring expired entries.
    pub fn lookup(&self, dst_mac: MacAddr, now_tick: u64) -> Option<PortId> {
        let base = Self::bucket_base(hash_mac_bucket(dst_mac));
        let bucket = &self.fdb[base..base + FDB_WAYS];
        for entry in bucket.iter() {
            if entry.valid
                && entry.mac == dst_mac
                && !Self::is_expired(self.aging_ticks, entry, now_tick)
            {
                return Some(entry.port);
            }
        }
        None
    }

    /// Invalidate all expired FDB entries and return how many were removed.
    pub fn age_out(&mut self, now_tick: u64) -> usize {
        let mut removed = 0usize;
        for entry in self.fdb.iter_mut() {
            if entry.valid && Self::is_expired(self.aging_ticks, entry, now_tick) {
                entry.valid = false;
                removed += 1;
            }
        }
        removed
    }

    /// Copy currently valid, non-expired FDB entries into `out` for display.
    ///
    /// Returns the number of entries written (at most `out.len()`).
    pub fn snapshot_fdb(&self, out: &mut [FdbEntry], now_tick: u64) -> usize {
        let mut count = 0usize;
        for entry in self.fdb.iter() {
            if count >= out.len() {
                break;
            }
            if entry.valid && !Self::is_expired(self.aging_ticks, entry, now_tick) {
                out[count] = *entry;
                count += 1;
            }
        }
        count
    }

    /// Copy the registered ports into `out`, returning how many were written.
    pub fn ports(&self, out: &mut [PortId; MAX_BRIDGE_PORTS]) -> usize {
        let mut count = 0usize;
        for slot in self.ports.iter() {
            if let Some(port) = *slot {
                if count < out.len() {
                    out[count] = port;
                    count += 1;
                }
            }
        }
        count
    }

    /// Process an Ethernet frame received on `ingress_port`.
    pub fn process_frame(
        &mut self,
        ingress_port: PortId,
        eth_frame: &[u8],
        now_tick: u64,
    ) -> Result<ForwardDecision, RouterError> {
        if eth_frame.len() < ETH_HEADER_LEN {
            return Err(RouterError::PacketTooShort);
        }

        let dst_mac = MacAddr([
            eth_frame[0],
            eth_frame[1],
            eth_frame[2],
            eth_frame[3],
            eth_frame[4],
            eth_frame[5],
        ]);
        let src_mac = MacAddr([
            eth_frame[6],
            eth_frame[7],
            eth_frame[8],
            eth_frame[9],
            eth_frame[10],
            eth_frame[11],
        ]);

        self.learn(src_mac, ingress_port, now_tick);

        if dst_mac.is_broadcast() || dst_mac.is_multicast() {
            return Ok(ForwardDecision::Flood);
        }

        match self.lookup(dst_mac, now_tick) {
            Some(port) if port == ingress_port => Ok(ForwardDecision::Drop),
            Some(port) => Ok(ForwardDecision::Unicast(port)),
            None => Ok(ForwardDecision::Flood),
        }
    }

    /// Resolve a forwarding decision into egress ports.
    #[inline]
    pub fn egress_ports(
        &self,
        ingress_port: PortId,
        decision: ForwardDecision,
        out: &mut [PortId; MAX_BRIDGE_PORTS],
    ) -> usize {
        let mut count = 0usize;
        match decision {
            ForwardDecision::Drop => 0,
            ForwardDecision::Unicast(target) => {
                if target != ingress_port
                    && self.ports.iter().any(|slot| *slot == Some(target))
                {
                    out[0] = target;
                    1
                } else {
                    0
                }
            }
            ForwardDecision::Flood => {
                for slot in self.ports.iter() {
                    if let Some(port) = *slot {
                        if port != ingress_port && count < out.len() {
                            out[count] = port;
                            count += 1;
                        }
                    }
                }
                count
            }
        }
    }

    /// Number of currently valid FDB entries.
    pub fn fdb_len(&self) -> usize {
        self.fdb.iter().filter(|entry| entry.valid).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P1: PortId = PortId(1);
    const P2: PortId = PortId(2);
    const P3: PortId = PortId(3);

    const MAC_A: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    const MAC_B: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    const MAC_C: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);

    fn frame(dst: MacAddr, src: MacAddr) -> [u8; ETH_HEADER_LEN] {
        [
            dst.0[0], dst.0[1], dst.0[2], dst.0[3], dst.0[4], dst.0[5], src.0[0], src.0[1],
            src.0[2], src.0[3], src.0[4], src.0[5], 0x08, 0x00,
        ]
    }

    fn bridge_with_ports() -> L2Bridge {
        let mut bridge = L2Bridge::new(100);
        bridge.add_port(P1).unwrap();
        bridge.add_port(P2).unwrap();
        bridge.add_port(P3).unwrap();
        bridge
    }

    #[test]
    fn learn_valid_mac_and_lookup() {
        let mut bridge = bridge_with_ports();
        bridge.learn(MAC_A, P1, 10);
        assert_eq!(bridge.fdb_len(), 1);
        assert_eq!(bridge.lookup(MAC_A, 10), Some(P1));
        assert_eq!(bridge.lookup(MAC_A, 110), Some(P1)); // age == aging_ticks: still valid
        assert_eq!(bridge.lookup(MAC_A, 111), None); // age > aging_ticks: expired
    }

    #[test]
    fn does_not_learn_broadcast_multicast_or_zero() {
        let mut bridge = bridge_with_ports();
        let multicast = MacAddr([0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]);
        bridge.learn(MacAddr::BROADCAST, P1, 1);
        bridge.learn(multicast, P1, 1);
        bridge.learn(MacAddr::ZERO, P1, 1);
        assert_eq!(bridge.fdb_len(), 0);
        assert_eq!(bridge.lookup(MacAddr::BROADCAST, 1), None);
        assert_eq!(bridge.lookup(multicast, 1), None);
        assert_eq!(bridge.lookup(MacAddr::ZERO, 1), None);
    }

    #[test]
    fn unicast_forwarding_to_known_port() {
        let mut bridge = bridge_with_ports();
        // MAC_A learned on P1, MAC_B learned on P2.
        bridge.process_frame(P1, &frame(MAC_B, MAC_A), 1).unwrap();
        let decision = bridge.process_frame(P2, &frame(MAC_A, MAC_B), 2).unwrap();
        assert_eq!(decision, ForwardDecision::Unicast(P1));
    }

    #[test]
    fn unknown_unicast_floods() {
        let mut bridge = bridge_with_ports();
        let decision = bridge.process_frame(P1, &frame(MAC_B, MAC_A), 1).unwrap();
        assert_eq!(decision, ForwardDecision::Flood);
        // Source was still learned.
        assert_eq!(bridge.lookup(MAC_A, 1), Some(P1));
    }

    #[test]
    fn broadcast_and_multicast_flood() {
        let mut bridge = bridge_with_ports();
        let bcast = bridge
            .process_frame(P1, &frame(MacAddr::BROADCAST, MAC_A), 1)
            .unwrap();
        assert_eq!(bcast, ForwardDecision::Flood);

        let multicast = MacAddr([0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB]);
        let mcast = bridge
            .process_frame(P2, &frame(multicast, MAC_B), 2)
            .unwrap();
        assert_eq!(mcast, ForwardDecision::Flood);
    }

    #[test]
    fn same_port_hairpin_is_dropped() {
        let mut bridge = bridge_with_ports();
        bridge.learn(MAC_A, P1, 1);
        let decision = bridge.process_frame(P1, &frame(MAC_A, MAC_A), 2).unwrap();
        assert_eq!(decision, ForwardDecision::Drop);
    }

    #[test]
    fn mac_move_updates_port_and_timestamp() {
        let mut bridge = bridge_with_ports();
        bridge.learn(MAC_A, P1, 1);
        assert_eq!(bridge.lookup(MAC_A, 1), Some(P1));

        bridge.learn(MAC_A, P2, 5);
        assert_eq!(bridge.fdb_len(), 1);
        assert_eq!(bridge.lookup(MAC_A, 5), Some(P2));

        // Timestamp updated, so still valid at tick 105.
        assert_eq!(bridge.lookup(MAC_A, 105), Some(P2));
        assert_eq!(bridge.lookup(MAC_A, 106), None);
    }

    #[test]
    fn aging_and_age_out() {
        let mut bridge = bridge_with_ports();
        bridge.learn(MAC_A, P1, 10);
        bridge.learn(MAC_B, P2, 50);

        assert_eq!(bridge.lookup(MAC_A, 110), Some(P1));
        assert_eq!(bridge.lookup(MAC_A, 111), None);
        assert_eq!(bridge.age_out(111), 1);
        assert_eq!(bridge.fdb_len(), 1);
        assert_eq!(bridge.age_out(111), 0);
        assert_eq!(bridge.lookup(MAC_B, 111), Some(P2));

        // All remaining entries age out eventually.
        assert_eq!(bridge.age_out(151), 1);
        assert_eq!(bridge.fdb_len(), 0);
    }

    fn mac_in_same_bucket(bucket: usize, seed: u32) -> MacAddr {
        for i in 0..1_000_000u32 {
            let v = seed.wrapping_add(i);
            let mac = MacAddr([
                0x02,
                0x00,
                (v >> 24) as u8,
                (v >> 16) as u8,
                (v >> 8) as u8,
                v as u8,
            ]);
            if hash_mac_bucket(mac) == bucket && L2Bridge::is_learnable(mac) {
                return mac;
            }
        }
        panic!("could not find MAC in bucket");
    }

    #[test]
    fn expired_slot_is_reused_by_learn() {
        let mut bridge = bridge_with_ports();
        let bucket = hash_mac_bucket(MAC_A);
        let mac_b = mac_in_same_bucket(bucket, 0x10);
        assert_ne!(mac_b, MAC_A);
        bridge.learn(MAC_A, P1, 1);
        // At tick 200, MAC_A is expired; learning mac_b (same bucket) should
        // reuse its slot.
        bridge.learn(mac_b, P2, 200);
        assert_eq!(bridge.fdb_len(), 1);
        assert_eq!(bridge.lookup(MAC_A, 200), None);
        assert_eq!(bridge.lookup(mac_b, 200), Some(P2));
    }

    #[test]
    fn full_fdb_evicts_oldest_entry() {
        let mut bridge = L2Bridge::new(u64::MAX);
        let bucket = hash_mac_bucket(MAC_A);
        // Find 5 distinct MACs in the same bucket.
        let mut macs = [MAC_A; FDB_WAYS + 1];
        let mut used = 0usize;
        let mut seed = 0x100u32;
        while used <= FDB_WAYS {
            let candidate = mac_in_same_bucket(bucket, seed);
            seed = seed.wrapping_add(1);
            if !macs[..used].iter().any(|m| *m == candidate) {
                macs[used] = candidate;
                used += 1;
            }
        }
        for i in 0..FDB_WAYS {
            assert_eq!(hash_mac_bucket(macs[i]), bucket);
            bridge.learn(macs[i], P1, i as u64 + 1);
        }
        assert_eq!(bridge.fdb_len(), FDB_WAYS);
        for mac in macs[..FDB_WAYS].iter() {
            assert_eq!(bridge.lookup(*mac, 1000), Some(P1));
        }

        // A 5th MAC in the same bucket evicts the oldest (tick 1).
        bridge.learn(macs[FDB_WAYS], P2, 2000);
        assert_eq!(bridge.fdb_len(), FDB_WAYS);
        assert_eq!(bridge.lookup(macs[0], 2000), None);
        assert_eq!(bridge.lookup(macs[FDB_WAYS], 2000), Some(P2));
        for mac in macs[1..FDB_WAYS].iter() {
            assert_eq!(bridge.lookup(*mac, 2000), Some(P1));
        }
    }

    #[test]
    fn fdb_set_associative_lookup_constant_ways_and_snapshot() {
        let mut bridge = bridge_with_ports();
        let bucket = hash_mac_bucket(MAC_A);
        // Find four distinct MACs in the same bucket.
        let mut macs = [MAC_A; FDB_WAYS];
        let mut used = 0usize;
        let mut seed = 0x5000u32;
        while used < FDB_WAYS {
            let candidate = mac_in_same_bucket(bucket, seed);
            seed = seed.wrapping_add(1);
            if !macs[..used].iter().any(|m| *m == candidate) {
                macs[used] = candidate;
                used += 1;
            }
        }
        // Add entries in other buckets as well.
        bridge.learn(MAC_B, P2, 5);
        bridge.learn(MAC_C, P3, 6);
        for (i, mac) in macs.iter().enumerate() {
            bridge.learn(*mac, P1, 10 + i as u64);
        }
        for mac in macs.iter() {
            assert_eq!(bridge.lookup(*mac, 20), Some(P1));
        }
        assert_eq!(bridge.lookup(MAC_B, 20), Some(P2));
        assert_eq!(bridge.lookup(MAC_C, 20), Some(P3));
        assert_eq!(bridge.fdb_len(), 6);

        // Snapshot only valid non-expired entries.
        let mut snapshot = [EMPTY_FDB_ENTRY; 8];
        // At tick 50 all six entries are within the 100-tick aging window.
        let count = bridge.snapshot_fdb(&mut snapshot, 50);
        assert_eq!(count, 6);
        assert!(snapshot[..count]
            .iter()
            .any(|entry| entry.mac == MAC_B && entry.port == P2));
        assert!(snapshot[..count]
            .iter()
            .any(|entry| entry.mac == MAC_C && entry.port == P3));

        // Limited output buffer returns at most its length.
        let mut small = [EMPTY_FDB_ENTRY; 2];
        assert_eq!(bridge.snapshot_fdb(&mut small, 50), 2);

        // Expired entries are omitted from the snapshot.
        let count = bridge.snapshot_fdb(&mut snapshot, 6 + 101);
        assert_eq!(count, FDB_WAYS);

        let mut ports = [PortId(0); MAX_BRIDGE_PORTS];
        let port_count = bridge.ports(&mut ports);
        assert_eq!(port_count, 3);
        assert_eq!(&ports[..port_count], &[P1, P2, P3]);
    }

    #[test]
    fn remove_port_flushes_learned_entries() {
        let mut bridge = bridge_with_ports();
        bridge.learn(MAC_A, P1, 1);
        bridge.learn(MAC_B, P2, 1);

        bridge.remove_port(P1);
        assert_eq!(bridge.fdb_len(), 1);
        assert_eq!(bridge.lookup(MAC_A, 1), None);
        assert_eq!(bridge.lookup(MAC_B, 1), Some(P2));

        let mut out = [PortId(0); MAX_BRIDGE_PORTS];
        let count = bridge.egress_ports(P2, ForwardDecision::Unicast(P1), &mut out);
        assert_eq!(count, 0);
    }

    #[test]
    fn add_port_deduplicates_and_reports_full() {
        let mut bridge = L2Bridge::new(100);
        for i in 0..MAX_BRIDGE_PORTS as u16 {
            bridge.add_port(PortId(i)).unwrap();
        }
        // Duplicate is ignored.
        assert_eq!(bridge.add_port(PortId(0)), Ok(()));
        // Overflow returns BufferFull.
        assert_eq!(
            bridge.add_port(PortId(MAX_BRIDGE_PORTS as u16)),
            Err(RouterError::BufferFull)
        );
    }

    #[test]
    fn process_frame_rejects_short_frames() {
        let mut bridge = bridge_with_ports();
        let frame = [0u8; ETH_HEADER_LEN - 1];
        assert_eq!(
            bridge.process_frame(P1, &frame, 1),
            Err(RouterError::PacketTooShort)
        );
    }

    #[test]
    fn egress_ports_unicast_flood_and_drop() {
        let bridge = bridge_with_ports();
        let mut out = [PortId(0); MAX_BRIDGE_PORTS];

        // Unicast to a different registered port.
        let n = bridge.egress_ports(P1, ForwardDecision::Unicast(P2), &mut out);
        assert_eq!(n, 1);
        assert_eq!(out[0], P2);

        // Unicast to the ingress port is suppressed.
        let n = bridge.egress_ports(P1, ForwardDecision::Unicast(P1), &mut out);
        assert_eq!(n, 0);

        // Unicast to an unregistered port yields nothing.
        let n = bridge.egress_ports(P1, ForwardDecision::Unicast(PortId(99)), &mut out);
        assert_eq!(n, 0);

        // Flood sends to all registered ports except ingress.
        let n = bridge.egress_ports(P1, ForwardDecision::Flood, &mut out);
        assert_eq!(n, 2);
        assert_eq!(out[0], P2);
        assert_eq!(out[1], P3);

        // Drop yields nothing.
        let n = bridge.egress_ports(P1, ForwardDecision::Drop, &mut out);
        assert_eq!(n, 0);
    }
}
