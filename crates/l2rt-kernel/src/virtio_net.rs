//! Minimal legacy VirtIO-Net driver discovery and virtqueue setup.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU16, AtomicUsize, Ordering, fence};

use l2rt_core::MacAddr;

use crate::io::{inb, inl, inw, outb, outl, outw};
use crate::pci::{self, PciDevice};
use crate::serial::SpinLock;

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_NET_LEGACY_DEVICE_ID: u16 = 0x1000;
pub const VIRTIO_NET_TRANSITIONAL_DEVICE_ID: u16 = 0x1041;

pub const MAX_NICS: usize = 4;
const VIRTQ_SIZE: usize = 256;

/// Number of pre-populated receive buffers per NIC.
pub const RX_SLOT_COUNT: usize = 16;
/// Number of transmit buffers per NIC.
pub const TX_SLOT_COUNT: usize = 8;
const VIRTIO_NET_HDR_LEN: usize = 10;
const VIRTIO_NET_FRAME_MAX: usize = 1514;
const VIRTIO_NET_PACKET_SIZE: usize = VIRTIO_NET_HDR_LEN + VIRTIO_NET_FRAME_MAX;
const VIRTQ_DESC_F_WRITE: u16 = 2;

const LEGACY_DEVICE_FEATURES: u16 = 0x00;
const LEGACY_GUEST_FEATURES: u16 = 0x04;
const LEGACY_QUEUE_ADDRESS: u16 = 0x08;
const LEGACY_QUEUE_SIZE: u16 = 0x0C;
const LEGACY_QUEUE_SELECT: u16 = 0x0E;
const LEGACY_QUEUE_NOTIFY: u16 = 0x10;
const LEGACY_DEVICE_STATUS: u16 = 0x12;
const LEGACY_MAC: u16 = 0x14;

const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; VIRTQ_SIZE],
    used_event: u16,
}

#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; VIRTQ_SIZE],
    avail_event: u16,
}

/// A legacy VirtIO split virtqueue (descriptor table, available ring and used
/// ring). Each region starts on a 4 KiB boundary, as required by the legacy
/// PCI layout.
#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub struct Virtqueue {
    desc: [VirtqDesc; VIRTQ_SIZE],
    avail: [u8; 4096],
    used: [u8; 4096],
}

impl Virtqueue {
    const fn new() -> Self {
        Self {
            desc: [VirtqDesc {
                addr: 0,
                len: 0,
                flags: 0,
                next: 0,
            }; VIRTQ_SIZE],
            avail: [0; 4096],
            used: [0; 4096],
        }
    }

    fn reset_rings(&mut self) {
        for descriptor in self.desc.iter_mut() {
            descriptor.addr = 0;
            descriptor.len = 0;
            descriptor.flags = 0;
            descriptor.next = 0;
        }
        let avail = self.avail.as_mut_ptr() as *mut VirtqAvail;
        unsafe {
            (*avail).flags = 0;
            (*avail).idx = 0;
        }
        let used = self.used.as_mut_ptr() as *mut VirtqUsed;
        unsafe {
            (*used).flags = 0;
            (*used).idx = 0;
        }
    }

    fn phys_address(&self) -> u64 {
        self as *const Self as u64
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioNetPacket {
    data: [u8; VIRTIO_NET_PACKET_SIZE],
}

impl VirtioNetPacket {
    const fn new() -> Self {
        Self {
            data: [0u8; VIRTIO_NET_PACKET_SIZE],
        }
    }
}

#[derive(Clone, Copy)]
struct NicQueues {
    rx: Virtqueue,
    tx: Virtqueue,
    rx_packets: [VirtioNetPacket; RX_SLOT_COUNT],
    #[allow(dead_code)]
    tx_packets: [VirtioNetPacket; TX_SLOT_COUNT],
    rx_last_used: u16,
    tx_seq: u16,
}

impl NicQueues {
    const fn new() -> Self {
        Self {
            rx: Virtqueue::new(),
            tx: Virtqueue::new(),
            rx_packets: [VirtioNetPacket::new(); RX_SLOT_COUNT],
            tx_packets: [VirtioNetPacket::new(); TX_SLOT_COUNT],
            rx_last_used: 0,
            tx_seq: 0,
        }
    }

    fn reset(&mut self) {
        self.rx.reset_rings();
        self.tx.reset_rings();
        // TX packet buffers are only ever written by this driver, and only the
        // bytes after the 10-byte header are overwritten on transmit, so zero
        // the headers once here instead of per packet in the TX hot path.
        for packet in self.tx_packets.iter_mut() {
            packet.data[..VIRTIO_NET_HDR_LEN].fill(0);
        }
        self.rx_last_used = 0;
        self.tx_seq = 0;
    }
}

#[repr(C, align(4096))]
struct AlignedNicQueues(UnsafeCell<[NicQueues; MAX_NICS]>);

unsafe impl Sync for AlignedNicQueues {}

static NIC_QUEUES: AlignedNicQueues =
    AlignedNicQueues(UnsafeCell::new([const { NicQueues::new() }; MAX_NICS]));

#[derive(Clone, Copy)]
pub struct NicInfo {
    pub io_base: u16,
    pub mac: MacAddr,
    pub device_id: u16,
    pub present: bool,
}

impl NicInfo {
    const fn empty() -> Self {
        Self {
            io_base: 0,
            mac: MacAddr::ZERO,
            device_id: 0,
            present: false,
        }
    }
}

struct NicTable {
    nics: [NicInfo; MAX_NICS],
    count: usize,
}

impl NicTable {
    const fn new() -> Self {
        Self {
            nics: [NicInfo::empty(); MAX_NICS],
            count: 0,
        }
    }
}

static NICS: SpinLock<NicTable> = SpinLock::new(NicTable::new());
/// Per-NIC legacy I/O BAR base, written once after successful init.
/// 0 means the slot is not initialized.
static NIC_IO_BASES: [AtomicU16; MAX_NICS] = [const { AtomicU16::new(0) }; MAX_NICS];
/// Number of devices that have completed initialization.
static NIC_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Return true if a PCI device is a VirtIO-Net adapter supported by this driver.
pub fn is_virtio_net(device: &PciDevice) -> bool {
    device.vendor_id == VIRTIO_VENDOR_ID
        && (device.device_id == VIRTIO_NET_LEGACY_DEVICE_ID
            || device.device_id == VIRTIO_NET_TRANSITIONAL_DEVICE_ID)
}

/// Initialize a VirtIO-Net device found during the PCI scan.
pub fn init_device(device: &PciDevice) -> bool {
    if !is_virtio_net(device) {
        return false;
    }

    // Legacy virtio exposes an I/O BAR as BAR0 (bit 0 set).
    if (device.bar0 & 1) == 0 {
        return false;
    }
    let io_base = (device.bar0 & !0x3) as u16;
    if io_base == 0 {
        return false;
    }

    pci::enable_io_and_bus_master(device);

    let slot = {
        let mut table = NICS.lock();
        if table.count >= MAX_NICS {
            return false;
        }
        let index = table.count;
        table.count += 1;
        index
    };

    // Read the MAC address from legacy config space.
    let mut mac_bytes = [0u8; 6];
    for (i, byte) in mac_bytes.iter_mut().enumerate() {
        *byte = inb(io_base + LEGACY_MAC + i as u16);
    }

    // Reset the device.
    outb(io_base + LEGACY_DEVICE_STATUS, 0);
    while inb(io_base + LEGACY_DEVICE_STATUS) != 0 {
        core::hint::spin_loop();
    }

    // Acknowledge and declare driver presence before feature negotiation.
    outb(
        io_base + LEGACY_DEVICE_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
    );

    // Feature negotiation: accept no optional features for the minimal driver.
    let _device_features = inl(io_base + LEGACY_DEVICE_FEATURES);
    outl(io_base + LEGACY_GUEST_FEATURES, 0);

    // Legacy VirtIO PCI uses a fixed 4096-byte page alignment for queue PFNs.
    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic_queues = &mut queues[slot];
    nic_queues.reset();

    // Queue 0: receive queue.
    setup_queue(io_base, 0, &mut nic_queues.rx);
    // Queue 1: transmit queue.
    setup_queue(io_base, 1, &mut nic_queues.tx);
    populate_rx_queue(nic_queues);

    outb(
        io_base + LEGACY_DEVICE_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_DRIVER_OK,
    );
    // Notify the device that RX buffers/queue state is available.
    outw(io_base + LEGACY_QUEUE_NOTIFY, 0);

    {
        let mut table = NICS.lock();
        table.nics[slot] = NicInfo {
            io_base,
            mac: MacAddr::new(mac_bytes),
            device_id: device.device_id,
            present: true,
        };
    }
    NIC_IO_BASES[slot].store(io_base, Ordering::Release);
    NIC_COUNT.store(slot + 1, Ordering::Release);

    true
}

fn populate_rx_queue(nic_queues: &mut NicQueues) {
    let rx = &mut nic_queues.rx;
    let buffers = &mut nic_queues.rx_packets;
    let avail = rx.avail.as_mut_ptr() as *mut VirtqAvail;
    for (index, buffer) in buffers.iter().enumerate().take(RX_SLOT_COUNT) {
        let address = buffer as *const VirtioNetPacket as u64;
        let descriptor = VirtqDesc {
            addr: address,
            len: VIRTIO_NET_PACKET_SIZE as u32,
            flags: VIRTQ_DESC_F_WRITE,
            next: 0,
        };
        unsafe {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!(rx.desc[index]),
                descriptor,
            );
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*avail).ring[index]),
                index as u16,
            );
        }
    }
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*avail).idx),
            RX_SLOT_COUNT as u16,
        );
    }
}

#[inline]
fn nic_io_base(nic_index: usize) -> Option<u16> {
    if nic_index >= MAX_NICS {
        return None;
    }
    let io_base = NIC_IO_BASES[nic_index].load(Ordering::Acquire);
    if io_base == 0 { None } else { Some(io_base) }
}

/// Poll one received Ethernet frame from `nic_index`.
///
/// On success the Ethernet frame (without the leading 10-byte VirtioNetHdr)
/// is copied into `out` and the descriptor is recycled back into the RX
/// available ring. Returns the number of bytes copied.
#[allow(dead_code)]
pub fn poll_rx(nic_index: usize, out: &mut [u8]) -> Option<usize> {
    if nic_index >= MAX_NICS {
        return None;
    }
    let io_base = nic_io_base(nic_index)?;
    if out.is_empty() {
        return None;
    }

    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic = &mut queues[nic_index];
    let used_ptr = nic.rx.used.as_ptr() as *const VirtqUsed;
    let used_idx =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*used_ptr).idx)) };
    if used_idx == nic.rx_last_used {
        return None;
    }
    // x86_64 TSO: a compiler barrier suffices between the idx load and the
    // used-ring entry load (acquire ordering; loads are not reordered).
    fence(Ordering::Acquire);

    let used_slot = (nic.rx_last_used as usize) % VIRTQ_SIZE;
    let used_elem = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!((*used_ptr).ring[used_slot]))
    };
    nic.rx_last_used = nic.rx_last_used.wrapping_add(1);

    let descriptor_id = used_elem.id as usize;
    if descriptor_id >= RX_SLOT_COUNT {
        return None;
    }
    let used_len = used_elem.len as usize;
    let frame_len = used_len
        .saturating_sub(VIRTIO_NET_HDR_LEN)
        .min(VIRTIO_NET_FRAME_MAX);
    let copy_len = frame_len.min(out.len());
    if copy_len > 0 {
        let packet = &nic.rx_packets[descriptor_id];
        out[..copy_len].copy_from_slice(
            &packet.data[VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + copy_len],
        );
    }

    let avail = nic.rx.avail.as_mut_ptr() as *mut VirtqAvail;
    unsafe {
        let avail_idx =
            core::ptr::read_volatile(core::ptr::addr_of!((*avail).idx));
        let ring_slot = (avail_idx as usize) % VIRTQ_SIZE;
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*avail).ring[ring_slot]),
            descriptor_id as u16,
        );
        // Publish the ring entry before avail.idx: release fence is just a
        // compiler barrier on x86_64 TSO (stores are not reordered).
        fence(Ordering::Release);
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*avail).idx),
            avail_idx.wrapping_add(1),
        );
    }
    // Keep a full barrier before the MMIO/PIO kick.
    fence(Ordering::SeqCst);
    outw(io_base + LEGACY_QUEUE_NOTIFY, 0);
    Some(copy_len)
}

/// Drain up to `frames.len()` completed RX descriptors into `frames`.
///
/// Every received descriptor is recycled into the RX available ring, but the
/// queue is notified only once after the whole burst to minimize VM exits /
/// PIO overhead. Returns the number of frames copied.
#[cfg_attr(not(feature = "interactive"), allow(dead_code))]
pub fn poll_rx_batch(nic_index: usize, frames: &mut [l2rt_core::PacketBuf]) -> usize {
    if nic_index >= MAX_NICS || frames.is_empty() {
        return 0;
    }
    let Some(io_base) = nic_io_base(nic_index) else {
        return 0;
    };

    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic = &mut queues[nic_index];
    let used_ptr = nic.rx.used.as_ptr() as *const VirtqUsed;
    let used_idx =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*used_ptr).idx)) };
    if used_idx == nic.rx_last_used {
        return 0;
    }
    // Acquire ordering between used.idx load and used-ring entry loads; on
    // x86_64 TSO this is a compiler barrier only.
    fence(Ordering::Acquire);

    let avail = nic.rx.avail.as_mut_ptr() as *mut VirtqAvail;
    let mut avail_idx =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*avail).idx)) };
    let mut count = 0usize;
    let mut recycled = 0usize;

    while nic.rx_last_used != used_idx && count < frames.len() {
        let used_slot = (nic.rx_last_used as usize) % VIRTQ_SIZE;
        let used_elem = unsafe {
            core::ptr::read_volatile(core::ptr::addr_of!((*used_ptr).ring[used_slot]))
        };
        nic.rx_last_used = nic.rx_last_used.wrapping_add(1);

        let descriptor_id = used_elem.id as usize;
        if descriptor_id >= RX_SLOT_COUNT {
            continue;
        }
        let used_len = used_elem.len as usize;
        let frame_len = used_len
            .saturating_sub(VIRTIO_NET_HDR_LEN)
            .min(VIRTIO_NET_FRAME_MAX);
        let packet = &nic.rx_packets[descriptor_id];
        let frame = &mut frames[count];
        let copy_len = frame_len.min(frame.data.len());
        if copy_len > 0 {
            frame.data[..copy_len].copy_from_slice(
                &packet.data[VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + copy_len],
            );
        }
        frame.len = copy_len;
        count += 1;

        let ring_slot = (avail_idx as usize) % VIRTQ_SIZE;
        unsafe {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*avail).ring[ring_slot]),
                descriptor_id as u16,
            );
        }
        avail_idx = avail_idx.wrapping_add(1);
        recycled += 1;
    }

    if recycled > 0 {
        // Release fence: compiler barrier on x86_64 TSO before publishing idx.
        fence(Ordering::Release);
        unsafe {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*avail).idx),
                avail_idx,
            );
        }
        // Full barrier immediately before the device kick.
        fence(Ordering::SeqCst);
        outw(io_base + LEGACY_QUEUE_NOTIFY, 0);
    }
    count
}

/// Transmit up to `frames.len()` Ethernet frames on `nic_index` in one burst.
///
/// Valid frames are written into TX slots and appended to the TX available
/// ring, followed by a single QUEUE_NOTIFY(1) at the end of the burst.
/// Returns the number of frames enqueued.
#[cfg_attr(not(feature = "interactive"), allow(dead_code))]
pub fn send_tx_batch(nic_index: usize, frames: &[l2rt_core::PacketBuf]) -> usize {
    if nic_index >= MAX_NICS || frames.is_empty() {
        return 0;
    }
    let Some(io_base) = nic_io_base(nic_index) else {
        return 0;
    };

    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic = &mut queues[nic_index];
    let used_ptr = nic.tx.used.as_ptr() as *const VirtqUsed;
    let used_idx =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*used_ptr).idx)) };
    let mut in_flight = nic.tx_seq.wrapping_sub(used_idx);
    if in_flight >= TX_SLOT_COUNT as u16 {
        return 0;
    }

    let avail = nic.tx.avail.as_mut_ptr() as *mut VirtqAvail;
    let mut avail_idx =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*avail).idx)) };
    let mut count = 0usize;

    for frame in frames {
        let bytes = frame.as_slice();
        if bytes.is_empty() || bytes.len() > VIRTIO_NET_FRAME_MAX {
            continue;
        }
        if in_flight >= TX_SLOT_COUNT as u16 {
            break;
        }

        let slot = (nic.tx_seq as usize) % TX_SLOT_COUNT;
        nic.tx_seq = nic.tx_seq.wrapping_add(1);
        in_flight = in_flight.wrapping_add(1);
        {
            // Header is zeroed once during init (reset()).
            let packet = &mut nic.tx_packets[slot];
            packet.data[VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + bytes.len()]
                .copy_from_slice(bytes);
        }
        let address = &nic.tx_packets[slot] as *const VirtioNetPacket as u64;
        let descriptor = VirtqDesc {
            addr: address,
            len: (VIRTIO_NET_HDR_LEN + bytes.len()) as u32,
            flags: 0,
            next: 0,
        };
        let ring_slot = (avail_idx as usize) % VIRTQ_SIZE;
        unsafe {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!(nic.tx.desc[slot]),
                descriptor,
            );
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*avail).ring[ring_slot]),
                slot as u16,
            );
        }
        avail_idx = avail_idx.wrapping_add(1);
        count += 1;
    }

    if count > 0 {
        // Release fence: compiler barrier on x86_64 TSO before publishing idx.
        fence(Ordering::Release);
        unsafe {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*avail).idx),
                avail_idx,
            );
        }
        // Full barrier immediately before the device kick.
        fence(Ordering::SeqCst);
        outw(io_base + LEGACY_QUEUE_NOTIFY, 1);
    }
    count
}

/// Transmit one Ethernet frame on `nic_index`.
///
/// Writes a zeroed 10-byte VirtioNetHdr followed by `frame` into a TX packet
/// buffer, appends the descriptor to the TX available ring and notifies
/// virtqueue 1.
#[allow(dead_code)]
pub fn send_tx(nic_index: usize, frame: &[u8]) -> bool {
    if nic_index >= MAX_NICS || frame.is_empty() || frame.len() > VIRTIO_NET_FRAME_MAX {
        return false;
    }
    let Some(io_base) = nic_io_base(nic_index) else {
        return false;
    };

    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic = &mut queues[nic_index];
    let used_ptr = nic.tx.used.as_ptr() as *const VirtqUsed;
    let used_idx =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*used_ptr).idx)) };
    let in_flight = nic.tx_seq.wrapping_sub(used_idx);
    if in_flight >= TX_SLOT_COUNT as u16 {
        return false;
    }

    let slot = (nic.tx_seq as usize) % TX_SLOT_COUNT;
    nic.tx_seq = nic.tx_seq.wrapping_add(1);
    {
        // Header is zeroed once during init (reset()).
        let packet = &mut nic.tx_packets[slot];
        packet.data[VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + frame.len()]
            .copy_from_slice(frame);
    }
    let address = &nic.tx_packets[slot] as *const VirtioNetPacket as u64;
    let descriptor = VirtqDesc {
        addr: address,
        len: (VIRTIO_NET_HDR_LEN + frame.len()) as u32,
        flags: 0,
        next: 0,
    };
    let avail = nic.tx.avail.as_mut_ptr() as *mut VirtqAvail;
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(nic.tx.desc[slot]),
            descriptor,
        );
        let avail_idx =
            core::ptr::read_volatile(core::ptr::addr_of!((*avail).idx));
        let ring_slot = (avail_idx as usize) % VIRTQ_SIZE;
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*avail).ring[ring_slot]),
            slot as u16,
        );
        // Release fence: compiler barrier on x86_64 TSO before publishing idx.
        fence(Ordering::Release);
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*avail).idx),
            avail_idx.wrapping_add(1),
        );
    }
    // Full barrier immediately before the device kick.
    fence(Ordering::SeqCst);
    outw(io_base + LEGACY_QUEUE_NOTIFY, 1);
    true
}

fn setup_queue(io_base: u16, queue_index: u16, queue: &mut Virtqueue) {
    outw(io_base + LEGACY_QUEUE_SELECT, queue_index);
    let device_queue_size = inw(io_base + LEGACY_QUEUE_SIZE);
    if device_queue_size as usize > VIRTQ_SIZE {
        // The device chose a larger ring than our static allocation.
        return;
    }
    let queue_address = (queue.phys_address() >> 12) as u32;
    outl(io_base + LEGACY_QUEUE_ADDRESS, queue_address);
}

/// Number of initialized VirtIO-Net devices.
pub fn nic_count() -> usize {
    NIC_COUNT.load(Ordering::Acquire)
}

/// Snapshot information for an initialized NIC.
pub fn nic_info(index: usize) -> Option<NicInfo> {
    let table = NICS.lock();
    if index < table.count && table.nics[index].present {
        Some(table.nics[index])
    } else {
        None
    }
}
