//! Minimal legacy VirtIO-Net driver discovery and virtqueue setup.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};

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
pub const RX_SLOT_COUNT: usize = 256;
/// Number of transmit buffers per NIC.
pub const TX_SLOT_COUNT: usize = 256;
const VIRTIO_NET_HDR_LEN_LEGACY: usize = 10;
const VIRTIO_NET_HDR_LEN_MODERN: usize = 12;
const VIRTIO_NET_FRAME_MAX: usize = 1522;
const VIRTIO_NET_PACKET_SIZE: usize = VIRTIO_NET_HDR_LEN_MODERN + VIRTIO_NET_FRAME_MAX;
const VIRTQ_DESC_F_WRITE: u16 = 2;

const VIRTIO_PCI_CAP_ID: u8 = 0x09;
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

const COMMON_DFSELECT: u64 = 0x00;
const COMMON_DF: u64 = 0x04;
const COMMON_GFSELECT: u64 = 0x08;
const COMMON_GF: u64 = 0x0C;
const COMMON_MSIX_CONFIG: u64 = 0x10;
const COMMON_STATUS: u64 = 0x14;
const COMMON_Q_SELECT: u64 = 0x16;
const COMMON_Q_SIZE: u64 = 0x18;
const COMMON_Q_MSIX_VECTOR: u64 = 0x1A;
const COMMON_Q_ENABLE: u64 = 0x1C;
const COMMON_Q_NOTIFY_OFF: u64 = 0x1E;
const COMMON_Q_DESC: u64 = 0x20;
const COMMON_Q_DRIVER: u64 = 0x28;
const COMMON_Q_DEVICE: u64 = 0x30;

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
const VIRTIO_STATUS_FEATURES_OK: u8 = 8;
const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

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
    is_modern: bool,
    io_base: u16,
    rx_notify_addr: u64,
    tx_notify_addr: u64,
    hdr_len: usize,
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
            is_modern: false,
            io_base: 0,
            rx_notify_addr: 0,
            tx_notify_addr: 0,
            hdr_len: VIRTIO_NET_HDR_LEN_LEGACY,
        }
    }

    fn reset(&mut self) {
        self.rx.reset_rings();
        self.tx.reset_rings();
        // TX packet buffers are only ever written by this driver, and only the
        // bytes after the VirtioNetHdr are overwritten on transmit, so zero
        // the headers once here instead of per packet in the TX hot path.
        for packet in self.tx_packets.iter_mut() {
            packet.data[..VIRTIO_NET_HDR_LEN_MODERN].fill(0);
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
    #[allow(dead_code)]
    pub is_modern: bool,
}

impl NicInfo {
    const fn empty() -> Self {
        Self {
            io_base: 0,
            mac: MacAddr::ZERO,
            device_id: 0,
            present: false,
            is_modern: false,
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
/// Per-NIC readiness flag, set once after successful initialization.
static NIC_READY: [AtomicBool; MAX_NICS] = [const { AtomicBool::new(false) }; MAX_NICS];
/// Number of devices that have completed initialization.
static NIC_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Per-NIC received packet counters (frames delivered by the driver).
static NIC_RX_PACKETS: [AtomicU64; MAX_NICS] = [const { AtomicU64::new(0) }; MAX_NICS];
/// Per-NIC transmitted packet counters (frames enqueued to the device).
static NIC_TX_PACKETS: [AtomicU64; MAX_NICS] = [const { AtomicU64::new(0) }; MAX_NICS];

#[derive(Clone, Copy)]
struct ModernCaps {
    common_cfg: u64,
    notify_base: u64,
    notify_off_multiplier: u32,
    device_cfg: u64,
}

fn find_modern_caps(device: &PciDevice) -> Option<ModernCaps> {
    let status = pci::read_u32(device.bus, device.device, device.function, 0x04) >> 16;
    if (status & 0x10) == 0 {
        return None;
    }
    let mut ptr = (pci::read_u32(device.bus, device.device, device.function, 0x34) & 0xFC) as u8;
    let mut common_cfg = 0u64;
    let mut notify_base = 0u64;
    let mut notify_off_multiplier = 0u32;
    let mut device_cfg = 0u64;

    for _ in 0..48 {
        if ptr == 0 || ptr < 0x40 {
            break;
        }
        let hdr = pci::read_u32(device.bus, device.device, device.function, ptr);
        let cap_id = (hdr & 0xFF) as u8;
        let next = ((hdr >> 8) & 0xFC) as u8;
        if cap_id == VIRTIO_PCI_CAP_ID {
            let cfg_type = ((hdr >> 24) & 0xFF) as u8;
            let bar = (pci::read_u32(device.bus, device.device, device.function, ptr + 4) & 0xFF)
                as u8;
            let offset =
                pci::read_u32(device.bus, device.device, device.function, ptr + 8) as u64;
            if let Some(bar_addr) = pci::read_bar_mmio(device, bar) {
                let mmio_addr = bar_addr + offset;
                match cfg_type {
                    VIRTIO_PCI_CAP_COMMON_CFG => common_cfg = mmio_addr,
                    VIRTIO_PCI_CAP_NOTIFY_CFG => {
                        notify_base = mmio_addr;
                        notify_off_multiplier =
                            pci::read_u32(device.bus, device.device, device.function, ptr + 16);
                    }
                    VIRTIO_PCI_CAP_DEVICE_CFG => device_cfg = mmio_addr,
                    _ => {}
                }
            }
        }
        ptr = next;
    }

    if common_cfg != 0 && notify_base != 0 && device_cfg != 0 {
        Some(ModernCaps {
            common_cfg,
            notify_base,
            notify_off_multiplier,
            device_cfg,
        })
    } else {
        None
    }
}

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

    // Prefer VirtIO 1.0 modern transport whenever capability structures are
    // available, including transitional (0x1000) devices whose legacy queue
    // size may exceed our static ring. Modern transport can shrink the queue
    // to VIRTQ_SIZE and supports 64-bit queue addresses.
    if let Some(caps) = find_modern_caps(device) {
        return init_modern_device(device, caps);
    }

    // Legacy virtio exposes an I/O BAR as BAR0 (bit 0 set).
    if (device.bar0 & 1) != 0 && (device.bar0 & !0x3) != 0 {
        return init_legacy_device(device);
    }

    false
}

fn allocate_slot() -> Option<usize> {
    let mut table = NICS.lock();
    if table.count >= MAX_NICS {
        return None;
    }
    let index = table.count;
    table.count += 1;
    Some(index)
}

fn release_slot(slot: usize) {
    let mut table = NICS.lock();
    if table.count == slot + 1 {
        table.count = slot;
    }
}

fn init_legacy_device(device: &PciDevice) -> bool {
    let io_base = (device.bar0 & !0x3) as u16;
    if io_base == 0 {
        return false;
    }

    pci::enable_io_and_bus_master(device);

    let Some(slot) = allocate_slot() else {
        return false;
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
    nic_queues.is_modern = false;
    nic_queues.io_base = io_base;
    nic_queues.rx_notify_addr = 0;
    nic_queues.tx_notify_addr = 0;
    nic_queues.hdr_len = VIRTIO_NET_HDR_LEN_LEGACY;
    nic_queues.reset();

    // Queue 0: receive queue.
    let rx_ok = setup_queue(io_base, 0, &mut nic_queues.rx);
    // Queue 1: transmit queue.
    let tx_ok = setup_queue(io_base, 1, &mut nic_queues.tx);
    if !rx_ok || !tx_ok {
        // Legacy transport cannot shrink an oversized device queue. Reset the
        // device and release the slot instead of silently running dead queues.
        outb(io_base + LEGACY_DEVICE_STATUS, 0);
        release_slot(slot);
        return false;
    }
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
            is_modern: false,
        };
    }
    NIC_READY[slot].store(true, Ordering::Release);
    NIC_COUNT.store(slot + 1, Ordering::Release);

    true
}

#[inline]
fn mmio_write_u8(addr: u64, value: u8) {
    unsafe {
        core::ptr::write_volatile(addr as *mut u8, value);
    }
}

#[inline]
fn mmio_read_u8(addr: u64) -> u8 {
    unsafe { core::ptr::read_volatile(addr as *const u8) }
}

#[inline]
fn mmio_write_u16(addr: u64, value: u16) {
    unsafe {
        core::ptr::write_volatile(addr as *mut u16, value);
    }
}

#[inline]
fn mmio_read_u16(addr: u64) -> u16 {
    unsafe { core::ptr::read_volatile(addr as *const u16) }
}

#[inline]
fn mmio_write_u32(addr: u64, value: u32) {
    unsafe {
        core::ptr::write_volatile(addr as *mut u32, value);
    }
}

#[inline]
fn mmio_read_u32(addr: u64) -> u32 {
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

#[inline]
fn mmio_write_u64(addr: u64, value: u64) {
    // VirtIO 1.0 Section 4.1.3.1: split 64-bit common-cfg writes into two
    // 32-bit writes (low then high) for maximum hypervisor compatibility.
    mmio_write_u32(addr, value as u32);
    mmio_write_u32(addr + 4, (value >> 32) as u32);
}

fn setup_modern_queue(common_cfg: u64, queue_index: u16, queue: &mut Virtqueue) -> Option<u16> {
    mmio_write_u16(common_cfg + COMMON_Q_SELECT, queue_index);
    mmio_write_u16(common_cfg + COMMON_Q_MSIX_VECTOR, VIRTIO_MSI_NO_VECTOR);
    let qsize = mmio_read_u16(common_cfg + COMMON_Q_SIZE);
    if qsize == 0 || (qsize as usize) < VIRTQ_SIZE {
        return None;
    }
    let used_qsize = (qsize as usize).min(VIRTQ_SIZE) as u16;
    mmio_write_u16(common_cfg + COMMON_Q_SIZE, used_qsize);

    mmio_write_u64(common_cfg + COMMON_Q_DESC, queue.desc.as_ptr() as u64);
    mmio_write_u64(common_cfg + COMMON_Q_DRIVER, queue.avail.as_ptr() as u64);
    mmio_write_u64(common_cfg + COMMON_Q_DEVICE, queue.used.as_ptr() as u64);

    let notify_off = mmio_read_u16(common_cfg + COMMON_Q_NOTIFY_OFF);
    mmio_write_u16(common_cfg + COMMON_Q_ENABLE, 1);
    Some(notify_off)
}

fn init_modern_device(device: &PciDevice, caps: ModernCaps) -> bool {
    pci::enable_mem_and_bus_master(device);

    let Some(slot) = allocate_slot() else {
        return false;
    };

    let common = caps.common_cfg;

    // Reset the device and wait for it to reach zero.
    mmio_write_u8(common + COMMON_STATUS, 0);
    let mut spins = 0usize;
    while mmio_read_u8(common + COMMON_STATUS) != 0 {
        spins += 1;
        if spins >= 1_000_000 {
            release_slot(slot);
            return false;
        }
        core::hint::spin_loop();
    }

    // We do not use MSI-X; explicitly disable configuration and per-queue
    // interrupt vectors so the device never signals a stale vector.
    mmio_write_u16(common + COMMON_MSIX_CONFIG, VIRTIO_MSI_NO_VECTOR);

    mmio_write_u8(
        common + COMMON_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
    );

    // Feature negotiation.
    mmio_write_u32(common + COMMON_DFSELECT, 0);
    let f0 = mmio_read_u32(common + COMMON_DF);
    mmio_write_u32(common + COMMON_DFSELECT, 1);
    let f1 = mmio_read_u32(common + COMMON_DF);
    if (f1 & 1) == 0 {
        release_slot(slot);
        return false;
    }
    let driver_f0 = f0 & (1 << 5);
    mmio_write_u32(common + COMMON_GFSELECT, 0);
    mmio_write_u32(common + COMMON_GF, driver_f0);
    mmio_write_u32(common + COMMON_GFSELECT, 1);
    mmio_write_u32(common + COMMON_GF, 1);

    mmio_write_u8(
        common + COMMON_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK,
    );
    let status = mmio_read_u8(common + COMMON_STATUS);
    if (status & VIRTIO_STATUS_FEATURES_OK) == 0 {
        release_slot(slot);
        return false;
    }

    // Read the MAC address from device config space.
    let mut mac_bytes = [0u8; 6];
    for (i, byte) in mac_bytes.iter_mut().enumerate() {
        *byte = mmio_read_u8(caps.device_cfg + i as u64);
    }

    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic_queues = &mut queues[slot];
    nic_queues.is_modern = true;
    nic_queues.io_base = 0;
    nic_queues.rx_notify_addr = 0;
    nic_queues.tx_notify_addr = 0;
    nic_queues.hdr_len = VIRTIO_NET_HDR_LEN_MODERN;
    nic_queues.reset();

    // Queue 0: receive queue.
    let Some(rx_notify_off) = setup_modern_queue(common, 0, &mut nic_queues.rx) else {
        release_slot(slot);
        return false;
    };
    // Queue 1: transmit queue.
    let Some(tx_notify_off) = setup_modern_queue(common, 1, &mut nic_queues.tx) else {
        release_slot(slot);
        return false;
    };
    let multiplier = caps.notify_off_multiplier as u64;
    let rx_notify_addr = caps.notify_base + rx_notify_off as u64 * multiplier;
    let tx_notify_addr = caps.notify_base + tx_notify_off as u64 * multiplier;
    nic_queues.rx_notify_addr = rx_notify_addr;
    nic_queues.tx_notify_addr = tx_notify_addr;

    populate_rx_queue(nic_queues);

    mmio_write_u8(
        common + COMMON_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE
            | VIRTIO_STATUS_DRIVER
            | VIRTIO_STATUS_FEATURES_OK
            | VIRTIO_STATUS_DRIVER_OK,
    );

    fence(Ordering::SeqCst);
    unsafe {
        core::ptr::write_volatile(rx_notify_addr as *mut u16, 0u16);
    }

    {
        let mut table = NICS.lock();
        table.nics[slot] = NicInfo {
            io_base: 0,
            mac: MacAddr::new(mac_bytes),
            device_id: device.device_id,
            present: true,
            is_modern: true,
        };
    }
    NIC_READY[slot].store(true, Ordering::Release);
    NIC_COUNT.store(slot + 1, Ordering::Release);

    crate::serial_println!(
        "[virtio-net] nic{} initialized in modern VirtIO 1.0 mode (qsize={})",
        slot,
        VIRTQ_SIZE
    );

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
fn nic_is_ready(nic_index: usize) -> bool {
    nic_index < MAX_NICS && NIC_READY[nic_index].load(Ordering::Acquire)
}

#[inline]
fn notify_queue(nic: &NicQueues, queue_index: u16) {
    if nic.is_modern {
        let addr = if queue_index == 0 {
            nic.rx_notify_addr
        } else {
            nic.tx_notify_addr
        };
        unsafe {
            core::ptr::write_volatile(addr as *mut u16, queue_index);
        }
    } else {
        outw(nic.io_base + LEGACY_QUEUE_NOTIFY, queue_index);
    }
}

/// Poll one received Ethernet frame from `nic_index`.
///
/// On success the Ethernet frame (without the leading 10-byte VirtioNetHdr)
/// is copied into `out` and the descriptor is recycled back into the RX
/// available ring. Returns the number of bytes copied.
#[allow(dead_code)]
pub fn poll_rx(nic_index: usize, out: &mut [u8]) -> Option<usize> {
    if nic_index >= MAX_NICS || !nic_is_ready(nic_index) {
        return None;
    }
    if out.is_empty() {
        return None;
    }

    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic = &mut queues[nic_index];
    let hdr_len = nic.hdr_len;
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
        .saturating_sub(hdr_len)
        .min(VIRTIO_NET_FRAME_MAX);
    let copy_len = frame_len.min(out.len());
    if copy_len > 0 {
        let packet = &nic.rx_packets[descriptor_id];
        out[..copy_len].copy_from_slice(&packet.data[hdr_len..hdr_len + copy_len]);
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
    notify_queue(nic, 0);
    NIC_RX_PACKETS[nic_index].fetch_add(1, Ordering::Relaxed);
    Some(copy_len)
}

/// Drain up to `frames.len()` completed RX descriptors into `frames`.
///
/// Every received descriptor is recycled into the RX available ring, but the
/// queue is notified only once after the whole burst to minimize VM exits /
/// PIO overhead. Returns the number of frames copied.
#[cfg_attr(not(feature = "interactive"), allow(dead_code))]
pub fn poll_rx_batch(nic_index: usize, frames: &mut [l2rt_core::PacketBuf]) -> usize {
    if nic_index >= MAX_NICS || !nic_is_ready(nic_index) || frames.is_empty() {
        return 0;
    }

    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic = &mut queues[nic_index];
    let hdr_len = nic.hdr_len;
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
            .saturating_sub(hdr_len)
            .min(VIRTIO_NET_FRAME_MAX);
        let packet = &nic.rx_packets[descriptor_id];
        let frame = &mut frames[count];
        let copy_len = frame_len.min(frame.data.len());
        if copy_len > 0 {
            frame.data[..copy_len].copy_from_slice(&packet.data[hdr_len..hdr_len + copy_len]);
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
        notify_queue(nic, 0);
    }
    if count > 0 {
        NIC_RX_PACKETS[nic_index].fetch_add(count as u64, Ordering::Relaxed);
    }
    count
}

/// Drain completed RX descriptors directly into `PacketWork` slots.
///
/// Works identically to `poll_rx_batch`, except each received frame is copied
/// directly into `works[count].packet` and the slot's ingress port and tick are
/// set in place, avoiding an intermediate receive-frame buffer copy.
#[cfg_attr(not(feature = "interactive"), allow(dead_code))]
pub fn poll_rx_work_batch(
    nic_index: usize,
    ingress_port: l2rt_core::PortId,
    tick: u64,
    works: &mut [l2rt_core::pipeline::PacketWork],
) -> usize {
    if nic_index >= MAX_NICS || !nic_is_ready(nic_index) || works.is_empty() {
        return 0;
    }

    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic = &mut queues[nic_index];
    let hdr_len = nic.hdr_len;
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

    while nic.rx_last_used != used_idx && count < works.len() {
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
            .saturating_sub(hdr_len)
            .min(VIRTIO_NET_FRAME_MAX);
        let packet = &nic.rx_packets[descriptor_id];
        let work = &mut works[count];
        let copy_len = frame_len.min(work.packet.data.len());
        if copy_len > 0 {
            work.packet.data[..copy_len]
                .copy_from_slice(&packet.data[hdr_len..hdr_len + copy_len]);
        }
        work.packet.len = copy_len;
        work.ingress_port = ingress_port;
        work.tick = tick;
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
        notify_queue(nic, 0);
    }
    if count > 0 {
        NIC_RX_PACKETS[nic_index].fetch_add(count as u64, Ordering::Relaxed);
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
    if nic_index >= MAX_NICS || !nic_is_ready(nic_index) || frames.is_empty() {
        return 0;
    }

    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic = &mut queues[nic_index];
    let hdr_len = nic.hdr_len;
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
            packet.data[hdr_len..hdr_len + bytes.len()].copy_from_slice(bytes);
        }
        let address = &nic.tx_packets[slot] as *const VirtioNetPacket as u64;
        let descriptor = VirtqDesc {
            addr: address,
            len: (hdr_len + bytes.len()) as u32,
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
        notify_queue(nic, 1);
        NIC_TX_PACKETS[nic_index].fetch_add(count as u64, Ordering::Relaxed);
    }
    count
}

/// Transmit up to `frames.len()` Ethernet frame slices on `nic_index` in one
/// burst without copying through intermediate packet buffers.
///
/// Works identically to `send_tx_batch`, except it accepts `&[&[u8]]` slices
/// directly so callers can transmit straight from their TX batch storage.
#[cfg_attr(not(feature = "interactive"), allow(dead_code))]
pub fn send_tx_slices(nic_index: usize, frames: &[&[u8]]) -> usize {
    if nic_index >= MAX_NICS || !nic_is_ready(nic_index) || frames.is_empty() {
        return 0;
    }

    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic = &mut queues[nic_index];
    let hdr_len = nic.hdr_len;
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
        let bytes = *frame;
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
            packet.data[hdr_len..hdr_len + bytes.len()].copy_from_slice(bytes);
        }
        let address = &nic.tx_packets[slot] as *const VirtioNetPacket as u64;
        let descriptor = VirtqDesc {
            addr: address,
            len: (hdr_len + bytes.len()) as u32,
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
        notify_queue(nic, 1);
        NIC_TX_PACKETS[nic_index].fetch_add(count as u64, Ordering::Relaxed);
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
    if nic_index >= MAX_NICS
        || !nic_is_ready(nic_index)
        || frame.is_empty()
        || frame.len() > VIRTIO_NET_FRAME_MAX
    {
        return false;
    }

    let queues = unsafe { &mut *NIC_QUEUES.0.get() };
    let nic = &mut queues[nic_index];
    let hdr_len = nic.hdr_len;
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
        packet.data[hdr_len..hdr_len + frame.len()].copy_from_slice(frame);
    }
    let address = &nic.tx_packets[slot] as *const VirtioNetPacket as u64;
    let descriptor = VirtqDesc {
        addr: address,
        len: (hdr_len + frame.len()) as u32,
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
    notify_queue(nic, 1);
    NIC_TX_PACKETS[nic_index].fetch_add(1, Ordering::Relaxed);
    true
}

fn setup_queue(io_base: u16, queue_index: u16, queue: &mut Virtqueue) -> bool {
    outw(io_base + LEGACY_QUEUE_SELECT, queue_index);
    let device_queue_size = inw(io_base + LEGACY_QUEUE_SIZE);
    if device_queue_size == 0 || device_queue_size as usize > VIRTQ_SIZE {
        // The device chose an unsupported ring size; legacy transport cannot
        // shrink it, so report failure rather than leaving the queue dead.
        return false;
    }
    let queue_address = (queue.phys_address() >> 12) as u32;
    outl(io_base + LEGACY_QUEUE_ADDRESS, queue_address);
    true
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

/// Return `(rx_packets, tx_packets)` counters for `nic_index`.
#[allow(dead_code)]
pub fn nic_rx_tx_packets(nic_index: usize) -> (u64, u64) {
    if nic_index >= MAX_NICS {
        return (0, 0);
    }
    (
        NIC_RX_PACKETS[nic_index].load(Ordering::Relaxed),
        NIC_TX_PACKETS[nic_index].load(Ordering::Relaxed),
    )
}
