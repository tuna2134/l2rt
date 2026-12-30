//! Minimal legacy VirtIO-Blk PCI driver and persistent config storage backend.

use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{Ordering, fence};

use l2rt_core::persist::{ConfigStorage, MAX_PERSISTED_BYTES, PersistError};

use crate::io::{inb, inl, inw, outb, outl, outw};
use crate::pci::{self, PciDevice};
use crate::serial::SpinLock;

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_BLK_LEGACY_DEVICE_ID: u16 = 0x1001;
pub const VIRTIO_BLK_TRANSITIONAL_DEVICE_ID: u16 = 0x1042;

const VIRTQ_SIZE: usize = 256;
const SECTOR_SIZE: usize = 512;
const CONFIG_SECTORS: usize = MAX_PERSISTED_BYTES / SECTOR_SIZE;
const RING_BYTES: usize = 3 * 4096;

const LEGACY_DEVICE_FEATURES: u16 = 0x00;
const LEGACY_GUEST_FEATURES: u16 = 0x04;
const LEGACY_QUEUE_ADDRESS: u16 = 0x08;
const LEGACY_QUEUE_SIZE: u16 = 0x0C;
const LEGACY_QUEUE_SELECT: u16 = 0x0E;
const LEGACY_QUEUE_NOTIFY: u16 = 0x10;
const LEGACY_DEVICE_STATUS: u16 = 0x12;
const LEGACY_CONFIG_CAPACITY: u16 = 0x14;

const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;

const IO_TIMEOUT_SPINS: u64 = 50_000_000;
const RESET_TIMEOUT_SPINS: u64 = 10_000_000;

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioBlkReqHeader {
    ty: u32,
    reserved: u32,
    sector: u64,
}

#[repr(C, align(512))]
struct SectorBuf([u8; SECTOR_SIZE]);

/// Statically allocated legacy virtqueue pages plus request headers/buffers.
///
/// The device queue size is read from config space during initialization. The
/// available ring starts immediately after the descriptor table, and the used
/// ring starts on the next 4 KiB boundary after the available ring.
#[repr(C, align(4096))]
struct BlkDma {
    ring: [u8; RING_BYTES],
    header: VirtioBlkReqHeader,
    sector: SectorBuf,
    status: u8,
}

impl BlkDma {
    const fn new() -> Self {
        Self {
            ring: [0u8; RING_BYTES],
            header: VirtioBlkReqHeader {
                ty: 0,
                reserved: 0,
                sector: 0,
            },
            sector: SectorBuf([0u8; SECTOR_SIZE]),
            status: 0,
        }
    }

    fn reset_ring(&mut self) {
        self.ring.fill(0);
    }
}

#[repr(C, align(4096))]
struct AlignedBlkDma(UnsafeCell<BlkDma>);

// SAFETY: all accesses to the DMA area are serialized by `BLK_IO_LOCK`.
unsafe impl Sync for AlignedBlkDma {}

static BLK_DMA: AlignedBlkDma = AlignedBlkDma(UnsafeCell::new(BlkDma::new()));

#[derive(Clone, Copy)]
struct BlkState {
    present: bool,
    io_base: u16,
    queue_size: usize,
    capacity_sectors: u64,
}

impl BlkState {
    const fn empty() -> Self {
        Self {
            present: false,
            io_base: 0,
            queue_size: 0,
            capacity_sectors: 0,
        }
    }
}

static BLK_STATE: SpinLock<BlkState> = SpinLock::new(BlkState::empty());
static BLK_IO_LOCK: SpinLock<()> = SpinLock::new(());

fn avail_offset(queue_size: usize) -> usize {
    queue_size * core::mem::size_of::<VirtqDesc>()
}

fn used_offset(queue_size: usize) -> usize {
    let avail_end = avail_offset(queue_size) + 4 + 2 * queue_size + 2;
    (avail_end + 4095) & !4095
}

/// Return true if a PCI device is a legacy VirtIO-Blk adapter.
pub fn is_virtio_blk(device: &PciDevice) -> bool {
    device.vendor_id == VIRTIO_VENDOR_ID
        && (device.device_id == VIRTIO_BLK_LEGACY_DEVICE_ID
            || device.device_id == VIRTIO_BLK_TRANSITIONAL_DEVICE_ID)
}

/// Initialize a VirtIO-Blk device found during the PCI scan.
pub fn init_device(device: &PciDevice) -> bool {
    if !is_virtio_blk(device) {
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

    let _io_guard = BLK_IO_LOCK.lock();

    // Reset the device.
    outb(io_base + LEGACY_DEVICE_STATUS, 0);
    let mut spins = 0u64;
    while inb(io_base + LEGACY_DEVICE_STATUS) != 0 && spins < RESET_TIMEOUT_SPINS {
        core::hint::spin_loop();
        spins += 1;
    }
    if inb(io_base + LEGACY_DEVICE_STATUS) != 0 {
        return false;
    }

    // Acknowledge and declare driver presence before feature negotiation.
    outb(
        io_base + LEGACY_DEVICE_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
    );
    let _device_features = inl(io_base + LEGACY_DEVICE_FEATURES);
    outl(io_base + LEGACY_GUEST_FEATURES, 0);

    // Queue 0 is the sole request queue for this minimal driver.
    outw(io_base + LEGACY_QUEUE_SELECT, 0);
    let queue_size = inw(io_base + LEGACY_QUEUE_SIZE) as usize;
    if queue_size == 0 || queue_size > VIRTQ_SIZE {
        return false;
    }

    let dma = unsafe { &mut *BLK_DMA.0.get() };
    dma.reset_ring();

    // Legacy VirtIO PCI uses a fixed 4096-byte page alignment for queue PFNs.
    let queue_address = ((dma.ring.as_ptr() as u64) >> 12) as u32;
    outl(io_base + LEGACY_QUEUE_ADDRESS, queue_address);

    // Legacy config space carries a 64-bit sector capacity at +0x14..+0x1C.
    let capacity_lo = inl(io_base + LEGACY_CONFIG_CAPACITY) as u64;
    let capacity_hi = inl(io_base + LEGACY_CONFIG_CAPACITY + 4) as u64;
    let capacity_sectors = capacity_lo | (capacity_hi << 32);

    outb(
        io_base + LEGACY_DEVICE_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_DRIVER_OK,
    );

    let mut state = BLK_STATE.lock();
    state.present = true;
    state.io_base = io_base;
    state.queue_size = queue_size;
    state.capacity_sectors = capacity_sectors;
    true
}

/// Return true if a VirtIO-Blk device has been initialized.
pub fn is_available() -> bool {
    BLK_STATE.lock().present
}

/// Capacity of the initialized VirtIO-Blk disk in 512-byte sectors.
pub fn capacity_sectors() -> u64 {
    BLK_STATE.lock().capacity_sectors
}

enum SectorIo<'a> {
    Read(&'a mut [u8; SECTOR_SIZE]),
    Write(&'a [u8; SECTOR_SIZE]),
}

impl SectorIo<'_> {
    fn is_write(&self) -> bool {
        matches!(self, SectorIo::Write(_))
    }
}

fn submit_sector(sector: u64, buf: SectorIo<'_>) -> bool {
    let is_write = buf.is_write();
    let _io_guard = BLK_IO_LOCK.lock();
    let state = *BLK_STATE.lock();
    if !state.present || state.queue_size == 0 || state.queue_size > VIRTQ_SIZE {
        return false;
    }
    if sector >= state.capacity_sectors {
        return false;
    }

    let io_base = state.io_base;
    let queue_size = state.queue_size;
    let dma = unsafe { &mut *BLK_DMA.0.get() };

    let dma_base = dma as *mut BlkDma as *mut u8;
    let header_ptr = &mut dma.header as *mut VirtioBlkReqHeader;
    let sector_ptr = dma.sector.0.as_mut_ptr();
    let status_ptr = &mut dma.status as *mut u8;

    let req_ty = if is_write {
        VIRTIO_BLK_T_OUT
    } else {
        VIRTIO_BLK_T_IN
    };
    unsafe {
        ptr::write_volatile(
            header_ptr,
            VirtioBlkReqHeader {
                ty: req_ty,
                reserved: 0,
                sector,
            },
        );
        match &buf {
            // SAFETY: `sector_ptr` points to the aligned 512-byte DMA sector
            // buffer inside `BLK_DMA` and `src` is a distinct 512-byte array.
            SectorIo::Write(src) => {
                ptr::copy_nonoverlapping(src.as_ptr(), sector_ptr, SECTOR_SIZE);
            }
            // Keep deterministic buffer contents for a read request; the
            // device will overwrite the sector via DMA.
            SectorIo::Read(_) => ptr::write_bytes(sector_ptr, 0, SECTOR_SIZE),
        }
        ptr::write_volatile(status_ptr, 0xFF);
    }

    let descriptors = dma.ring.as_mut_ptr() as *mut VirtqDesc;
    let descriptor_flags1 = if is_write {
        VIRTQ_DESC_F_NEXT
    } else {
        VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE
    };
    let desc0 = VirtqDesc {
        addr: header_ptr as u64,
        len: core::mem::size_of::<VirtioBlkReqHeader>() as u32,
        flags: VIRTQ_DESC_F_NEXT,
        next: 1,
    };
    let desc1 = VirtqDesc {
        addr: sector_ptr as u64,
        len: SECTOR_SIZE as u32,
        flags: descriptor_flags1,
        next: 2,
    };
    let desc2 = VirtqDesc {
        addr: status_ptr as u64,
        len: 1,
        flags: VIRTQ_DESC_F_WRITE,
        next: 0,
    };
    unsafe {
        ptr::write_volatile(descriptors.add(0), desc0);
        ptr::write_volatile(descriptors.add(1), desc1);
        ptr::write_volatile(descriptors.add(2), desc2);
    }

    let avail = unsafe { dma_base.add(avail_offset(queue_size)) };
    let used = unsafe { dma_base.add(used_offset(queue_size)) };
    let avail_idx_ptr = unsafe { avail.add(2) as *mut u16 };
    let used_idx_ptr = unsafe { used.add(2) as *const u16 };

    let used_before = unsafe { ptr::read_volatile(used_idx_ptr) };
    let avail_idx = unsafe { ptr::read_volatile(avail_idx_ptr) };
    let ring_slot = (avail_idx as usize) % queue_size;
    unsafe {
        let entry = avail.add(4 + ring_slot * 2) as *mut u16;
        ptr::write_volatile(entry, 0u16);
    }
    fence(Ordering::Release);
    unsafe {
        ptr::write_volatile(avail_idx_ptr, avail_idx.wrapping_add(1));
    }
    fence(Ordering::SeqCst);
    outw(io_base + LEGACY_QUEUE_NOTIFY, 0);

    let mut spins = 0u64;
    let mut used_after = used_before;
    while spins < IO_TIMEOUT_SPINS {
        used_after = unsafe { ptr::read_volatile(used_idx_ptr) };
        if used_after != used_before {
            break;
        }
        core::hint::spin_loop();
        spins += 1;
    }
    if used_after == used_before {
        return false;
    }
    fence(Ordering::Acquire);

    let status = unsafe { ptr::read_volatile(status_ptr) };
    if status != 0 {
        return false;
    }
    if let SectorIo::Read(dst) = buf {
        // SAFETY: the device has completed the request (observed via
        // `used.idx` and the acquire fence above) and DMA-written the full
        // aligned 512-byte sector buffer; `dst` is a distinct 512-byte array.
        unsafe {
            ptr::copy_nonoverlapping(sector_ptr, dst.as_mut_ptr(), SECTOR_SIZE);
        }
    }
    true
}

fn read_sector(sector: u64, buf: &mut [u8; SECTOR_SIZE]) -> bool {
    submit_sector(sector, SectorIo::Read(buf))
}

fn write_sector(sector: u64, buf: &[u8; SECTOR_SIZE]) -> bool {
    submit_sector(sector, SectorIo::Write(buf))
}

/// Persistent configuration backend backed by sectors 0..16 of VirtIO-Blk.
pub struct VirtioBlkConfigStorage;

impl VirtioBlkConfigStorage {
    pub const fn new() -> Self {
        Self
    }
}

impl Default for VirtioBlkConfigStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigStorage for VirtioBlkConfigStorage {
    fn load_raw(&self, out: &mut [u8]) -> Result<usize, PersistError> {
        if !is_available() {
            return Err(PersistError::IoError);
        }
        let target_len = MAX_PERSISTED_BYTES.min(out.len());
        let mut sector_buf = [0u8; SECTOR_SIZE];
        for sector in 0..CONFIG_SECTORS {
            if !read_sector(sector as u64, &mut sector_buf) {
                return Err(PersistError::IoError);
            }
            let start = sector * SECTOR_SIZE;
            if start < out.len() {
                let copy_len = SECTOR_SIZE.min(out.len() - start);
                out[start..start + copy_len].copy_from_slice(&sector_buf[..copy_len]);
            }
        }
        Ok(target_len)
    }

    fn save_raw(&mut self, data: &[u8]) -> Result<(), PersistError> {
        if data.len() > MAX_PERSISTED_BYTES {
            return Err(PersistError::BufferTooSmall);
        }
        if !is_available() {
            return Err(PersistError::IoError);
        }
        let mut sector_buf = [0u8; SECTOR_SIZE];
        for sector in 0..CONFIG_SECTORS {
            let start = sector * SECTOR_SIZE;
            sector_buf.fill(0);
            if start < data.len() {
                let copy_len = SECTOR_SIZE.min(data.len() - start);
                sector_buf[..copy_len].copy_from_slice(&data[start..start + copy_len]);
            }
            if !write_sector(sector as u64, &sector_buf) {
                return Err(PersistError::IoError);
            }
        }
        Ok(())
    }
}
