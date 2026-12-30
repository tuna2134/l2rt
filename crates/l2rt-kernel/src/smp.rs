//! x86_64 SMP bring-up (Local APIC + real-mode trampoline) and per-core
//! packet-processing workers.

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use l2rt_core::{PacketBuf, PortId, bridge, checksum, etherip, fragment, mss};

use crate::acpi::{AcpiInfo, MAX_CPUS};
use crate::io::inb;
use crate::serial::SpinLock;
use crate::serial_println;

const LAPIC_BASE_DEFAULT: u64 = 0xFEE0_0000;

const LAPIC_ID: u32 = 0x20;
const LAPIC_EOI: u32 = 0xB0;
const LAPIC_SVR: u32 = 0xF0;
const LAPIC_ICR_LOW: u32 = 0x300;
const LAPIC_ICR_HIGH: u32 = 0x310;
const LAPIC_ICR_DELIVERY_STATUS: u32 = 1 << 12;
const LAPIC_ICR_INIT: u32 = 0x0000_4500;
const LAPIC_ICR_STARTUP: u32 = 0x0000_4600;

const LAPIC_LVT_TIMER: u32 = 0x320;
const LAPIC_LVT_LINT1: u32 = 0x360;
const LAPIC_LVT_ERROR: u32 = 0x370;
const LAPIC_TIMER_INIT_COUNT: u32 = 0x380;
const LAPIC_TIMER_DIVIDE: u32 = 0x3E0;
const LAPIC_TIMER_PERIODIC: u32 = 1 << 17;
const LAPIC_TIMER_DIV_16: u32 = 0x03;
const LAPIC_TIMER_100US_COUNT: u32 = 6_250; // ~100us on 1GHz/16 QEMU LAPIC timer
const LAPIC_ICR_FIXED: u32 = 0x0000_4000;

const AP_TRAMPOLINE_ADDR: usize = 0x8000;
const AP_TRAMPOLINE_VECTOR: u8 = 0x08; // Vector 0x08 -> physical 0x8000.
const AP_STACK_SIZE: usize = 16 * 1024;

static LAPIC_BASE: AtomicU64 = AtomicU64::new(LAPIC_BASE_DEFAULT);
pub static AP_ONLINE_COUNT: AtomicUsize = AtomicUsize::new(0);
static CORE_ONLINE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static CORE_APIC_IDS: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0xFF) }; MAX_CPUS];
static WORK_PENDING: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];

#[repr(C, align(16))]
struct ApStack([u8; AP_STACK_SIZE]);

const AP_STACK_INIT: ApStack = ApStack([0; AP_STACK_SIZE]);
static AP_STACKS: [ApStack; MAX_CPUS] = [AP_STACK_INIT; MAX_CPUS];

// Large per-core scratch call stack used only for l2rt_core routines whose
// unoptimized stack frames exceed the 16 KiB AP boot stacks.
const HEAVY_STACK_SIZE: usize = 64 * 1024;

#[repr(C, align(16))]
struct HeavyStack([u8; HEAVY_STACK_SIZE]);

const HEAVY_STACK_INIT: HeavyStack = HeavyStack([0; HEAVY_STACK_SIZE]);
static HEAVY_STACKS: [HeavyStack; MAX_CPUS] = [HEAVY_STACK_INIT; MAX_CPUS];

#[allow(non_upper_case_globals)]
unsafe extern "C" {
    static l2rt_trampoline_start: u8;
    static l2rt_trampoline_end: u8;
    static l2rt_tramp_cr3: u8;
    static l2rt_tramp_stack: u8;
    static l2rt_tramp_arg: u8;
    static l2rt_tramp_entry: u8;
    fn l2rt_call_on_stack(stack_top: usize, function: usize, argument: usize) -> u64;
}

global_asm!(
    r#"
.globl l2rt_trampoline_start
.globl l2rt_trampoline_end
.globl l2rt_tramp_cr3
.globl l2rt_tramp_stack
.globl l2rt_tramp_arg
.globl l2rt_tramp_entry

.balign 256
l2rt_trampoline_start:
.code16
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7000
    mov bx, 0x8220
    lgdt [bx]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    .byte 0x66, 0xEA
    .long 0x8080
    .word 0x08

.balign 128
.code32
l2rt_tramp_pm32:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax
    mov eax, cr4
    or eax, 0x620
    mov cr4, eax
    mov ebx, 0x8000
    mov eax, [ebx + 0x230]
    mov cr3, eax
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x900
    wrmsr
    mov eax, cr0
    and eax, 0xFFFFFFF3
    or eax, 0x80000022
    mov cr0, eax
    .byte 0xEA
    .long 0x8100
    .word 0x18

.balign 128
.code64
l2rt_tramp_lm64:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov eax, 0x8000
    mov rsp, [rax + 0x238]
    sub rsp, 32
    mov rcx, [rax + 0x240]
    mov rax, [rax + 0x248]
    call rax
1:
    cli
    hlt
    jmp 1b

.balign 256
l2rt_tramp_gdt:
    .quad 0x0000000000000000
    .quad 0x00CF9A000000FFFF
    .quad 0x00CF92000000FFFF
    .quad 0x00AF9A000000FFFF
l2rt_tramp_gdt_desc:
    .word 31
    .long 0x8200

.balign 16
l2rt_tramp_cr3:
    .quad 0
l2rt_tramp_stack:
    .quad 0
l2rt_tramp_arg:
    .quad 0
l2rt_tramp_entry:
    .quad 0
l2rt_trampoline_end:

// Calls function(argument) on `stack_top` (16-byte aligned) using the win64
// ABI: rcx = stack_top, rdx = function, r8 = argument.
.globl l2rt_call_on_stack
l2rt_call_on_stack:
    mov [rcx - 16], rsp
    mov r10, rdx
    lea rsp, [rcx - 48]
    mov rcx, r8
    call r10
    mov r11, [rsp + 32]
    mov rsp, r11
    ret
"#
);

#[inline]
fn read_lapic(offset: u32) -> u32 {
    let base = LAPIC_BASE.load(Ordering::Relaxed);
    unsafe { core::ptr::read_volatile((base + offset as u64) as *const u32) }
}

#[inline]
fn write_lapic(offset: u32, value: u32) {
    let base = LAPIC_BASE.load(Ordering::Relaxed);
    unsafe { core::ptr::write_volatile((base + offset as u64) as *mut u32, value) }
}

fn enable_local_apic() {
    let svr = read_lapic(LAPIC_SVR);
    write_lapic(LAPIC_SVR, svr | 0x100 | 0xFF);
}

/// Initialize the Local APIC base address and enable the BSP's APIC.
pub fn init_lapic(lapic_base: u64) {
    let base = if lapic_base == 0 {
        LAPIC_BASE_DEFAULT
    } else {
        lapic_base
    };
    LAPIC_BASE.store(base, Ordering::SeqCst);
    enable_local_apic();
    // Mask all LVT interrupts; this kernel runs with interrupts disabled.
    write_lapic(0x320, 0x0001_0000);
    write_lapic(0x330, 0x0001_0000);
    write_lapic(0x340, 0x0001_0000);
    write_lapic(0x350, 0x0001_0000);
    write_lapic(LAPIC_LVT_LINT1, 0x0001_0000);
    write_lapic(LAPIC_LVT_ERROR, 0x0001_0000);
    write_lapic(LAPIC_EOI, 0);
    CORE_APIC_IDS[0].store(current_apic_id(), Ordering::Release);
}

/// Start the BSP's periodic Local APIC timer (~100us).
pub fn start_bsp_apic_timer() {
    write_lapic(LAPIC_TIMER_DIVIDE, LAPIC_TIMER_DIV_16);
    write_lapic(
        LAPIC_LVT_TIMER,
        LAPIC_TIMER_PERIODIC | (crate::idt::VECTOR_APIC_TIMER as u32),
    );
    write_lapic(LAPIC_TIMER_INIT_COUNT, LAPIC_TIMER_100US_COUNT);
}

/// Read the current CPU's Local APIC ID.
pub fn current_apic_id() -> u8 {
    (read_lapic(LAPIC_ID) >> 24) as u8
}

fn read_cr3() -> u64 {
    let cr3: u64;
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3
}

fn io_delay(iterations: usize) {
    for _ in 0..iterations {
        let _ = inb(0x80);
    }
}

fn lapic_wait_icr_idle() {
    while (read_lapic(LAPIC_ICR_LOW) & LAPIC_ICR_DELIVERY_STATUS) != 0 {
        spin_loop();
    }
}

fn send_ipi(apic_id: u8, icr_low: u32) {
    write_lapic(LAPIC_ICR_HIGH, (apic_id as u32) << 24);
    write_lapic(LAPIC_ICR_LOW, icr_low);
    lapic_wait_icr_idle();
}

fn send_wake_ipi(core_index: usize) {
    let apic_id = CORE_APIC_IDS[core_index].load(Ordering::Acquire);
    if apic_id != 0xFF {
        send_ipi(
            apic_id,
            LAPIC_ICR_FIXED | (crate::idt::VECTOR_IPI_WAKE as u32),
        );
    }
}

fn trampoline_offset(symbol: *const u8) -> usize {
    let start = core::ptr::addr_of!(l2rt_trampoline_start) as usize;
    (symbol as usize).wrapping_sub(start)
}

fn write_trampoline_u64(offset: usize, value: u64) {
    unsafe {
        core::ptr::write_volatile((AP_TRAMPOLINE_ADDR + offset) as *mut u64, value);
    }
}

fn copy_trampoline() {
    let start = core::ptr::addr_of!(l2rt_trampoline_start) as *const u8;
    let end = core::ptr::addr_of!(l2rt_trampoline_end) as *const u8;
    let length = (end as usize) - (start as usize);
    unsafe {
        core::ptr::copy_nonoverlapping(start, AP_TRAMPOLINE_ADDR as *mut u8, length);
    }
}

fn prepare_trampoline_data(cr3: u64, stack_top: u64, ap_index: usize) {
    write_trampoline_u64(trampoline_offset(core::ptr::addr_of!(l2rt_tramp_cr3)), cr3);
    write_trampoline_u64(
        trampoline_offset(core::ptr::addr_of!(l2rt_tramp_stack)),
        stack_top,
    );
    write_trampoline_u64(
        trampoline_offset(core::ptr::addr_of!(l2rt_tramp_arg)),
        ap_index as u64,
    );
    write_trampoline_u64(
        trampoline_offset(core::ptr::addr_of!(l2rt_tramp_entry)),
        ap_main as *const () as usize as u64,
    );
}

/// Boot all non-BSP CPUs listed in MADT using INIT-SIPI-SIPI.
/// Returns the number of APs that came online.
pub fn boot_aps(info: &AcpiInfo) -> usize {
    let bsp_apic_id = current_apic_id();
    CORE_ONLINE[0].store(true, Ordering::Release);

    copy_trampoline();
    let cr3 = read_cr3();

    let mut expected_aps = 0usize;
    for i in 0..info.cpu_count {
        let apic_id = info.cpu_apic_ids[i];
        if apic_id != bsp_apic_id {
            expected_aps += 1;
        }
    }

    let mut launched = 0usize;
    let mut next_core = 1usize;
    for i in 0..info.cpu_count {
        let apic_id = info.cpu_apic_ids[i];
        if apic_id == bsp_apic_id {
            continue;
        }
        if next_core >= MAX_CPUS {
            break;
        }

        let ap_index = next_core;
        next_core += 1;

        let stack_top = {
            let stack_base = core::ptr::addr_of!(AP_STACKS[ap_index]) as usize;
            // The array element has size AP_STACK_SIZE and 16-byte alignment.
            ((stack_base + AP_STACK_SIZE) & !0xF) as u64
        };
        prepare_trampoline_data(cr3, stack_top, ap_index);

        let target = AP_ONLINE_COUNT.load(Ordering::Acquire) + 1;

        // INIT IPI, wait ~10 ms, then two SIPIs (vector 0x08).
        send_ipi(apic_id, LAPIC_ICR_INIT);
        io_delay(10_000);
        send_ipi(apic_id, LAPIC_ICR_STARTUP | AP_TRAMPOLINE_VECTOR as u32);
        io_delay(200);
        send_ipi(apic_id, LAPIC_ICR_STARTUP | AP_TRAMPOLINE_VECTOR as u32);
        io_delay(200);

        // Bounded wait for this AP to reach ap_main.
        let mut timeout = 50_000_000usize;
        while AP_ONLINE_COUNT.load(Ordering::Acquire) < target && timeout > 0 {
            spin_loop();
            timeout -= 1;
        }
        if AP_ONLINE_COUNT.load(Ordering::Acquire) >= target {
            launched += 1;
        } else {
            serial_println!(
                "[smp] timeout waiting for APIC ID {} (core {})",
                apic_id,
                ap_index
            );
        }
    }

    // Final bounded wait for every discovered AP to check in.
    let mut timeout = 50_000_000usize;
    while AP_ONLINE_COUNT.load(Ordering::Acquire) < expected_aps && timeout > 0 {
        spin_loop();
        timeout -= 1;
    }

    launched
}

/// Return a bitmap-like mask of online CPU core indices (bit 0 is the BSP).
pub fn online_core_mask() -> u32 {
    let mut mask = 0u32;
    for core_index in 0..MAX_CPUS {
        if CORE_ONLINE[core_index].load(Ordering::Acquire) {
            mask |= 1u32 << core_index;
        }
    }
    mask
}

// ---------------------------------------------------------------------------
// Per-core work queues and packet processing
// ---------------------------------------------------------------------------

const WORK_QUEUE_CAPACITY: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WorkKind {
    EtherIp = 0,
    Ipv6Frag = 1,
    MssClamp = 2,
    L2Bridge = 3,
}

#[derive(Clone, Copy)]
pub struct WorkItem {
    pub kind: WorkKind,
    pub frame: PacketBuf,
}

struct CoreQueue {
    items: [WorkItem; WORK_QUEUE_CAPACITY],
    head: usize,
    tail: usize,
    count: usize,
}

impl CoreQueue {
    const fn new() -> Self {
        Self {
            items: [WorkItem {
                kind: WorkKind::EtherIp,
                frame: PacketBuf::new(),
            }; WORK_QUEUE_CAPACITY],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    fn push_slice(&mut self, kind: WorkKind, frame: &[u8]) -> bool {
        if self.count >= WORK_QUEUE_CAPACITY || frame.len() > l2rt_core::MAX_PACKET_SIZE {
            return false;
        }
        let item = &mut self.items[self.tail];
        item.kind = kind;
        item.frame.data[..frame.len()].copy_from_slice(frame);
        item.frame.len = frame.len();
        self.tail = (self.tail + 1) % WORK_QUEUE_CAPACITY;
        self.count += 1;
        true
    }
}

static WORK_QUEUES: [SpinLock<CoreQueue>; MAX_CPUS] =
    [const { SpinLock::new(CoreQueue::new()) }; MAX_CPUS];
static WORK_DONE: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
static WORK_FAILURES: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
static WORK_DIGEST: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Per-core scratch space so packet processing never overflows the 16 KiB AP
/// stacks with multi-kilobyte packet buffers or reassembly tables.
struct CoreScratch {
    current: WorkItem,
    fragments: [PacketBuf; fragment::MAX_FRAGMENTS_PER_PACKET],
    reassembly: fragment::ReassemblyTable,
    bridge: bridge::L2Bridge,
    work_buf: PacketBuf,
    reverse_buf: PacketBuf,
}

impl CoreScratch {
    const fn new() -> Self {
        Self {
            current: WorkItem {
                kind: WorkKind::EtherIp,
                frame: PacketBuf::new(),
            },
            fragments: [PacketBuf::new(); fragment::MAX_FRAGMENTS_PER_PACKET],
            reassembly: fragment::ReassemblyTable::new(10_000),
            bridge: bridge::L2Bridge::new(100),
            work_buf: PacketBuf::new(),
            reverse_buf: PacketBuf::new(),
        }
    }
}

struct AlignedCoreScratch(UnsafeCell<CoreScratch>);

unsafe impl Sync for AlignedCoreScratch {}

static CORE_SCRATCH: [AlignedCoreScratch; MAX_CPUS] =
    [const { AlignedCoreScratch(UnsafeCell::new(CoreScratch::new())) }; MAX_CPUS];

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut chunks = bytes.chunks_exact(4);
    for chunk in &mut chunks {
        hash = (hash ^ chunk[0] as u64).wrapping_mul(FNV_PRIME);
        hash = (hash ^ chunk[1] as u64).wrapping_mul(FNV_PRIME);
        hash = (hash ^ chunk[2] as u64).wrapping_mul(FNV_PRIME);
        hash = (hash ^ chunk[3] as u64).wrapping_mul(FNV_PRIME);
    }
    for &byte in chunks.remainder() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn process_etherip_work(item: &WorkItem) -> Result<u64, ()> {
    let decap = etherip::decapsulate_ipv6(item.frame.as_slice(), None, None).map_err(|_| ())?;
    if decap.inner_frame.len() < 14 {
        return Err(());
    }
    let mut hash = FNV_OFFSET;
    hash = fnv_update(hash, decap.inner_frame);
    hash = fnv_update(hash, &decap.src_ipv6.0);
    hash = fnv_update(hash, &decap.dst_ipv6.0);
    Ok(hash)
}

fn process_ipv6_frag_work(
    item: &WorkItem,
    fragments: &mut [PacketBuf; fragment::MAX_FRAGMENTS_PER_PACKET],
    reassembly: &mut fragment::ReassemblyTable,
) -> Result<u64, ()> {
    // Drop any stale sessions before reusing the per-core table.
    reassembly.expire(u64::MAX);

    let count =
        fragment::fragment_eth_ipv6_frame(item.frame.as_slice(), 1280, 0x1234_5678, fragments)
            .map_err(|_| ())?;
    if count < 2 {
        return Err(());
    }

    let mut reassembled: Option<PacketBuf> = None;
    for fragment_buf in fragments.iter().take(count) {
        let fragment_slice = fragment_buf.as_slice();
        if fragment_slice.len() < 14 {
            return Err(());
        }
        let ipv6_fragment = &fragment_slice[14..];
        match reassembly.insert_fragment(ipv6_fragment, 100) {
            Ok(Some(packet)) => reassembled = Some(packet),
            Ok(None) => {}
            Err(_) => return Err(()),
        }
    }

    let packet = reassembled.ok_or(())?;
    let expected = &item.frame.as_slice()[14..];
    if packet.as_slice() != expected {
        return Err(());
    }

    let mut hash = FNV_OFFSET;
    hash = fnv_update(hash, &(count as u64).to_le_bytes());
    hash = fnv_update(hash, packet.as_slice());
    Ok(hash)
}

fn process_mss_work(item: &WorkItem, work_buf: &mut PacketBuf) -> Result<u64, ()> {
    let src = item.frame.as_slice();
    let len = src.len();
    work_buf.data[..len].copy_from_slice(src);
    work_buf.len = len;

    let changed = mss::clamp_tcp_mss_in_eth_frame(work_buf.as_mut_slice(), 1360).map_err(|_| ())?;
    if !changed {
        return Err(());
    }

    let bytes = work_buf.as_slice();
    if bytes.len() < 14 + 20 {
        return Err(());
    }
    let ip_total_len = u16::from_be_bytes([bytes[16], bytes[17]]) as usize;
    let tcp_start = 14 + 20;
    let tcp_end = 14 + ip_total_len;
    if tcp_end > bytes.len() || tcp_end - tcp_start < 24 {
        return Err(());
    }
    let tcp_segment = &bytes[tcp_start..tcp_end];
    let mss_value = u16::from_be_bytes([tcp_segment[22], tcp_segment[23]]);
    if mss_value != 1360 {
        return Err(());
    }

    let src = [
        bytes[14 + 12],
        bytes[14 + 13],
        bytes[14 + 14],
        bytes[14 + 15],
    ];
    let dst = [
        bytes[14 + 16],
        bytes[14 + 17],
        bytes[14 + 18],
        bytes[14 + 19],
    ];
    let stored = u16::from_be_bytes([tcp_segment[16], tcp_segment[17]]);
    let computed = checksum::tcp_checksum_ipv4(src, dst, tcp_segment);
    if stored != computed {
        return Err(());
    }

    let mut hash = FNV_OFFSET;
    hash = fnv_update(hash, bytes);
    Ok(hash)
}

fn process_bridge_work(
    item: &WorkItem,
    bridge_state: &mut bridge::L2Bridge,
    reverse: &mut PacketBuf,
) -> Result<u64, ()> {
    let frame = &item.frame;
    if frame.len < 14 {
        return Err(());
    }

    // Reset the reused per-core bridge state.
    bridge_state.remove_port(PortId(1));
    bridge_state.remove_port(PortId(2));
    bridge_state.add_port(PortId(1)).map_err(|_| ())?;
    bridge_state.add_port(PortId(2)).map_err(|_| ())?;

    let decision1 = bridge_state
        .process_frame(PortId(1), frame.as_slice(), 10)
        .map_err(|_| ())?;
    if decision1 != bridge::ForwardDecision::Flood {
        return Err(());
    }

    let len = frame.len;
    reverse.data[..len].copy_from_slice(frame.as_slice());
    reverse.len = len;
    let mut macs = [0u8; 12];
    macs.copy_from_slice(&reverse.data[..12]);
    reverse.data[..6].copy_from_slice(&macs[6..12]);
    reverse.data[6..12].copy_from_slice(&macs[..6]);

    let decision2 = bridge_state
        .process_frame(PortId(2), reverse.as_slice(), 20)
        .map_err(|_| ())?;
    if decision2 != bridge::ForwardDecision::Unicast(PortId(1)) {
        return Err(());
    }

    let mut egress = [PortId(0); bridge::MAX_BRIDGE_PORTS];
    let egress_count = bridge_state.egress_ports(PortId(2), decision2, &mut egress);
    if egress_count != 1 || egress[0] != PortId(1) {
        return Err(());
    }

    let mut hash = FNV_OFFSET;
    hash = fnv_update(hash, frame.as_slice());
    hash = fnv_update(hash, reverse.as_slice());
    hash = fnv_update(hash, &(egress_count as u64).to_le_bytes());
    hash = fnv_update(hash, &egress[0].0.to_le_bytes());
    Ok(hash)
}

fn take_work(core_index: usize) -> bool {
    let mut queue = WORK_QUEUES[core_index].lock();
    if queue.count == 0 {
        return false;
    }
    let src = &queue.items[queue.head];
    let dst = unsafe {
        &mut *core::ptr::addr_of_mut!((*CORE_SCRATCH[core_index].0.get()).current)
    };
    dst.kind = src.kind;
    let len = src.frame.len;
    dst.frame.len = len;
    dst.frame.data[..len].copy_from_slice(&src.frame.data[..len]);
    queue.head = (queue.head + 1) % WORK_QUEUE_CAPACITY;
    queue.count -= 1;
    WORK_PENDING[core_index].fetch_sub(1, Ordering::AcqRel);
    true
}

fn heavy_stack_top(core_index: usize) -> usize {
    let base = core::ptr::addr_of!(HEAVY_STACKS[core_index]) as usize;
    (base + HEAVY_STACK_SIZE) & !0xF
}

extern "C" fn run_frag_task(core_index: usize) -> u64 {
    let scratch = unsafe { &mut *CORE_SCRATCH[core_index].0.get() };
    let CoreScratch {
        current,
        fragments,
        reassembly,
        ..
    } = scratch;
    match process_ipv6_frag_work(current, fragments, reassembly) {
        Ok(hash) => hash,
        Err(()) => u64::MAX,
    }
}

fn process_current(core_index: usize) {
    let kind = unsafe { (*CORE_SCRATCH[core_index].0.get()).current.kind };
    let result = match kind {
        WorkKind::EtherIp => {
            let scratch = unsafe { &*CORE_SCRATCH[core_index].0.get() };
            process_etherip_work(&scratch.current)
        }
        WorkKind::Ipv6Frag => {
            let raw = unsafe {
                l2rt_call_on_stack(
                    heavy_stack_top(core_index),
                    run_frag_task as *const () as usize,
                    core_index,
                )
            };
            if raw == u64::MAX { Err(()) } else { Ok(raw) }
        }
        WorkKind::MssClamp => {
            let scratch = unsafe { &mut *CORE_SCRATCH[core_index].0.get() };
            let CoreScratch {
                current, work_buf, ..
            } = scratch;
            process_mss_work(current, work_buf)
        }
        WorkKind::L2Bridge => {
            let scratch = unsafe { &mut *CORE_SCRATCH[core_index].0.get() };
            let CoreScratch {
                current,
                bridge,
                reverse_buf,
                ..
            } = scratch;
            process_bridge_work(current, bridge, reverse_buf)
        }
    };

    let mut digest = WORK_DIGEST[core_index].load(Ordering::Relaxed);
    if digest == 0 {
        digest = FNV_OFFSET;
    }
    match result {
        Ok(task_hash) => {
            digest = fnv_update(digest, &task_hash.to_le_bytes());
        }
        Err(()) => {
            WORK_FAILURES[core_index].fetch_add(1, Ordering::Relaxed);
            digest = fnv_update(digest, &0xDEAD_BEEF_DEAD_BEEFu64.to_le_bytes());
        }
    }
    let done = WORK_DONE[core_index].load(Ordering::Relaxed) + 1;
    WORK_DIGEST[core_index].store(digest, Ordering::Release);
    WORK_DONE[core_index].store(done, Ordering::Release);
}

/// Enqueue a packet-processing job for a specific CPU core.
pub fn dispatch_work(core_index: usize, kind: WorkKind, frame: &[u8]) -> bool {
    if core_index >= MAX_CPUS {
        return false;
    }
    let pushed = {
        let mut queue = WORK_QUEUES[core_index].lock();
        let ok = queue.push_slice(kind, frame);
        if ok {
            // Increment while still holding the queue lock so `take_work` on
            // the target core can never observe the item and underflow
            // `WORK_PENDING` before this increment becomes visible.
            WORK_PENDING[core_index].fetch_add(1, Ordering::Release);
        }
        ok
    };
    if pushed && core_index != 0 && CORE_ONLINE[core_index].load(Ordering::Acquire) {
        send_wake_ipi(core_index);
    }
    pushed
}

/// Standalone 64-bit C entry point for each application processor.
pub extern "C" fn ap_main(ap_index: usize) -> ! {
    crate::idt::load_ap_idt();
    enable_local_apic();
    let apic_id = current_apic_id();

    // Mask all AP LVT entries; APs only wake via the fixed wake IPI.
    for lvt in [0x320u32, 0x330, 0x340, 0x350, 0x360, 0x370] {
        write_lapic(lvt, 0x0001_0000);
    }
    write_lapic(LAPIC_EOI, 0);
    CORE_APIC_IDS[ap_index].store(apic_id, Ordering::Release);

    CORE_ONLINE[ap_index].store(true, Ordering::Release);
    AP_ONLINE_COUNT.fetch_add(1, Ordering::AcqRel);
    serial_println!("[cpu{}] AP online (APIC ID {})", ap_index, apic_id);

    let mut idle_spins = 0u32;
    loop {
        if take_work(ap_index) {
            idle_spins = 0;
            process_current(ap_index);
        } else if idle_spins < 4_096 {
            idle_spins += 1;
            spin_loop();
        } else {
            if WORK_PENDING[ap_index].load(Ordering::Acquire) == 0 {
                crate::idt::halt_until_interrupt();
            }
            idle_spins = 0;
        }
    }
}

/// BSP-side worker loop: drain core 0's queue until the expected number of
/// jobs have been processed.
pub fn run_bsp_work(core_index: usize, expected_jobs: usize) {
    while WORK_DONE[core_index].load(Ordering::Acquire) < expected_jobs {
        if take_work(core_index) {
            process_current(core_index);
        } else {
            spin_loop();
        }
    }
}

pub fn work_done(core_index: usize) -> usize {
    WORK_DONE[core_index].load(Ordering::Acquire)
}

pub fn work_failures(core_index: usize) -> usize {
    WORK_FAILURES[core_index].load(Ordering::Acquire)
}

pub fn work_digest(core_index: usize) -> u64 {
    WORK_DIGEST[core_index].load(Ordering::Acquire)
}

/// Wait (bounded) for all cores in `core_mask` to finish `expected_jobs`, and
/// verify that they all produced the same digest with no failures.
pub fn verify_core_results(core_mask: u32, expected_jobs: usize) -> bool {
    for core_index in 0..MAX_CPUS {
        if (core_mask & (1u32 << core_index)) == 0 {
            continue;
        }
        let mut timeout = 50_000_000usize;
        while work_done(core_index) < expected_jobs && timeout > 0 {
            spin_loop();
            timeout -= 1;
        }
        if work_done(core_index) < expected_jobs {
            return false;
        }
    }

    let first_core = core_mask.trailing_zeros() as usize;
    let reference = work_digest(first_core);
    for core_index in 0..MAX_CPUS {
        if (core_mask & (1u32 << core_index)) == 0 {
            continue;
        }
        if work_failures(core_index) != 0 {
            return false;
        }
        if work_done(core_index) != expected_jobs {
            return false;
        }
        if work_digest(core_index) != reference {
            return false;
        }
    }
    true
}
