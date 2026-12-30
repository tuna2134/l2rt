//! Minimal x86_64 interrupt descriptor tables and interrupt stubs.
//!
//! Interrupts stay disabled (`IF=0`) everywhere in normal kernel code. The
//! only place interrupts are enabled is `halt_until_interrupt()`, which uses
//! the atomic `sti; hlt; cli` sequence so no locking kernel code can ever be
//! interrupted and deadlock against an ISR.

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::io::outb;

pub const VECTOR_APIC_TIMER: u8 = 0x20;
pub const VECTOR_IPI_WAKE: u8 = 0x21;
pub const VECTOR_SPURIOUS: u8 = 0xFF;

/// 64-bit code selector in `smp.rs`'s trampoline GDT (entry 3).
pub const AP_CODE_SELECTOR: u16 = 0x18;

#[unsafe(no_mangle)]
static L2RT_IDT_LAPIC_BASE: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
static L2RT_TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
static L2RT_IPI_WAKES: AtomicU64 = AtomicU64::new(0);

global_asm!(
    r#"
.balign 16
l2rt_apic_timer_isr:
    push rax
    lock inc qword ptr [rip + L2RT_TIMER_TICKS]
    mov rax, qword ptr [rip + L2RT_IDT_LAPIC_BASE]
    test rax, rax
    jz 1f
    mov dword ptr [rax + 0xB0], 0
1:
    pop rax
    iretq

.balign 16
l2rt_ipi_wake_isr:
    push rax
    lock inc qword ptr [rip + L2RT_IPI_WAKES]
    mov rax, qword ptr [rip + L2RT_IDT_LAPIC_BASE]
    test rax, rax
    jz 1f
    mov dword ptr [rax + 0xB0], 0
1:
    pop rax
    iretq

.balign 16
l2rt_spurious_isr:
    iretq
"#
);

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    const fn zero() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }
}

#[repr(C, packed)]
struct IdtDescriptor {
    limit: u16,
    base: u64,
}

#[repr(C, align(16))]
struct Idt([IdtEntry; 256]);

struct IdtCell(UnsafeCell<Idt>);

unsafe impl Sync for IdtCell {}

impl IdtCell {
    const fn new() -> Self {
        Self(UnsafeCell::new(Idt([IdtEntry::zero(); 256])))
    }
}

static BSP_IDT: IdtCell = IdtCell::new();
static AP_IDT: IdtCell = IdtCell::new();

fn set_gate(idt: &mut Idt, vector: u8, handler: usize, selector: u16) {
    let entry = &mut idt.0[vector as usize];
    entry.offset_low = (handler & 0xFFFF) as u16;
    entry.selector = selector;
    entry.ist = 0;
    entry.type_attr = 0x8E; // Present | DPL 0 | 64-bit interrupt gate.
    entry.offset_mid = ((handler >> 16) & 0xFFFF) as u16;
    entry.offset_high = (handler >> 32) as u32;
    entry.reserved = 0;
}

fn mask_legacy_pic() {
    // Mask all IRQs on the master and slave 8259 PICs so legacy IRQ0 (PIT)
    // cannot deliver into exception vectors when STI executes.
    outb(0x21, 0xFF);
    outb(0xA1, 0xFF);
}

fn read_cs() -> u16 {
    let cs: u16;
    unsafe {
        asm!("mov {:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags));
    }
    cs
}

unsafe extern "C" {
    fn l2rt_apic_timer_isr();
    fn l2rt_ipi_wake_isr();
    fn l2rt_spurious_isr();
}

fn load_idt(idt: &Idt) {
    let descriptor = IdtDescriptor {
        limit: (core::mem::size_of::<Idt>() - 1) as u16,
        base: idt as *const Idt as u64,
    };
    unsafe {
        asm!(
            "lidt [{}]",
            in(reg) &descriptor,
            options(readonly, nostack, preserves_flags)
        );
    }
}

/// Initialize the BSP IDT and prepare the AP IDT before any AP is started.
pub fn init_bsp(lapic_base: u64) {
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
    mask_legacy_pic();
    let base = if lapic_base == 0 {
        0xFEE0_0000
    } else {
        lapic_base
    };
    L2RT_IDT_LAPIC_BASE.store(base, Ordering::Release);

    let bsp_cs = read_cs();
    let timer = l2rt_apic_timer_isr as *const () as usize;
    let ipi = l2rt_ipi_wake_isr as *const () as usize;
    let spurious = l2rt_spurious_isr as *const () as usize;

    let bsp_idt = unsafe { &mut *BSP_IDT.0.get() };
    set_gate(bsp_idt, VECTOR_APIC_TIMER, timer, bsp_cs);
    set_gate(bsp_idt, VECTOR_IPI_WAKE, ipi, bsp_cs);
    set_gate(bsp_idt, VECTOR_SPURIOUS, spurious, bsp_cs);
    load_idt(bsp_idt);

    let ap_idt = unsafe { &mut *AP_IDT.0.get() };
    set_gate(ap_idt, VECTOR_APIC_TIMER, timer, AP_CODE_SELECTOR);
    set_gate(ap_idt, VECTOR_IPI_WAKE, ipi, AP_CODE_SELECTOR);
    set_gate(ap_idt, VECTOR_SPURIOUS, spurious, AP_CODE_SELECTOR);
}

/// Load the AP IDT on the current (application) processor.
pub fn load_ap_idt() {
    let ap_idt = unsafe { &*AP_IDT.0.get() };
    load_idt(ap_idt);
}

/// Enable interrupts, halt until the next interrupt, and disable interrupts.
#[inline]
pub fn halt_until_interrupt() {
    unsafe {
        asm!("sti", "hlt", "cli", options(nomem, nostack));
    }
}

pub fn timer_ticks() -> u64 {
    L2RT_TIMER_TICKS.load(Ordering::Relaxed)
}

pub fn ipi_wakes() -> u64 {
    L2RT_IPI_WAKES.load(Ordering::Relaxed)
}
