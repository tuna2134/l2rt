//! x86_64 port I/O helpers and QEMU `isa-debug-exit` support.

use core::arch::asm;

/// Read a byte from an x86 I/O port.
#[inline(always)]
pub fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        asm!(
            "in al, dx",
            in("dx") port,
            out("al") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

/// Write a byte to an x86 I/O port.
#[inline(always)]
pub fn outb(port: u16, value: u8) {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nostack, preserves_flags)
        );
    }
}

/// Read a 16-bit word from an x86 I/O port.
#[inline(always)]
pub fn inw(port: u16) -> u16 {
    let value: u16;
    unsafe {
        asm!(
            "in ax, dx",
            in("dx") port,
            out("ax") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

/// Write a 16-bit word to an x86 I/O port.
#[inline(always)]
pub fn outw(port: u16, value: u16) {
    unsafe {
        asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(nostack, preserves_flags)
        );
    }
}

/// Read a 32-bit double word from an x86 I/O port.
#[inline(always)]
pub fn inl(port: u16) -> u32 {
    let value: u32;
    unsafe {
        asm!(
            "in eax, dx",
            in("dx") port,
            out("eax") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

/// Write a 32-bit double word to an x86 I/O port.
#[inline(always)]
pub fn outl(port: u16, value: u32) {
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") value,
            options(nostack, preserves_flags)
        );
    }
}

/// Terminate QEMU when running with `-device isa-debug-exit,iobase=0xf4,iosize=4`.
#[inline(always)]
pub fn qemu_exit(code: u8) {
    outb(0xF4, code);
}
