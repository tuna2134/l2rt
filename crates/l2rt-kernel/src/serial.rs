//! COM1 serial console with spinlock-serialized multi-core output.

use core::fmt::{self, Write};
use core::hint::spin_loop;

pub use l2rt_core::pipeline::SpinLock;

use crate::io::{inb, outb};

const COM1: u16 = 0x3F8;

static SERIAL_LOCK: SpinLock<()> = SpinLock::new(());

/// Initialize COM1 for 115200 8N1 with FIFOs enabled.
pub fn init() {
    outb(COM1 + 1, 0x00); // Disable interrupts.
    outb(COM1 + 3, 0x80); // Enable DLAB.
    outb(COM1 + 0, 0x01); // Divisor low: 115200 baud.
    outb(COM1 + 1, 0x00); // Divisor high.
    outb(COM1 + 3, 0x03); // 8 bits, no parity, one stop bit.
    outb(COM1 + 2, 0xC7); // Enable and clear FIFOs.
    outb(COM1 + 4, 0x0B); // IRQs enabled, RTS/DSR set.
    outb(COM1 + 1, 0x00); // Normal operation, interrupts disabled.
}

#[inline(always)]
fn write_byte(byte: u8) {
    while (inb(COM1 + 5) & 0x20) == 0 {
        spin_loop();
    }
    outb(COM1, byte);
}

/// Try to read one byte from COM1 without blocking.
///
/// Checks the Line Status Register Data Ready bit (bit 0). Returns `None`
/// when the receive buffer is empty.
#[cfg_attr(not(feature = "interactive"), allow(dead_code))]
pub fn try_read_byte() -> Option<u8> {
    if (inb(COM1 + 5) & 0x01) != 0 {
        Some(inb(COM1))
    } else {
        None
    }
}

/// Send raw bytes to COM1 under the serial lock.
///
/// Bare `\n` bytes are translated to `\r\n`, while already-correct `\r\n`
/// pairs are preserved without duplicating the carriage return.
#[cfg_attr(not(feature = "interactive"), allow(dead_code))]
pub fn write_bytes(bytes: &[u8]) {
    let _guard = SERIAL_LOCK.lock();
    let mut prev_was_cr = false;
    for &byte in bytes {
        if byte == b'\n' && !prev_was_cr {
            write_byte(b'\r');
        }
        write_byte(byte);
        prev_was_cr = byte == b'\r';
    }
}

struct SerialWriter;

impl Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &byte in s.as_bytes() {
            if byte == b'\n' {
                write_byte(b'\r');
            }
            write_byte(byte);
        }
        Ok(())
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments<'_>) {
    let _guard = SERIAL_LOCK.lock();
    let mut writer = SerialWriter;
    let _ = writer.write_fmt(args);
}

/// Print formatted text to COM1 without a trailing newline.
#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {
        $crate::serial::_print(core::format_args!($($arg)*))
    };
}

/// Print formatted text to COM1 followed by a CRLF newline.
#[macro_export]
macro_rules! serial_println {
    () => {
        $crate::serial::_print(core::format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::serial::_print(core::format_args!("{}\n", core::format_args!($($arg)*)))
    };
}
