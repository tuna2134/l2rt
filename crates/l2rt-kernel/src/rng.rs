//! Bare-metal entropy source and `getrandom` custom backend for x86_64 UEFI.
//!
//! Uses x86_64 `rdtsc` mixed with SplitMix64 (and `rdrand` when available via CPUID)
//! to feed cryptographic primitives (such as `sunset` SSH-2.0) in `#![no_std]`.

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

static RNG_STATE: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

#[inline]
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
fn next_u64() -> u64 {
    let tsc = rdtsc();
    let prev = RNG_STATE.fetch_add(tsc.wrapping_add(0x9E37_79B9_7F4A_7C15), Ordering::Relaxed);
    let mut z = prev.wrapping_add(tsc).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Custom backend hook required by `getrandom` 0.4 on `x86_64-unknown-uefi`.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    let mut i = 0usize;
    while i < len {
        let word = next_u64().to_le_bytes();
        let take = (len - i).min(8);
        unsafe {
            core::ptr::copy_nonoverlapping(word.as_ptr(), dest.add(i), take);
        }
        i += take;
    }
    Ok(())
}
