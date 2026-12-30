//! Bare-metal entropy source and `getrandom` custom backend for x86_64 UEFI.
//!
//! Uses x86_64 `rdtsc` mixed with SplitMix64 (and `rdrand` when available via CPUID)
//! to feed cryptographic primitives (such as `sunset` SSH-2.0) in `#![no_std]`.

use core::arch::asm;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

static RNG_STATE: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
static RDRAND_UNKNOWN: u8 = 0xFF;
static RDRAND_STATE: AtomicU8 = AtomicU8::new(RDRAND_UNKNOWN);

/// Detected x86_64 hardware feature flags relevant to the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuFeatures {
    pub sse2: bool,
    pub sse42: bool,
    pub avx: bool,
    pub aesni: bool,
    pub rdrand: bool,
}

/// Detect CPU hardware features via CPUID leaf 1.
///
/// `rbx` is reserved by LLVM as a base pointer on some targets, so it is
/// saved/restored explicitly around the instruction instead of being exposed
/// as an asm operand.
pub fn detect_cpu_features() -> CpuFeatures {
    let eax: u32;
    let ecx: u32;
    let edx: u32;
    let ebx_raw: u64;
    unsafe {
        asm!(
            "mov r10, rbx",
            "cpuid",
            "mov r8, rbx",
            "mov rbx, r10",
            inout("eax") 1u32 => eax,
            inout("ecx") 0u32 => ecx,
            out("edx") edx,
            out("r8") ebx_raw,
            out("r10") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    let ebx = ebx_raw as u32;
    let _ = (eax, ebx);
    CpuFeatures {
        sse2: (edx & (1 << 26)) != 0,
        sse42: (ecx & (1 << 20)) != 0,
        avx: (ecx & (1 << 28)) != 0,
        aesni: (ecx & (1 << 25)) != 0,
        rdrand: (ecx & (1 << 30)) != 0,
    }
}

fn has_rdrand() -> bool {
    let cached = RDRAND_STATE.load(Ordering::Relaxed);
    if cached != RDRAND_UNKNOWN {
        return cached != 0;
    }
    let supported = detect_cpu_features().rdrand;
    RDRAND_STATE.store(if supported { 1 } else { 0 }, Ordering::Relaxed);
    supported
}

#[inline]
fn rdrand64() -> Option<u64> {
    for _ in 0..8 {
        let value: u64;
        let ok: u8;
        unsafe {
            asm!(
                "rdrand {value}",
                "setc {ok}",
                value = out(reg) value,
                ok = out(reg_byte) ok,
                options(nomem, nostack),
            );
        }
        if ok != 0 {
            return Some(value);
        }
    }
    None
}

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
    let hardware = if has_rdrand() {
        rdrand64().unwrap_or(0)
    } else {
        0
    };
    let entropy = tsc
        ^ hardware.rotate_left(17)
        ^ hardware.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let prev = RNG_STATE.fetch_add(
        entropy.wrapping_add(0x9E37_79B9_7F4A_7C15),
        Ordering::Relaxed,
    );
    let mut z = prev
        .wrapping_add(entropy)
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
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
