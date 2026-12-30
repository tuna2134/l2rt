//! Minimal ACPI RSDP -> XSDT/RSDT -> MADT parser.

pub const MAX_CPUS: usize = 16;

const DEFAULT_LAPIC_BASE: u64 = 0xFEE0_0000;

#[derive(Clone, Copy)]
pub struct AcpiInfo {
    pub lapic_base: u64,
    pub cpu_apic_ids: [u8; MAX_CPUS],
    pub cpu_count: usize,
}

impl AcpiInfo {
    const fn empty() -> Self {
        Self {
            lapic_base: DEFAULT_LAPIC_BASE,
            cpu_apic_ids: [0; MAX_CPUS],
            cpu_count: 0,
        }
    }
}

#[inline]
unsafe fn read_u32(ptr: *const u8, offset: usize) -> u32 {
    unsafe { core::ptr::read_unaligned(ptr.add(offset) as *const u32) }
}

#[inline]
unsafe fn read_u64(ptr: *const u8, offset: usize) -> u64 {
    unsafe { core::ptr::read_unaligned(ptr.add(offset) as *const u64) }
}

/// Parse an ACPI RSDP and its RSDT/XSDT, then extract Local APIC information
/// from the MADT ("APIC") table.
pub fn parse_rsdp(rsdp: *const u8) -> Option<AcpiInfo> {
    if rsdp.is_null() {
        return None;
    }

    let (rsdt_address, xsdt_address) = unsafe {
        let signature = core::slice::from_raw_parts(rsdp, 8);
        if signature != b"RSD PTR " {
            return None;
        }
        let revision = *rsdp.add(15);
        let rsdt_address = read_u32(rsdp, 16) as u64;
        let xsdt_address = if revision >= 2 { read_u64(rsdp, 24) } else { 0 };
        (rsdt_address, xsdt_address)
    };

    // Prefer the XSDT on ACPI 2.0+ systems, falling back to the RSDT.
    let candidates = [(xsdt_address, true), (rsdt_address, false)];
    for (address, use_xsdt) in candidates {
        if address == 0 {
            continue;
        }
        unsafe {
            let root_table = address as *const u8;
            let signature = core::slice::from_raw_parts(root_table, 4);
            let expected: &[u8; 4] = if use_xsdt { b"XSDT" } else { b"RSDT" };
            if signature != expected {
                continue;
            }

            let length = read_u32(root_table, 4) as usize;
            if length < 36 {
                continue;
            }

            let entry_size = if use_xsdt { 8 } else { 4 };
            let entry_count = (length - 36) / entry_size;
            let entries = root_table.add(36);

            for index in 0..entry_count {
                let table = if use_xsdt {
                    read_u64(entries, index * entry_size) as *const u8
                } else {
                    read_u32(entries, index * entry_size) as usize as *const u8
                };
                if table.is_null() {
                    continue;
                }
                let table_signature = core::slice::from_raw_parts(table, 4);
                if table_signature == b"APIC" {
                    return Some(parse_madt(table));
                }
            }
        }
    }

    None
}

unsafe fn parse_madt(madt: *const u8) -> AcpiInfo {
    let mut info = AcpiInfo::empty();

    unsafe {
        let length = read_u32(madt, 4) as usize;
        if length < 44 {
            return info;
        }

        let lapic_base = read_u32(madt, 36) as u64;
        if lapic_base != 0 {
            info.lapic_base = lapic_base;
        }

        let mut offset = 44usize;
        while offset + 2 <= length {
            let entry_type = *madt.add(offset);
            let entry_len = *madt.add(offset + 1) as usize;
            if entry_len < 2 || offset + entry_len > length {
                break;
            }

            if entry_type == 0 && entry_len >= 8 {
                let apic_id = *madt.add(offset + 3);
                let flags = read_u32(madt, offset + 4);
                if (flags & 1) != 0 && info.cpu_count < MAX_CPUS {
                    info.cpu_apic_ids[info.cpu_count] = apic_id;
                    info.cpu_count += 1;
                }
            }

            offset += entry_len;
        }
    }

    info
}
