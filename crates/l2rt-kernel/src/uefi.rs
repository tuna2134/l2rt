//! Minimal raw UEFI C-ABI definitions needed for finding the ACPI RSDP and
//! leaving boot services.

#![allow(dead_code)]

use core::cell::UnsafeCell;
use core::ffi::c_void;

pub type EfiHandle = *mut c_void;
pub type EfiStatus = usize;
pub type EfiPhysicalAddress = u64;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EfiGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

/// EFI_ACPI_20_TABLE_GUID: 8868e871-e4f1-11d3-bc22-0080c73c8881
pub const ACPI_20_TABLE_GUID: EfiGuid = EfiGuid {
    data1: 0x8868_e871,
    data2: 0xe4f1,
    data3: 0x11d3,
    data4: [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
};

/// EFI_ACPI_10_TABLE_GUID: eb9d2d30-2d88-11d3-9a16-0090273fc14d
pub const ACPI_10_TABLE_GUID: EfiGuid = EfiGuid {
    data1: 0xeb9d_2d30,
    data2: 0x2d88,
    data3: 0x11d3,
    data4: [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
};

#[repr(C)]
pub struct EfiTableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct EfiConfigurationTable {
    pub vendor_guid: EfiGuid,
    pub vendor_table: *mut c_void,
}

#[repr(C)]
pub struct EfiSystemTable {
    pub hdr: EfiTableHeader,
    pub firmware_vendor: *mut u16,
    pub firmware_revision: u32,
    pub console_in_handle: EfiHandle,
    pub con_in: *mut c_void,
    pub console_out_handle: EfiHandle,
    pub con_out: *mut c_void,
    pub standard_error_handle: EfiHandle,
    pub std_err: *mut c_void,
    pub runtime_services: *mut c_void,
    pub boot_services: *mut EfiBootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *mut EfiConfigurationTable,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EfiMemoryDescriptor {
    pub ty: u32,
    pub pad: u32,
    pub physical_start: EfiPhysicalAddress,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

pub type GetMemoryMapFn = unsafe extern "efiapi" fn(
    memory_map_size: *mut usize,
    memory_map: *mut EfiMemoryDescriptor,
    map_key: *mut usize,
    descriptor_size: *mut usize,
    descriptor_version: *mut u32,
) -> EfiStatus;

pub type ExitBootServicesFn =
    unsafe extern "efiapi" fn(image_handle: EfiHandle, map_key: usize) -> EfiStatus;

#[repr(C)]
pub struct EfiBootServices {
    pub hdr: EfiTableHeader,
    pub raise_tpl: *const c_void,
    pub restore_tpl: *const c_void,
    pub allocate_pages: *const c_void,
    pub free_pages: *const c_void,
    pub get_memory_map: GetMemoryMapFn,
    pub allocate_pool: *const c_void,
    pub free_pool: *const c_void,
    pub create_event: *const c_void,
    pub set_timer: *const c_void,
    pub wait_for_event: *const c_void,
    pub signal_event: *const c_void,
    pub close_event: *const c_void,
    pub check_event: *const c_void,
    pub install_protocol_interface: *const c_void,
    pub reinstall_protocol_interface: *const c_void,
    pub uninstall_protocol_interface: *const c_void,
    pub handle_protocol: *const c_void,
    pub reserved: *const c_void,
    pub register_protocol_notify: *const c_void,
    pub locate_handle: *const c_void,
    pub locate_device_path: *const c_void,
    pub install_configuration_table: *const c_void,
    pub load_image: *const c_void,
    pub start_image: *const c_void,
    pub exit: *const c_void,
    pub unload_image: *const c_void,
    pub exit_boot_services: ExitBootServicesFn,
}

struct MemoryMapBuffer(UnsafeCell<[u8; 65536]>);

// Only the boot processor touches this buffer, before SMP startup.
unsafe impl Sync for MemoryMapBuffer {}

static MEMORY_MAP_BUFFER: MemoryMapBuffer = MemoryMapBuffer(UnsafeCell::new([0u8; 65536]));

/// Search the UEFI configuration table for the ACPI RSDP.
pub fn find_rsdp(system_table: *const EfiSystemTable) -> Option<*const u8> {
    if system_table.is_null() {
        return None;
    }

    unsafe {
        let table = &*system_table;
        if table.configuration_table.is_null() {
            return None;
        }

        let entries = table.configuration_table;
        for i in 0..table.number_of_table_entries {
            let entry = &*entries.add(i);
            if entry.vendor_guid == ACPI_20_TABLE_GUID {
                return Some(entry.vendor_table as *const u8);
            }
        }

        // Fall back to the ACPI 1.0 RSDP if firmware only publishes that one.
        for i in 0..table.number_of_table_entries {
            let entry = &*entries.add(i);
            if entry.vendor_guid == ACPI_10_TABLE_GUID {
                return Some(entry.vendor_table as *const u8);
            }
        }
    }

    None
}

/// Leave UEFI boot services, retrying once if the memory map key went stale.
pub fn exit_boot_services(
    image_handle: EfiHandle,
    system_table: *const EfiSystemTable,
) -> Result<(), ()> {
    if system_table.is_null() {
        return Err(());
    }

    unsafe {
        let boot_services = (*system_table).boot_services;
        if boot_services.is_null() {
            return Err(());
        }

        let get_memory_map = (*boot_services).get_memory_map;
        let exit_boot_services = (*boot_services).exit_boot_services;
        let map_buffer = MEMORY_MAP_BUFFER.0.get() as *mut u8;

        for _attempt in 0..2 {
            let mut map_size: usize = 65536;
            let mut map_key: usize = 0;
            let mut descriptor_size: usize = 0;
            let mut descriptor_version: u32 = 0;

            let status = get_memory_map(
                &mut map_size,
                map_buffer as *mut EfiMemoryDescriptor,
                &mut map_key,
                &mut descriptor_size,
                &mut descriptor_version,
            );
            if status != 0 {
                return Err(());
            }

            let status = exit_boot_services(image_handle, map_key);
            if status == 0 {
                return Ok(());
            }
            // The memory map key changed between calls: fetch a fresh map and
            // retry ExitBootServices once.
        }
    }

    Err(())
}
