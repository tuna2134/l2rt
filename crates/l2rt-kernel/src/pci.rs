//! PCI configuration space access through the legacy 0xCF8/0xCFC mechanism.

use crate::io::{inl, outl};

const PCI_CONFIG_ADDRESS: u16 = 0xCF8;
const PCI_CONFIG_DATA: u16 = 0xCFC;

const PCI_COMMAND_IO_SPACE: u32 = 1 << 0;
const PCI_COMMAND_MEM_SPACE: u32 = 1 << 1;
const PCI_COMMAND_BUS_MASTER: u32 = 1 << 2;

#[derive(Clone, Copy)]
pub struct PciDevice {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub bar0: u32,
}

fn config_address(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    0x8000_0000
        | ((bus as u32) << 16)
        | ((device as u32) << 11)
        | ((function as u32) << 8)
        | ((offset as u32) & 0xFC)
}

pub fn read_u32(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    let address = config_address(bus, device, function, offset);
    outl(PCI_CONFIG_ADDRESS, address);
    inl(PCI_CONFIG_DATA)
}

pub fn write_u32(bus: u8, device: u8, function: u8, offset: u8, value: u32) {
    let address = config_address(bus, device, function, offset);
    outl(PCI_CONFIG_ADDRESS, address);
    outl(PCI_CONFIG_DATA, value);
}

/// Enable I/O space decoding and Bus Mastering for a specific PCI device.
pub fn enable_io_and_bus_master(device: &PciDevice) {
    let command = read_u32(device.bus, device.device, device.function, 0x04);
    let new_command = (command & 0xFFFF) | PCI_COMMAND_IO_SPACE | PCI_COMMAND_BUS_MASTER;
    write_u32(device.bus, device.device, device.function, 0x04, new_command);
}

/// Enable memory space decoding and Bus Mastering for a specific PCI device.
pub fn enable_mem_and_bus_master(device: &PciDevice) {
    let command = read_u32(device.bus, device.device, device.function, 0x04);
    let new_command = (command & 0xFFFF) | PCI_COMMAND_MEM_SPACE | PCI_COMMAND_BUS_MASTER;
    write_u32(device.bus, device.device, device.function, 0x04, new_command);
}

/// Read the MMIO base address of a PCI BAR, returning `None` for I/O BARs,
/// unsupported BAR types, or unassigned (zero) BARs.
pub fn read_bar_mmio(device: &PciDevice, bar_index: u8) -> Option<u64> {
    if bar_index >= 6 {
        return None;
    }
    let lo = read_u32(
        device.bus,
        device.device,
        device.function,
        0x10 + bar_index * 4,
    );
    if (lo & 1) != 0 {
        return None;
    }
    let bar_type = (lo >> 1) & 0x3;
    let addr = if bar_type == 0x02 {
        if bar_index >= 5 {
            return None;
        }
        let hi = read_u32(
            device.bus,
            device.device,
            device.function,
            0x10 + (bar_index + 1) * 4,
        ) as u64;
        (hi << 32) | ((lo & !0xFu32) as u64)
    } else if bar_type == 0x00 {
        (lo & !0xFu32) as u64
    } else {
        return None;
    };
    if addr == 0 { None } else { Some(addr) }
}

/// Scan all PCI buses reachable via PCI-to-PCI bridges and invoke `callback`
/// for each present function.
pub fn scan_all<F: FnMut(PciDevice)>(mut callback: F) {
    let mut queue = [0u8; 32];
    let mut queue_len = 0usize;
    let mut visited = [0u64; 4];
    queue[queue_len] = 0;
    queue_len += 1;
    visited[0] |= 1u64; // Mark bus 0 as visited.

    let mut queue_head = 0usize;
    while queue_head < queue_len {
        let bus = queue[queue_head];
        queue_head += 1;

        for device in 0u8..32 {
            let id = read_u32(bus, device, 0, 0x00);
            if (id & 0xFFFF) == 0xFFFF {
                continue;
            }
            let header_type = ((read_u32(bus, device, 0, 0x0C) >> 16) & 0xFF) as u8;
            let max_function = if (header_type & 0x80) != 0 { 8u8 } else { 1u8 };

            for function in 0u8..max_function {
                let id = read_u32(bus, device, function, 0x00);
                let vendor_id = (id & 0xFFFF) as u16;
                if vendor_id == 0xFFFF {
                    continue;
                }
                let device_id = (id >> 16) as u16;
                let bar0 = read_u32(bus, device, function, 0x10);

                callback(PciDevice {
                    bus,
                    device,
                    function,
                    vendor_id,
                    device_id,
                    bar0,
                });

                let class_rev = read_u32(bus, device, function, 0x08);
                let class = (class_rev >> 24) as u8;
                let subclass = ((class_rev >> 16) & 0xFF) as u8;
                if class == 0x06 && subclass == 0x04 {
                    let bus_reg = read_u32(bus, device, function, 0x18);
                    let sec_bus = ((bus_reg >> 8) & 0xFF) as u8;
                    if sec_bus != 0 {
                        let word = (sec_bus / 64) as usize;
                        let bit = 1u64 << (sec_bus % 64);
                        if (visited[word] & bit) == 0 {
                            visited[word] |= bit;
                            if queue_len < queue.len() {
                                queue[queue_len] = sec_bus;
                                queue_len += 1;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Scan all PCI functions on bus 0 and invoke `callback` for each present
/// device.
#[allow(dead_code)]
pub fn scan_bus0<F: FnMut(PciDevice)>(mut callback: F) {
    for device in 0u8..32 {
        for function in 0u8..8 {
            let id = read_u32(0, device, function, 0x00);
            let vendor_id = (id & 0xFFFF) as u16;
            if vendor_id == 0xFFFF {
                continue;
            }
            let device_id = (id >> 16) as u16;
            let bar0 = read_u32(0, device, function, 0x10);

            callback(PciDevice {
                bus: 0,
                device,
                function,
                vendor_id,
                device_id,
                bar0,
            });
        }
    }
}
