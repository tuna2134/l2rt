//! PCI configuration space access through the legacy 0xCF8/0xCFC mechanism.

use crate::io::{inl, outl};

const PCI_CONFIG_ADDRESS: u16 = 0xCF8;
const PCI_CONFIG_DATA: u16 = 0xCFC;

const PCI_COMMAND_IO_SPACE: u32 = 1 << 0;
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

/// Scan all PCI functions on bus 0 and invoke `callback` for each present
/// device.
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
