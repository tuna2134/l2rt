#![no_std]
#![no_main]

mod acpi;
mod crypto;
mod idt;
mod io;
mod pci;
mod rng;
mod router_ctl;
mod serial;
mod smp;
mod ssh_client;
mod storage;
mod uefi;
mod virtio_net;

use core::panic::PanicInfo;

use l2rt_core::{
    Ipv6Addr, MacAddr, PacketBuf, checksum, etherip,
    types::{ETH_HEADER_LEN, ETHERTYPE_IPV4, ETHERTYPE_IPV6},
};

use crate::acpi::{AcpiInfo, MAX_CPUS};
use crate::io::qemu_exit;
use crate::smp::WorkKind;
use crate::virtio_net::{MAX_NICS, nic_count, nic_info};

const LOCAL_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
const REMOTE_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);

const LOCAL_IPV6: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]);
const REMOTE_IPV6: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 2]);

const SRC_IPV4: [u8; 4] = [192, 168, 1, 10];
const DST_IPV4: [u8; 4] = [192, 168, 1, 20];

fn build_etherip_frame() -> PacketBuf {
    let mut inner = [0u8; 14 + 32];
    inner[0..6].copy_from_slice(&REMOTE_MAC.0);
    inner[6..12].copy_from_slice(&LOCAL_MAC.0);
    inner[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    for (i, byte) in inner[14..].iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(7).wrapping_add(0x30);
    }

    let config = etherip::EtherIpTunnelConfig::new(LOCAL_IPV6, REMOTE_IPV6, LOCAL_MAC, REMOTE_MAC);
    etherip::encapsulate_ipv6(&inner, &config).unwrap_or_else(|_| PacketBuf::new())
}

fn build_ipv6_frag_frame() -> PacketBuf {
    let payload_len = 1400usize;
    let mut frame = PacketBuf::new();
    let data = &mut frame.data;

    data[0..6].copy_from_slice(&REMOTE_MAC.0);
    data[6..12].copy_from_slice(&LOCAL_MAC.0);
    data[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

    let ipv6 = &mut data[ETH_HEADER_LEN..ETH_HEADER_LEN + 40];
    ipv6[0] = 0x60;
    ipv6[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    ipv6[6] = 59; // No Next Header.
    ipv6[7] = 64;
    ipv6[8..24].copy_from_slice(&LOCAL_IPV6.0);
    ipv6[24..40].copy_from_slice(&REMOTE_IPV6.0);

    let payload_start = ETH_HEADER_LEN + 40;
    for i in 0..payload_len {
        data[payload_start + i] = ((i * 13 + 5) & 0xFF) as u8;
    }
    frame.len = payload_start + payload_len;
    frame
}

fn build_mss_frame() -> PacketBuf {
    let tcp_len = 24usize; // 20-byte TCP header + 4-byte MSS option.
    let ip_len = 20 + tcp_len;
    let total_len = ETH_HEADER_LEN + ip_len;
    let mut bytes = [0u8; ETH_HEADER_LEN + 20 + 24];

    bytes[0..6].copy_from_slice(&REMOTE_MAC.0);
    bytes[6..12].copy_from_slice(&LOCAL_MAC.0);
    bytes[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    let ip_start = ETH_HEADER_LEN;
    {
        let ip = &mut bytes[ip_start..ip_start + 20];
        ip[0] = 0x45;
        ip[1] = 0;
        ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
        ip[4..6].copy_from_slice(&1u16.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 6; // TCP
        ip[12..16].copy_from_slice(&SRC_IPV4);
        ip[16..20].copy_from_slice(&DST_IPV4);
    }
    let ip_checksum = checksum::ipv4_header_checksum(&bytes[ip_start..ip_start + 20]);
    bytes[ip_start + 10..ip_start + 12].copy_from_slice(&ip_checksum.to_be_bytes());

    let tcp_start = ip_start + 20;
    {
        let tcp = &mut bytes[tcp_start..total_len];
        tcp[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&0x5678u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
        tcp[12] = 0x60; // 24-byte TCP header.
        tcp[13] = 0x02; // SYN.
        tcp[14..16].copy_from_slice(&0x7210u16.to_be_bytes());
        // MSS option: kind=2, length=4, value=1460.
        tcp[20] = 2;
        tcp[21] = 4;
        tcp[22..24].copy_from_slice(&1460u16.to_be_bytes());
    }
    let tcp_checksum =
        checksum::tcp_checksum_ipv4(SRC_IPV4, DST_IPV4, &bytes[tcp_start..total_len]);
    bytes[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_checksum.to_be_bytes());

    PacketBuf::from_slice(&bytes).unwrap_or_else(|_| PacketBuf::new())
}

fn build_bridge_frame() -> PacketBuf {
    let mut frame = PacketBuf::new();
    let data = &mut frame.data;
    data[0..6].copy_from_slice(&REMOTE_MAC.0);
    data[6..12].copy_from_slice(&LOCAL_MAC.0);
    data[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    for (i, byte) in data[14..60].iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(3).wrapping_add(0x5A);
    }
    frame.len = 60;
    frame
}

fn print_mac(mac: &MacAddr) {
    serial_println!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac.0[0],
        mac.0[1],
        mac.0[2],
        mac.0[3],
        mac.0[4],
        mac.0[5]
    );
}

fn run_selftest() -> bool {
    let etherip_frame = build_etherip_frame();
    let frag_frame = build_ipv6_frag_frame();
    let mss_frame = build_mss_frame();
    let bridge_frame = build_bridge_frame();

    let online_mask = smp::online_core_mask();
    let mut dispatched_cores = 0usize;
    let mut dispatch_ok = true;

    for core_index in 0..MAX_CPUS {
        if (online_mask & (1u32 << core_index)) == 0 {
            continue;
        }
        dispatched_cores += 1;
        let results = [
            smp::dispatch_work(core_index, WorkKind::EtherIp, etherip_frame.as_slice()),
            smp::dispatch_work(core_index, WorkKind::Ipv6Frag, frag_frame.as_slice()),
            smp::dispatch_work(core_index, WorkKind::MssClamp, mss_frame.as_slice()),
            smp::dispatch_work(core_index, WorkKind::L2Bridge, bridge_frame.as_slice()),
        ];
        for ok in results {
            if !ok {
                dispatch_ok = false;
            }
        }
    }

    // The BSP participates as core 0.
    smp::run_bsp_work(0, 4);

    let before = idt::timer_ticks();
    idt::halt_until_interrupt();
    let after = idt::timer_ticks();
    let idt_ok = after > before;
    serial_println!(
        "[idt] APIC timer wakeup verified (ticks={}, ipi_wakes={})",
        after,
        idt::ipi_wakes()
    );

    let verified = dispatch_ok && smp::verify_core_results(online_mask, 4) && idt_ok;

    for core_index in 0..MAX_CPUS {
        if (online_mask & (1u32 << core_index)) == 0 {
            continue;
        }
        serial_println!(
            "[selftest] core {}: {}/4 tasks, failures {}, digest={:#018x}",
            core_index,
            smp::work_done(core_index),
            smp::work_failures(core_index),
            smp::work_digest(core_index)
        );
    }

    if verified {
        serial_println!(
            "[selftest] PASS: {} online CPU core(s), 4 packet tasks each, digests match",
            dispatched_cores
        );
    } else {
        serial_println!(
            "[selftest] FAIL: core verification failed across {} core(s)",
            dispatched_cores
        );
    }
    verified
}

fn boot_fail(message: &str) -> ! {
    serial_println!("[kernel] fatal: {}", message);
    qemu_exit(0x11);
    loop {
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(
    image_handle: *mut core::ffi::c_void,
    system_table: *const core::ffi::c_void,
) -> usize {
    serial::init();
    serial_println!();
    serial_println!("============================================================");
    serial_println!("  l2rt OS - bare-metal UEFI x86_64 L2 tunnel router kernel");
    serial_println!("============================================================");

    let cpu = rng::detect_cpu_features();
    serial_println!(
        "[cpu] features: SSE2={} SSE4.2={} AVX={} AES-NI={} RDRAND={}",
        cpu.sse2,
        cpu.sse42,
        cpu.avx,
        cpu.aesni,
        cpu.rdrand
    );

    let system_table = system_table as *const uefi::EfiSystemTable;
    let rsdp = match uefi::find_rsdp(system_table) {
        Some(rsdp) => rsdp,
        None => boot_fail("ACPI 2.0 RSDP not found in UEFI configuration table"),
    };
    serial_println!("[uefi] ACPI RSDP located at {:#p}", rsdp);

    if uefi::exit_boot_services(image_handle as uefi::EfiHandle, system_table).is_err() {
        boot_fail("ExitBootServices failed");
    }
    serial_println!("[uefi] ExitBootServices complete; UEFI boot services no longer used");

    let acpi: AcpiInfo = match acpi::parse_rsdp(rsdp) {
        Some(info) if info.cpu_count > 0 => info,
        _ => boot_fail("failed to parse ACPI MADT CPU information"),
    };

    serial_println!(
        "[acpi] Local APIC base: {:#010x}, enabled CPUs in MADT: {}",
        acpi.lapic_base,
        acpi.cpu_count
    );
    serial_print!("[acpi] CPU APIC IDs:");
    for i in 0..acpi.cpu_count {
        serial_print!(" {}", acpi.cpu_apic_ids[i]);
    }
    serial_println!();

    serial_println!("[pci] Scanning PCI buses...");
    pci::scan_all(|device| {
        serial_println!(
            "[pci] {:02x}:{:02x}.{} vendor={:#06x} device={:#06x} bar0={:#010x}",
            device.bus,
            device.device,
            device.function,
            device.vendor_id,
            device.device_id,
            device.bar0
        );
        if storage::is_virtio_blk(&device) {
            if storage::init_device(&device) {
                serial_println!(
                    "[virtio-blk] initialized device at {:02x}:{:02x}.{} io={:#06x} capacity={} sectors",
                    device.bus,
                    device.device,
                    device.function,
                    device.bar0 & !0x3,
                    storage::capacity_sectors()
                );
            } else {
                serial_println!(
                    "[virtio-blk] found device at {:02x}:{:02x}.{} but legacy I/O BAR0 unavailable",
                    device.bus,
                    device.device,
                    device.function
                );
            }
        }
        if virtio_net::is_virtio_net(&device) {
            if virtio_net::init_device(&device) {
                serial_println!(
                    "[virtio-net] initialized device at {:02x}:{:02x}.{} io={:#06x}",
                    device.bus,
                    device.device,
                    device.function,
                    device.bar0 & !0x3
                );
            } else {
                serial_println!(
                    "[virtio-net] found device at {:02x}:{:02x}.{} but initialization failed",
                    device.bus,
                    device.device,
                    device.function
                );
            }
        }
    });

    let nics = nic_count();
    serial_println!(
        "[virtio-net] {} NIC(s) initialized (max {})",
        nics,
        MAX_NICS
    );
    for i in 0..nics {
        if let Some(nic) = nic_info(i) {
            serial_print!(
                "[virtio-net] nic{} io={:#06x} device={:#06x} mac=",
                i,
                nic.io_base,
                nic.device_id
            );
            print_mac(&nic.mac);
        }
    }

    smp::init_lapic(acpi.lapic_base);
    idt::init_bsp(acpi.lapic_base);
    smp::start_bsp_apic_timer();
    let bsp_apic_id = smp::current_apic_id();
    serial_println!("[smp] BSP APIC ID: {}", bsp_apic_id);

    let ap_count = smp::boot_aps(&acpi);
    serial_println!(
        "[smp] AP bring-up complete: {} AP(s) online, AP_ONLINE_COUNT={}",
        ap_count,
        smp::AP_ONLINE_COUNT.load(core::sync::atomic::Ordering::Acquire)
    );

    let online_mask = smp::online_core_mask();
    let online_cores = online_mask.count_ones();
    serial_println!("[smp] total online CPU cores: {}", online_cores);

    let smp_passed = run_selftest();
    let router_passed = router_ctl::run_self_tests();
    let passed = smp_passed && router_passed;

    if !passed {
        serial_println!("FAIL: l2rt full kernel self-test failed");
        qemu_exit(0x11);
    } else {
        #[cfg(feature = "interactive")]
        {
            router_ctl::run_interactive();
        }
        #[cfg(not(feature = "interactive"))]
        {
            serial_println!("PASS: l2rt full kernel self-test completed successfully");
            qemu_exit(0x10);
        }
    }

    loop {
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    serial_println!("[kernel panic] {}", info);
    loop {
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
}
