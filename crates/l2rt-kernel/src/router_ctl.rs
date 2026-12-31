//! Kernel router control-plane integration: shared router state, management
//! TCP/IP stack, SSH-2.0 server session support, RouterShell backend, and
//! kernel self-tests.

use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::fmt;
#[cfg(feature = "interactive")]
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use l2rt_core::bridge::FdbEntry;
use l2rt_core::etherip::{self, EtherIpTunnelConfig};
use l2rt_core::ipsec::EspSaConfig;
#[cfg(feature = "interactive")]
use l2rt_core::ipsec::IPPROTO_ESP;
use l2rt_core::junos::{
    BridgeDomainStanza, InterfaceConfig, JunosConfig, JunosShell, TunnelKind, TunnelStanza,
};
use l2rt_core::netstack::{
    ManagementStack, SSH_PORT, StackConfig, StackStorage,
};
use l2rt_core::persist::{self, MemoryConfigStorage};
use l2rt_core::pipeline::{
    PacketWork, RouterConfig, SharedRouterState, TxPacket, WorkerContext, WorkerStats,
    MAX_TX_BATCH,
};
use l2rt_core::routing::{
    ArpEntry, Ipv4Addr, Ipv4Cidr, Ipv6Cidr, NdpEntry, RouteV4, RouteV6,
};
use l2rt_core::shell::{
    InterfaceInfo, InterfaceState, IpsecStatusInfo, LineEditor, LineEvent, RouterControl,
    RouterShell, ShellAction, ShellOutput, SystemStatus, SHELL_LINE_CAPACITY,
};
use l2rt_core::ssh::{SshServerConfig, SshServerSession};
use l2rt_core::tunnel::{L2TunnelCodec, TunnelConfig, TunnelRegistry};
use l2rt_core::vxlan::{self, VxlanTunnelConfig};
use l2rt_core::{
    Ipv6Addr, MacAddr, PacketBuf, PortId, RouterError,
};

use crate::acpi::MAX_CPUS;
use crate::rng::rdtsc;
use crate::serial_println;
use crate::smp;
use crate::ssh_client::SshTestClient;
use crate::storage;
use crate::virtio_net;

pub const LAN_PORT: PortId = PortId(0);
pub const TUNNEL_PORT: PortId = PortId(1);
pub const TUNNEL_MTU: usize = 1280;
pub const MAX_MSS: u16 = 1360;

const LOCAL_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
const PEER_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
const LOCAL_IPV4: Ipv4Cidr = Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 1), 24);
const PEER_IPV4: Ipv4Cidr = Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 2), 24);
const LOCAL_IPV6: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]);
const PEER_IPV6: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 2]);
const LOCAL_IPV6_CIDR: Ipv6Cidr = Ipv6Cidr::new(LOCAL_IPV6, 64);
const PEER_IPV6_CIDR: Ipv6Cidr = Ipv6Cidr::new(PEER_IPV6, 64);

const ROUTER_CONFIG: RouterConfig = RouterConfig {
    max_mss: MAX_MSS,
    tunnel_mtu: TUNNEL_MTU,
    fdb_aging_ticks: 300_000,
    reassembly_timeout_ticks: 1000,
};

const BENCH_BATCH: usize = 4;

/// Derive a locally-administered unicast MAC guaranteed to differ from `lan_mac`.
fn derive_independent_tunnel_mac(lan_mac: MacAddr) -> MacAddr {
    if lan_mac.is_zero() {
        return MacAddr::ZERO;
    }
    let mut bytes = lan_mac.0;
    // Set locally-administered bit (0x02), clear multicast bit (0x01).
    bytes[0] = (bytes[0] | 0x02) & !0x01;
    bytes[5] = bytes[5].wrapping_add(1);
    if bytes[5] == 0 {
        bytes[5] = 2;
    }
    if bytes == lan_mac.0 {
        bytes[4] = bytes[4].wrapping_add(1);
    }
    MacAddr::new(bytes)
}

/// Read LAN MAC from VirtIO-Net NIC 0 if present and non-zero.
fn detect_lan_mac() -> Option<MacAddr> {
    virtio_net::nic_info(0)
        .map(|nic| nic.mac)
        .filter(|mac| !mac.is_zero())
}

/// Self-test fixture for the legacy EtherIP tunnel configuration.
fn tunnel_config() -> EtherIpTunnelConfig {
    EtherIpTunnelConfig::new(
        LOCAL_IPV6,
        PEER_IPV6,
        derive_independent_tunnel_mac(LOCAL_MAC),
        PEER_MAC,
    )
}

#[inline(always)]
#[cfg_attr(not(feature = "interactive"), allow(dead_code))]
fn fast_tsc_to_ms(tsc: u64) -> u64 {
    // 2^64 / 1_000_000 = 18_446_744_073_709.55... -> exact to <1ppm without hardware u64 div.
    ((tsc as u128).wrapping_mul(18_446_744_073_710u128) >> 64) as u64
}

fn router_tick() -> u64 {
    rdtsc() / 1_000_000
}

fn now_ms() -> i64 {
    (rdtsc() / 1_000_000) as i64
}

// ---------------------------------------------------------------------------
// JunosShell wrapper preserving legacy operational commands
// ---------------------------------------------------------------------------

/// Serial/SSH shell front-end built on `l2rt_core::junos::JunosShell`.
///
/// JunosShell provides operational (`admin@l2rt> `) and configuration
/// (`admin@l2rt# `) modes. The legacy operational `route add` / `route del`
/// commands are delegated to RouterShell so every existing command remains
/// available.
struct KernelShell {
    junos: JunosShell,
    editor: LineEditor,
}

impl KernelShell {
    fn new(echo: bool) -> Self {
        Self {
            junos: JunosShell::new(echo),
            editor: LineEditor::new(),
        }
    }

    #[cfg(feature = "interactive")]
    fn apply_config(&mut self, config: JunosConfig) {
        self.junos.active = config;
        self.junos.candidate = config;
    }

    #[cfg_attr(not(feature = "interactive"), allow(dead_code))]
    fn write_banner_and_prompt(&self, out: &mut ShellOutput) {
        self.junos.write_banner_and_prompt(out);
    }

    fn execute_line(
        &mut self,
        line: &str,
        ctrl: &mut KernelRouterControl,
        out: &mut ShellOutput,
    ) -> ShellAction {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !self.junos.config_mode {
            if let Some(command) = trimmed.split_whitespace().next() {
                if command.eq_ignore_ascii_case("route") {
                    let mut legacy = RouterShell::new(false);
                    return legacy.execute_line(trimmed, ctrl, out);
                }
            }
        }
        let is_commit = self.junos.config_mode
            && trimmed
                .split_whitespace()
                .next()
                .map(|command| command.eq_ignore_ascii_case("commit"))
                .unwrap_or(false);
        let before_len = out.len();
        let action = self.junos.execute_line(line, ctrl, out);
        if is_commit {
            let appended = &out.as_bytes()[before_len.min(out.len())..];
            if contains_bytes(appended, b"commit complete") {
                ctrl.apply_junos_config(&self.junos.active);
                #[cfg(feature = "interactive")]
                if storage::is_available() {
                    let mut disk = storage::VirtioBlkConfigStorage::new();
                    match persist::save_config(&mut disk, &self.junos.active) {
                        Ok(len) => {
                            let _ = writeln!(
                                out,
                                "[persist] configuration saved to disk ({} bytes)",
                                len
                            );
                        }
                        Err(_) => {
                            let _ = writeln!(
                                out,
                                "[persist] failed to save configuration to disk"
                            );
                        }
                    }
                }
            }
        }
        action
    }

    fn feed_bytes(
        &mut self,
        input: &[u8],
        ctrl: &mut KernelRouterControl,
        out: &mut ShellOutput,
    ) -> ShellAction {
        let mut line = [0u8; SHELL_LINE_CAPACITY];
        for &byte in input {
            match self.editor.feed_byte(byte, self.junos.echo, out) {
                LineEvent::None => {}
                LineEvent::Submit => {
                    let len = self.editor.take_line(&mut line);
                    let line_str = core::str::from_utf8(&line[..len]).unwrap_or("");
                    let action = self.execute_line(line_str, ctrl, out);
                    if action != ShellAction::Continue {
                        return action;
                    }
                    self.junos.write_prompt(out);
                }
                LineEvent::Cancel => {
                    self.junos.write_prompt(out);
                }
            }
        }
        ShellAction::Continue
    }
}

// ---------------------------------------------------------------------------
// Static storage for large stacks and SSH sessions
// ---------------------------------------------------------------------------

struct MgmtSlot {
    storage: UnsafeCell<StackStorage<'static>>,
    stack: UnsafeCell<Option<ManagementStack<'static>>>,
    initialized: AtomicBool,
}

unsafe impl Sync for MgmtSlot {}

impl MgmtSlot {
    const fn new() -> Self {
        Self {
            storage: UnsafeCell::new(StackStorage::new()),
            stack: UnsafeCell::new(None),
            initialized: AtomicBool::new(false),
        }
    }

    fn init(&'static self, config: StackConfig) {
        if self.initialized.load(Ordering::Acquire) {
            return;
        }
        let storage = unsafe { &mut *self.storage.get() };
        let stack = ManagementStack::new(storage, config);
        unsafe {
            *self.stack.get() = Some(stack);
        }
        self.initialized.store(true, Ordering::Release);
    }

    fn with<R>(&self, f: impl FnOnce(&mut ManagementStack<'static>) -> R) -> Option<R> {
        if !self.initialized.load(Ordering::Acquire) {
            return None;
        }
        let slot = unsafe { &mut *self.stack.get() };
        slot.as_mut().map(f)
    }

    fn is_ready(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }
}

struct SshSlot {
    session: UnsafeCell<Option<SshServerSession>>,
}

unsafe impl Sync for SshSlot {}

impl SshSlot {
    const fn new() -> Self {
        Self {
            session: UnsafeCell::new(None),
        }
    }

    fn install(&self, config: SshServerConfig) -> bool {
        match SshServerSession::new(config) {
            Ok(session) => {
                unsafe {
                    *self.session.get() = Some(session);
                }
                true
            }
            Err(_) => false,
        }
    }

    fn clear(&self) {
        unsafe {
            *self.session.get() = None;
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut SshServerSession) -> R) -> Option<R> {
        let slot = unsafe { &mut *self.session.get() };
        slot.as_mut().map(f)
    }
}

static MGMT_TEST_A: MgmtSlot = MgmtSlot::new();
static MGMT_TEST_B: MgmtSlot = MgmtSlot::new();
static MGMT_TEST_C: MgmtSlot = MgmtSlot::new();
static SSH_TEST_SLOT: SshSlot = SshSlot::new();
static SHARED_TEST: SharedRouterState = SharedRouterState::new(ROUTER_CONFIG);

#[cfg(feature = "interactive")]
static MGMT_LIVE: MgmtSlot = MgmtSlot::new();
#[cfg(feature = "interactive")]
static SSH_LIVE_SLOT: SshSlot = SshSlot::new();
#[cfg(feature = "interactive")]
static SHARED_LIVE: SharedRouterState = SharedRouterState::new(ROUTER_CONFIG);

// ---------------------------------------------------------------------------
// Dedicated static stack for self-tests and the interactive loop
// ---------------------------------------------------------------------------

const ROUTER_STACK_SIZE: usize = 2 * 1024 * 1024;

#[repr(C, align(16))]
struct RouterStack([u8; ROUTER_STACK_SIZE]);

static ROUTER_STACK: RouterStack = RouterStack([0u8; ROUTER_STACK_SIZE]);

unsafe extern "C" {
    fn l2rt_router_call_on_stack(stack_top: usize, function: usize, argument: usize) -> u64;
}

global_asm!(
    r#"
.globl l2rt_router_call_on_stack
l2rt_router_call_on_stack:
    mov [rcx - 16], rsp
    mov r10, rdx
    lea rsp, [rcx - 48]
    mov rcx, r8
    call r10
    mov r11, [rsp + 32]
    mov rsp, r11
    ret
"#
);

fn router_stack_top() -> usize {
    let base = core::ptr::addr_of!(ROUTER_STACK) as usize;
    (base + ROUTER_STACK_SIZE) & !0xF
}

// ---------------------------------------------------------------------------
// KernelRouterControl
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct NicConfigState {
    ipv4: Option<Ipv4Cidr>,
    ipv6: Option<Ipv6Cidr>,
    ipv6_ra: bool,
    disabled: bool,
}

impl NicConfigState {
    const EMPTY: Self = Self {
        ipv4: None,
        ipv6: None,
        ipv6_ra: false,
        disabled: false,
    };
}

fn interface_name_slot(name: &str) -> Option<usize> {
    if name.eq_ignore_ascii_case("eth0")
        || name.eq_ignore_ascii_case("lan0")
        || name.eq_ignore_ascii_case("ge-0/0/0")
        || name.eq_ignore_ascii_case("nic0")
    {
        Some(0)
    } else if name.eq_ignore_ascii_case("eth1")
        || name.eq_ignore_ascii_case("ge-0/0/1")
        || name.eq_ignore_ascii_case("nic1")
    {
        Some(1)
    } else if name.eq_ignore_ascii_case("eth2")
        || name.eq_ignore_ascii_case("ge-0/0/2")
        || name.eq_ignore_ascii_case("nic2")
    {
        Some(2)
    } else if name.eq_ignore_ascii_case("eth3")
        || name.eq_ignore_ascii_case("ge-0/0/3")
        || name.eq_ignore_ascii_case("nic3")
    {
        Some(3)
    } else {
        None
    }
}

pub struct KernelRouterControl {
    slot: &'static MgmtSlot,
    peer: Option<&'static MgmtSlot>,
    shared: &'static SharedRouterState,
    is_live: bool,
    lan_mac: MacAddr,
    lan_disabled: bool,
    lan_ra_configured: bool,
    extra_ifaces: [NicConfigState; virtio_net::MAX_NICS],
    tunnel_mac: MacAddr,
    tunnel: Option<EtherIpTunnelConfig>,
    tunnel_logical_ipv6: Option<Ipv6Cidr>,
    tunnel_disabled: bool,
    bridge_active: bool,
    bridge_nic_mask: u8,
    ssh_connected: bool,
    ssh_authenticated: bool,
    ssh_config: SshServerConfig,
    clock_ms: i64,
    stats: [WorkerStats; MAX_CPUS],
    stats_count: usize,
}

impl KernelRouterControl {
    /// Production constructor: discovers real VirtIO-Net MACs and leaves all
    /// interfaces unconfigured until a Junos configuration is applied.
    fn new_live(
        slot: &'static MgmtSlot,
        peer: Option<&'static MgmtSlot>,
        shared: &'static SharedRouterState,
    ) -> Self {
        let lan_mac = detect_lan_mac().unwrap_or(MacAddr::ZERO);
        let tunnel_mac = derive_independent_tunnel_mac(lan_mac);
        Self {
            slot,
            peer,
            shared,
            is_live: true,
            lan_mac,
            lan_disabled: false,
            lan_ra_configured: false,
            extra_ifaces: [NicConfigState::EMPTY; virtio_net::MAX_NICS],
            tunnel_mac,
            tunnel: None,
            tunnel_logical_ipv6: None,
            tunnel_disabled: false,
            bridge_active: false,
            bridge_nic_mask: 0,
            ssh_connected: false,
            ssh_authenticated: false,
            ssh_config: SshServerConfig::default_config(),
            clock_ms: now_ms(),
            stats: [WorkerStats::default(); MAX_CPUS],
            stats_count: 0,
        }
    }

    fn new(
        slot: &'static MgmtSlot,
        peer: Option<&'static MgmtSlot>,
        shared: &'static SharedRouterState,
        tunnel: EtherIpTunnelConfig,
    ) -> Self {
        Self {
            slot,
            peer,
            shared,
            is_live: false,
            lan_mac: detect_lan_mac().unwrap_or(LOCAL_MAC),
            lan_disabled: false,
            lan_ra_configured: false,
            extra_ifaces: [NicConfigState::EMPTY; virtio_net::MAX_NICS],
            tunnel_mac: tunnel.local_mac,
            tunnel: Some(tunnel),
            tunnel_logical_ipv6: None,
            tunnel_disabled: false,
            bridge_active: false,
            bridge_nic_mask: 0,
            ssh_connected: false,
            ssh_authenticated: false,
            ssh_config: SshServerConfig::default_config(),
            clock_ms: now_ms(),
            stats: [WorkerStats::default(); MAX_CPUS],
            stats_count: 0,
        }
    }

    #[cfg(feature = "interactive")]
    fn ssh_config(&self) -> SshServerConfig {
        self.ssh_config
    }

    fn tunnel_port_id(&self) -> PortId {
        if self.is_live {
            PortId(virtio_net::nic_count().min(virtio_net::MAX_NICS) as u16)
        } else {
            TUNNEL_PORT
        }
    }

    /// Apply a Junos configuration to the live kernel control-plane state:
    /// static routes, LAN interface addressing/RA autoconfiguration, and the
    /// tunnel underlay/logical endpoints.
    fn apply_junos_config(&mut self, config: &JunosConfig) {
        for route in config
            .static_routes_v4
            .iter()
            .take(config.static_routes_v4_len)
        {
            let _ = self.add_route_v4(route.0, Some(route.1), route.2, route.3);
        }
        for route in config
            .static_routes_v6
            .iter()
            .take(config.static_routes_v6_len)
        {
            let _ = self.add_route_v6(route.0, Some(route.1), route.2, route.3);
        }

        self.shared.set_max_mss(config.tcp_mss);
        if config.login_configured {
            if let Ok(ssh_cfg) = SshServerConfig::with_password_hash(
                config.login_user(),
                config.login_salt,
                config.login_hash,
            ) {
                self.ssh_config = ssh_cfg;
            }
        } else {
            self.ssh_config = SshServerConfig::default_config();
        }

        self.extra_ifaces = [NicConfigState::EMPTY; virtio_net::MAX_NICS];

        let selected_iface = config
            .interfaces
            .iter()
            .find(|iface| iface.valid && interface_name_slot(iface.name()) == Some(0))
            .or_else(|| {
                config
                    .interfaces
                    .iter()
                    .find(|iface| iface.valid && interface_name_slot(iface.name()).is_none())
            })
            .copied();
        if let Some(iface) = selected_iface {
            self.lan_disabled = iface.disabled;
            self.lan_ra_configured = iface.ipv6_ra;
            self.slot.with(|stack| {
                stack.set_ipv4(iface.ipv4);
                stack.set_ipv6(iface.ipv6);
                stack.set_ipv6_ra_autoconf(iface.ipv6_ra);
                if iface.ipv6_ra && !iface.disabled {
                    let _ = stack.send_router_solicitation();
                }
            });
        } else {
            self.lan_disabled = false;
            self.lan_ra_configured = false;
            self.slot.with(|stack| {
                stack.set_ipv4(None);
                stack.set_ipv6(None);
            });
        }

        for iface in config.interfaces.iter().filter(|iface| iface.valid) {
            if let Some(slot) = interface_name_slot(iface.name()) {
                if slot >= 1 && slot < virtio_net::MAX_NICS {
                    self.extra_ifaces[slot] = NicConfigState {
                        ipv4: iface.ipv4,
                        ipv6: iface.ipv6,
                        ipv6_ra: iface.ipv6_ra,
                        disabled: iface.disabled,
                    };
                }
            }
        }

        let selected_tunnel = config
            .tunnels
            .iter()
            .find(|tunnel| {
                tunnel.valid && tunnel.local_v6.is_some() && tunnel.remote_v6.is_some()
            })
            .copied();
        if let Some(tunnel) = selected_tunnel {
            self.shared.set_tunnel_mtu(tunnel.mtu as usize);
            if let (Some(local_v6), Some(remote_v6)) = (tunnel.local_v6, tunnel.remote_v6) {
                if config.ipsec.valid
                    && !tunnel.disabled
                    && config.ipsec.tunnel_name() == tunnel.name()
                    && config.ipsec.spi_in != 0
                    && config.ipsec.spi_out != 0
                    && config.ipsec.key_set
                {
                    let sa_cfg = EspSaConfig {
                        spi_out: config.ipsec.spi_out,
                        spi_in: config.ipsec.spi_in,
                        key_out: config.ipsec.key,
                        salt_out: config.ipsec.salt,
                        key_in: config.ipsec.key,
                        salt_in: config.ipsec.salt,
                        local_ipv6: local_v6,
                        remote_ipv6: remote_v6,
                    };
                    self.shared.set_ipsec_sa(Some(sa_cfg));
                } else {
                    self.shared.set_ipsec_sa(None);
                }
                let t_mac = if !self.lan_mac.is_zero() {
                    derive_independent_tunnel_mac(self.lan_mac)
                } else {
                    MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02])
                };
                let outer_local_mac = if !self.lan_mac.is_zero() {
                    self.lan_mac
                } else {
                    t_mac
                };
                let outer_remote_mac = self
                    .slot
                    .with(|s| s.resolve_ipv6_nexthop_mac(remote_v6))
                    .flatten()
                    .unwrap_or(PEER_MAC);
                self.tunnel_mac = t_mac;
                self.tunnel_disabled = tunnel.disabled;
                self.tunnel_logical_ipv6 = tunnel.logical_ipv6;
                let cfg = EtherIpTunnelConfig::new(
                    local_v6,
                    remote_v6,
                    outer_local_mac,
                    outer_remote_mac,
                );
                self.tunnel = Some(cfg);
                if !tunnel.disabled {
                    let _ = self.shared.add_tunnel_port(self.tunnel_port_id(), cfg);
                }
            }
        } else {
            self.shared.set_tunnel_mtu(TUNNEL_MTU);
            self.shared.set_ipsec_sa(None);
            self.tunnel = None;
            self.tunnel_logical_ipv6 = None;
            self.tunnel_disabled = false;
            if self.is_live {
                self.shared.remove_port(self.tunnel_port_id());
            }
        }
        if self.is_live && self.tunnel_disabled {
            self.shared.remove_port(self.tunnel_port_id());
        }

        let mut bridge_active = false;
        let mut bridge_nic_mask = 0u8;
        let mut bridge_has_tunnel = false;
        for bd in config.bridge_domains.iter().filter(|bd| bd.valid) {
            if bd.member_count < 2 {
                continue;
            }
            bridge_active = true;
            for index in 0..bd.member_count {
                let Some(member) = bd.member(index) else {
                    continue;
                };
                if let Some(slot) = interface_name_slot(member) {
                    if slot < virtio_net::MAX_NICS {
                        bridge_nic_mask |= 1u8 << slot;
                        let _ = self.shared.add_lan_port(PortId(slot as u16));
                    }
                } else if config.find_tunnel(member).is_some() {
                    if let Some(cfg) = self.tunnel {
                        if !self.tunnel_disabled {
                            bridge_has_tunnel = true;
                            let _ = self
                                .shared
                                .add_tunnel_port(self.tunnel_port_id(), cfg);
                        }
                    }
                }
            }
        }
        if self.is_live {
            let tunnel_port = self.tunnel_port_id();
            let physical_nics = virtio_net::nic_count().min(virtio_net::MAX_NICS);
            for slot in 0..physical_nics {
                let port = PortId(slot as u16);
                if port != tunnel_port && (bridge_nic_mask & (1u8 << slot)) == 0 {
                    self.shared.remove_port(port);
                }
            }
            if !bridge_has_tunnel && (self.tunnel.is_none() || self.tunnel_disabled) {
                self.shared.remove_port(tunnel_port);
            }
        }
        self.bridge_active = bridge_active;
        self.bridge_nic_mask = bridge_nic_mask;
    }

    #[cfg(feature = "interactive")]
    fn refresh_tunnel_underlay_mac(&mut self) {
        if let Some(mut cfg) = self.tunnel {
            if !self.tunnel_disabled {
                let resolved = self
                    .slot
                    .with(|s| s.resolve_ipv6_nexthop_mac(cfg.remote_ipv6))
                    .flatten();
                let outer_local = if !self.lan_mac.is_zero() {
                    self.lan_mac
                } else {
                    cfg.local_mac
                };
                if let Some(mac) = resolved {
                    if mac != cfg.remote_mac || outer_local != cfg.local_mac {
                        cfg.remote_mac = mac;
                        cfg.local_mac = outer_local;
                        self.tunnel = Some(cfg);
                        let _ = self
                            .shared
                            .add_tunnel_port(self.tunnel_port_id(), cfg);
                    }
                }
            }
        }
    }

    #[cfg(feature = "interactive")]
    fn learn_tunnel_underlay_mac(&mut self, mac: MacAddr) {
        if !mac.is_zero() && !mac.is_multicast() {
            if let Some(mut cfg) = self.tunnel {
                if !self.tunnel_disabled && cfg.remote_mac == PEER_MAC {
                    cfg.remote_mac = mac;
                    self.tunnel = Some(cfg);
                    let _ = self
                        .shared
                        .add_tunnel_port(self.tunnel_port_id(), cfg);
                }
            }
        }
    }

    fn set_ssh_status(&mut self, connected: bool, authenticated: bool) {
        self.ssh_connected = connected;
        self.ssh_authenticated = authenticated;
    }

    fn ping_v4_impl(&mut self, dst: Ipv4Addr, count: u16, out: &mut dyn fmt::Write) {
        let _ = writeln!(out, "PING {} count={}", dst, count);
        let slot = self.slot;
        let peer = self.peer;
        let mut clock = self.clock_ms.max(now_ms());
        let ident = 0x4c32u16;
        let mut received = 0u16;

        slot.with(|stack| {
            for seq in 0..count {
                let start = clock;
                clock += 100;
                if stack.send_ping_ipv4(dst.0, ident, seq, start).is_err() {
                    let _ = writeln!(out, "ping: send failed for icmp_seq {}", seq);
                    continue;
                }
                let mut reply = None;
                if let Some(peer_slot) = peer {
                    for _ in 0..300 {
                        let now = clock;
                        clock += 10;
                        let _ = pump_with_peer(stack, peer_slot, now, router_tick());
                        if let Some(r) = stack.poll_ping_reply(now) {
                            reply = Some(r);
                            break;
                        }
                    }
                } else {
                    for _ in 0..4 {
                        let _ = stack.poll(clock);
                        clock += 10;
                    }
                    reply = stack.poll_ping_reply(clock);
                }
                if let Some(r) = reply {
                    received += 1;
                    let src = Ipv4Addr(r.src_v4);
                    let _ = writeln!(
                        out,
                        "18 bytes from {}: icmp_seq={} ttl=64 time={} ms",
                        src, r.seq, r.rtt_ms
                    );
                } else {
                    let _ = writeln!(out, "Request timeout for icmp_seq {}", seq);
                }
            }
        });
        self.clock_ms = clock;
        let _ = writeln!(
            out,
            "{} packets transmitted, {} received",
            count, received
        );
    }

    fn ping_v6_impl(&mut self, dst: Ipv6Addr, count: u16, out: &mut dyn fmt::Write) {
        let _ = writeln!(out, "PING6 {} count={}", dst, count);
        let slot = self.slot;
        let peer = self.peer;
        let mut clock = self.clock_ms.max(now_ms());
        let ident = 0x4c32u16;
        let mut received = 0u16;

        slot.with(|stack| {
            for seq in 0..count {
                let start = clock;
                clock += 100;
                if stack.send_ping_ipv6(dst.0, ident, seq, start).is_err() {
                    let _ = writeln!(out, "ping6: send failed for icmp_seq {}", seq);
                    continue;
                }
                let mut reply = None;
                if let Some(peer_slot) = peer {
                    for _ in 0..300 {
                        let now = clock;
                        clock += 10;
                        let _ = pump_with_peer(stack, peer_slot, now, router_tick());
                        if let Some(r) = stack.poll_ping_reply(now) {
                            reply = Some(r);
                            break;
                        }
                    }
                } else {
                    for _ in 0..4 {
                        let _ = stack.poll(clock);
                        clock += 10;
                    }
                    reply = stack.poll_ping_reply(clock);
                }
                if let Some(r) = reply {
                    received += 1;
                    let src = Ipv6Addr(r.src_v6);
                    let _ = writeln!(
                        out,
                        "18 bytes from {}: icmp_seq={} ttl=64 time={} ms",
                        src, r.seq, r.rtt_ms
                    );
                } else {
                    let _ = writeln!(out, "Request timeout for icmp_seq {}", seq);
                }
            }
        });
        self.clock_ms = clock;
        let _ = writeln!(
            out,
            "{} packets transmitted, {} received",
            count, received
        );
    }
}

impl RouterControl for KernelRouterControl {
    fn status(&self) -> SystemStatus {
        SystemStatus {
            online_cores: smp::online_core_mask().count_ones() as usize,
            uptime_ticks: rdtsc(),
            nic_count: virtio_net::nic_count(),
            ssh_connected: self.ssh_connected,
            ssh_authenticated: self.ssh_authenticated,
        }
    }

    fn interfaces(&self, out: &mut [InterfaceInfo]) -> usize {
        if self.is_live {
            let mut count = 0usize;
            let nics = virtio_net::nic_count().min(virtio_net::MAX_NICS);
            let (lan_ipv4, lan_ipv6, lan_ipv6_ra) = self
                .slot
                .with(|stack| {
                    (
                        stack.effective_ipv4(),
                        stack.effective_ipv6(),
                        stack.ipv6_ra_autoconf(),
                    )
                })
                .unwrap_or((None, None, false));
            for i in 0..nics {
                if count >= out.len() {
                    break;
                }
                let mac = virtio_net::nic_info(i)
                    .map(|nic| nic.mac)
                    .unwrap_or(MacAddr::ZERO);
                if i == 0 {
                    let state = if self.lan_disabled {
                        InterfaceState::Disabled
                    } else if lan_ipv4.is_some()
                        || lan_ipv6.is_some()
                        || self.lan_ra_configured
                        || (self.bridge_nic_mask & 1) != 0
                    {
                        InterfaceState::Enabled
                    } else {
                        InterfaceState::Unconfigured
                    };
                    out[count] = InterfaceInfo {
                        port: PortId(0),
                        is_tunnel: false,
                        state,
                        mac,
                        ipv4: lan_ipv4,
                        ipv6: lan_ipv6,
                        ipv6_ra: lan_ipv6_ra,
                        underlay_ipv6: None,
                    };
                } else {
                    let cfg = self.extra_ifaces[i];
                    let state = if cfg.disabled {
                        InterfaceState::Disabled
                    } else if cfg.ipv4.is_some()
                        || cfg.ipv6.is_some()
                        || cfg.ipv6_ra
                        || (self.bridge_nic_mask & (1u8 << i)) != 0
                    {
                        InterfaceState::Enabled
                    } else {
                        InterfaceState::Unconfigured
                    };
                    out[count] = InterfaceInfo {
                        port: PortId(i as u16),
                        is_tunnel: false,
                        state,
                        mac,
                        ipv4: cfg.ipv4,
                        ipv6: cfg.ipv6,
                        ipv6_ra: cfg.ipv6_ra,
                        underlay_ipv6: None,
                    };
                }
                count += 1;
            }
            if let Some(tunnel) = self.tunnel {
                if count < out.len() {
                    let tunnel_state = if self.tunnel_disabled {
                        InterfaceState::Disabled
                    } else {
                        InterfaceState::Enabled
                    };
                    out[count] = InterfaceInfo {
                        port: self.tunnel_port_id(),
                        is_tunnel: true,
                        state: tunnel_state,
                        mac: self.tunnel_mac,
                        ipv4: None,
                        ipv6: self.tunnel_logical_ipv6,
                        ipv6_ra: false,
                        underlay_ipv6: Some(tunnel.local_ipv6),
                    };
                    count += 1;
                }
            }
            return count;
        }

        let (ipv4, ipv6, ipv6_ra) = self
            .slot
            .with(|stack| {
                (
                    stack.effective_ipv4(),
                    stack.effective_ipv6(),
                    stack.ipv6_ra_autoconf(),
                )
            })
            .unwrap_or((None, None, false));
        let lan_state = if self.lan_disabled {
            InterfaceState::Disabled
        } else if ipv4.is_some() || ipv6.is_some() || self.lan_ra_configured {
            InterfaceState::Enabled
        } else {
            InterfaceState::Unconfigured
        };
        let mut count = 0usize;
        if count < out.len() {
            out[count] = InterfaceInfo {
                port: LAN_PORT,
                is_tunnel: false,
                state: lan_state,
                mac: self.lan_mac,
                ipv4,
                ipv6,
                ipv6_ra,
                underlay_ipv6: None,
            };
            count += 1;
        }
        if self.tunnel.is_some() && count < out.len() {
            let tunnel_state = if self.tunnel_disabled {
                InterfaceState::Disabled
            } else {
                InterfaceState::Enabled
            };
            out[count] = InterfaceInfo {
                port: TUNNEL_PORT,
                is_tunnel: true,
                state: tunnel_state,
                mac: self.tunnel_mac,
                ipv4: None,
                ipv6: self.tunnel_logical_ipv6,
                ipv6_ra: false,
                underlay_ipv6: self.tunnel.map(|t| t.local_ipv6),
            };
            count += 1;
        }
        count
    }

    fn fdb_snapshot(&self, out: &mut [FdbEntry]) -> usize {
        let bridge = self.shared.bridge.lock();
        bridge.snapshot_fdb(out, router_tick())
    }

    fn arp_snapshot(&self, out: &mut [ArpEntry]) -> usize {
        let Some(entries) = self.slot.with(|stack| stack.neighbors().snapshot_arp()) else {
            return 0;
        };
        let mut count = 0usize;
        for entry in entries {
            if entry.valid && count < out.len() {
                out[count] = entry;
                count += 1;
            }
        }
        count
    }

    fn ndp_snapshot(&self, out: &mut [NdpEntry]) -> usize {
        let Some(entries) = self.slot.with(|stack| stack.neighbors().snapshot_ndp()) else {
            return 0;
        };
        let mut count = 0usize;
        for entry in entries {
            if entry.valid && count < out.len() {
                out[count] = entry;
                count += 1;
            }
        }
        count
    }

    fn routes_v4_snapshot(&self, out: &mut [RouteV4]) -> usize {
        let Some(entries) = self.slot.with(|stack| stack.routing().snapshot_v4()) else {
            return 0;
        };
        let mut count = 0usize;
        for route in entries {
            if route.valid && count < out.len() {
                out[count] = route;
                count += 1;
            }
        }
        count
    }

    fn routes_v6_snapshot(&self, out: &mut [RouteV6]) -> usize {
        let Some(entries) = self.slot.with(|stack| stack.routing().snapshot_v6()) else {
            return 0;
        };
        let mut count = 0usize;
        for route in entries {
            if route.valid && count < out.len() {
                out[count] = route;
                count += 1;
            }
        }
        count
    }

    fn add_route_v4(
        &mut self,
        dest: Ipv4Cidr,
        next_hop: Option<Ipv4Addr>,
        port: PortId,
        metric: u16,
    ) -> Result<(), RouterError> {
        match self
            .slot
            .with(|stack| stack.routing_mut().add_v4(dest, next_hop, port, metric))
        {
            Some(result) => result,
            None => Err(RouterError::BufferFull),
        }
    }

    fn del_route_v4(&mut self, dest: Ipv4Cidr) -> bool {
        self.slot
            .with(|stack| stack.routing_mut().del_v4(dest))
            .unwrap_or(false)
    }

    fn add_route_v6(
        &mut self,
        dest: Ipv6Cidr,
        next_hop: Option<Ipv6Addr>,
        port: PortId,
        metric: u16,
    ) -> Result<(), RouterError> {
        match self
            .slot
            .with(|stack| stack.routing_mut().add_v6(dest, next_hop, port, metric))
        {
            Some(result) => result,
            None => Err(RouterError::BufferFull),
        }
    }

    fn del_route_v6(&mut self, dest: Ipv6Cidr) -> bool {
        self.slot
            .with(|stack| stack.routing_mut().del_v6(dest))
            .unwrap_or(false)
    }

    fn tunnel_config(&self) -> Option<(PortId, EtherIpTunnelConfig, usize, u16)> {
        self.tunnel
            .filter(|_| !self.tunnel_disabled)
            .map(|t| {
                (
                    self.tunnel_port_id(),
                    t,
                    self.shared.tunnel_mtu(),
                    self.shared.max_mss(),
                )
            })
    }

    fn ipsec_status(&self) -> Option<IpsecStatusInfo> {
        self.shared.ipsec_status().map(|(cfg, stats)| IpsecStatusInfo {
            spi_out: cfg.spi_out,
            spi_in: cfg.spi_in,
            local_ipv6: cfg.local_ipv6,
            remote_ipv6: cfg.remote_ipv6,
            tx_packets: stats.tx_packets,
            rx_packets: stats.rx_packets,
            auth_failures: stats.auth_failures,
            replay_drops: stats.replay_drops,
        })
    }

    fn worker_stats(&self, out: &mut [WorkerStats]) -> usize {
        let count = self.stats_count.min(out.len());
        out[..count].copy_from_slice(&self.stats[..count]);
        count
    }

    fn ping_v4(&mut self, dst: Ipv4Addr, count: u16, out: &mut dyn fmt::Write) {
        self.ping_v4_impl(dst, count, out);
    }

    fn ping_v6(&mut self, dst: Ipv6Addr, count: u16, out: &mut dyn fmt::Write) {
        self.ping_v6_impl(dst, count, out);
    }

    fn run_bench(&mut self, packets: usize, out: &mut dyn fmt::Write) {
        let mut mask = smp::online_core_mask();
        if mask == 0 {
            mask = 1;
        }
        let online_cores = mask.count_ones() as usize;
        let frame = build_bench_frame();
        let start = rdtsc();
        let mut total_packets = 0u64;
        let mut total_tx = 0u64;
        self.stats_count = 0;
        let per_core = packets / online_cores;
        let remainder = packets % online_cores;
        let mut online_seen = 0usize;
        for core_index in 0..MAX_CPUS {
            if (mask & (1u32 << core_index)) == 0 {
                continue;
            }
            let mut count = per_core;
            if online_seen < remainder {
                count += 1;
            }
            online_seen += 1;
            let stats = run_bench_worker(self.shared, count, &frame);
            if self.stats_count < self.stats.len() {
                self.stats[self.stats_count] = stats;
                self.stats_count += 1;
            }
            total_packets += count as u64;
            total_tx += stats.tx_packets;
        }
        let cycles = rdtsc().wrapping_sub(start);
        let _ = writeln!(
            out,
            "BENCH: packets={} tx={} cores={} cycles={}",
            total_packets, total_tx, online_cores, cycles
        );
    }
}

// ---------------------------------------------------------------------------
// Pair pumping and benchmark helpers
// ---------------------------------------------------------------------------

fn pump_pair(
    a: &mut ManagementStack<'static>,
    b: &mut ManagementStack<'static>,
    now_ms: i64,
    tick: u64,
) -> bool {
    let mut progress = false;
    let mut frame = PacketBuf::new();
    for _ in 0..128 {
        let mut changed = false;
        changed |= a.poll(now_ms);
        changed |= b.poll(now_ms);
        if a.pop_tx_frame_into(&mut frame) {
            changed |= b.push_rx_frame(frame.as_slice(), tick);
        }
        if b.pop_tx_frame_into(&mut frame) {
            changed |= a.push_rx_frame(frame.as_slice(), tick);
        }
        progress |= changed;
        if !changed {
            break;
        }
    }
    progress
}

fn pump_with_peer(
    stack: &mut ManagementStack<'static>,
    peer_slot: &MgmtSlot,
    now_ms: i64,
    tick: u64,
) -> bool {
    peer_slot
        .with(|peer| pump_pair(stack, peer, now_ms, tick))
        .unwrap_or(false)
}

fn pump_pair_slots(
    slot_a: &'static MgmtSlot,
    slot_b: &'static MgmtSlot,
    now_ms: i64,
    tick: u64,
) -> bool {
    slot_a
        .with(|a| {
            slot_b
                .with(|b| pump_pair(a, b, now_ms, tick))
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

fn build_bench_frame() -> [u8; 60] {
    let mut frame = [0u8; 60];
    frame[0..6].copy_from_slice(&MacAddr::BROADCAST.0);
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0xaa]);
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    for (i, byte) in frame[14..].iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(5).wrapping_add(1);
    }
    frame
}

fn run_bench_worker(
    shared: &SharedRouterState,
    packets: usize,
    frame: &[u8; 60],
) -> WorkerStats {
    let mut ctx = WorkerContext::new(0, shared.config.reassembly_timeout_ticks);
    let tick = router_tick();
    let mut works = [PacketWork {
        ingress_port: LAN_PORT,
        packet: PacketBuf::new(),
        tick,
    }; BENCH_BATCH];
    for work in works.iter_mut() {
        work.ingress_port = LAN_PORT;
        work.tick = tick;
        let _ = work.packet.set_from_slice(frame);
    }
    let mut tx_out = [TxPacket::default(); MAX_TX_BATCH];
    let mut remaining = packets;
    while remaining > 0 {
        let batch = remaining.min(BENCH_BATCH);
        let _ = ctx.process_batch(shared, &works[..batch], &mut tx_out);
        remaining -= batch;
    }
    ctx.stats
}

fn configure_router(shared: &SharedRouterState, tunnel: EtherIpTunnelConfig) -> bool {
    shared.add_lan_port(LAN_PORT).is_ok() && shared.add_tunnel_port(TUNNEL_PORT, tunnel).is_ok()
}

// ---------------------------------------------------------------------------
// Self-tests
// ---------------------------------------------------------------------------

fn run_control_plane_selftest() -> bool {
    MGMT_TEST_A.init(StackConfig::new(LOCAL_MAC, LOCAL_IPV4, LOCAL_IPV6_CIDR));
    MGMT_TEST_B.init(StackConfig::new(PEER_MAC, PEER_IPV4, PEER_IPV6_CIDR));
    let tunnel = tunnel_config();
    if !configure_router(&SHARED_TEST, tunnel) {
        return false;
    }
    if !MGMT_TEST_A.is_ready() || !MGMT_TEST_B.is_ready() {
        return false;
    }

    let mut control = KernelRouterControl::new(
        &MGMT_TEST_A,
        Some(&MGMT_TEST_B),
        &SHARED_TEST,
        tunnel,
    );
    let mut out = ShellOutput::new();

    // IPv4 ping + ARP resolution.
    control.ping_v4(PEER_IPV4.addr, 2, &mut out);
    let ping4_ok = out.as_str().contains("bytes from") && out.as_str().contains("2 received");
    out.clear();
    control.ping_v6(PEER_IPV6, 2, &mut out);
    let ping6_ok = out.as_str().contains("bytes from") && out.as_str().contains("2 received");

    let arp_ok = MGMT_TEST_A
        .with(|a| a.neighbors().lookup_arp(PEER_IPV4.addr) == Some(PEER_MAC))
        .unwrap_or(false)
        && MGMT_TEST_B
            .with(|b| b.neighbors().lookup_arp(LOCAL_IPV4.addr) == Some(LOCAL_MAC))
            .unwrap_or(false);
    let ndp_ok = MGMT_TEST_A
        .with(|a| a.neighbors().lookup_ndp(PEER_IPV6) == Some(PEER_MAC))
        .unwrap_or(false)
        && MGMT_TEST_B
            .with(|b| b.neighbors().lookup_ndp(LOCAL_IPV6) == Some(LOCAL_MAC))
            .unwrap_or(false);

    // Longest-prefix-match IPv4/IPv6 routing through the control interface.
    let _ = control.add_route_v4(
        Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8),
        None,
        LAN_PORT,
        10,
    );
    let _ = control.add_route_v4(
        Ipv4Cidr::new(Ipv4Addr::new(10, 1, 0, 0), 16),
        Some(PEER_IPV4.addr),
        TUNNEL_PORT,
        5,
    );
    let _ = control.add_route_v4(
        Ipv4Cidr::new(Ipv4Addr::new(10, 1, 2, 0), 24),
        Some(PEER_IPV4.addr),
        TUNNEL_PORT,
        1,
    );
    let lpm4_ok = MGMT_TEST_A
        .with(|stack| {
            let specific = stack
                .routing()
                .lookup_v4(Ipv4Addr::new(10, 1, 2, 99));
            let coarse = stack.routing().lookup_v4(Ipv4Addr::new(10, 9, 9, 9));
            matches!(specific, Some(route) if route.dest.prefix_len == 24)
                && matches!(coarse, Some(route) if route.dest.prefix_len == 8)
        })
        .unwrap_or(false);

    let _ = control.add_route_v6(
        Ipv6Cidr::new(
            Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0]),
            32,
        ),
        None,
        LAN_PORT,
        10,
    );
    let _ = control.add_route_v6(
        Ipv6Cidr::new(
            Ipv6Addr::from_segments([0x2001, 0x0db8, 1, 0, 0, 0, 0, 0]),
            48,
        ),
        Some(PEER_IPV6),
        TUNNEL_PORT,
        5,
    );
    let _ = control.add_route_v6(
        Ipv6Cidr::new(
            Ipv6Addr::from_segments([0x2001, 0x0db8, 1, 2, 0, 0, 0, 0]),
            64,
        ),
        Some(PEER_IPV6),
        TUNNEL_PORT,
        1,
    );
    let lpm6_ok = MGMT_TEST_A
        .with(|stack| {
            let specific = stack.routing().lookup_v6(Ipv6Addr::from_segments([
                0x2001, 0x0db8, 1, 2, 0, 0, 0, 5,
            ]));
            let coarse = stack.routing().lookup_v6(Ipv6Addr::from_segments([
                0x2001, 0x0db8, 9, 0, 0, 0, 0, 1,
            ]));
            matches!(specific, Some(route) if route.dest.prefix_len == 64)
                && matches!(coarse, Some(route) if route.dest.prefix_len == 32)
        })
        .unwrap_or(false);

    // Control-plane TCP over IPv4.
    let mut sim_clock = now_ms().max(1_000_000);
    let tcp4_connect = MGMT_TEST_A
        .with(|a| a.ssh_connect_v4(PEER_IPV4.addr.0, SSH_PORT, 40001).is_ok())
        .unwrap_or(false);
    let mut connected4 = false;
    if tcp4_connect {
        for _ in 0..300 {
            let now = sim_clock;
            sim_clock += 10;
            pump_pair_slots(&MGMT_TEST_A, &MGMT_TEST_B, now, now as u64);
            let established = MGMT_TEST_A
                .with(|a| a.ssh_is_connected())
                .unwrap_or(false)
                && MGMT_TEST_B
                    .with(|b| b.ssh_is_connected())
                    .unwrap_or(false);
            if established {
                connected4 = true;
                break;
            }
        }
    }
    let mut tcp4_ok = false;
    if connected4 {
        let message = b"l2rt-control-v4";
        let sent = MGMT_TEST_A
            .with(|a| a.ssh_send(message))
            .unwrap_or(0)
            == message.len();
        let mut got = [0u8; 32];
        let mut got_len = 0usize;
        for _ in 0..100 {
            let now = sim_clock;
            sim_clock += 10;
            pump_pair_slots(&MGMT_TEST_A, &MGMT_TEST_B, now, now as u64);
            got_len = MGMT_TEST_B
                .with(|b| b.ssh_recv(&mut got))
                .unwrap_or(0);
            if got_len == message.len() {
                break;
            }
        }
        tcp4_ok = sent && got_len == message.len() && &got[..got_len] == message;
        MGMT_TEST_A.with(|a| a.ssh_close());
        for _ in 0..30 {
            let now = sim_clock;
            sim_clock += 10;
            pump_pair_slots(&MGMT_TEST_A, &MGMT_TEST_B, now, now as u64);
        }
        MGMT_TEST_B.with(|b| b.ssh_close());
        for _ in 0..120 {
            let now = sim_clock;
            sim_clock += 10;
            pump_pair_slots(&MGMT_TEST_A, &MGMT_TEST_B, now, now as u64);
        }
    }

    // Control-plane TCP over IPv6 (in the reverse direction).
    let tcp6_connect = MGMT_TEST_B
        .with(|b| b.ssh_connect_v6(LOCAL_IPV6.0, SSH_PORT, 40002).is_ok())
        .unwrap_or(false);
    let mut connected6 = false;
    if tcp6_connect {
        for _ in 0..300 {
            let now = sim_clock;
            sim_clock += 10;
            pump_pair_slots(&MGMT_TEST_A, &MGMT_TEST_B, now, now as u64);
            let established = MGMT_TEST_A
                .with(|a| a.ssh_is_connected())
                .unwrap_or(false)
                && MGMT_TEST_B
                    .with(|b| b.ssh_is_connected())
                    .unwrap_or(false);
            if established {
                connected6 = true;
                break;
            }
        }
    }
    let mut tcp6_ok = false;
    if connected6 {
        let message = b"l2rt-control-v6";
        let sent = MGMT_TEST_B
            .with(|b| b.ssh_send(message))
            .unwrap_or(0)
            == message.len();
        let mut got = [0u8; 32];
        let mut got_len = 0usize;
        for _ in 0..100 {
            let now = sim_clock;
            sim_clock += 10;
            pump_pair_slots(&MGMT_TEST_A, &MGMT_TEST_B, now, now as u64);
            got_len = MGMT_TEST_A
                .with(|a| a.ssh_recv(&mut got))
                .unwrap_or(0);
            if got_len == message.len() {
                break;
            }
        }
        tcp6_ok = sent && got_len == message.len() && &got[..got_len] == message;
        MGMT_TEST_B.with(|b| b.ssh_close());
        for _ in 0..30 {
            let now = sim_clock;
            sim_clock += 10;
            pump_pair_slots(&MGMT_TEST_A, &MGMT_TEST_B, now, now as u64);
        }
        MGMT_TEST_A.with(|a| a.ssh_close());
        for _ in 0..120 {
            let now = sim_clock;
            sim_clock += 10;
            pump_pair_slots(&MGMT_TEST_A, &MGMT_TEST_B, now, now as u64);
        }
    }

    let ok = ping4_ok
        && ping6_ok
        && arp_ok
        && ndp_ok
        && lpm4_ok
        && lpm6_ok
        && tcp4_ok
        && tcp6_ok;
    if !ok {
        serial_println!(
            "[selftest] control detail: ping4={} ping6={} arp={} ndp={} lpm4={} lpm6={} tcp4_connect={} tcp4={} tcp6_connect={} tcp6={}",
            ping4_ok,
            ping6_ok,
            arp_ok,
            ndp_ok,
            lpm4_ok,
            lpm6_ok,
            connected4,
            tcp4_ok,
            connected6,
            tcp6_ok
        );
    }
    ok
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn pump_ssh_pair(
    client: &mut SshTestClient,
    slot: &'static SshSlot,
    c2s: &mut [u8],
    s2c: &mut [u8],
) -> bool {
    loop {
        let count = client.drain_out(c2s);
        if count == 0 {
            break;
        }
        let mut offset = 0usize;
        while offset < count {
            let result = slot.with(|server| server.step_rx(&c2s[offset..count]));
            match result {
                Some(Ok(0)) => return false,
                Some(Ok(consumed)) => offset += consumed,
                _ => return false,
            }
        }
    }
    loop {
        let result = slot.with(|server| server.step_tx(s2c));
        match result {
            Some(Ok(0)) => break,
            Some(Ok(count)) => {
                client.feed(&s2c[..count]);
                if client.failed() {
                    return false;
                }
            }
            _ => return false,
        }
    }
    !client.failed()
}

fn run_ssh_shell_command(
    client: &mut SshTestClient,
    slot: &'static SshSlot,
    shell: &mut KernelShell,
    control: &mut KernelRouterControl,
    command: &[u8],
    expected: &[&[u8]],
    c2s: &mut [u8],
    s2c: &mut [u8],
) -> bool {
    client.clear_received();
    client.send_channel_data(command);
    let mut shell_out = ShellOutput::new();

    for _ in 0..400 {
        if !pump_ssh_pair(client, slot, c2s, s2c) {
            return false;
        }

        let mut write_failed = false;
        let mut input_buf = [0u8; 256];
        slot.with(|server| {
            loop {
                let n = match server.read_shell_input(&mut input_buf) {
                    Ok(n) => n,
                    Err(_) => {
                        write_failed = true;
                        break;
                    }
                };
                if n == 0 {
                    break;
                }
                let _ = shell.feed_bytes(&input_buf[..n], control, &mut shell_out);
                if !shell_out.is_empty() {
                    let bytes = shell_out.as_bytes();
                    match server.write_shell_output(bytes) {
                        Ok(written) if written == bytes.len() => {}
                        _ => write_failed = true,
                    }
                    shell_out.clear();
                }
            }
        });
        if write_failed {
            return false;
        }

        if !pump_ssh_pair(client, slot, c2s, s2c) {
            return false;
        }

        if expected
            .iter()
            .all(|needle| contains_bytes(client.received(), needle))
        {
            return true;
        }
    }
    false
}

fn run_ssh_selftest() -> bool {
    if !SSH_TEST_SLOT.install(SshServerConfig::default_config()) {
        return false;
    }
    let tunnel = tunnel_config();
    let mut control = KernelRouterControl::new(
        &MGMT_TEST_A,
        None,
        &SHARED_TEST,
        tunnel,
    );
    let mut client = SshTestClient::new();
    let mut shell = KernelShell::new(false);
    let mut c2s = [0u8; 4096];
    let mut s2c = [0u8; 4096];

    let mut ready = false;
    for _ in 0..2000 {
        if !pump_ssh_pair(&mut client, &SSH_TEST_SLOT, &mut c2s, &mut s2c) {
            SSH_TEST_SLOT.clear();
            return false;
        }
        let auth = client.authenticated()
            && SSH_TEST_SLOT
                .with(|server| server.is_authenticated())
                .unwrap_or(false);
        let shell_open = client.shell_requested()
            && SSH_TEST_SLOT
                .with(|server| server.is_shell_open())
                .unwrap_or(false);
        if auth && shell_open {
            ready = true;
            break;
        }
    }
    if !ready {
        SSH_TEST_SLOT.clear();
        return false;
    }
    control.set_ssh_status(true, true);

    let status_ok = run_ssh_shell_command(
        &mut client,
        &SSH_TEST_SLOT,
        &mut shell,
        &mut control,
        b"show status\n",
        &[b"Online cores:", b"NIC count:", b"SSH authenticated: true"],
        &mut c2s,
        &mut s2c,
    );
    let tunnel_ok = status_ok
        && run_ssh_shell_command(
            &mut client,
            &SSH_TEST_SLOT,
            &mut shell,
            &mut control,
            b"tunnel show\n",
            &[
                b"Tunnel port 1",
                b"tunnel_mtu 1280",
                b"max_mss 1360",
            ],
            &mut c2s,
            &mut s2c,
        );
    SSH_TEST_SLOT.clear();
    status_ok && tunnel_ok
}

fn run_cli_selftest() -> bool {
    let tunnel = tunnel_config();
    let mut control = KernelRouterControl::new(
        &MGMT_TEST_A,
        None,
        &SHARED_TEST,
        tunnel,
    );
    let mut shell = KernelShell::new(true);
    let mut out = ShellOutput::new();

    shell.execute_line("help", &mut control, &mut out);
    let help_ok = out.as_str().contains("Commands:") && out.as_str().contains("show status");
    out.clear();

    shell.execute_line("show status", &mut control, &mut out);
    let status_ok = out.as_str().contains("Online cores:")
        && out.as_str().contains("NIC count:");
    out.clear();

    shell.execute_line(
        "route add 172.16.0.0/12 via 10.0.0.2 dev 1 metric 5",
        &mut control,
        &mut out,
    );
    let route_add_ok = out.as_str().contains("Added IPv4 route 172.16.0.0/12");
    out.clear();

    shell.execute_line("show route", &mut control, &mut out);
    let route_show_ok = out.as_str().contains("IPv4 routes:")
        && out.as_str().contains("172.16.0.0/12");
    out.clear();

    shell.execute_line("bench 128", &mut control, &mut out);
    let bench_ok = out.as_str().contains("BENCH")
        && out.as_str().contains("packets=128")
        && out.as_str().contains("cycles=");
    out.clear();

    // Also exercise the serial line-editing path.
    let action = shell.feed_bytes(b"show status\r\n", &mut control, &mut out);
    let feed_ok = action == ShellAction::Continue
        && out.as_str().contains("Online cores:")
        && out.as_str().contains("admin@l2rt> ");

    help_ok && status_ok && route_add_ok && route_show_ok && bench_ok && feed_ok
}

fn checksum_add(sum: &mut u32, data: &[u8]) {
    let mut i = 0usize;
    while i + 1 < data.len() {
        *sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        *sum += (data[i] as u32) << 8;
    }
}

fn icmpv6_checksum(src: &[u8; 16], dst: &[u8; 16], icmp: &[u8]) -> u16 {
    let mut sum = 0u32;
    checksum_add(&mut sum, src);
    checksum_add(&mut sum, dst);
    let len = icmp.len() as u32;
    sum += (len >> 16) & 0xffff;
    sum += len & 0xffff;
    sum += 58; // IPv6 next-header value for ICMPv6.
    checksum_add(&mut sum, icmp);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a Router Advertisement carrying an SLLAO and an autonomous /64 PIO.
fn build_ra_frame(
    out: &mut [u8],
    eth_dst: MacAddr,
    eth_src: MacAddr,
    src_v6: [u8; 16],
    prefix: [u8; 16],
) -> usize {
    let icmp_len = 16 + 8 + 32;
    let total = 14 + 40 + icmp_len;
    out[..total].fill(0);
    out[0..6].copy_from_slice(&eth_dst.0);
    out[6..12].copy_from_slice(&eth_src.0);
    out[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
    let ip = &mut out[14..54];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    ip[6] = 58;
    ip[7] = 255;
    ip[8..24].copy_from_slice(&src_v6);
    let dst_v6: [u8; 16] = [
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01,
    ];
    ip[24..40].copy_from_slice(&dst_v6);
    let icmp = &mut out[54..54 + icmp_len];
    icmp[0] = 134;
    icmp[1] = 0;
    icmp[4] = 64;
    icmp[6..8].copy_from_slice(&1800u16.to_be_bytes());
    // Source Link-Layer Address option.
    icmp[16] = 1;
    icmp[17] = 1;
    icmp[18..24].copy_from_slice(&eth_src.0);
    // Prefix Information option (autonomous, /64).
    let pio = &mut icmp[24..56];
    pio[0] = 3;
    pio[1] = 4;
    pio[2] = 64;
    pio[3] = 0x40;
    pio[4..8].copy_from_slice(&3600u32.to_be_bytes());
    pio[16..32].copy_from_slice(&prefix);
    let csum = icmpv6_checksum(&src_v6, &dst_v6, icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    total
}

fn run_interface_policy_selftest() -> bool {
    let lan_mac = detect_lan_mac().unwrap_or(MacAddr::ZERO);
    let nics = virtio_net::nic_count();
    if nics > virtio_net::MAX_NICS {
        return false;
    }

    MGMT_TEST_C.init(StackConfig::unconfigured(lan_mac));
    if !MGMT_TEST_C.is_ready() {
        return false;
    }
    let mut control = KernelRouterControl::new_live(&MGMT_TEST_C, None, &SHARED_TEST);
    let mut infos = [InterfaceInfo::default(); virtio_net::MAX_NICS + 1];
    let count = control.interfaces(&mut infos);
    if count != nics {
        return false;
    }
    for i in 0..count {
        let Some(nic) = virtio_net::nic_info(i) else {
            return false;
        };
        let info = infos[i];
        if info.is_tunnel
            || info.state != InterfaceState::Unconfigured
            || info.ipv4.is_some()
            || info.ipv6.is_some()
            || info.underlay_ipv6.is_some()
            || info.mac != nic.mac
        {
            return false;
        }
    }
    if control.tunnel_config().is_some() {
        return false;
    }

    // Feed a Router Advertisement into the unconfigured stack: SLAAC should
    // provide an IPv6 address and transition NIC 0 to Enabled.
    if nics > 0 {
        let router_ll: [u8; 16] = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0, 0, 0xff, 0xfe, 0, 0, 0x02,
        ];
        let prefix: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let mut frame = [0u8; 128];
        let len = build_ra_frame(&mut frame, lan_mac, PEER_MAC, router_ll, prefix);
        let pushed = MGMT_TEST_C
            .with(|stack| stack.push_rx_frame(&frame[..len], 100))
            .unwrap_or(false);
        if !pushed {
            return false;
        }
        let ra_ok = MGMT_TEST_C
            .with(|stack| stack.effective_ipv6().is_some())
            .unwrap_or(false);
        if !ra_ok {
            return false;
        }
        let count = control.interfaces(&mut infos);
        if count != nics
            || infos[0].state != InterfaceState::Enabled
            || infos[0].ipv6.is_none()
        {
            return false;
        }
    }

    // Apply a JunosConfig with an EtherIP tunnel and logical IPv6 address.
    let mut config = JunosConfig::new();
    let _ = config.set_host_name("policy");
    let mut iface = InterfaceConfig::EMPTY;
    let _ = iface.set_name("ge-0/0/0");
    iface.ipv6_ra = true;
    iface.valid = true;
    config.interfaces[0] = iface;
    let mut tunnel = TunnelStanza::EMPTY;
    let _ = tunnel.set_name("etherip0");
    tunnel.kind = TunnelKind::EtherIpV6;
    tunnel.local_v6 = Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10]));
    tunnel.remote_v6 = Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x20]));
    tunnel.logical_ipv6 = Some(Ipv6Cidr::new(
        Ipv6Addr::from_segments([0xfd00, 0, 0, 0, 0, 0, 0, 1]),
        64,
    ));
    tunnel.mtu = 1400;
    tunnel.valid = true;
    config.tunnels[0] = tunnel;
    control.apply_junos_config(&config);
    let count = control.interfaces(&mut infos);
    if count != nics + 1 {
        return false;
    }
    let expected_underlay =
        Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10]);
    let expected_logical = Ipv6Cidr::new(
        Ipv6Addr::from_segments([0xfd00, 0, 0, 0, 0, 0, 0, 1]),
        64,
    );
    let tun = infos[nics];
    if !tun.is_tunnel
        || tun.state != InterfaceState::Enabled
        || tun.underlay_ipv6 != Some(expected_underlay)
        || tun.ipv6 != Some(expected_logical)
        || tun.mac == lan_mac
        || tun.mac.is_zero()
        || control.tunnel_config().is_none()
    {
        return false;
    }

    // Disabling the tunnel transitions its state to Disabled.
    tunnel.disabled = true;
    config.tunnels[0] = tunnel;
    control.apply_junos_config(&config);
    let count = control.interfaces(&mut infos);
    if count != nics + 1
        || infos[nics].state != InterfaceState::Disabled
        || control.tunnel_config().is_some()
    {
        return false;
    }

    // Removing the tunnel stanza removes the tunnel interface entirely.
    for stanza in config.tunnels.iter_mut() {
        *stanza = TunnelStanza::EMPTY;
    }
    control.apply_junos_config(&config);
    let count = control.interfaces(&mut infos);
    if count != nics || control.tunnel_config().is_some() {
        return false;
    }

    // A bridge domain with two member NICs activates the live L2 bridge and
    // records the bridged NIC bitmask; removing it clears both.
    let mut br = BridgeDomainStanza::EMPTY;
    if !br.set_name("br0")
        || br.add_member("eth0").is_err()
        || br.add_member("eth1").is_err()
    {
        return false;
    }
    br.valid = true;
    config.bridge_domains[0] = br;
    control.apply_junos_config(&config);
    if !control.bridge_active || control.bridge_nic_mask != 0b11 {
        return false;
    }
    config.bridge_domains[0] = BridgeDomainStanza::EMPTY;
    control.apply_junos_config(&config);
    if control.bridge_active || control.bridge_nic_mask != 0 {
        return false;
    }

    serial_println!(
        "[selftest] PASS: Interface policy (VirtIO MAC, RA SLAAC, underlay/logical split, states)"
    );
    true
}

fn run_tunnel_vxlan_selftest() -> bool {
    let mut inner = [0u8; 64];
    inner[0..6].copy_from_slice(&PEER_MAC.0);
    inner[6..12].copy_from_slice(&LOCAL_MAC.0);
    inner[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    for (i, byte) in inner[14..].iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(11).wrapping_add(3);
    }

    let etherip_cfg = tunnel_config();
    let vxlan_v4_cfg = VxlanTunnelConfig::new_ipv4(
        100,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        LOCAL_MAC,
        PEER_MAC,
    );
    let vxlan_v6_cfg =
        VxlanTunnelConfig::new_ipv6(200, LOCAL_IPV6, PEER_IPV6, LOCAL_MAC, PEER_MAC);

    let etherip = TunnelConfig::EtherIpV6(etherip_cfg);
    let vxlan_v4 = TunnelConfig::Vxlan(vxlan_v4_cfg);
    let vxlan_v6 = TunnelConfig::Vxlan(vxlan_v6_cfg);

    // VXLAN over IPv4 roundtrip.
    let enc_v4 = match vxlan_v4.encapsulate(&inner) {
        Ok(packet) => packet,
        Err(_) => return false,
    };
    let dec_v4 = match vxlan_v4.decapsulate_eth(enc_v4.as_slice()) {
        Ok(frame) => frame,
        Err(_) => return false,
    };
    if dec_v4 != &inner[..] {
        return false;
    }
    let parsed_v4 = match vxlan::decapsulate_vxlan(enc_v4.as_slice(), Some(&vxlan_v4_cfg)) {
        Ok(decap) => decap,
        Err(_) => return false,
    };
    if parsed_v4.vni != 100 || parsed_v4.inner_frame != &inner[..] {
        return false;
    }

    // VXLAN over IPv6 roundtrip, including raw IPv6 payload decapsulation.
    let enc_v6 = match vxlan_v6.encapsulate(&inner) {
        Ok(packet) => packet,
        Err(_) => return false,
    };
    let dec_v6 = match vxlan_v6.decapsulate_eth(enc_v6.as_slice()) {
        Ok(frame) => frame,
        Err(_) => return false,
    };
    if dec_v6 != &inner[..] {
        return false;
    }
    let raw_v6 = &enc_v6.as_slice()[14..];
    match vxlan_v6.decapsulate_ipv6_payload(raw_v6) {
        Ok(frame) if frame == &inner[..] => {}
        _ => return false,
    }

    // EtherIP over IPv6 roundtrip (outer Ethernet and raw IPv6 payload).
    let enc_eth = match etherip.encapsulate(&inner) {
        Ok(packet) => packet,
        Err(_) => return false,
    };
    let dec_eth = match etherip.decapsulate_eth(enc_eth.as_slice()) {
        Ok(frame) => frame,
        Err(_) => return false,
    };
    if dec_eth != &inner[..] {
        return false;
    }
    match etherip.decapsulate_ipv6_payload(&enc_eth.as_slice()[14..]) {
        Ok(frame) if frame == &inner[..] => {}
        _ => return false,
    }

    // Cross-encapsulation decoders must reject the wrong tunnel protocol.
    if vxlan::decapsulate_vxlan(enc_eth.as_slice(), Some(&vxlan_v6_cfg)).is_ok() {
        return false;
    }
    if etherip::decapsulate_ipv6(enc_v6.as_slice(), None, None).is_ok() {
        return false;
    }
    if etherip::decapsulate_ipv6(enc_v4.as_slice(), None, None).is_ok() {
        return false;
    }

    // Extensible TunnelRegistry: register, look up by name/port/VNI, decode.
    let mut registry = TunnelRegistry::new();
    if registry.register("vxlan-v4", vxlan_v4).is_err() {
        return false;
    }
    if registry.register_with_port("vxlan-v6", 4790, vxlan_v6).is_err() {
        return false;
    }
    if registry.register("etherip0", etherip).is_err() {
        return false;
    }
    if registry.len() != 3
        || !registry.contains("vxlan-v4")
        || !registry.contains("vxlan-v6")
        || !registry.contains("etherip0")
        || registry.iter().count() != 3
    {
        return false;
    }
    match registry.get_by_vni(100) {
        Some(config) if config.decapsulate_eth(enc_v4.as_slice()) == Ok(&inner[..]) => {}
        _ => return false,
    }
    match registry.get_by_vni(200) {
        Some(config) if config.decapsulate_eth(enc_v6.as_slice()) == Ok(&inner[..]) => {}
        _ => return false,
    }
    match registry.get_by_port(4790) {
        Some(config) if config.decapsulate_eth(enc_v6.as_slice()) == Ok(&inner[..]) => {}
        _ => return false,
    }
    match registry.get_by_name("etherip0") {
        Some(config)
            if config.kind() == l2rt_core::tunnel::TunnelKind::EtherIpV6
                && config.overhead_bytes() > 0
                && config.decapsulate_eth(enc_eth.as_slice()) == Ok(&inner[..]) => {}
        _ => return false,
    }
    // Re-registering an existing name updates in place.
    if registry.register("vxlan-v4", vxlan_v4).is_err() || registry.len() != 3 {
        return false;
    }
    true
}

fn run_junos_selftest() -> bool {
    MGMT_TEST_A.init(StackConfig::new(LOCAL_MAC, LOCAL_IPV4, LOCAL_IPV6_CIDR));
    let tunnel = tunnel_config();
    let mut control = KernelRouterControl::new(
        &MGMT_TEST_A,
        None,
        &SHARED_TEST,
        tunnel,
    );
    let mut shell = JunosShell::new(false);
    let mut out = ShellOutput::new();

    shell.write_banner_and_prompt(&mut out);
    if !out.as_str().contains("admin@l2rt> ") {
        return false;
    }
    out.clear();

    shell.execute_line("configure", &mut control, &mut out);
    if !shell.config_mode || !out.as_str().contains("Entering configuration mode") {
        return false;
    }
    out.clear();
    shell.write_prompt(&mut out);
    if !out.as_str().contains("[edit]") || !out.as_str().contains("admin@l2rt# ") {
        return false;
    }
    out.clear();

    let commands = [
        "set system host-name edge1",
        "set interfaces vxlan0 tunnel type vxlan vni 100 local 10.0.0.1 remote 10.0.0.2 port 4789 mtu 1450",
        "set routing-options static route 172.31.0.0/16 next-hop 10.0.0.2 metric 7",
    ];
    for command in commands {
        shell.execute_line(command, &mut control, &mut out);
        if out.as_str().contains("error:") {
            return false;
        }
        out.clear();
    }
    if shell.candidate.host_name_str() != "edge1"
        || shell.candidate.static_routes_v4_len != 1
    {
        return false;
    }
    match shell.candidate.find_tunnel("vxlan0") {
        Some(t) if t.vni == 100 && t.mtu == 1450 && t.dst_port == 4789 => {}
        _ => return false,
    }

    shell.execute_line("show | compare", &mut control, &mut out);
    if !out.as_str().contains("+ set system host-name edge1")
        || !out.as_str().contains("+ set interfaces vxlan0 tunnel type vxlan vni 100")
        || !out.as_str().contains("+ set routing-options static route 172.31.0.0/16")
        || !out.as_str().contains("- set system host-name l2rt")
    {
        return false;
    }
    out.clear();

    shell.execute_line("commit", &mut control, &mut out);
    if !out.as_str().contains("commit complete")
        || shell.active.host_name_str() != "edge1"
        || shell.active.static_routes_v4_len != 1
    {
        return false;
    }
    match shell.active.find_tunnel("vxlan0") {
        Some(t) if t.vni == 100 => {}
        _ => return false,
    }
    let route_installed = MGMT_TEST_A
        .with(|stack| {
            matches!(
                stack.routing().lookup_v4(Ipv4Addr::new(172, 31, 5, 5)),
                Some(route)
                    if route.dest == Ipv4Cidr::new(Ipv4Addr::new(172, 31, 0, 0), 16)
            )
        })
        .unwrap_or(false);
    if !route_installed {
        return false;
    }
    out.clear();

    shell.execute_line("show configuration", &mut control, &mut out);
    if !out.as_str().contains("host-name edge1;")
        || !out.as_str().contains("vxlan0 {")
        || !out.as_str().contains("type vxlan;")
        || !out.as_str().contains("vni 100;")
        || !out.as_str().contains("route 172.31.0.0/16 {")
    {
        return false;
    }
    out.clear();

    shell.execute_line("set system host-name rollback-me", &mut control, &mut out);
    out.clear();
    shell.execute_line("rollback 0", &mut control, &mut out);
    if !out.as_str().contains("rollback complete")
        || shell.candidate != shell.active
        || shell.candidate.host_name_str() != "edge1"
    {
        return false;
    }
    out.clear();

    shell.execute_line("exit", &mut control, &mut out);
    if shell.config_mode {
        return false;
    }
    out.clear();
    shell.write_prompt(&mut out);
    out.as_str().contains("admin@edge1> ")
}

fn build_persisted_test_config() -> JunosConfig {
    let mut config = JunosConfig::new();
    config.set_host_name("l2rt-persisted");
    config.tcp_mss = 1340;

    let mut iface = InterfaceConfig::EMPTY;
    iface.set_name("ge-0/0/0");
    iface.ipv4 = Some(Ipv4Cidr::new(Ipv4Addr::new(192, 0, 2, 1), 24));
    iface.ipv6 = Some(Ipv6Cidr::new(
        Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0x10, 0, 0, 0, 1]),
        64,
    ));
    iface.valid = true;
    config.interfaces[0] = iface;

    let mut tunnel = TunnelStanza::EMPTY;
    tunnel.set_name("vxlan-persist");
    tunnel.kind = TunnelKind::Vxlan;
    tunnel.vni = 120;
    tunnel.local_v4 = Some(Ipv4Addr::new(10, 0, 0, 1));
    tunnel.remote_v4 = Some(Ipv4Addr::new(10, 0, 0, 2));
    tunnel.dst_port = 4789;
    tunnel.mtu = 1450;
    tunnel.valid = true;
    config.tunnels[0] = tunnel;

    config.static_routes_v4[0] = (
        Ipv4Cidr::new(Ipv4Addr::new(172, 16, 0, 0), 12),
        Ipv4Addr::new(10, 0, 0, 2),
        LAN_PORT,
        7,
    );
    config.static_routes_v4_len = 1;
    config
}

fn run_persist_selftest() -> bool {
    let expected = build_persisted_test_config();
    if expected.validate().is_err() {
        serial_println!("[selftest] FAIL: persisted test config invalid");
        return false;
    }

    // Always validate the container codec and in-memory storage backend.
    let mut encoded = [0u8; persist::MAX_PERSISTED_BYTES];
    let encoded_len = match persist::encode_config(&expected, &mut encoded) {
        Ok(len) => len,
        Err(_) => {
            serial_println!("[selftest] FAIL: persist encode_config failed");
            return false;
        }
    };
    match persist::decode_config(&encoded[..encoded_len]) {
        Ok(decoded) if decoded == expected => {}
        _ => {
            serial_println!("[selftest] FAIL: persist decode_config mismatch");
            return false;
        }
    }
    let mut memory = MemoryConfigStorage::new();
    if persist::save_config(&mut memory, &expected).is_err() {
        serial_println!("[selftest] FAIL: persist MemoryConfigStorage save failed");
        return false;
    }
    match persist::load_config(&memory) {
        Ok(loaded) if loaded == expected => {}
        _ => {
            serial_println!("[selftest] FAIL: persist MemoryConfigStorage load mismatch");
            return false;
        }
    }

    if !storage::is_available() {
        serial_println!("[selftest] PASS: Persistent config (memory + CRC32)");
        return true;
    }

    #[cfg(feature = "interactive")]
    {
        // In interactive mode, never overwrite the user's VirtIO-Blk config
        // disk with synthetic selftest data; only verify the disk is readable.
        serial_println!("[selftest] PASS: Persistent config (VirtIO-Blk ready + CRC32)");
        return true;
    }

    #[cfg(not(feature = "interactive"))]
    {
        let mut disk = storage::VirtioBlkConfigStorage::new();
        match persist::load_config(&disk) {
            Ok(config) if config.host_name_str() == "l2rt-persisted" => {
                serial_println!(
                    "[persist] reboot-persisted config restored: host-name=l2rt-persisted"
                );
            }
            _ => {
                if persist::save_config(&mut disk, &expected).is_err() {
                    serial_println!("[selftest] FAIL: persist VirtIO-Blk save failed");
                    return false;
                }
                match persist::load_config(&disk) {
                    Ok(loaded) if loaded == expected => {}
                    _ => {
                        serial_println!("[selftest] FAIL: persist VirtIO-Blk load mismatch");
                        return false;
                    }
                }
                serial_println!(
                    "[persist] saved and verified config on VirtIO-Blk disk: host-name=l2rt-persisted"
                );
            }
        }

        serial_println!("[selftest] PASS: Persistent config (VirtIO-Blk + CRC32)");
        true
    }
}

extern "C" fn router_selftest_entry(_argument: usize) -> u64 {
    let mut ok = true;

    if run_control_plane_selftest() {
        serial_println!(
            "[selftest] PASS: control-plane IPv4/IPv6 TCP ARP/NDP LPM ICMPv4/v6 ping"
        );
    } else {
        serial_println!("[selftest] FAIL: control-plane self-test failed");
        ok = false;
    }

    if run_tunnel_vxlan_selftest() {
        serial_println!("[selftest] PASS: VXLAN (IPv4/IPv6) + EtherIP + TunnelRegistry");
    } else {
        serial_println!("[selftest] FAIL: VXLAN/EtherIP/TunnelRegistry self-test failed");
        ok = false;
    }

    if run_junos_selftest() {
        serial_println!("[selftest] PASS: Juniper JunosShell config/commit/compare");
    } else {
        serial_println!("[selftest] FAIL: Juniper JunosShell self-test failed");
        ok = false;
    }

    if run_ssh_selftest() {
        serial_println!("[selftest] PASS: SSH-2.0 sunset + RouterShell encrypted channel");
    } else {
        serial_println!("[selftest] FAIL: SSH-2.0/RouterShell self-test failed");
        ok = false;
    }

    if run_cli_selftest() {
        serial_println!("[selftest] PASS: Serial/CLI RouterShell commands");
    } else {
        serial_println!("[selftest] FAIL: Serial/CLI RouterShell command self-test failed");
        ok = false;
    }

    if run_interface_policy_selftest() {
        // PASS line emitted by the interface policy self-test itself.
    } else {
        serial_println!("[selftest] FAIL: Interface policy self-test failed");
        ok = false;
    }

    if run_persist_selftest() {
        // PASS line emitted by the persistence self-test itself.
    } else {
        serial_println!("[selftest] FAIL: Persistent config self-test failed");
        ok = false;
    }

    if ok { 1 } else { 0 }
}

pub fn run_self_tests() -> bool {
    let result = unsafe {
        l2rt_router_call_on_stack(
            router_stack_top(),
            router_selftest_entry as *const () as usize,
            0,
        )
    };
    result != 0
}

// ---------------------------------------------------------------------------
// Persistent configuration startup restore
// ---------------------------------------------------------------------------

#[cfg(feature = "interactive")]
fn restore_persisted_config(control: &mut KernelRouterControl) -> Option<JunosConfig> {
    if !storage::is_available() {
        return None;
    }
    let disk = storage::VirtioBlkConfigStorage::new();
    let config = match persist::load_config(&disk) {
        Ok(config) => config,
        Err(_) => return None,
    };
    control.apply_junos_config(&config);
    serial_println!(
        "[persist] restored config from disk: host-name={}",
        config.host_name_str()
    );
    Some(config)
}

// ---------------------------------------------------------------------------
// Interactive live event loop
// ---------------------------------------------------------------------------

#[cfg(feature = "interactive")]
mod interactive {
    use super::*;
    use crate::io::qemu_exit;
    use crate::serial;

    pub fn run() -> ! {
        unsafe {
            l2rt_router_call_on_stack(
                router_stack_top(),
                interactive_entry as *const () as usize,
                0,
            );
        }
        loop {
            unsafe {
                core::arch::asm!("cli; hlt", options(nomem, nostack));
            }
        }
    }

    extern "C" fn interactive_entry(_argument: usize) -> u64 {
        interactive_loop();
        0
    }

    fn drain_tx_to_nic(
        stack: &mut ManagementStack<'static>,
        tx_frames: &mut [PacketBuf],
        has_nic: bool,
    ) -> bool {
        if !has_nic {
            return false;
        }
        let mut activity = false;
        loop {
            let mut tx_count = 0usize;
            while tx_count < tx_frames.len()
                && stack.pop_tx_frame_into(&mut tx_frames[tx_count])
            {
                tx_count += 1;
            }
            if tx_count == 0 {
                break;
            }
            let mut sent = virtio_net::send_tx_batch(0, &tx_frames[..tx_count]);
            if sent > 0 {
                activity = true;
            }
            let mut spins = 0usize;
            while sent < tx_count && spins < 2000 {
                core::hint::spin_loop();
                sent += virtio_net::send_tx_batch(0, &tx_frames[sent..tx_count]);
                if sent > 0 {
                    activity = true;
                }
                spins += 1;
            }
            if sent < tx_count {
                break;
            }
        }
        activity
    }

    fn emit_bridge_tx(
        emitted: usize,
        bridge_tx: &[TxPacket],
        nic_total: usize,
        control: &KernelRouterControl,
    ) {
        let mut tx_refs: [&[u8]; MAX_TX_BATCH] = [&[]; MAX_TX_BATCH];
        for egress_nic in 0..nic_total {
            let mut out_n = 0usize;
            for tx in bridge_tx.iter().take(emitted) {
                let target = if tx.egress_port == control.tunnel_port_id() {
                    0usize
                } else if (tx.egress_port.0 as usize) < nic_total {
                    let port_idx = tx.egress_port.0 as usize;
                    if (control.bridge_nic_mask & (1u8 << port_idx)) == 0 {
                        continue;
                    }
                    port_idx
                } else {
                    continue;
                };
                if target == egress_nic && out_n < tx_refs.len() {
                    tx_refs[out_n] = tx.packet.as_slice();
                    out_n += 1;
                }
            }
            if out_n > 0 {
                let mut sent = virtio_net::send_tx_slices(egress_nic, &tx_refs[..out_n]);
                let mut spins = 0usize;
                while sent < out_n && spins < 20_000 {
                    core::hint::spin_loop();
                    sent += virtio_net::send_tx_slices(
                        egress_nic,
                        &tx_refs[sent..out_n],
                    );
                    spins += 1;
                }
            }
        }
    }

    fn interactive_loop() {
        let lan_mac = detect_lan_mac().unwrap_or(MacAddr::ZERO);
        MGMT_LIVE.init(StackConfig::unconfigured(lan_mac));
        if SHARED_LIVE.add_lan_port(LAN_PORT).is_err() {
            serial_println!("[live] failed to configure router ports");
            return;
        }

        let mut control = KernelRouterControl::new_live(&MGMT_LIVE, None, &SHARED_LIVE);
        let mut serial_shell = KernelShell::new(true);
        let mut ssh_shell = KernelShell::new(false);
        let restored_config = restore_persisted_config(&mut control);
        if let Some(config) = restored_config {
            serial_shell.apply_config(config);
            ssh_shell.apply_config(config);
        }
        let ra_active = MGMT_LIVE
            .with(|stack| stack.ipv6_ra_autoconf())
            .unwrap_or(false);
        if ra_active && !control.lan_disabled {
            MGMT_LIVE.with(|stack| {
                let _ = stack.send_router_solicitation();
            });
        }
        let mut serial_out = ShellOutput::new();
        let mut ssh_shell_out = ShellOutput::new();

        serial_shell.write_banner_and_prompt(&mut serial_out);
        serial::write_bytes(serial_out.as_bytes());
        serial_out.clear();

        let mut rx_frames = [PacketBuf::new(); 32];
        let mut tx_frames = [PacketBuf::new(); 32];
        let mut bridge_worker = WorkerContext::new(0, ROUTER_CONFIG.reassembly_timeout_ticks);
        let mut bridge_works = [PacketWork {
            ingress_port: PortId(0),
            packet: PacketBuf::new(),
            tick: 0,
        }; 32];
        let mut bridge_tx = [TxPacket::default(); MAX_TX_BATCH];
        let mut tcp_in = [0u8; 4096];
        let mut shell_in = [0u8; 512];
        let mut tcp_out = [0u8; 4096];
        let mut ssh_pending_tx = [0u8; 16 * 1024];
        let mut ssh_pending_len = 0usize;
        let mut ssh_pending_off = 0usize;
        let mut live_session_present = false;
        let mut ssh_shell_announced = false;
        let mut tcp_connected = false;
        let mut ssh_authenticated = false;
        let has_nic = virtio_net::nic_count() > 0;
        let mut last_rs_ms = now_ms();
        let mut last_rs_check_ms: i64 = i64::MIN;
        let mut last_underlay_refresh_ms: i64 = i64::MIN;
        let mut rs_attempts: u32 = 0;
        let mut last_poll_ms: i64 = i64::MIN;
        const IDLE_HALT_THRESHOLD: u32 = 50_000;
        let mut idle_spins = 0u32;

        loop {
            let mut had_activity = false;
            // ---- Serial console -------------------------------------------------
            loop {
                let Some(byte) = serial::try_read_byte() else {
                    break;
                };
                had_activity = true;
                let action = serial_shell.feed_bytes(
                    &[byte],
                    &mut control,
                    &mut serial_out,
                );
                if !serial_out.is_empty() {
                    serial::write_bytes(serial_out.as_bytes());
                    serial_out.clear();
                }
                match action {
                    ShellAction::Continue => {}
                    ShellAction::ExitSession => {
                        let active = serial_shell.junos.active;
                        serial_shell = KernelShell::new(true);
                        serial_shell.apply_config(active);
                        serial_shell.write_banner_and_prompt(&mut serial_out);
                        serial::write_bytes(serial_out.as_bytes());
                        serial_out.clear();
                    }
                    ShellAction::Shutdown => {
                        qemu_exit(0x10);
                        return;
                    }
                }
            }

            // ---- VirtIO-Net RX/TX + TCP transport ------------------------------
            let tick_amount = fast_tsc_to_ms(rdtsc());
            let millis = tick_amount as i64;
            let mut tcp_in_len = 0usize;

            // Poll NIC 0 before touching the management stack so EtherIP
            // underlay traffic can bypass MGMT_LIVE and smoltcp entirely.
            let rx_nic0_count = if has_nic {
                virtio_net::poll_rx_batch(0, &mut rx_frames[..])
            } else {
                0
            };
            if rx_nic0_count > 0 {
                had_activity = true;
            }

            // Periodic Router Solicitation retries (RFC 4861): if autoconf is
            // enabled but no RA-derived address exists yet (e.g. the bridge
            // link came up after boot), re-send RS with backoff.
            if has_nic && !control.lan_disabled && millis != last_rs_check_ms {
                last_rs_check_ms = millis;
                let needs_rs = MGMT_LIVE
                    .with(|stack| {
                        stack.ipv6_ra_autoconf() && stack.effective_ipv6().is_none()
                    })
                    .unwrap_or(false);
                if needs_rs {
                    let interval_ms = if rs_attempts < 5 { 4000 } else { 30000 };
                    if millis.saturating_sub(last_rs_ms) >= interval_ms {
                        let sent = MGMT_LIVE
                            .with(|stack| stack.send_router_solicitation())
                            .unwrap_or(false);
                        last_rs_ms = millis;
                        rs_attempts = rs_attempts.saturating_add(1);
                        if sent {
                            had_activity = true;
                        }
                    }
                } else {
                    rs_attempts = 0;
                }
            }

            // Classify NIC 0 frames: matching EtherIP underlay frames go
            // straight into bridge work slots; everything else stays queued
            // for the management stack.
            let mut tun_n = 0usize;
            let mut mgmt_rx_idx = [0usize; 32];
            let mut mgmt_rx_count = 0usize;
            let mut tunnel_rx_cfg = None;
            if has_nic && control.bridge_active && !control.tunnel_disabled {
                tunnel_rx_cfg = control.tunnel;
            }
            if let Some(tun_cfg) = tunnel_rx_cfg {
                for idx in 0..rx_nic0_count {
                    let frame = &rx_frames[idx];
                    let b = frame.as_slice();
                    if b.len() >= 14 + 40
                        && b[12] == 0x86
                        && b[13] == 0xDD
                        && (b[14 + 6] == 97 || b[14 + 6] == 44 || b[14 + 6] == IPPROTO_ESP)
                        && &b[14 + 8..14 + 24] == &tun_cfg.remote_ipv6.0
                        && &b[14 + 24..14 + 40] == &tun_cfg.local_ipv6.0
                    {
                        control.learn_tunnel_underlay_mac(MacAddr::new([
                            b[6], b[7], b[8], b[9], b[10], b[11],
                        ]));
                        if tun_n < bridge_works.len() {
                            bridge_works[tun_n].ingress_port = control.tunnel_port_id();
                            bridge_works[tun_n].tick = tick_amount;
                            bridge_works[tun_n].packet.copy_from_packet(frame);
                            tun_n += 1;
                        }
                    } else if mgmt_rx_count < mgmt_rx_idx.len() {
                        mgmt_rx_idx[mgmt_rx_count] = idx;
                        mgmt_rx_count += 1;
                    }
                }
            } else {
                for idx in 0..rx_nic0_count {
                    if mgmt_rx_count < mgmt_rx_idx.len() {
                        mgmt_rx_idx[mgmt_rx_count] = idx;
                        mgmt_rx_count += 1;
                    }
                }
            }

            // Process tunnel RX immediately for lowest possible latency.
            if tun_n > 0 {
                let nic_total = virtio_net::nic_count().min(virtio_net::MAX_NICS);
                let emitted = bridge_worker.process_batch(
                    &SHARED_LIVE,
                    &bridge_works[..tun_n],
                    &mut bridge_tx,
                );
                if emitted > 0 {
                    had_activity = true;
                    emit_bridge_tx(emitted, &bridge_tx, nic_total, &control);
                }
            }

            if mgmt_rx_count > 0
                || ssh_pending_off != ssh_pending_len
                || tcp_connected
                || millis != last_poll_ms
            {
                MGMT_LIVE.with(|stack| {
                    for &idx in mgmt_rx_idx.iter().take(mgmt_rx_count) {
                        let _ = stack.push_rx_frame(rx_frames[idx].as_slice(), tick_amount);
                    }
                    let _ = stack.poll(millis);
                    last_poll_ms = millis;
                    tcp_connected = stack.ssh_is_connected();
                    while tcp_in_len < tcp_in.len() {
                        let n = stack.ssh_recv(&mut tcp_in[tcp_in_len..]);
                        if n == 0 {
                            break;
                        }
                        tcp_in_len += n;
                    }
                    if ssh_pending_off < ssh_pending_len {
                        let sent =
                            stack.ssh_send(&ssh_pending_tx[ssh_pending_off..ssh_pending_len]);
                        ssh_pending_off += sent;
                        if sent > 0 {
                            let _ = stack.poll(millis);
                            last_poll_ms = millis;
                        }
                    }
                    if drain_tx_to_nic(stack, &mut tx_frames, has_nic) {
                        had_activity = true;
                    }
                });
            }
            if tcp_in_len > 0 {
                had_activity = true;
            }
            if ssh_pending_off == ssh_pending_len {
                ssh_pending_len = 0;
                ssh_pending_off = 0;
            } else if ssh_pending_off > 0 {
                ssh_pending_tx.copy_within(ssh_pending_off..ssh_pending_len, 0);
                ssh_pending_len -= ssh_pending_off;
                ssh_pending_off = 0;
            }

            // ---- Live L2 bridge data plane -------------------------------------
            if mgmt_rx_count > 0 || millis.saturating_sub(last_underlay_refresh_ms) >= 500 {
                control.refresh_tunnel_underlay_mac();
                last_underlay_refresh_ms = millis;
            }
            if has_nic && control.bridge_active {
                let nic_total = virtio_net::nic_count().min(virtio_net::MAX_NICS);
                for nic_idx in 0..nic_total {
                    if (control.bridge_nic_mask & (1u8 << nic_idx)) == 0 {
                        continue;
                    }
                    let n = if nic_idx == 0 {
                        if tunnel_rx_cfg.is_some() {
                            if mgmt_rx_count == 0 {
                                continue;
                            }
                            for i in 0..mgmt_rx_count {
                                let frame_idx = mgmt_rx_idx[i];
                                bridge_works[i].ingress_port = PortId(0);
                                bridge_works[i].tick = tick_amount;
                                bridge_works[i].packet.copy_from_packet(&rx_frames[frame_idx]);
                            }
                            mgmt_rx_count
                        } else {
                            if rx_nic0_count == 0 {
                                continue;
                            }
                            for i in 0..rx_nic0_count {
                                bridge_works[i].ingress_port = PortId(0);
                                bridge_works[i].tick = tick_amount;
                                bridge_works[i].packet.copy_from_packet(&rx_frames[i]);
                            }
                            rx_nic0_count
                        }
                    } else {
                        let count = virtio_net::poll_rx_work_batch(
                            nic_idx,
                            PortId(nic_idx as u16),
                            tick_amount,
                            &mut bridge_works[..],
                        );
                        if count > 0 {
                            had_activity = true;
                        }
                        count
                    };
                    if n == 0 {
                        continue;
                    }
                    let emitted = bridge_worker.process_batch(
                        &SHARED_LIVE,
                        &bridge_works[..n],
                        &mut bridge_tx,
                    );
                    if emitted == 0 {
                        continue;
                    }
                    had_activity = true;
                    emit_bridge_tx(emitted, &bridge_tx, nic_total, &control);
                }
            }

            // ---- SSH session lifecycle -----------------------------------------
            if !tcp_connected {
                if live_session_present {
                    SSH_LIVE_SLOT.clear();
                    live_session_present = false;
                }
                ssh_pending_len = 0;
                ssh_pending_off = 0;
                ssh_shell_out.clear();
                ssh_authenticated = false;
                ssh_shell_announced = false;
            } else if !live_session_present {
                if SSH_LIVE_SLOT.install(control.ssh_config()) {
                    live_session_present = true;
                    ssh_shell = KernelShell::new(true);
                    if let Some(config) = restored_config {
                        ssh_shell.apply_config(config);
                    }
                    ssh_shell_announced = false;
                    ssh_pending_len = 0;
                    ssh_pending_off = 0;
                } else {
                    tcp_in_len = 0;
                }
            }

            // ---- SSH engine input + field shell input --------------------------
            let mut shell_in_len = 0usize;
            let mut session_failed = false;
            let mut announce_banner = false;
            if live_session_present {
                let present = SSH_LIVE_SLOT
                    .with(|server| {
                        let mut offset = 0usize;
                        while offset < tcp_in_len {
                            match server.step_rx(&tcp_in[offset..tcp_in_len]) {
                                Ok(0) => break,
                                Ok(consumed) => offset += consumed,
                                Err(_) => {
                                    session_failed = true;
                                    break;
                                }
                            }
                        }
                        if !session_failed {
                            loop {
                                let room = shell_in.len() - shell_in_len;
                                if room == 0 {
                                    break;
                                }
                                match server.read_shell_input(&mut shell_in[shell_in_len..]) {
                                    Ok(0) => break,
                                    Ok(n) => shell_in_len += n,
                                    Err(_) => {
                                        session_failed = true;
                                        break;
                                    }
                                }
                            }
                            ssh_authenticated = server.is_authenticated();
                            if server.is_shell_open() && !ssh_shell_announced {
                                announce_banner = true;
                            }
                        }
                    })
                    .is_some();
                if !present {
                    session_failed = true;
                }
            }
            if shell_in_len > 0 {
                had_activity = true;
            }

            if session_failed {
                SSH_LIVE_SLOT.clear();
                live_session_present = false;
                ssh_authenticated = false;
                ssh_shell_announced = false;
                ssh_pending_len = 0;
                ssh_pending_off = 0;
                ssh_shell_out.clear();
                shell_in_len = 0;
                announce_banner = false;
                let _ = MGMT_LIVE.with(|stack| {
                    stack.ssh_close();
                    let _ = stack.poll(millis);
                    drain_tx_to_nic(stack, &mut tx_frames, has_nic);
                });
            }
            control.set_ssh_status(tcp_connected && live_session_present, ssh_authenticated);

            // ---- Feed RouterShell ----------------------------------------------
            if live_session_present {
                if announce_banner {
                    ssh_shell.write_banner_and_prompt(&mut ssh_shell_out);
                    ssh_shell_announced = true;
                }
                if shell_in_len > 0 {
                    let action = ssh_shell.feed_bytes(
                        &shell_in[..shell_in_len],
                        &mut control,
                        &mut ssh_shell_out,
                    );
                    match action {
                        ShellAction::Continue => {}
                        ShellAction::ExitSession => {
                            let active = ssh_shell.junos.active;
                            ssh_shell = KernelShell::new(true);
                            ssh_shell.apply_config(active);
                            SSH_LIVE_SLOT.clear();
                            live_session_present = false;
                            ssh_authenticated = false;
                            ssh_shell_announced = false;
                            ssh_pending_len = 0;
                            ssh_pending_off = 0;
                            ssh_shell_out.clear();
                            let _ = MGMT_LIVE.with(|stack| {
                                stack.ssh_close();
                                let _ = stack.poll(millis);
                                drain_tx_to_nic(stack, &mut tx_frames, has_nic);
                            });
                        }
                        ShellAction::Shutdown => {
                            qemu_exit(0x10);
                            return;
                        }
                    }
                }
            } else {
                ssh_shell_out.clear();
            }

            // ---- SSH engine output ---------------------------------------------
            if live_session_present && !session_failed {
                let present = SSH_LIVE_SLOT
                    .with(|server| {
                        if !ssh_shell_out.is_empty() {
                            // SSH clients run the local terminal in raw mode
                            // without ONLCR, so translate bare `\n` into `\r\n`
                            // while preserving existing `\r\n` pairs.
                            let mut crlf_buf = [0u8; 512];
                            let mut crlf_len = 0usize;
                            let mut prev_was_cr = false;
                            for &byte in ssh_shell_out.as_bytes() {
                                if crlf_len + 2 > crlf_buf.len() {
                                    let _ = server.write_shell_output(&crlf_buf[..crlf_len]);
                                    crlf_len = 0;
                                }
                                if byte == b'\n' && !prev_was_cr {
                                    crlf_buf[crlf_len] = b'\r';
                                    crlf_len += 1;
                                }
                                crlf_buf[crlf_len] = byte;
                                crlf_len += 1;
                                prev_was_cr = byte == b'\r';
                            }
                            if crlf_len > 0 {
                                let _ = server.write_shell_output(&crlf_buf[..crlf_len]);
                            }
                            ssh_shell_out.clear();
                        }
                        loop {
                            match server.step_tx(&mut tcp_out) {
                                Ok(0) => break,
                                Ok(count) => {
                                    if ssh_pending_len + count <= ssh_pending_tx.len() {
                                        ssh_pending_tx
                                            [ssh_pending_len..ssh_pending_len + count]
                                            .copy_from_slice(&tcp_out[..count]);
                                        ssh_pending_len += count;
                                    }
                                }
                                Err(_) => {
                                    session_failed = true;
                                    break;
                                }
                            }
                        }
                    })
                    .is_some();
                if !present {
                    session_failed = true;
                }
            }
            if session_failed {
                SSH_LIVE_SLOT.clear();
                live_session_present = false;
                ssh_authenticated = false;
                ssh_shell_announced = false;
                ssh_pending_len = 0;
                ssh_pending_off = 0;
                ssh_shell_out.clear();
                let _ = MGMT_LIVE.with(|stack| {
                    stack.ssh_close();
                    let _ = stack.poll(millis);
                    drain_tx_to_nic(stack, &mut tx_frames, has_nic);
                });
            }

            if ssh_pending_len > 0 {
                had_activity = true;
            }

            // Immediate SSH TX flush: send responses produced this iteration
            // out to the NIC in the same loop iteration instead of waiting for
            // the next iteration.
            if live_session_present && !session_failed && ssh_pending_off < ssh_pending_len {
                let flushed = MGMT_LIVE
                    .with(|stack| {
                        let sent =
                            stack.ssh_send(&ssh_pending_tx[ssh_pending_off..ssh_pending_len]);
                        ssh_pending_off += sent;
                        if sent > 0 {
                            let _ = stack.poll(millis);
                            last_poll_ms = millis;
                        }
                        tcp_connected = stack.ssh_is_connected();
                        drain_tx_to_nic(stack, &mut tx_frames, has_nic)
                    })
                    .unwrap_or(false);
                if flushed {
                    had_activity = true;
                }
                if ssh_pending_off == ssh_pending_len {
                    ssh_pending_len = 0;
                    ssh_pending_off = 0;
                } else if ssh_pending_off > 0 {
                    ssh_pending_tx.copy_within(ssh_pending_off..ssh_pending_len, 0);
                    ssh_pending_len -= ssh_pending_off;
                    ssh_pending_off = 0;
                }
            }

            if had_activity {
                idle_spins = 0;
            } else if idle_spins < IDLE_HALT_THRESHOLD {
                idle_spins += 1;
                core::hint::spin_loop();
            } else {
                crate::idt::halt_until_interrupt();
            }
        }
    }
}

#[cfg(feature = "interactive")]
pub fn run_interactive() -> ! {
    interactive::run()
}
