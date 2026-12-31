//! Interactive Router CLI Shell shared by Serial and SSH sessions.
//!
//! The shell is completely `no_std` compatible, uses fixed-size buffers only,
//! and performs no heap allocation. Hardware- or stack-specific actions are
//! accessed through the [`RouterControl`] trait so serial consoles, SSH
//! sessions, and unit tests can all drive the same command logic.

use core::fmt::{self, Write};

use crate::bridge::FdbEntry;
use crate::etherip::EtherIpTunnelConfig;
use crate::pipeline::WorkerStats;
use crate::routing::{
    ArpEntry, Ipv4Addr, Ipv4Cidr, Ipv6Cidr, NdpEntry, RouteV4, RouteV6, MAX_ARP_ENTRIES,
    MAX_IPV4_ROUTES, MAX_IPV6_ROUTES, MAX_NDP_ENTRIES, parse_ipv4, parse_ipv4_cidr, parse_ipv6,
    parse_ipv6_cidr,
};
use crate::types::{Ipv6Addr, MacAddr, PortId, RouterError};

/// Maximum number of bytes buffered for one shell output burst.
pub const SHELL_OUTPUT_CAPACITY: usize = 4096;

/// Capacity of the interactive shell line editing buffer.
pub const SHELL_LINE_CAPACITY: usize = 256;
const LINE_CAPACITY: usize = SHELL_LINE_CAPACITY;
const HISTORY_CAPACITY: usize = 16;
const DEFAULT_PING_COUNT: u16 = 4;
const MAX_PING_COUNT: u16 = 16;
const DEFAULT_BENCH_PACKETS: usize = 1000;
const MAX_INTERFACES: usize = 32;
const MAX_WORKER_STATS: usize = 64;

/// Fixed-capacity output buffer for the interactive shell.
pub struct ShellOutput {
    buf: [u8; SHELL_OUTPUT_CAPACITY],
    len: usize,
}

impl ShellOutput {
    /// Create an empty output buffer.
    #[inline]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; SHELL_OUTPUT_CAPACITY],
            len: 0,
        }
    }

    /// Discard all buffered bytes.
    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// View the buffered bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// View the buffered output as UTF-8 text.
    ///
    /// Only complete UTF-8 characters are copied, so the contents are always
    /// valid UTF-8.
    #[inline]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    /// Whether no output has been buffered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of buffered bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }
}

impl Default for ShellOutput {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ShellOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellOutput")
            .field("len", &self.len)
            .field("text", &self.as_str())
            .finish()
    }
}

impl fmt::Write for ShellOutput {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let remaining = SHELL_OUTPUT_CAPACITY - self.len;
        if remaining == 0 || s.is_empty() {
            return Ok(());
        }
        let max = remaining.min(s.len());
        let mut copy_len = max;
        // Avoid splitting a multi-byte UTF-8 character at the buffer edge.
        while copy_len > 0 && !s.is_char_boundary(copy_len) {
            copy_len -= 1;
        }
        self.buf[self.len..self.len + copy_len].copy_from_slice(&s.as_bytes()[..copy_len]);
        self.len += copy_len;
        Ok(())
    }
}

/// Result of feeding one byte to the line editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEvent {
    None,
    Submit,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscState {
    Normal,
    Esc,
    Csi,
    CsiParam(u8),
    Ss3,
}

/// Fixed-capacity line editor with cursor motion, editing, and history.
pub struct LineEditor {
    buf: [u8; SHELL_LINE_CAPACITY],
    len: usize,
    cursor: usize,
    history: [[u8; SHELL_LINE_CAPACITY]; HISTORY_CAPACITY],
    history_lens: [usize; HISTORY_CAPACITY],
    history_count: usize,
    history_pos: Option<usize>,
    saved_buf: [u8; SHELL_LINE_CAPACITY],
    saved_len: usize,
    esc_state: EscState,
    skip_lf: bool,
}

impl LineEditor {
    /// Create an empty line editor.
    pub const fn new() -> Self {
        Self {
            buf: [0u8; SHELL_LINE_CAPACITY],
            len: 0,
            cursor: 0,
            history: [[0u8; SHELL_LINE_CAPACITY]; HISTORY_CAPACITY],
            history_lens: [0usize; HISTORY_CAPACITY],
            history_count: 0,
            history_pos: None,
            saved_buf: [0u8; SHELL_LINE_CAPACITY],
            saved_len: 0,
            esc_state: EscState::Normal,
            skip_lf: false,
        }
    }

    fn move_cursor_left(&self, n: usize, echo: bool, out: &mut ShellOutput) {
        if !echo || n == 0 {
            return;
        }
        if n == 1 {
            let _ = out.write_str("\x1b[D");
        } else {
            let _ = write!(out, "\x1b[{}D", n);
        }
    }

    fn move_cursor_right(&self, n: usize, echo: bool, out: &mut ShellOutput) {
        if !echo || n == 0 {
            return;
        }
        if n == 1 {
            let _ = out.write_str("\x1b[C");
        } else {
            let _ = write!(out, "\x1b[{}C", n);
        }
    }

    fn home(&mut self, echo: bool, out: &mut ShellOutput) {
        if self.cursor > 0 {
            let n = self.cursor;
            self.move_cursor_left(n, echo, out);
            self.cursor = 0;
        }
    }

    fn end(&mut self, echo: bool, out: &mut ShellOutput) {
        if self.cursor < self.len {
            let n = self.len - self.cursor;
            self.move_cursor_right(n, echo, out);
            self.cursor = self.len;
        }
    }

    fn move_left(&mut self, echo: bool, out: &mut ShellOutput) {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.move_cursor_left(1, echo, out);
        }
    }

    fn move_right(&mut self, echo: bool, out: &mut ShellOutput) {
        if self.cursor < self.len {
            self.cursor += 1;
            self.move_cursor_right(1, echo, out);
        }
    }

    fn insert_byte(&mut self, byte: u8, echo: bool, out: &mut ShellOutput) {
        if self.len >= SHELL_LINE_CAPACITY {
            return;
        }
        if self.cursor == self.len {
            self.buf[self.len] = byte;
            self.len += 1;
            self.cursor += 1;
            if echo {
                let _ = out.write_char(byte as char);
            }
        } else {
            self.buf.copy_within(self.cursor..self.len, self.cursor + 1);
            self.buf[self.cursor] = byte;
            self.len += 1;
            self.cursor += 1;
            if echo {
                let text = core::str::from_utf8(&self.buf[self.cursor - 1..self.len]).unwrap_or("");
                let _ = out.write_str(text);
                let n = self.len - self.cursor;
                if n > 0 {
                    let _ = write!(out, "\x1b[{}D", n);
                }
            }
        }
    }

    fn backspace(&mut self, echo: bool, out: &mut ShellOutput) {
        if self.cursor == 0 {
            return;
        }
        if self.cursor == self.len {
            self.len -= 1;
            self.cursor -= 1;
            if echo {
                let _ = out.write_str("\x08 \x08");
            }
        } else {
            self.buf.copy_within(self.cursor..self.len, self.cursor - 1);
            self.len -= 1;
            self.cursor -= 1;
            if echo {
                let _ = out.write_str("\x08");
                let text = core::str::from_utf8(&self.buf[self.cursor..self.len]).unwrap_or("");
                let _ = out.write_str(text);
                let _ = out.write_str(" ");
                let n = self.len - self.cursor + 1;
                let _ = write!(out, "\x1b[{}D", n);
            }
        }
    }

    fn delete_at_cursor(&mut self, echo: bool, out: &mut ShellOutput) {
        if self.cursor >= self.len {
            return;
        }
        self.buf.copy_within(self.cursor + 1..self.len, self.cursor);
        self.len -= 1;
        if echo {
            let text = core::str::from_utf8(&self.buf[self.cursor..self.len]).unwrap_or("");
            let _ = out.write_str(text);
            let _ = out.write_str(" ");
            let n = self.len - self.cursor + 1;
            let _ = write!(out, "\x1b[{}D", n);
        }
    }

    fn replace_line(
        &mut self,
        new_buf: &[u8; SHELL_LINE_CAPACITY],
        new_len: usize,
        echo: bool,
        out: &mut ShellOutput,
    ) {
        let old_len = self.len;
        if echo {
            if self.cursor > 0 {
                let n = self.cursor;
                self.move_cursor_left(n, echo, out);
            }
            let text = core::str::from_utf8(&new_buf[..new_len]).unwrap_or("");
            let _ = out.write_str(text);
            if old_len > new_len {
                let _ = out.write_str("\x1b[K");
            }
        }
        self.buf[..new_len].copy_from_slice(&new_buf[..new_len]);
        self.len = new_len;
        self.cursor = new_len;
    }

    fn history_prev(&mut self, echo: bool, out: &mut ShellOutput) {
        if self.history_count == 0 {
            return;
        }
        let new_pos = match self.history_pos {
            None => {
                self.saved_buf[..self.len].copy_from_slice(&self.buf[..self.len]);
                self.saved_len = self.len;
                self.history_count - 1
            }
            Some(0) => return,
            Some(pos) => pos - 1,
        };
        self.history_pos = Some(new_pos);
        let new_buf = self.history[new_pos];
        let new_len = self.history_lens[new_pos].min(SHELL_LINE_CAPACITY);
        self.replace_line(&new_buf, new_len, echo, out);
    }

    fn history_next(&mut self, echo: bool, out: &mut ShellOutput) {
        let Some(pos) = self.history_pos else {
            return;
        };
        if pos + 1 < self.history_count {
            let new_pos = pos + 1;
            self.history_pos = Some(new_pos);
            let new_buf = self.history[new_pos];
            let new_len = self.history_lens[new_pos].min(SHELL_LINE_CAPACITY);
            self.replace_line(&new_buf, new_len, echo, out);
        } else {
            self.history_pos = None;
            let saved_buf = self.saved_buf;
            let saved_len = self.saved_len.min(SHELL_LINE_CAPACITY);
            self.replace_line(&saved_buf, saved_len, echo, out);
        }
    }

    /// Feed one raw terminal byte into the editor.
    pub fn feed_byte(&mut self, byte: u8, echo: bool, out: &mut ShellOutput) -> LineEvent {
        if byte == b'\n' && self.skip_lf {
            self.skip_lf = false;
            return LineEvent::None;
        }
        self.skip_lf = false;

        match self.esc_state {
            EscState::Normal => {
                match byte {
                    0x1B => {
                        self.esc_state = EscState::Esc;
                    }
                    b'\r' | b'\n' => {
                        if echo {
                            let _ = out.write_str("\r\n");
                        }
                        if byte == b'\r' {
                            self.skip_lf = true;
                        }
                        return LineEvent::Submit;
                    }
                    0x03 => {
                        self.clear_line();
                        if echo {
                            let _ = out.write_str("^C\r\n");
                        }
                        return LineEvent::Cancel;
                    }
                    0x01 => self.home(echo, out),
                    0x05 => self.end(echo, out),
                    0x08 | 0x7F => self.backspace(echo, out),
                    0x20..=0x7E => self.insert_byte(byte, echo, out),
                    _ => {}
                }
                LineEvent::None
            }
            EscState::Esc => {
                self.esc_state = match byte {
                    b'[' => EscState::Csi,
                    b'O' => EscState::Ss3,
                    _ => EscState::Normal,
                };
                LineEvent::None
            }
            EscState::Csi => {
                match byte {
                    b'A' => {
                        self.esc_state = EscState::Normal;
                        self.history_prev(echo, out);
                    }
                    b'B' => {
                        self.esc_state = EscState::Normal;
                        self.history_next(echo, out);
                    }
                    b'C' => {
                        self.esc_state = EscState::Normal;
                        self.move_right(echo, out);
                    }
                    b'D' => {
                        self.esc_state = EscState::Normal;
                        self.move_left(echo, out);
                    }
                    b'H' => {
                        self.esc_state = EscState::Normal;
                        self.home(echo, out);
                    }
                    b'F' => {
                        self.esc_state = EscState::Normal;
                        self.end(echo, out);
                    }
                    b'0'..=b'9' => {
                        self.esc_state = EscState::CsiParam(byte - b'0');
                    }
                    _ => {
                        self.esc_state = EscState::Normal;
                    }
                }
                LineEvent::None
            }
            EscState::CsiParam(p) => {
                match byte {
                    b'0'..=b'9' => {
                        self.esc_state = EscState::CsiParam(
                            p.saturating_mul(10).saturating_add(byte - b'0'),
                        );
                    }
                    b'~' => {
                        self.esc_state = EscState::Normal;
                        match p {
                            3 => self.delete_at_cursor(echo, out),
                            1 | 7 => self.home(echo, out),
                            4 | 8 => self.end(echo, out),
                            _ => {}
                        }
                    }
                    b';' | b'?' => {
                        // Ignore intermediate CSI parameters until the final byte.
                    }
                    0x40..=0x7E => {
                        self.esc_state = EscState::Normal;
                    }
                    _ => {
                        self.esc_state = EscState::Normal;
                    }
                }
                LineEvent::None
            }
            EscState::Ss3 => {
                self.esc_state = EscState::Normal;
                match byte {
                    b'A' => self.history_prev(echo, out),
                    b'B' => self.history_next(echo, out),
                    b'C' => self.move_right(echo, out),
                    b'D' => self.move_left(echo, out),
                    b'H' => self.home(echo, out),
                    b'F' => self.end(echo, out),
                    _ => {}
                }
                LineEvent::None
            }
        }
    }

    /// Copy the completed line into `dst`, record it in history, and reset.
    pub fn take_line(&mut self, dst: &mut [u8; SHELL_LINE_CAPACITY]) -> usize {
        let len = self.len.min(SHELL_LINE_CAPACITY);
        dst[..len].copy_from_slice(&self.buf[..len]);
        if len > 0 {
            let duplicate = self.history_count > 0
                && self.history_lens[self.history_count - 1] == len
                && self.history[self.history_count - 1][..len] == self.buf[..len];
            if !duplicate {
                if self.history_count < HISTORY_CAPACITY {
                    let idx = self.history_count;
                    self.history[idx][..len].copy_from_slice(&self.buf[..len]);
                    self.history_lens[idx] = len;
                    self.history_count += 1;
                } else {
                    self.history.copy_within(1..HISTORY_CAPACITY, 0);
                    self.history_lens.copy_within(1..HISTORY_CAPACITY, 0);
                    let idx = HISTORY_CAPACITY - 1;
                    self.history[idx][..len].copy_from_slice(&self.buf[..len]);
                    self.history_lens[idx] = len;
                }
            }
        }
        self.len = 0;
        self.cursor = 0;
        self.history_pos = None;
        self.esc_state = EscState::Normal;
        len
    }

    /// Discard the current editing buffer.
    pub fn clear_line(&mut self) {
        self.len = 0;
        self.cursor = 0;
        self.history_pos = None;
        self.esc_state = EscState::Normal;
    }
}

impl Default for LineEditor {
    fn default() -> Self {
        Self::new()
    }
}

/// Snapshot of router system status for the `show status` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SystemStatus {
    pub online_cores: usize,
    pub uptime_ticks: u64,
    pub nic_count: usize,
    pub ssh_connected: bool,
    pub ssh_authenticated: bool,
}

/// Administrative and configuration state of a router interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InterfaceState {
    #[default]
    Unconfigured,
    Enabled,
    Disabled,
}

impl InterfaceState {
    #[inline]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
        }
    }
}

/// Description of a router interface/port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InterfaceInfo {
    pub port: PortId,
    pub is_tunnel: bool,
    pub state: InterfaceState,
    pub mac: MacAddr,
    pub ipv4: Option<Ipv4Cidr>,
    pub ipv6: Option<Ipv6Cidr>,
    pub ipv6_ra: bool,
    pub underlay_ipv6: Option<Ipv6Addr>,
}

/// Snapshot of the active IPsec security association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpsecStatusInfo {
    pub spi_out: u32,
    pub spi_in: u32,
    pub local_ipv6: Ipv6Addr,
    pub remote_ipv6: Ipv6Addr,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub auth_failures: u64,
    pub replay_drops: u64,
}

/// Control interface implemented by serial, SSH, and test backends.
pub trait RouterControl {
    fn status(&self) -> SystemStatus;
    fn ipsec_status(&self) -> Option<IpsecStatusInfo> {
        None
    }
    fn interfaces(&self, out: &mut [InterfaceInfo]) -> usize;
    fn fdb_snapshot(&self, out: &mut [FdbEntry]) -> usize;
    fn arp_snapshot(&self, out: &mut [ArpEntry]) -> usize;
    fn ndp_snapshot(&self, out: &mut [NdpEntry]) -> usize;
    fn routes_v4_snapshot(&self, out: &mut [RouteV4]) -> usize;
    fn routes_v6_snapshot(&self, out: &mut [RouteV6]) -> usize;
    fn add_route_v4(
        &mut self,
        dest: Ipv4Cidr,
        next_hop: Option<Ipv4Addr>,
        port: PortId,
        metric: u16,
    ) -> Result<(), RouterError>;
    fn del_route_v4(&mut self, dest: Ipv4Cidr) -> bool;
    fn add_route_v6(
        &mut self,
        dest: Ipv6Cidr,
        next_hop: Option<Ipv6Addr>,
        port: PortId,
        metric: u16,
    ) -> Result<(), RouterError>;
    fn del_route_v6(&mut self, dest: Ipv6Cidr) -> bool;
    fn tunnel_config(&self) -> Option<(PortId, EtherIpTunnelConfig, usize, u16)>;
    fn worker_stats(&self, out: &mut [WorkerStats]) -> usize;
    fn ping_v4(&mut self, dst: Ipv4Addr, count: u16, out: &mut dyn fmt::Write);
    fn ping_v6(&mut self, dst: Ipv6Addr, count: u16, out: &mut dyn fmt::Write);
    fn run_bench(&mut self, packets: usize, out: &mut dyn fmt::Write);
}

/// Action requested by the interactive shell after processing input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellAction {
    Continue,
    ExitSession,
    Shutdown,
}

/// Interactive router CLI state machine.
pub struct RouterShell {
    editor: LineEditor,
    /// Whether printable command input is echoed back to the output.
    pub echo: bool,
    /// Prompt written before each command line.
    pub prompt: &'static str,
}

impl RouterShell {
    /// Create a new shell state machine.
    pub fn new(echo: bool) -> Self {
        Self {
            editor: LineEditor::new(),
            echo,
            prompt: "l2rt> ",
        }
    }

    /// Write the startup banner followed by the initial prompt.
    pub fn write_banner_and_prompt(&self, out: &mut ShellOutput) {
        let _ = writeln!(out, "l2rt router shell");
        let _ = write!(out, "{}", self.prompt);
    }

    /// Feed raw terminal/session bytes through the line editor.
    pub fn feed_bytes(
        &mut self,
        input: &[u8],
        ctrl: &mut dyn RouterControl,
        out: &mut ShellOutput,
    ) -> ShellAction {
        let mut line = [0u8; LINE_CAPACITY];
        for &byte in input {
            match self.editor.feed_byte(byte, self.echo, out) {
                LineEvent::None => {}
                LineEvent::Submit => {
                    let len = self.editor.take_line(&mut line);
                    let line_str = core::str::from_utf8(&line[..len]).unwrap_or("");
                    let action = self.execute_line(line_str, ctrl, out);
                    if action != ShellAction::Continue {
                        return action;
                    }
                    let _ = out.write_str(self.prompt);
                }
                LineEvent::Cancel => {
                    let _ = out.write_str(self.prompt);
                }
            }
        }
        ShellAction::Continue
    }

    /// Execute one complete command line.
    pub fn execute_line(
        &mut self,
        line: &str,
        ctrl: &mut dyn RouterControl,
        out: &mut ShellOutput,
    ) -> ShellAction {
        let mut tokens = line.split_whitespace();
        let Some(command) = tokens.next() else {
            return ShellAction::Continue;
        };

        if command.eq_ignore_ascii_case("help") || command == "?" {
            let _ = cmd_help(out);
        } else if command.eq_ignore_ascii_case("show") {
            let sub = tokens.next();
            let _ = match sub {
                Some(s) if s.eq_ignore_ascii_case("status") => cmd_status(ctrl, out),
                Some(s)
                    if s.eq_ignore_ascii_case("interfaces") || s.eq_ignore_ascii_case("if") =>
                {
                    cmd_interfaces(ctrl, out)
                }
                Some(s) if s.eq_ignore_ascii_case("mac") => cmd_mac(ctrl, out),
                Some(s) if s.eq_ignore_ascii_case("arp") => cmd_arp(ctrl, out),
                Some(s) if s.eq_ignore_ascii_case("ndp") => cmd_ndp(ctrl, out),
                Some(s) if s.eq_ignore_ascii_case("route") => cmd_routes(ctrl, out),
                Some(s) => writeln!(out, "Unknown show subcommand: {}", s),
                None => writeln!(out, "Usage: show <status|interfaces|mac|arp|ndp|route>"),
            };
        } else if command.eq_ignore_ascii_case("route") {
            let sub = tokens.next();
            let _ = match sub {
                Some(s) if s.eq_ignore_ascii_case("add") => {
                    cmd_route_add(&mut tokens, ctrl, out)
                }
                Some(s) if s.eq_ignore_ascii_case("del") => {
                    cmd_route_del(&mut tokens, ctrl, out)
                }
                Some(s) => writeln!(out, "Unknown route subcommand: {}", s),
                None => writeln!(out, "Usage: route <add|del> <cidr> ..."),
            };
        } else if command.eq_ignore_ascii_case("tunnel") {
            let sub = tokens.next();
            let _ = match sub {
                Some(s) if s.eq_ignore_ascii_case("show") => cmd_tunnel(ctrl, out),
                Some(s) => writeln!(out, "Unknown tunnel subcommand: {}", s),
                None => writeln!(out, "Usage: tunnel show"),
            };
        } else if command.eq_ignore_ascii_case("ping") {
            let _ = cmd_ping(&mut tokens, ctrl, out);
        } else if command.eq_ignore_ascii_case("stats") {
            let _ = cmd_stats(ctrl, out);
        } else if command.eq_ignore_ascii_case("bench") {
            let _ = cmd_bench(&mut tokens, ctrl, out);
        } else if command.eq_ignore_ascii_case("exit") || command.eq_ignore_ascii_case("quit") {
            let _ = writeln!(out, "Goodbye.");
            return ShellAction::ExitSession;
        } else if command.eq_ignore_ascii_case("shutdown")
            || command.eq_ignore_ascii_case("poweroff")
        {
            let _ = writeln!(out, "Shutting down...");
            return ShellAction::Shutdown;
        } else {
            let _ = writeln!(
                out,
                "Unknown command: {} (type 'help' for available commands)",
                command
            );
        }

        ShellAction::Continue
    }
}

impl Default for RouterShell {
    fn default() -> Self {
        Self::new(true)
    }
}

fn write_mac(out: &mut dyn Write, mac: MacAddr) -> fmt::Result {
    write!(
        out,
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac.0[0], mac.0[1], mac.0[2], mac.0[3], mac.0[4], mac.0[5]
    )
}

fn cmd_help(out: &mut ShellOutput) -> fmt::Result {
    write!(
        out,
        "Commands:\n\
         \x20 help, ?                       Show this help\n\
         \x20 show status                   Show system status\n\
         \x20 show interfaces | show if     Show network interfaces\n\
         \x20 show mac                      Show MAC address table\n\
         \x20 show arp                      Show ARP cache\n\
         \x20 show ndp                      Show NDP cache\n\
         \x20 show route                    Show routing tables\n\
         \x20 route add <cidr> [via <gw>] [dev <port>] [metric <n>]\n\
         \x20 route del <cidr>\n\
         \x20 tunnel show                   Show EtherIP tunnel configuration\n\
         \x20 ping <ipv4|ipv6> [count]      Send ICMP echo requests\n\
         \x20 stats                         Show worker statistics\n\
         \x20 bench [packets]               Run packet benchmark\n\
         \x20 exit | quit                   Close session\n\
         \x20 shutdown | poweroff           Shut down router\n"
    )
}

fn cmd_status(ctrl: &dyn RouterControl, out: &mut ShellOutput) -> fmt::Result {
    let status = ctrl.status();
    write!(
        out,
        "Online cores: {}\n\
         Uptime ticks: {}\n\
         NIC count: {}\n\
         SSH connected: {}\n\
         SSH authenticated: {}\n",
        status.online_cores,
        status.uptime_ticks,
        status.nic_count,
        status.ssh_connected,
        status.ssh_authenticated
    )
}

fn cmd_interfaces(ctrl: &dyn RouterControl, out: &mut ShellOutput) -> fmt::Result {
    let mut infos = [InterfaceInfo::default(); MAX_INTERFACES];
    let count = ctrl.interfaces(&mut infos).min(infos.len());
    if count == 0 {
        return writeln!(out, "No interfaces.");
    }
    for info in infos.iter().take(count) {
        let kind = if info.is_tunnel { "tunnel" } else { "lan" };
        write!(
            out,
            "Port {} ({}) [{}]: mac ",
            info.port.0,
            kind,
            info.state.as_str()
        )?;
        if info.mac.is_zero() {
            write!(out, "-")?;
        } else {
            write_mac(out, info.mac)?;
        }
        write!(out, " ipv4 ")?;
        match info.ipv4 {
            Some(cidr) => write!(out, "{}", cidr)?,
            None => write!(out, "-")?,
        }
        write!(out, " ipv6 ")?;
        match info.ipv6 {
            Some(cidr) => write!(out, "{}", cidr)?,
            None => write!(out, "-")?,
        }
        if info.ipv6_ra {
            write!(out, " (ra)")?;
        }
        if info.is_tunnel {
            write!(out, " underlay ")?;
            match info.underlay_ipv6 {
                Some(addr) => write!(out, "{}", addr)?,
                None => write!(out, "-")?,
            }
        }
        writeln!(out)?;
    }
    Ok(())
}

const EMPTY_FDB: FdbEntry = FdbEntry {
    mac: MacAddr::ZERO,
    port: PortId(0),
    last_seen_tick: 0,
    valid: false,
};

const MAX_DISPLAY_FDB_ENTRIES: usize = 64;

fn cmd_mac(ctrl: &dyn RouterControl, out: &mut ShellOutput) -> fmt::Result {
    let mut entries = [EMPTY_FDB; MAX_DISPLAY_FDB_ENTRIES];
    let count = ctrl.fdb_snapshot(&mut entries).min(entries.len());
    if count == 0 {
        return writeln!(out, "No MAC entries.");
    }
    for entry in entries.iter().take(count) {
        write!(out, "MAC ")?;
        write_mac(out, entry.mac)?;
        writeln!(
            out,
            " port {} age {} ticks",
            entry.port.0, entry.last_seen_tick
        )?;
    }
    Ok(())
}

fn cmd_arp(ctrl: &dyn RouterControl, out: &mut ShellOutput) -> fmt::Result {
    let mut entries = [ArpEntry::EMPTY; MAX_ARP_ENTRIES];
    let count = ctrl.arp_snapshot(&mut entries).min(entries.len());
    if count == 0 {
        return writeln!(out, "No ARP entries.");
    }
    for entry in entries.iter().take(count) {
        write!(out, "{} -> ", entry.ip)?;
        write_mac(out, entry.mac)?;
        writeln!(out, " age {} ticks", entry.last_seen_tick)?;
    }
    Ok(())
}

fn cmd_ndp(ctrl: &dyn RouterControl, out: &mut ShellOutput) -> fmt::Result {
    let mut entries = [NdpEntry::EMPTY; MAX_NDP_ENTRIES];
    let count = ctrl.ndp_snapshot(&mut entries).min(entries.len());
    if count == 0 {
        return writeln!(out, "No NDP entries.");
    }
    for entry in entries.iter().take(count) {
        write!(out, "{} -> ", entry.ip)?;
        write_mac(out, entry.mac)?;
        writeln!(out, " age {} ticks", entry.last_seen_tick)?;
    }
    Ok(())
}

fn cmd_routes(ctrl: &dyn RouterControl, out: &mut ShellOutput) -> fmt::Result {
    let mut v4 = [RouteV4::EMPTY; MAX_IPV4_ROUTES];
    let count4 = ctrl.routes_v4_snapshot(&mut v4).min(v4.len());
    let mut v6 = [RouteV6::EMPTY; MAX_IPV6_ROUTES];
    let count6 = ctrl.routes_v6_snapshot(&mut v6).min(v6.len());

    if count4 == 0 && count6 == 0 {
        return writeln!(out, "No routes.");
    }

    if count4 > 0 {
        writeln!(out, "IPv4 routes:")?;
        for route in v4.iter().take(count4) {
            write!(out, "  {}", route.dest)?;
            if let Some(gateway) = route.next_hop {
                write!(out, " via {}", gateway)?;
            } else {
                write!(out, " via connected")?;
            }
            writeln!(
                out,
                " dev {} metric {}",
                route.port.0, route.metric
            )?;
        }
    }
    if count6 > 0 {
        writeln!(out, "IPv6 routes:")?;
        for route in v6.iter().take(count6) {
            write!(out, "  {}", route.dest)?;
            if let Some(gateway) = route.next_hop {
                write!(out, " via {}", gateway)?;
            } else {
                write!(out, " via connected")?;
            }
            writeln!(
                out,
                " dev {} metric {}",
                route.port.0, route.metric
            )?;
        }
    }
    Ok(())
}

fn cmd_route_add<'a, I: Iterator<Item = &'a str>>(
    tokens: &mut I,
    ctrl: &mut dyn RouterControl,
    out: &mut ShellOutput,
) -> fmt::Result {
    let Some(cidr_str) = tokens.next() else {
        return writeln!(
            out,
            "Usage: route add <cidr> [via <gw>] [dev <port>] [metric <n>]"
        );
    };

    if cidr_str.contains(':') {
        let Some(dest) = parse_ipv6_cidr(cidr_str) else {
            return writeln!(out, "Invalid IPv6 CIDR: {}", cidr_str);
        };
        let mut next_hop = None;
        let mut port = PortId(0);
        let mut metric = 0u16;
        while let Some(token) = tokens.next() {
            if token.eq_ignore_ascii_case("via") {
                let Some(value) = tokens.next() else {
                    return writeln!(out, "Missing gateway after 'via'");
                };
                let Some(gateway) = parse_ipv6(value) else {
                    return writeln!(out, "Invalid IPv6 gateway: {}", value);
                };
                next_hop = Some(gateway);
            } else if token.eq_ignore_ascii_case("dev") {
                let Some(value) = tokens.next() else {
                    return writeln!(out, "Missing port after 'dev'");
                };
                let Ok(id) = value.parse::<u16>() else {
                    return writeln!(out, "Invalid port id: {}", value);
                };
                port = PortId(id);
            } else if token.eq_ignore_ascii_case("metric") {
                let Some(value) = tokens.next() else {
                    return writeln!(out, "Missing metric value");
                };
                let Ok(value) = value.parse::<u16>() else {
                    return writeln!(out, "Invalid metric: {}", value);
                };
                metric = value;
            } else {
                return writeln!(out, "Unknown route option: {}", token);
            }
        }
        match ctrl.add_route_v6(dest, next_hop, port, metric) {
            Ok(()) => writeln!(out, "Added IPv6 route {}", dest),
            Err(error) => writeln!(out, "Failed to add IPv6 route {}: {:?}", dest, error),
        }
    } else {
        let Some(dest) = parse_ipv4_cidr(cidr_str) else {
            return writeln!(out, "Invalid IPv4 CIDR: {}", cidr_str);
        };
        let mut next_hop = None;
        let mut port = PortId(0);
        let mut metric = 0u16;
        while let Some(token) = tokens.next() {
            if token.eq_ignore_ascii_case("via") {
                let Some(value) = tokens.next() else {
                    return writeln!(out, "Missing gateway after 'via'");
                };
                let Some(gateway) = parse_ipv4(value) else {
                    return writeln!(out, "Invalid IPv4 gateway: {}", value);
                };
                next_hop = Some(gateway);
            } else if token.eq_ignore_ascii_case("dev") {
                let Some(value) = tokens.next() else {
                    return writeln!(out, "Missing port after 'dev'");
                };
                let Ok(id) = value.parse::<u16>() else {
                    return writeln!(out, "Invalid port id: {}", value);
                };
                port = PortId(id);
            } else if token.eq_ignore_ascii_case("metric") {
                let Some(value) = tokens.next() else {
                    return writeln!(out, "Missing metric value");
                };
                let Ok(value) = value.parse::<u16>() else {
                    return writeln!(out, "Invalid metric: {}", value);
                };
                metric = value;
            } else {
                return writeln!(out, "Unknown route option: {}", token);
            }
        }
        match ctrl.add_route_v4(dest, next_hop, port, metric) {
            Ok(()) => writeln!(out, "Added IPv4 route {}", dest),
            Err(error) => writeln!(out, "Failed to add IPv4 route {}: {:?}", dest, error),
        }
    }
}

fn cmd_route_del<'a, I: Iterator<Item = &'a str>>(
    tokens: &mut I,
    ctrl: &mut dyn RouterControl,
    out: &mut ShellOutput,
) -> fmt::Result {
    let Some(cidr_str) = tokens.next() else {
        return writeln!(out, "Usage: route del <cidr>");
    };
    if cidr_str.contains(':') {
        let Some(dest) = parse_ipv6_cidr(cidr_str) else {
            return writeln!(out, "Invalid IPv6 CIDR: {}", cidr_str);
        };
        if ctrl.del_route_v6(dest) {
            writeln!(out, "Deleted IPv6 route {}", dest)
        } else {
            writeln!(out, "IPv6 route not found: {}", dest)
        }
    } else {
        let Some(dest) = parse_ipv4_cidr(cidr_str) else {
            return writeln!(out, "Invalid IPv4 CIDR: {}", cidr_str);
        };
        if ctrl.del_route_v4(dest) {
            writeln!(out, "Deleted IPv4 route {}", dest)
        } else {
            writeln!(out, "IPv4 route not found: {}", dest)
        }
    }
}

fn cmd_tunnel(ctrl: &dyn RouterControl, out: &mut ShellOutput) -> fmt::Result {
    let Some((port, config, tunnel_mtu, max_mss)) = ctrl.tunnel_config() else {
        return writeln!(out, "No tunnel configured.");
    };
    writeln!(out, "Tunnel port {}", port.0)?;
    writeln!(
        out,
        "  underlay local {} remote {}",
        config.local_ipv6, config.remote_ipv6
    )?;
    write!(out, "  local mac ")?;
    write_mac(out, config.local_mac)?;
    write!(out, " remote mac ")?;
    write_mac(out, config.remote_mac)?;
    writeln!(out)?;
    writeln!(
        out,
        "  hop_limit {} traffic_class {} flow_label {}",
        config.hop_limit, config.traffic_class, config.flow_label
    )?;
    writeln!(out, "  tunnel_mtu {} max_mss {}", tunnel_mtu, max_mss)
}

fn cmd_ping<'a, I: Iterator<Item = &'a str>>(
    tokens: &mut I,
    ctrl: &mut dyn RouterControl,
    out: &mut ShellOutput,
) -> fmt::Result {
    let Some(addr_str) = tokens.next() else {
        return writeln!(out, "Usage: ping <ipv4|ipv6> [count]");
    };
    let count = match tokens.next() {
        Some(value) => match value.parse::<u16>() {
            Ok(count) => count,
            Err(_) => return writeln!(out, "Invalid ping count: {}", value),
        },
        None => DEFAULT_PING_COUNT,
    };
    let count = count.min(MAX_PING_COUNT);

    if addr_str.contains(':') {
        let Some(dst) = parse_ipv6(addr_str) else {
            return writeln!(out, "Invalid IPv6 address: {}", addr_str);
        };
        ctrl.ping_v6(dst, count, out);
    } else {
        let Some(dst) = parse_ipv4(addr_str) else {
            return writeln!(out, "Invalid IPv4 address: {}", addr_str);
        };
        ctrl.ping_v4(dst, count, out);
    }
    Ok(())
}

fn cmd_stats(ctrl: &dyn RouterControl, out: &mut ShellOutput) -> fmt::Result {
    let mut stats = [WorkerStats::default(); MAX_WORKER_STATS];
    let count = ctrl.worker_stats(&mut stats).min(stats.len());
    if count == 0 {
        return writeln!(out, "No worker statistics.");
    }
    for (index, stat) in stats.iter().take(count).enumerate() {
        writeln!(
            out,
            "Worker {}: rx={} tx={} encapsulated={} decapsulated={} fragmented={} reassembled={} mss_clamped={} dropped={}",
            index,
            stat.rx_packets,
            stat.tx_packets,
            stat.encapsulated,
            stat.decapsulated,
            stat.fragmented,
            stat.reassembled,
            stat.mss_clamped,
            stat.dropped
        )?;
    }
    Ok(())
}

fn cmd_bench<'a, I: Iterator<Item = &'a str>>(
    tokens: &mut I,
    ctrl: &mut dyn RouterControl,
    out: &mut ShellOutput,
) -> fmt::Result {
    let packets = match tokens.next() {
        Some(value) => match value.parse::<usize>() {
            Ok(packets) => packets,
            Err(_) => return writeln!(out, "Invalid packet count: {}", value),
        },
        None => DEFAULT_BENCH_PACKETS,
    };
    ctrl.run_bench(packets, out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etherip::EtherIpTunnelConfig;
    use crate::routing::Ipv4Addr;
    use crate::types::Ipv6Addr;

    struct MockControl {
        status: SystemStatus,
        interfaces: Vec<InterfaceInfo>,
        fdb: Vec<FdbEntry>,
        arp: Vec<ArpEntry>,
        ndp: Vec<NdpEntry>,
        routes4: Vec<RouteV4>,
        routes6: Vec<RouteV6>,
        tunnel: Option<(PortId, EtherIpTunnelConfig, usize, u16)>,
        stats: Vec<WorkerStats>,
        add_v4_calls: Vec<(Ipv4Cidr, Option<Ipv4Addr>, PortId, u16)>,
        del_v4_calls: Vec<Ipv4Cidr>,
        add_v6_calls: Vec<(Ipv6Cidr, Option<Ipv6Addr>, PortId, u16)>,
        del_v6_calls: Vec<Ipv6Cidr>,
        ping_v4_calls: Vec<(Ipv4Addr, u16)>,
        ping_v6_calls: Vec<(Ipv6Addr, u16)>,
        bench_calls: Vec<usize>,
        fail_add: bool,
    }

    impl MockControl {
        fn new() -> Self {
            Self {
                status: SystemStatus {
                    online_cores: 4,
                    uptime_ticks: 123_456,
                    nic_count: 2,
                    ssh_connected: true,
                    ssh_authenticated: true,
                },
                interfaces: Vec::new(),
                fdb: Vec::new(),
                arp: Vec::new(),
                ndp: Vec::new(),
                routes4: Vec::new(),
                routes6: Vec::new(),
                tunnel: None,
                stats: Vec::new(),
                add_v4_calls: Vec::new(),
                del_v4_calls: Vec::new(),
                add_v6_calls: Vec::new(),
                del_v6_calls: Vec::new(),
                ping_v4_calls: Vec::new(),
                ping_v6_calls: Vec::new(),
                bench_calls: Vec::new(),
                fail_add: false,
            }
        }

        fn with_sample_data() -> Self {
            let mut mock = Self::new();
            let mac = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
            mock.interfaces.push(InterfaceInfo {
                port: PortId(0),
                is_tunnel: false,
                state: InterfaceState::Enabled,
                mac,
                ipv4: Some(Ipv4Cidr::new(Ipv4Addr::new(192, 168, 1, 1), 24)),
                ipv6: Some(Ipv6Cidr::new(
                    Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]),
                    64,
                )),
                ipv6_ra: false,
                underlay_ipv6: None,
            });
            mock.interfaces.push(InterfaceInfo {
                port: PortId(1),
                is_tunnel: true,
                state: InterfaceState::Enabled,
                mac: MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]),
                ipv4: None,
                ipv6: None,
                ipv6_ra: false,
                underlay_ipv6: Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1])),
            });
            mock.fdb.push(FdbEntry {
                mac,
                port: PortId(0),
                last_seen_tick: 42,
                valid: true,
            });
            mock.arp.push(ArpEntry {
                ip: Ipv4Addr::new(192, 168, 1, 2),
                mac,
                last_seen_tick: 99,
                valid: true,
            });
            mock.ndp.push(NdpEntry {
                ip: Ipv6Addr::from_segments([0xfe80, 0, 0, 0, 0, 0, 0, 2]),
                mac,
                last_seen_tick: 77,
                valid: true,
            });
            mock.routes4.push(RouteV4 {
                dest: Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8),
                next_hop: Some(Ipv4Addr::new(192, 168, 1, 254)),
                port: PortId(0),
                metric: 10,
                valid: true,
            });
            mock.routes4.push(RouteV4 {
                dest: Ipv4Cidr::new(Ipv4Addr::new(192, 168, 1, 0), 24),
                next_hop: None,
                port: PortId(0),
                metric: 0,
                valid: true,
            });
            mock.routes6.push(RouteV6 {
                dest: Ipv6Cidr::new(
                    Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0]),
                    64,
                ),
                next_hop: Some(Ipv6Addr::from_segments([0xfe80, 0, 0, 0, 0, 0, 0, 1])),
                port: PortId(1),
                metric: 20,
                valid: true,
            });
            mock.tunnel = Some((
                PortId(1),
                EtherIpTunnelConfig::new(
                    Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]),
                    Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 2]),
                    mac,
                    MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]),
                ),
                1280,
                1460,
            ));
            mock.stats.push(WorkerStats {
                rx_packets: 100,
                tx_packets: 90,
                encapsulated: 40,
                decapsulated: 30,
                fragmented: 5,
                reassembled: 4,
                mss_clamped: 3,
                dropped: 1,
            });
            mock
        }
    }

    fn copy_snapshot<T: Copy>(src: &[T], out: &mut [T]) -> usize {
        let count = src.len().min(out.len());
        out[..count].copy_from_slice(&src[..count]);
        count
    }

    impl RouterControl for MockControl {
        fn status(&self) -> SystemStatus {
            self.status
        }

        fn interfaces(&self, out: &mut [InterfaceInfo]) -> usize {
            copy_snapshot(&self.interfaces, out)
        }

        fn fdb_snapshot(&self, out: &mut [FdbEntry]) -> usize {
            copy_snapshot(&self.fdb, out)
        }

        fn arp_snapshot(&self, out: &mut [ArpEntry]) -> usize {
            copy_snapshot(&self.arp, out)
        }

        fn ndp_snapshot(&self, out: &mut [NdpEntry]) -> usize {
            copy_snapshot(&self.ndp, out)
        }

        fn routes_v4_snapshot(&self, out: &mut [RouteV4]) -> usize {
            copy_snapshot(&self.routes4, out)
        }

        fn routes_v6_snapshot(&self, out: &mut [RouteV6]) -> usize {
            copy_snapshot(&self.routes6, out)
        }

        fn add_route_v4(
            &mut self,
            dest: Ipv4Cidr,
            next_hop: Option<Ipv4Addr>,
            port: PortId,
            metric: u16,
        ) -> Result<(), RouterError> {
            self.add_v4_calls.push((dest, next_hop, port, metric));
            if self.fail_add {
                Err(RouterError::BufferFull)
            } else {
                self.routes4.push(RouteV4 {
                    dest,
                    next_hop,
                    port,
                    metric,
                    valid: true,
                });
                Ok(())
            }
        }

        fn del_route_v4(&mut self, dest: Ipv4Cidr) -> bool {
            self.del_v4_calls.push(dest);
            if let Some(pos) = self.routes4.iter().position(|route| route.dest == dest) {
                self.routes4.remove(pos);
                true
            } else {
                false
            }
        }

        fn add_route_v6(
            &mut self,
            dest: Ipv6Cidr,
            next_hop: Option<Ipv6Addr>,
            port: PortId,
            metric: u16,
        ) -> Result<(), RouterError> {
            self.add_v6_calls.push((dest, next_hop, port, metric));
            if self.fail_add {
                Err(RouterError::BufferFull)
            } else {
                self.routes6.push(RouteV6 {
                    dest,
                    next_hop,
                    port,
                    metric,
                    valid: true,
                });
                Ok(())
            }
        }

        fn del_route_v6(&mut self, dest: Ipv6Cidr) -> bool {
            self.del_v6_calls.push(dest);
            if let Some(pos) = self.routes6.iter().position(|route| route.dest == dest) {
                self.routes6.remove(pos);
                true
            } else {
                false
            }
        }

        fn tunnel_config(&self) -> Option<(PortId, EtherIpTunnelConfig, usize, u16)> {
            self.tunnel
        }

        fn worker_stats(&self, out: &mut [WorkerStats]) -> usize {
            copy_snapshot(&self.stats, out)
        }

        fn ping_v4(&mut self, dst: Ipv4Addr, count: u16, out: &mut dyn fmt::Write) {
            self.ping_v4_calls.push((dst, count));
            let _ = writeln!(out, "PING {} count={}", dst, count);
        }

        fn ping_v6(&mut self, dst: Ipv6Addr, count: u16, out: &mut dyn fmt::Write) {
            self.ping_v6_calls.push((dst, count));
            let _ = writeln!(out, "PING6 {} count={}", dst, count);
        }

        fn run_bench(&mut self, packets: usize, out: &mut dyn fmt::Write) {
            self.bench_calls.push(packets);
            let _ = writeln!(out, "BENCH packets={}", packets);
        }
    }

    #[test]
    fn output_buffer_truncates_and_clears() {
        let mut out = ShellOutput::new();
        assert!(out.is_empty());
        assert_eq!(out.len(), 0);
        assert_eq!(out.as_str(), "");
        assert_eq!(out.as_bytes(), b"");

        let chunk = [b'a'; SHELL_OUTPUT_CAPACITY];
        let text = core::str::from_utf8(&chunk).unwrap();
        out.write_str(text).unwrap();
        assert_eq!(out.len(), SHELL_OUTPUT_CAPACITY);
        assert!(!out.is_empty());

        // Writing beyond capacity is truncated without panicking.
        out.write_str("overflow").unwrap();
        out.write_char('x').unwrap();
        assert_eq!(out.len(), SHELL_OUTPUT_CAPACITY);
        assert_eq!(out.as_str().len(), SHELL_OUTPUT_CAPACITY);
        assert!(out.as_str().bytes().all(|byte| byte == b'a'));

        out.clear();
        assert!(out.is_empty());
        assert_eq!(out.as_str(), "");
    }

    #[test]
    fn output_buffer_respects_utf8_boundaries() {
        let mut out = ShellOutput::new();
        let pad = [b'a'; SHELL_OUTPUT_CAPACITY - 1];
        out.write_str(core::str::from_utf8(&pad).unwrap()).unwrap();
        out.write_str("\u{00e9}").unwrap();
        assert_eq!(out.len(), SHELL_OUTPUT_CAPACITY - 1);
        assert_eq!(out.as_str().len(), SHELL_OUTPUT_CAPACITY - 1);
        out.write_str("!").unwrap();
        assert_eq!(out.len(), SHELL_OUTPUT_CAPACITY);
        assert!(out.as_str().ends_with('!'));
    }

    #[test]
    fn banner_and_prompt() {
        let shell = RouterShell::new(true);
        let mut out = ShellOutput::new();
        shell.write_banner_and_prompt(&mut out);
        assert!(out.as_str().contains("l2rt router shell"));
        assert!(out.as_str().ends_with("l2rt> "));
    }

    #[test]
    fn help_and_unknown_commands() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();
        assert_eq!(
            shell.execute_line("help", &mut ctrl, &mut out),
            ShellAction::Continue
        );
        let text = out.as_str();
        for needle in [
            "show status",
            "show interfaces",
            "show mac",
            "show arp",
            "show ndp",
            "show route",
            "route add",
            "route del",
            "tunnel show",
            "ping",
            "stats",
            "bench",
            "exit",
            "shutdown",
        ] {
            assert!(text.contains(needle), "help missing {needle}");
        }

        out.clear();
        assert_eq!(
            shell.execute_line("?", &mut ctrl, &mut out),
            ShellAction::Continue
        );
        assert!(out.as_str().contains("Commands:"));

        out.clear();
        assert_eq!(
            shell.execute_line("frobnicate", &mut ctrl, &mut out),
            ShellAction::Continue
        );
        assert!(out.as_str().contains("Unknown command: frobnicate"));

        out.clear();
        assert_eq!(
            shell.execute_line("   ", &mut ctrl, &mut out),
            ShellAction::Continue
        );
        assert!(out.is_empty());
    }

    #[test]
    fn show_status_and_interfaces() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::with_sample_data();
        let mut out = ShellOutput::new();

        shell.execute_line("show status", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("Online cores: 4"));
        assert!(text.contains("Uptime ticks: 123456"));
        assert!(text.contains("NIC count: 2"));
        assert!(text.contains("SSH connected: true"));
        assert!(text.contains("SSH authenticated: true"));

        out.clear();
        shell.execute_line("show interfaces", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("Port 0 (lan)"));
        assert!(text.contains("02:00:00:00:00:01"));
        assert!(text.contains("192.168.1.1/24"));
        assert!(text.contains("2001:db8::1/64"));
        assert!(text.contains("Port 1 (tunnel)"));

        out.clear();
        shell.execute_line("show if", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Port 0 (lan)"));
    }

    #[test]
    fn show_interfaces_renders_zero_mac_as_dash() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        ctrl.interfaces.push(InterfaceInfo {
            port: PortId(0),
            is_tunnel: false,
            state: InterfaceState::Unconfigured,
            mac: MacAddr::ZERO,
            ipv4: None,
            ipv6: None,
            ipv6_ra: false,
            underlay_ipv6: None,
        });
        let mut out = ShellOutput::new();
        shell.execute_line("show interfaces", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("Port 0 (lan)"));
        assert!(text.contains("mac -"), "output was: {text}");
        assert!(!text.contains("00:00:00:00:00:00"));
    }

    #[test]
    fn show_tables() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::with_sample_data();
        let mut out = ShellOutput::new();

        shell.execute_line("show mac", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("02:00:00:00:00:01"));
        assert!(text.contains("port 0"));
        assert!(text.contains("age 42"));

        out.clear();
        shell.execute_line("show arp", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("192.168.1.2"));
        assert!(text.contains("02:00:00:00:00:01"));
        assert!(text.contains("age 99"));

        out.clear();
        shell.execute_line("show ndp", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("fe80::2"));
        assert!(text.contains("age 77"));

        out.clear();
        shell.execute_line("show route", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("IPv4 routes:"));
        assert!(text.contains("10.0.0.0/8 via 192.168.1.254 dev 0 metric 10"));
        assert!(text.contains("192.168.1.0/24 via connected dev 0 metric 0"));
        assert!(text.contains("IPv6 routes:"));
        assert!(text.contains("2001:db8::/64 via fe80::1 dev 1 metric 20"));
    }

    #[test]
    fn show_empty_tables() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        for command in ["show interfaces", "show mac", "show arp", "show ndp", "show route"] {
            out.clear();
            shell.execute_line(command, &mut ctrl, &mut out);
            assert!(
                out.as_str().starts_with("No "),
                "unexpected output for {command}: {}",
                out.as_str()
            );
        }

        out.clear();
        shell.execute_line("show bogus", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Unknown show subcommand"));
        out.clear();
        shell.execute_line("show", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Usage: show"));
    }

    #[test]
    fn route_add_and_del_ipv4() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        shell.execute_line(
            "route add 192.168.5.0/24 via 192.168.1.1 dev 2 metric 7",
            &mut ctrl,
            &mut out,
        );
        assert!(out.as_str().contains("Added IPv4 route 192.168.5.0/24"));
        assert_eq!(ctrl.add_v4_calls.len(), 1);
        let (dest, next_hop, port, metric) = ctrl.add_v4_calls[0];
        assert_eq!(dest, Ipv4Cidr::new(Ipv4Addr::new(192, 168, 5, 0), 24));
        assert_eq!(next_hop, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(port, PortId(2));
        assert_eq!(metric, 7);

        out.clear();
        shell.execute_line("route add 10.9.0.0/16", &mut ctrl, &mut out);
        let (dest, next_hop, port, metric) = ctrl.add_v4_calls[1];
        assert_eq!(dest, Ipv4Cidr::new(Ipv4Addr::new(10, 9, 0, 0), 16));
        assert_eq!(next_hop, None);
        assert_eq!(port, PortId(0));
        assert_eq!(metric, 0);

        out.clear();
        shell.execute_line("route del 192.168.5.0/24", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Deleted IPv4 route 192.168.5.0/24"));
        assert_eq!(
            ctrl.del_v4_calls,
            vec![Ipv4Cidr::new(Ipv4Addr::new(192, 168, 5, 0), 24)]
        );

        out.clear();
        shell.execute_line("route del 172.16.0.0/12", &mut ctrl, &mut out);
        assert!(out.as_str().contains("IPv4 route not found: 172.16.0.0/12"));
    }

    #[test]
    fn route_add_and_del_ipv6() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        shell.execute_line(
            "route add 2001:db8:1::/64 via fe80::1 dev 3 metric 9",
            &mut ctrl,
            &mut out,
        );
        assert!(out.as_str().contains("Added IPv6 route 2001:db8:1::/64"));
        assert_eq!(ctrl.add_v6_calls.len(), 1);
        let (dest, next_hop, port, metric) = ctrl.add_v6_calls[0];
        assert_eq!(
            dest,
            Ipv6Cidr::new(
                Ipv6Addr::from_segments([0x2001, 0x0db8, 1, 0, 0, 0, 0, 0]),
                64
            )
        );
        assert_eq!(
            next_hop,
            Some(Ipv6Addr::from_segments([0xfe80, 0, 0, 0, 0, 0, 0, 1]))
        );
        assert_eq!(port, PortId(3));
        assert_eq!(metric, 9);

        out.clear();
        shell.execute_line(
            "route add 2001:db8:2::/64 dev 1",
            &mut ctrl,
            &mut out,
        );
        let (dest, next_hop, port, metric) = ctrl.add_v6_calls[1];
        assert_eq!(
            dest,
            Ipv6Cidr::new(
                Ipv6Addr::from_segments([0x2001, 0x0db8, 2, 0, 0, 0, 0, 0]),
                64
            )
        );
        assert_eq!(next_hop, None);
        assert_eq!(port, PortId(1));
        assert_eq!(metric, 0);

        out.clear();
        shell.execute_line("route del 2001:db8:1::/64", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Deleted IPv6 route 2001:db8:1::/64"));
        assert_eq!(ctrl.del_v6_calls.len(), 1);

        out.clear();
        shell.execute_line("route del 2001:db8:9::/64", &mut ctrl, &mut out);
        assert!(out.as_str().contains("IPv6 route not found: 2001:db8:9::/64"));
    }

    #[test]
    fn route_errors_are_reported() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        shell.execute_line("route add not-a-cidr", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Invalid IPv4 CIDR"));
        out.clear();

        shell.execute_line("route add 2001:db8::/129", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Invalid IPv6 CIDR"));
        out.clear();

        shell.execute_line("route add 10.0.0.0/8 via nope", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Invalid IPv4 gateway"));
        out.clear();

        shell.execute_line("route add 2001:db8::/64 via 10.0.0.1", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Invalid IPv6 gateway"));
        out.clear();

        shell.execute_line("route add 10.0.0.0/8 dev xyz", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Invalid port id"));
        out.clear();

        shell.execute_line("route add 10.0.0.0/8 metric 999999", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Invalid metric"));
        out.clear();

        shell.execute_line("route add 10.0.0.0/8 dev", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Missing port"));
        out.clear();

        shell.execute_line("route add 10.0.0.0/8 via", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Missing gateway"));
        out.clear();

        shell.execute_line("route add 10.0.0.0/8 metric", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Missing metric"));
        out.clear();

        shell.execute_line("route add 10.0.0.0/8 bogus", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Unknown route option"));
        out.clear();

        shell.execute_line("route add", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Usage: route add"));
        out.clear();

        shell.execute_line("route del", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Usage: route del"));
        out.clear();

        shell.execute_line("route del bad", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Invalid IPv4 CIDR"));
        out.clear();

        shell.execute_line("route derive", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Unknown route subcommand"));
        out.clear();

        shell.execute_line("route", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Usage: route"));
        out.clear();

        ctrl.fail_add = true;
        shell.execute_line("route add 10.0.0.0/8", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Failed to add IPv4 route"));
        out.clear();
        shell.execute_line("route add 2001:db8::/64", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Failed to add IPv6 route"));
    }

    #[test]
    fn tunnel_show_command() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        shell.execute_line("tunnel show", &mut ctrl, &mut out);
        assert!(out.as_str().contains("No tunnel configured."));

        ctrl = MockControl::with_sample_data();
        out.clear();
        shell.execute_line("tunnel show", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("Tunnel port 1"));
        assert!(text.contains("2001:db8::1"));
        assert!(text.contains("2001:db8::2"));
        assert!(text.contains("02:00:00:00:00:01"));
        assert!(text.contains("02:00:00:00:00:03"));
        assert!(text.contains("tunnel_mtu 1280"));
        assert!(text.contains("max_mss 1460"));

        out.clear();
        shell.execute_line("tunnel bogus", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Unknown tunnel subcommand"));
        out.clear();
        shell.execute_line("tunnel", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Usage: tunnel show"));
    }

    #[test]
    fn ping_v4_and_v6() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        shell.execute_line("ping 192.168.1.2", &mut ctrl, &mut out);
        assert_eq!(
            ctrl.ping_v4_calls,
            vec![(Ipv4Addr::new(192, 168, 1, 2), 4)]
        );
        assert!(out.as_str().contains("PING 192.168.1.2 count=4"));

        out.clear();
        shell.execute_line("ping 192.168.1.2 3", &mut ctrl, &mut out);
        assert_eq!(ctrl.ping_v4_calls[1].1, 3);
        assert!(out.as_str().contains("count=3"));

        out.clear();
        shell.execute_line("ping 2001:db8::1 2", &mut ctrl, &mut out);
        assert_eq!(ctrl.ping_v6_calls.len(), 1);
        assert_eq!(
            ctrl.ping_v6_calls[0],
            (
                Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]),
                2
            )
        );
        assert!(out.as_str().contains("PING6 2001:db8::1 count=2"));

        out.clear();
        shell.execute_line("ping 2001:db8::2 999", &mut ctrl, &mut out);
        assert_eq!(ctrl.ping_v6_calls[1].1, 16);
        assert!(out.as_str().contains("count=16"));

        out.clear();
        shell.execute_line("ping", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Usage: ping"));
        out.clear();
        shell.execute_line("ping not-an-ip", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Invalid IPv4 address"));
        out.clear();
        shell.execute_line("ping 2001:::1", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Invalid IPv6 address"));
        out.clear();
        shell.execute_line("ping 10.0.0.1 nope", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Invalid ping count"));
    }

    #[test]
    fn stats_and_bench() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::with_sample_data();
        let mut out = ShellOutput::new();

        shell.execute_line("stats", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("Worker 0"));
        assert!(text.contains("rx=100"));
        assert!(text.contains("tx=90"));
        assert!(text.contains("encapsulated=40"));
        assert!(text.contains("decapsulated=30"));
        assert!(text.contains("fragmented=5"));
        assert!(text.contains("reassembled=4"));
        assert!(text.contains("mss_clamped=3"));
        assert!(text.contains("dropped=1"));

        ctrl = MockControl::new();
        out.clear();
        shell.execute_line("stats", &mut ctrl, &mut out);
        assert!(out.as_str().contains("No worker statistics."));

        out.clear();
        shell.execute_line("bench", &mut ctrl, &mut out);
        assert_eq!(ctrl.bench_calls, vec![1000]);
        assert!(out.as_str().contains("BENCH packets=1000"));

        out.clear();
        shell.execute_line("bench 250", &mut ctrl, &mut out);
        assert_eq!(ctrl.bench_calls, vec![1000, 250]);
        assert!(out.as_str().contains("BENCH packets=250"));

        out.clear();
        shell.execute_line("bench bad", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Invalid packet count"));
    }

    #[test]
    fn exit_and_shutdown_actions() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        assert_eq!(
            shell.execute_line("exit", &mut ctrl, &mut out),
            ShellAction::ExitSession
        );
        out.clear();
        assert_eq!(
            shell.execute_line("quit", &mut ctrl, &mut out),
            ShellAction::ExitSession
        );
        out.clear();
        assert_eq!(
            shell.execute_line("shutdown", &mut ctrl, &mut out),
            ShellAction::Shutdown
        );
        out.clear();
        assert_eq!(
            shell.execute_line("poweroff", &mut ctrl, &mut out),
            ShellAction::Shutdown
        );
    }

    #[test]
    fn feed_bytes_echo_crlf_and_prompt() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        let action = shell.feed_bytes(b"show status\r\n", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Continue);
        let text = out.as_str();
        assert!(text.starts_with("show status\r\n"));
        assert!(text.contains("Online cores: 4"));
        assert!(text.ends_with("l2rt> "));
        assert_eq!(text.matches("l2rt> ").count(), 1);
    }

    #[test]
    fn feed_bytes_no_echo() {
        let mut shell = RouterShell::new(false);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        let action = shell.feed_bytes(b"help\r", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Continue);
        let text = out.as_str();
        assert!(!text.starts_with("help"));
        assert!(text.contains("Commands:"));
        assert!(text.ends_with("l2rt> "));
    }

    #[test]
    fn feed_bytes_backspace_and_delete() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        let action = shell.feed_bytes(b"shoX\x08w statXX\x7f\x7fus\r", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Continue);
        let text = out.as_str();
        assert!(text.contains("\x08 \x08"));
        assert!(text.contains("Online cores: 4"));
        // The erased bytes should never reach the command parser.
        assert!(!text.contains("Unknown command"));

        // Backspace on an empty line is ignored safely.
        out.clear();
        shell.feed_bytes(b"\x08\x7f\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("l2rt> "));
    }

    #[test]
    fn feed_bytes_split_chunks_and_split_crlf() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        assert_eq!(
            shell.feed_bytes(b"show st", &mut ctrl, &mut out),
            ShellAction::Continue
        );
        assert!(!out.as_str().contains("Online cores:"));
        assert_eq!(
            shell.feed_bytes(b"atus\r", &mut ctrl, &mut out),
            ShellAction::Continue
        );
        assert!(out.as_str().contains("Online cores: 4"));
        assert_eq!(out.as_str().matches("l2rt> ").count(), 1);

        // The LF completing the split CRLF must not trigger an empty command.
        assert_eq!(
            shell.feed_bytes(b"\n", &mut ctrl, &mut out),
            ShellAction::Continue
        );
        assert_eq!(out.as_str().matches("l2rt> ").count(), 1);

        // Multiple lines in one chunk.
        out.clear();
        shell.feed_bytes(b"show status\nshow status\n", &mut ctrl, &mut out);
        assert_eq!(out.as_str().matches("Online cores: 4").count(), 2);
        assert_eq!(out.as_str().matches("l2rt> ").count(), 2);
    }

    #[test]
    fn feed_bytes_ctrl_c_cancels_line() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        let action = shell.feed_bytes(b"garbage\x03show status\r", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Continue);
        let text = out.as_str();
        assert!(text.contains("^C\r\n"));
        assert!(text.contains("Online cores: 4"));
        assert!(!text.contains("Unknown command: garbage"));
        assert_eq!(text.matches("l2rt> ").count(), 2);
    }

    #[test]
    fn feed_bytes_line_buffer_limit() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        let mut input = [b'a'; LINE_CAPACITY + 40];
        input[LINE_CAPACITY + 39] = b'\r';
        let action = shell.feed_bytes(&input, &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Continue);
        let text = out.as_str();
        assert!(text.contains("Unknown command"));
        let capped = "a".repeat(LINE_CAPACITY);
        let over = "a".repeat(LINE_CAPACITY + 1);
        assert!(text.contains(&capped));
        assert!(!text.contains(&over));
    }

    #[test]
    fn feed_bytes_exit_and_shutdown_do_not_prompt() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        let action = shell.feed_bytes(b"exit\r", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::ExitSession);
        assert!(!out.as_str().ends_with("l2rt> "));

        out.clear();
        let action = shell.feed_bytes(b"shutdown\n", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Shutdown);
        assert!(!out.as_str().ends_with("l2rt> "));
    }

    #[test]
    fn feed_bytes_ignores_non_printable_controls() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        // 0x01/0x05 are now Home/End and ESC starts an escape sequence, so
        // exercise other unsupported control bytes here.
        let action = shell.feed_bytes(b"sh\x0bow\x0b status\t\r", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Continue);
        assert!(out.as_str().contains("Online cores: 4"));
    }

    #[test]
    fn show_interfaces_states_ra_and_tunnel_underlay() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mac = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]);
        ctrl.interfaces.push(InterfaceInfo {
            port: PortId(0),
            is_tunnel: false,
            state: InterfaceState::Unconfigured,
            mac,
            ipv4: None,
            ipv6: None,
            ipv6_ra: false,
            underlay_ipv6: None,
        });
        ctrl.interfaces.push(InterfaceInfo {
            port: PortId(1),
            is_tunnel: false,
            state: InterfaceState::Enabled,
            mac,
            ipv4: Some(Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 1), 24)),
            ipv6: Some(Ipv6Cidr::new(
                Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 1, 0, 0, 0, 1]),
                64,
            )),
            ipv6_ra: true,
            underlay_ipv6: None,
        });
        ctrl.interfaces.push(InterfaceInfo {
            port: PortId(2),
            is_tunnel: false,
            state: InterfaceState::Disabled,
            mac,
            ipv4: None,
            ipv6: None,
            ipv6_ra: false,
            underlay_ipv6: None,
        });
        ctrl.interfaces.push(InterfaceInfo {
            port: PortId(3),
            is_tunnel: true,
            state: InterfaceState::Enabled,
            mac,
            ipv4: None,
            ipv6: Some(Ipv6Cidr::new(
                Ipv6Addr::from_segments([0xfd00, 0, 0, 0, 0, 0, 0, 1]),
                64,
            )),
            ipv6_ra: false,
            underlay_ipv6: Some(Ipv6Addr::from_segments([0x2001, 0x0db8, 0, 0, 0, 0, 0, 9])),
        });
        let mut out = ShellOutput::new();
        shell.execute_line("show interfaces", &mut ctrl, &mut out);
        let text = out.as_str();
        assert!(text.contains("Port 0 (lan) [unconfigured]: mac 02:00:00:00:00:10 ipv4 - ipv6 -\n"));
        assert!(text.contains(
            "Port 1 (lan) [enabled]: mac 02:00:00:00:00:10 ipv4 10.0.0.1/24 ipv6 2001:db8:0:1::1/64 (ra)\n"
        ));
        assert!(text.contains("Port 2 (lan) [disabled]: mac 02:00:00:00:00:10 ipv4 - ipv6 -\n"));
        assert!(text.contains(
            "Port 3 (tunnel) [enabled]: mac 02:00:00:00:00:10 ipv4 - ipv6 fd00::1/64 underlay 2001:db8::9\n"
        ));
    }

    #[test]
    fn feed_bytes_arrow_keys_midline_insert() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        // "shw" + Left + 'o' + Right + " status" => "show status"
        let action = shell.feed_bytes(b"shw\x1b[Do\x1b[C status\r", &mut ctrl, &mut out);
        assert_eq!(action, ShellAction::Continue);
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());
    }

    #[test]
    fn feed_bytes_midline_backspace_delete_home_end() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        // Mid-line Backspace: Home, move right 4, delete 'X' before 'w'.
        shell.feed_bytes(
            b"shoXw status\x01\x1b[C\x1b[C\x1b[C\x1b[C\x08\r",
            &mut ctrl,
            &mut out,
        );
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());

        // Mid-line Delete (ESC [ 3 ~), Home (ESC [ H), End (ESC [ F).
        out.clear();
        shell.feed_bytes(b"Xshow status\x1b[H\x1b[3~\x1b[F\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());

        // Ctrl-A Home and Ctrl-E End.
        out.clear();
        shell.feed_bytes(b"how status\x01s\x05\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());

        // ESC [ H Home + ESC [ F End.
        out.clear();
        shell.feed_bytes(b"how status\x1b[Hs\x1b[F\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());
    }

    #[test]
    fn feed_bytes_history_up_down_and_draft_restore() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        shell.feed_bytes(b"show status\r", &mut ctrl, &mut out);
        shell.feed_bytes(b"stats\r", &mut ctrl, &mut out);
        out.clear();

        // Draft "help", Up twice recalls "show status", Down recalls "stats".
        shell.feed_bytes(b"help\x1b[A\x1b[A\x1b[B\r", &mut ctrl, &mut out);
        assert!(
            out.as_str().contains("No worker statistics."),
            "output: {}",
            out.as_str()
        );

        out.clear();
        // Draft "help", Up twice, Down twice restores the draft "help".
        shell.feed_bytes(b"help\x1b[A\x1b[A\x1b[B\x1b[B\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Commands:"), "output: {}", out.as_str());
    }

    #[test]
    fn feed_bytes_ss3_arrow_sequences() {
        let mut shell = RouterShell::new(true);
        let mut ctrl = MockControl::new();
        let mut out = ShellOutput::new();

        // ESC O D (Left), ESC O C (Right).
        shell.feed_bytes(b"shw\x1bODo\x1bOC status\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());

        // ESC O H (Home), ESC O F (End).
        out.clear();
        shell.feed_bytes(b"how status\x1bOHs\x1bOF\r", &mut ctrl, &mut out);
        assert!(out.as_str().contains("Online cores: 4"), "output: {}", out.as_str());

        // ESC O A (Up) twice + ESC O B (Down) recalls the second command.
        shell.feed_bytes(b"stats\r", &mut ctrl, &mut out);
        out.clear();
        shell.feed_bytes(b"\x1bOA\x1bOA\x1bOB\r", &mut ctrl, &mut out);
        assert!(
            out.as_str().contains("No worker statistics."),
            "output: {}",
            out.as_str()
        );
    }

    #[test]
    fn line_editor_history_dedup_and_capacity() {
        let mut editor = LineEditor::new();
        let mut out = ShellOutput::new();
        let mut line = [0u8; SHELL_LINE_CAPACITY];

        for i in 0..(HISTORY_CAPACITY + 2) {
            for _ in 0..=i {
                editor.feed_byte(b'a', false, &mut out);
            }
            editor.feed_byte(b'\r', false, &mut out);
            assert_eq!(editor.take_line(&mut line), i + 1);
        }
        // Duplicate of most recent line is not added.
        let latest = HISTORY_CAPACITY + 1;
        for _ in 0..=latest {
            editor.feed_byte(b'a', false, &mut out);
        }
        editor.feed_byte(b'\r', false, &mut out);
        editor.take_line(&mut line);
        assert_eq!(editor.history_count, HISTORY_CAPACITY);

        // Oldest entry was shifted out; Up still recalls the latest line.
        editor.feed_byte(0x1b, false, &mut out);
        editor.feed_byte(b'[', false, &mut out);
        editor.feed_byte(b'A', false, &mut out);
        assert_eq!(editor.take_line(&mut line), latest + 1);
        assert!(line[..=latest].iter().all(|&b| b == b'a'));
    }
}
