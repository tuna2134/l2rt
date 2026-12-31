//! SSH-2.0 server support built on the `sunset` crate.
//!
//! This module is `no_std` and performs no heap allocation. `sunset` keeps its
//! packet buffers behind mutable slices, so a small fixed-size pool of static
//! buffer slots is used to give each live session a stable backing allocation.
//! A session owns one slot for its lifetime and returns it on drop.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use sha2::{Digest, Sha256};
use sunset::ed25519_dalek::SigningKey;
use sunset::{
    ChanData, ChanFail, ChanHandle, Event, Runner, ServEvent, Server, SignKey,
};

/// Errors returned by the SSH server wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshError {
    /// The peer sent invalid SSH data or an unexpected protocol event.
    Protocol,
    /// A fixed-size internal buffer or pool had no room available.
    BufferFull,
    /// The SSH session has been closed.
    Closed,
    /// A cryptographic key could not be constructed or used.
    InvalidKey,
}

/// Length of the per-user password salt in bytes.
pub const PASSWORD_SALT_LEN: usize = 8;
/// Length of the SHA-256 password hash in bytes.
pub const PASSWORD_HASH_LEN: usize = 32;

/// Derive a password hash from `salt` and `password`.
///
/// Computes `SHA256("l2rt-pw-v1:" || salt || ":" || password)` followed by
/// 256 rounds of `h = SHA256(h || salt)`.
pub fn hash_password(salt: &[u8; PASSWORD_SALT_LEN], password: &[u8]) -> [u8; PASSWORD_HASH_LEN] {
    let mut init = Sha256::new();
    init.update(b"l2rt-pw-v1:");
    init.update(salt);
    init.update(b":");
    init.update(password);
    let digest = init.finalize();
    let mut h = [0u8; PASSWORD_HASH_LEN];
    h.copy_from_slice(&digest);

    for _ in 0..256 {
        let mut round = Sha256::new();
        round.update(h);
        round.update(salt);
        let digest = round.finalize();
        h.copy_from_slice(&digest);
    }
    h
}

/// Derive a deterministic 8-byte salt from a username and password.
pub fn derive_salt(user: &[u8], password: &[u8]) -> [u8; PASSWORD_SALT_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(b"l2rt-salt-v1:");
    hasher.update(user);
    hasher.update(b":");
    hasher.update(password);
    let digest = hasher.finalize();
    let mut salt = [0u8; PASSWORD_SALT_LEN];
    salt.copy_from_slice(&digest[..PASSWORD_SALT_LEN]);
    salt
}

/// Format a salt and hash as `$5$<16-hex-salt>$<64-hex-hash>`.
pub fn format_encrypted_password(
    salt: &[u8; PASSWORD_SALT_LEN],
    hash: &[u8; PASSWORD_HASH_LEN],
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    out.write_str("$5$")?;
    for &byte in salt {
        write!(out, "{:02x}", byte)?;
    }
    out.write_str("$")?;
    for &byte in hash {
        write!(out, "{:02x}", byte)?;
    }
    Ok(())
}

fn decode_hex_into<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != N * 2 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parse `$5$<16-hex-salt>$<64-hex-hash>`, optionally surrounded by quotes.
pub fn parse_encrypted_password(
    s: &str,
) -> Option<([u8; PASSWORD_SALT_LEN], [u8; PASSWORD_HASH_LEN])> {
    let s = if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        &s[1..s.len() - 1]
    } else {
        s
    };
    let rest = s.strip_prefix("$5$")?;
    let (salt_hex, hash_hex) = rest.split_once('$')?;
    if hash_hex.contains('$') {
        return None;
    }
    let salt = decode_hex_into::<PASSWORD_SALT_LEN>(salt_hex)?;
    let hash = decode_hex_into::<PASSWORD_HASH_LEN>(hash_hex)?;
    Some((salt, hash))
}

/// Configuration for [`SshServerSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshServerConfig {
    pub username: [u8; 32],
    pub username_len: usize,
    pub password: [u8; 32],
    pub password_len: usize,
    pub password_hashed: bool,
    pub password_salt: [u8; PASSWORD_SALT_LEN],
    pub password_hash: [u8; PASSWORD_HASH_LEN],
    pub host_key_seed: [u8; 32],
}

/// Deterministic default Ed25519 host key seed.
pub const DEFAULT_HOST_KEY_SEED: [u8; 32] = *b"l2rt default ed25519 host key!!!";

const DEFAULT_USERNAME: &[u8] = b"admin";
const DEFAULT_PASSWORD: &[u8] = b"l2rt";

impl SshServerConfig {
    /// Return the default configuration (`admin` / `l2rt`).
    pub const fn default_config() -> Self {
        let mut username = [0u8; 32];
        let mut password = [0u8; 32];

        let default_user = *b"admin";
        let default_pass = *b"l2rt";

        let mut i = 0;
        while i < default_user.len() {
            username[i] = default_user[i];
            i += 1;
        }

        i = 0;
        while i < default_pass.len() {
            password[i] = default_pass[i];
            i += 1;
        }

        Self {
            username,
            username_len: DEFAULT_USERNAME.len(),
            password,
            password_len: DEFAULT_PASSWORD.len(),
            password_hashed: false,
            password_salt: [0u8; PASSWORD_SALT_LEN],
            password_hash: [0u8; PASSWORD_HASH_LEN],
            host_key_seed: DEFAULT_HOST_KEY_SEED,
        }
    }

    /// Build a configuration with the given credentials and host key seed.
    ///
    /// Usernames and passwords longer than 32 bytes return [`SshError::BufferFull`].
    pub fn new(
        username: impl AsRef<[u8]>,
        password: impl AsRef<[u8]>,
        host_key_seed: [u8; 32],
    ) -> Result<Self, SshError> {
        let mut config = Self::default_config();
        config.host_key_seed = host_key_seed;
        config.set_username(username.as_ref())?;
        config.set_password(password.as_ref())?;
        Ok(config)
    }

    /// Build a configuration with the given credentials and the default
    /// deterministic host key seed.
    pub fn with_credentials(
        username: impl AsRef<[u8]>,
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SshError> {
        Self::new(username, password, DEFAULT_HOST_KEY_SEED)
    }

    /// Alias for [`SshServerConfig::with_credentials`].
    pub fn from_credentials(
        username: impl AsRef<[u8]>,
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SshError> {
        Self::with_credentials(username, password)
    }

    /// Build a configuration that authenticates using a salted password hash.
    pub fn with_password_hash(
        username: impl AsRef<[u8]>,
        salt: [u8; PASSWORD_SALT_LEN],
        hash: [u8; PASSWORD_HASH_LEN],
    ) -> Result<Self, SshError> {
        let mut config = Self::default_config();
        config.set_username(username.as_ref())?;
        config.password.fill(0);
        config.password_len = 0;
        config.password_hashed = true;
        config.password_salt = salt;
        config.password_hash = hash;
        Ok(config)
    }

    fn set_username(&mut self, username: &[u8]) -> Result<(), SshError> {
        if username.len() > self.username.len() {
            return Err(SshError::BufferFull);
        }
        self.username.fill(0);
        self.username[..username.len()].copy_from_slice(username);
        self.username_len = username.len();
        Ok(())
    }

    fn set_password(&mut self, password: &[u8]) -> Result<(), SshError> {
        if password.len() > self.password.len() {
            return Err(SshError::BufferFull);
        }
        self.password.fill(0);
        self.password[..password.len()].copy_from_slice(password);
        self.password_len = password.len();
        Ok(())
    }

    fn valid_lengths(&self) -> bool {
        self.username_len <= self.username.len()
            && (self.password_hashed || self.password_len <= self.password.len())
    }
}

impl Default for SshServerConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

/// Size of each network packet buffer handed to `sunset`.
const NET_BUF_SIZE: usize = 8192;
/// Number of simultaneous server sessions supported by the static buffer pool.
const MAX_SSH_SESSIONS: usize = 16;
/// Capacity of the decrypted shell input ring buffer.
const SHELL_RX_CAPACITY: usize = 4096;

struct SessionBuffers {
    inbuf: [u8; NET_BUF_SIZE],
    outbuf: [u8; NET_BUF_SIZE],
}

impl SessionBuffers {
    const fn new() -> Self {
        Self {
            inbuf: [0; NET_BUF_SIZE],
            outbuf: [0; NET_BUF_SIZE],
        }
    }
}

struct BufferPool {
    slots: [UnsafeCell<SessionBuffers>; MAX_SSH_SESSIONS],
    used: [AtomicBool; MAX_SSH_SESSIONS],
}

// Each slot is accessed exclusively by the session that owns its `used` flag.
// The `AcqRel`/`Release` operations on the flag synchronize ownership transfer.
unsafe impl Sync for BufferPool {}

static BUFFER_POOL: BufferPool = BufferPool {
    slots: [const { UnsafeCell::new(SessionBuffers::new()) }; MAX_SSH_SESSIONS],
    used: [const { AtomicBool::new(false) }; MAX_SSH_SESSIONS],
};

fn allocate_slot() -> Option<usize> {
    for index in 0..MAX_SSH_SESSIONS {
        if BUFFER_POOL.used[index]
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            return Some(index);
        }
    }
    None
}

struct SlotGuard {
    index: usize,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        BUFFER_POOL.used[self.index].store(false, Ordering::Release);
    }
}

struct RingBuffer<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
}

impl<const N: usize> RingBuffer<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            head: 0,
            len: 0,
        }
    }

    fn available(&self) -> usize {
        N - self.len
    }

    fn push(&mut self, data: &[u8]) -> usize {
        let count = data.len().min(self.available());
        if count == 0 {
            return 0;
        }
        let tail = (self.head + self.len) % N;
        let first = count.min(N - tail);
        self.buf[tail..tail + first].copy_from_slice(&data[..first]);
        let remaining = count - first;
        if remaining > 0 {
            self.buf[..remaining].copy_from_slice(&data[first..count]);
        }
        self.len += count;
        count
    }

    fn pop(&mut self, out: &mut [u8]) -> usize {
        let count = out.len().min(self.len);
        if count == 0 {
            return 0;
        }
        let first = count.min(N - self.head);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        let remaining = count - first;
        if remaining > 0 {
            out[first..count].copy_from_slice(&self.buf[..remaining]);
        }
        self.head = (self.head + count) % N;
        self.len -= count;
        count
    }
}

/// A single SSH-2.0 server session.
pub struct SshServerSession {
    // Field order matters: `runner` holds slices into the static pool slot and
    // zeroizes them on drop, so `_slot` must be released after `runner` drops.
    runner: Runner<'static, Server>,
    host_key: SignKey,
    config: SshServerConfig,
    channel: Option<ChanHandle>,
    shell_rx: RingBuffer<SHELL_RX_CAPACITY>,
    authenticated: bool,
    shell_open: bool,
    closed: bool,
    _slot: SlotGuard,
}

impl SshServerSession {
    /// Create a new server session from `config`.
    pub fn new(config: SshServerConfig) -> Result<Self, SshError> {
        if !config.valid_lengths() {
            return Err(SshError::BufferFull);
        }

        let signing_key = SigningKey::from_bytes(&config.host_key_seed);
        let host_key = SignKey::Ed25519(signing_key);

        let slot_index = allocate_slot().ok_or(SshError::BufferFull)?;
        let guard = SlotGuard { index: slot_index };

        // SAFETY: `allocate_slot` gave this session exclusive ownership of the
        // slot until `guard` is dropped. The session never moves the buffers.
        let buffers: &'static mut SessionBuffers = unsafe {
            &mut *BUFFER_POOL.slots[slot_index].get()
        };
        let SessionBuffers { inbuf, outbuf } = buffers;
        let in_slice: &'static mut [u8] = inbuf;
        let out_slice: &'static mut [u8] = outbuf;
        let runner = Runner::new_server(in_slice, out_slice);

        let mut session = Self {
            runner,
            host_key,
            config,
            channel: None,
            shell_rx: RingBuffer::new(),
            authenticated: false,
            shell_open: false,
            closed: false,
            _slot: guard,
        };

        // Queue the server identification string and initial KEXINIT.
        session.pump_events()?;
        Ok(session)
    }

    fn pump_events(&mut self) -> Result<(), SshError> {
        let Self {
            runner,
            host_key,
            config,
            channel,
            shell_rx: _,
            authenticated,
            shell_open,
            closed,
            _slot: _,
        } = self;

        loop {
            let event = runner.progress().map_err(map_sunset_error)?;
            let keep_going = match event {
                Event::None => false,
                Event::Progressed => true,
                Event::Cli(_) => return Err(SshError::Protocol),
                Event::Serv(event) => match event {
                    ServEvent::Hostkeys(hostkeys) => {
                        let key: &SignKey = host_key;
                        hostkeys
                            .hostkeys(&[key])
                            .map_err(map_sunset_error)?;
                        true
                    }
                    ServEvent::FirstAuth(first) => {
                        let mut first = first;
                        first
                            .set_auth_methods(true, false)
                            .map_err(map_sunset_error)?;
                        first.reject().map_err(map_sunset_error)?;
                        true
                    }
                    ServEvent::PasswordAuth(auth) => {
                        let username_ok = auth
                            .username()
                            .map(|u| {
                                let expected =
                                    &config.username[..config.username_len.min(32)];
                                ct_eq(u.as_bytes(), expected)
                            })
                            .unwrap_or(false);
                        let password_ok = auth
                            .password()
                            .map(|p| {
                                if config.password_hashed {
                                    let cand = hash_password(
                                        &config.password_salt,
                                        p.as_bytes(),
                                    );
                                    constant_time_eq(&cand, &config.password_hash)
                                } else {
                                    let expected =
                                        &config.password[..config.password_len.min(32)];
                                    constant_time_eq(p.as_bytes(), expected)
                                }
                            })
                            .unwrap_or(false);

                        if username_ok && password_ok {
                            auth.allow().map_err(map_sunset_error)?;
                        } else {
                            auth.reject().map_err(map_sunset_error)?;
                        }
                        true
                    }
                    ServEvent::PubkeyAuth(auth) => {
                        auth.reject().map_err(map_sunset_error)?;
                        true
                    }
                    ServEvent::Authenticated => {
                        *authenticated = true;
                        true
                    }
                    ServEvent::OpenSession(open) => {
                        if channel.is_none() {
                            let handle = open.accept().map_err(map_sunset_error)?;
                            *channel = Some(handle);
                        } else {
                            let _ = open
                                .reject(ChanFail::SSH_OPEN_RESOURCE_SHORTAGE);
                        }
                        true
                    }
                    ServEvent::SessionPty(pty) => {
                        pty.succeed().map_err(map_sunset_error)?;
                        true
                    }
                    ServEvent::SessionShell(shell) => {
                        shell.succeed().map_err(map_sunset_error)?;
                        *shell_open = true;
                        true
                    }
                    ServEvent::SessionExec(exec) => {
                        exec.fail().map_err(map_sunset_error)?;
                        true
                    }
                    ServEvent::SessionSubsystem(subsystem) => {
                        subsystem.fail().map_err(map_sunset_error)?;
                        true
                    }
                    ServEvent::SessionEnv(env) => {
                        env.succeed().map_err(map_sunset_error)?;
                        true
                    }
                    ServEvent::Defunct => {
                        *closed = true;
                        false
                    }
                    ServEvent::PollAgain => true,
                },
            };

            if !keep_going {
                break;
            }
        }
        Ok(())
    }

    fn drain_channel_input(&mut self) -> Result<(), SshError> {
        loop {
            let Some((_num, data_type, _remaining)) =
                self.runner.read_channel_ready()
            else {
                return Ok(());
            };

            let Some(channel) = self.channel.as_ref() else {
                // Data arrived without an accepted session channel.
                return Err(SshError::Protocol);
            };

            if data_type != ChanData::Normal {
                self.runner
                    .discard_read_channel(channel)
                    .map_err(map_sunset_error)?;
                continue;
            }

            let available = self.shell_rx.available();
            if available == 0 {
                return Ok(());
            }

            let mut tmp = [0u8; 256];
            let to_read = available.min(tmp.len());
            let read = match self
                .runner
                .read_channel(channel, ChanData::Normal, &mut tmp[..to_read])
            {
                Ok(n) => n,
                Err(sunset::Error::ChannelEOF) => return Ok(()),
                Err(error) => return Err(map_sunset_error(error)),
            };
            if read == 0 {
                return Ok(());
            }
            let pushed = self.shell_rx.push(&tmp[..read]);
            if pushed != read {
                return Err(SshError::BufferFull);
            }
        }
    }

    /// Feed incoming TCP bytes into the SSH engine and process server events.
    ///
    /// Returns the number of bytes consumed. A short return means internal
    /// buffers are full or the session can accept more input after the
    /// application drains shell input.
    pub fn step_rx(&mut self, net_in: &[u8]) -> Result<usize, SshError> {
        if self.closed {
            return Err(SshError::Closed);
        }

        // Process any pending engine state first.
        self.drain_channel_input()?;
        self.pump_events()?;
        self.drain_channel_input()?;

        let mut consumed = 0usize;
        while consumed < net_in.len() {
            if !self.runner.is_input_ready() {
                self.drain_channel_input()?;
                if !self.runner.is_input_ready() {
                    // The receive ring is full or a packet is still pending;
                    // backpressure the caller until shell input is consumed.
                    break;
                }
            }

            let n = self
                .runner
                .input(&net_in[consumed..])
                .map_err(map_sunset_error)?;
            if n == 0 {
                break;
            }
            consumed += n;

            self.pump_events()?;
            self.drain_channel_input()?;

            if self.closed {
                break;
            }
        }

        if net_in.is_empty() {
            self.pump_events()?;
            self.drain_channel_input()?;
        }

        Ok(consumed)
    }

    /// Drain outgoing encrypted SSH bytes for sending over TCP.
    pub fn step_tx(&mut self, net_out: &mut [u8]) -> Result<usize, SshError> {
        if self.closed {
            return Ok(0);
        }
        let out = self.runner.output_buf();
        let count = out.len().min(net_out.len());
        if count == 0 {
            return Ok(0);
        }
        net_out[..count].copy_from_slice(&out[..count]);
        self.runner.consume_output(count);
        // Draining the output can unblock KEX packets (for example, KEXINIT
        // is only queued once the identification string has been drained).
        self.pump_events()?;
        Ok(count)
    }

    /// Read decrypted interactive shell bytes received on the open channel.
    pub fn read_shell_input(&mut self, out: &mut [u8]) -> Result<usize, SshError> {
        if self.closed {
            return Err(SshError::Closed);
        }
        Ok(self.shell_rx.pop(out))
    }

    /// Queue shell output bytes on the open session channel.
    ///
    /// May return fewer bytes than requested when the SSH output buffer or
    /// remote channel window is temporarily full.
    pub fn write_shell_output(&mut self, data: &[u8]) -> Result<usize, SshError> {
        if self.closed {
            return Err(SshError::Closed);
        }
        let Some(channel) = self.channel.as_ref() else {
            return Err(SshError::Protocol);
        };

        let mut written = 0usize;
        while written < data.len() {
            match self
                .runner
                .write_channel(channel, ChanData::Normal, &data[written..])
            {
                Ok(0) => break,
                Ok(n) => written += n,
                Err(sunset::Error::ChannelEOF) => {
                    // The channel is no longer writable; drop the remainder.
                    break;
                }
                Err(error) => return Err(map_sunset_error(error)),
            }
        }
        Ok(written)
    }

    /// Whether the client successfully authenticated.
    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Whether the session shell has been opened.
    pub fn is_shell_open(&self) -> bool {
        self.shell_open
    }

    /// Whether the SSH session has reached the defunct/closed state.
    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    use subtle::ConstantTimeEq;
    bool::from(a.ct_eq(b))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq(a, b)
}

fn map_sunset_error(error: sunset::Error) -> SshError {
    match error {
        sunset::Error::NoRoom { .. } | sunset::Error::BusySend { .. } => {
            SshError::BufferFull
        }
        sunset::Error::BadKey => SshError::InvalidKey,
        sunset::Error::SessionEOF | sunset::Error::ChannelEOF => SshError::Closed,
        _ => SshError::Protocol,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;
    use sunset::{CliEvent, Event};

    struct ClientState<'a> {
        username: &'a str,
        password: &'a str,
        max_password_attempts: usize,
        password_attempts: usize,
        authenticated: bool,
        password_rejected: bool,
        shell_requested: bool,
        session_opened: bool,
        defunct: bool,
        saw_ed25519_hostkey: bool,
        stop: bool,
        error: Option<sunset::Error>,
    }

    impl<'a> ClientState<'a> {
        fn new(username: &'a str, password: &'a str) -> Self {
            Self {
                username,
                password,
                max_password_attempts: 4,
                password_attempts: 0,
                authenticated: false,
                password_rejected: false,
                shell_requested: false,
                session_opened: false,
                defunct: false,
                saw_ed25519_hostkey: false,
                stop: false,
                error: None,
            }
        }
    }

    fn drive_client(
        client: &mut Runner<'_, sunset::Client>,
        state: &mut ClientState<'_>,
    ) {
        if state.stop {
            return;
        }

        loop {
            let event = match client.progress() {
                Ok(event) => event,
                Err(error) => {
                    state.error = Some(error);
                    state.stop = true;
                    return;
                }
            };

            match event {
                Event::None | Event::Progressed => break,
                Event::Serv(_) => {
                    state.error = Some(sunset::Error::msg("unexpected server event"));
                    state.stop = true;
                    break;
                }
                Event::Cli(cli_event) => match cli_event {
                    CliEvent::Hostkey(hostkey) => {
                        if matches!(hostkey.hostkey(), Ok(sunset::PubKey::Ed25519(_))) {
                            state.saw_ed25519_hostkey = true;
                        }
                        if let Err(error) = hostkey.accept() {
                            state.error = Some(error);
                            state.stop = true;
                            break;
                        }
                    }
                    CliEvent::Username(username) => {
                        if let Err(error) = username.username(state.username) {
                            state.error = Some(error);
                            state.stop = true;
                            break;
                        }
                    }
                    CliEvent::Password(password) => {
                        if state.password_attempts >= state.max_password_attempts {
                            state.password_rejected = true;
                            state.stop = true;
                            break;
                        }
                        state.password_attempts += 1;
                        if let Err(error) = password.password(state.password) {
                            state.error = Some(error);
                            state.stop = true;
                            break;
                        }
                    }
                    CliEvent::Pubkey(pubkey) => {
                        if let Err(error) = pubkey.skip() {
                            state.error = Some(error);
                            state.stop = true;
                            break;
                        }
                    }
                    CliEvent::AgentSign(sign) => {
                        if let Err(error) = sign.skip() {
                            state.error = Some(error);
                            state.stop = true;
                            break;
                        }
                    }
                    CliEvent::Banner(_) => {}
                    CliEvent::Authenticated => {
                        state.authenticated = true;
                    }
                    CliEvent::SessionOpened(mut opener) => {
                        state.session_opened = true;
                        if let Err(error) = opener.shell() {
                            state.error = Some(error);
                            state.stop = true;
                            break;
                        }
                        state.shell_requested = true;
                    }
                    CliEvent::SessionExit(_) => {}
                    CliEvent::Defunct => {
                        state.defunct = true;
                        state.stop = true;
                        break;
                    }
                    CliEvent::PollAgain => continue,
                },
            }
        }
    }

    fn drain_client_output(
        client: &mut Runner<'_, sunset::Client>,
        out: &mut [u8],
    ) -> usize {
        let pending = client.output_buf();
        let n = pending.len().min(out.len());
        if n == 0 {
            return 0;
        }
        out[..n].copy_from_slice(&pending[..n]);
        client.consume_output(n);
        n
    }

    fn pump_once(
        client: &mut Runner<'_, sunset::Client>,
        state: &mut ClientState<'_>,
        server: &mut SshServerSession,
        c2s: &mut [u8],
        s2c: &mut [u8],
    ) {
        if state.stop {
            return;
        }

        drive_client(client, state);
        if state.stop {
            return;
        }

        // Client -> server.
        loop {
            let n = drain_client_output(client, c2s);
            if n == 0 {
                break;
            }
            let mut offset = 0usize;
            while offset < n {
                let consumed = server
                    .step_rx(&c2s[offset..n])
                    .expect("server step_rx failed");
                assert!(consumed > 0, "server refused input without progress");
                offset += consumed;
            }
            drive_client(client, state);
            if state.stop {
                return;
            }
        }

        // Server -> client.
        loop {
            let n = server.step_tx(s2c).expect("server step_tx failed");
            if n == 0 {
                break;
            }
            let mut offset = 0usize;
            while offset < n {
                let consumed = client
                    .input(&s2c[offset..n])
                    .expect("client input failed");
                if consumed == 0 {
                    drive_client(client, state);
                    if state.stop {
                        return;
                    }
                    let retried = client
                        .input(&s2c[offset..n])
                        .expect("client input retry failed");
                    assert!(retried > 0, "client input stalled");
                    offset += retried;
                } else {
                    offset += consumed;
                }
                drive_client(client, state);
                if state.stop {
                    return;
                }
            }
        }

        drive_client(client, state);
    }

    #[test]
    fn default_config_is_expected() {
        let config = SshServerConfig::default_config();
        assert_eq!(&config.username[..config.username_len], b"admin");
        assert_eq!(&config.password[..config.password_len], b"l2rt");
        assert_eq!(config.host_key_seed, DEFAULT_HOST_KEY_SEED);
        assert_eq!(config.username_len, 5);
        assert_eq!(config.password_len, 4);
        assert_eq!(config, SshServerConfig::default());
    }

    #[test]
    fn config_helpers_validate_lengths() {
        let seed = [0x5au8; 32];
        let config = SshServerConfig::new("alice", "secret", seed).unwrap();
        assert_eq!(&config.username[..config.username_len], b"alice");
        assert_eq!(&config.password[..config.password_len], b"secret");
        assert_eq!(config.host_key_seed, seed);

        let config = SshServerConfig::with_credentials(b"bob", b"pw").unwrap();
        assert_eq!(&config.username[..config.username_len], b"bob");
        assert_eq!(&config.password[..config.password_len], b"pw");
        assert_eq!(config.host_key_seed, DEFAULT_HOST_KEY_SEED);

        assert_eq!(
            SshServerConfig::new([0u8; 33].as_slice(), b"pw", seed),
            Err(SshError::BufferFull)
        );
        assert_eq!(
            SshServerConfig::with_credentials("user", &[0u8; 33][..]),
            Err(SshError::BufferFull)
        );
    }

    #[test]
    fn wrong_password_is_rejected() {
        let mut server = SshServerSession::new(SshServerConfig::default_config()).unwrap();
        let mut client_in = [0u8; 8192];
        let mut client_out = [0u8; 8192];
        let mut client = Runner::new_client(&mut client_in, &mut client_out);
        let mut state = ClientState::new("admin", "wrong-password");
        state.max_password_attempts = 1;

        let mut c2s = [0u8; 8192];
        let mut s2c = [0u8; 8192];

        for _ in 0..200 {
            pump_once(
                &mut client,
                &mut state,
                &mut server,
                &mut c2s,
                &mut s2c,
            );
            if state.password_rejected || state.error.is_some() {
                break;
            }
        }

        assert!(state.saw_ed25519_hostkey);
        assert!(state.password_rejected);
        assert_eq!(state.password_attempts, 1);
        assert!(!state.authenticated);
        assert!(!server.is_authenticated());
        assert!(!server.is_shell_open());
        assert!(!server.is_closed());
    }

    #[test]
    fn hashed_password_config_accepts_match_and_rejects_wrong() {
        let salt = derive_salt(b"admin", b"hashed-secret");
        let hash = hash_password(&salt, b"hashed-secret");
        let config = SshServerConfig::with_password_hash("admin", salt, hash).unwrap();
        assert!(config.valid_lengths());
        assert_eq!(config.password_len, 0);

        let mut server = SshServerSession::new(config).unwrap();
        let mut client_in = [0u8; 8192];
        let mut client_out = [0u8; 8192];
        let mut client = Runner::new_client(&mut client_in, &mut client_out);
        let mut state = ClientState::new("admin", "hashed-secret");
        let mut c2s = [0u8; 8192];
        let mut s2c = [0u8; 8192];
        for _ in 0..400 {
            pump_once(&mut client, &mut state, &mut server, &mut c2s, &mut s2c);
            assert!(state.error.is_none(), "client error: {:?}", state.error);
            if state.authenticated && server.is_authenticated() {
                break;
            }
        }
        assert!(state.authenticated);
        assert!(server.is_authenticated());

        let wrong_config =
            SshServerConfig::with_password_hash("admin", salt, hash).unwrap();
        let mut wrong_server = SshServerSession::new(wrong_config).unwrap();
        let mut wrong_in = [0u8; 8192];
        let mut wrong_out = [0u8; 8192];
        let mut wrong_client = Runner::new_client(&mut wrong_in, &mut wrong_out);
        let mut wrong_state = ClientState::new("admin", "hashed-secret-wrong");
        wrong_state.max_password_attempts = 1;
        for _ in 0..400 {
            pump_once(
                &mut wrong_client,
                &mut wrong_state,
                &mut wrong_server,
                &mut c2s,
                &mut s2c,
            );
            if wrong_state.password_rejected || wrong_state.error.is_some() {
                break;
            }
        }
        assert!(wrong_state.password_rejected);
        assert!(!wrong_state.authenticated);
        assert!(!wrong_server.is_authenticated());
    }

    #[test]
    fn full_handshake_and_shell_exchange() {
        let config = SshServerConfig::with_credentials(b"admin", b"l2rt").unwrap();
        let mut server = SshServerSession::new(config).unwrap();
        let mut client_in = [0u8; 8192];
        let mut client_out = [0u8; 8192];
        let mut client = Runner::new_client(&mut client_in, &mut client_out);
        let mut state = ClientState::new("admin", "l2rt");

        let mut c2s = [0u8; 8192];
        let mut s2c = [0u8; 8192];

        // Complete KEX and password authentication.
        for _ in 0..400 {
            pump_once(
                &mut client,
                &mut state,
                &mut server,
                &mut c2s,
                &mut s2c,
            );
            assert!(state.error.is_none(), "client error: {:?}", state.error);
            if state.authenticated && server.is_authenticated() {
                break;
            }
        }

        assert!(state.saw_ed25519_hostkey);
        assert!(state.authenticated);
        assert!(server.is_authenticated());

        let channel = client.open_client_session().unwrap();

        // Open the session channel and request a shell.
        for _ in 0..400 {
            pump_once(
                &mut client,
                &mut state,
                &mut server,
                &mut c2s,
                &mut s2c,
            );
            assert!(state.error.is_none(), "client error: {:?}", state.error);
            if state.session_opened && state.shell_requested && server.is_shell_open() {
                break;
            }
        }

        assert!(state.session_opened);
        assert!(state.shell_requested);
        assert!(server.is_shell_open());
        assert!(!server.is_closed());

        // Client -> server shell command.
        let command = b"show version\n";
        let written = client
            .write_channel(&channel, ChanData::Normal, command)
            .unwrap();
        assert_eq!(written, command.len());

        let mut received = Vec::new();
        for _ in 0..200 {
            pump_once(
                &mut client,
                &mut state,
                &mut server,
                &mut c2s,
                &mut s2c,
            );
            assert!(state.error.is_none(), "client error: {:?}", state.error);
            let mut buf = [0u8; 64];
            let n = server.read_shell_input(&mut buf).unwrap();
            received.extend_from_slice(&buf[..n]);
            if received.len() >= command.len() {
                break;
            }
        }
        assert_eq!(received.as_slice(), command);

        // Server -> client shell response.
        let response = b"l2rt-test ssh server\r\n";
        let written = server.write_shell_output(response).unwrap();
        assert_eq!(written, response.len());

        let mut client_received = Vec::new();
        for _ in 0..200 {
            pump_once(
                &mut client,
                &mut state,
                &mut server,
                &mut c2s,
                &mut s2c,
            );
            assert!(state.error.is_none(), "client error: {:?}", state.error);
            let mut buf = [0u8; 64];
            let n = client
                .read_channel(&channel, ChanData::Normal, &mut buf)
                .unwrap();
            client_received.extend_from_slice(&buf[..n]);
            if client_received.len() >= response.len() {
                break;
            }
        }
        assert_eq!(client_received.as_slice(), response);

        // A second exchange to verify the connection stays live bidirectionally.
        let command2 = b"ping\n";
        assert_eq!(
            client
                .write_channel(&channel, ChanData::Normal, command2)
                .unwrap(),
            command2.len()
        );
        let mut received2 = Vec::new();
        for _ in 0..200 {
            pump_once(
                &mut client,
                &mut state,
                &mut server,
                &mut c2s,
                &mut s2c,
            );
            assert!(state.error.is_none(), "client error: {:?}", state.error);
            let mut buf = [0u8; 64];
            let n = server.read_shell_input(&mut buf).unwrap();
            received2.extend_from_slice(&buf[..n]);
            if received2.len() >= command2.len() {
                break;
            }
        }
        assert_eq!(received2.as_slice(), command2);

        let response2 = b"pong\n";
        assert_eq!(
            server.write_shell_output(response2).unwrap(),
            response2.len()
        );
        let mut client_received2 = Vec::new();
        for _ in 0..200 {
            pump_once(
                &mut client,
                &mut state,
                &mut server,
                &mut c2s,
                &mut s2c,
            );
            assert!(state.error.is_none(), "client error: {:?}", state.error);
            let mut buf = [0u8; 64];
            let n = client
                .read_channel(&channel, ChanData::Normal, &mut buf)
                .unwrap();
            client_received2.extend_from_slice(&buf[..n]);
            if client_received2.len() >= response2.len() {
                break;
            }
        }
        assert_eq!(client_received2.as_slice(), response2);
    }

    #[test]
    fn shell_accessors_and_buffers() {
        let config = SshServerConfig::default_config();
        let mut server = SshServerSession::new(config).unwrap();
        let mut out = [0u8; 64];
        assert_eq!(server.read_shell_input(&mut out).unwrap(), 0);
        assert_eq!(server.write_shell_output(b"x"), Err(SshError::Protocol));
        assert_eq!(server.step_tx(&mut []).unwrap(), 0);
        assert_eq!(server.step_rx(&[]).unwrap(), 0);
        assert!(!server.is_authenticated());
        assert!(!server.is_shell_open());
        assert!(!server.is_closed());
    }

    #[test]
    fn session_slots_are_released_on_drop() {
        let first =
            SshServerSession::new(SshServerConfig::default_config()).unwrap();
        let second =
            SshServerSession::new(SshServerConfig::default_config()).unwrap();
        assert!(!first.is_closed());
        assert!(!second.is_closed());
        drop(first);
        drop(second);

        // Slots are returned on drop and can be reused.
        let replacement =
            SshServerSession::new(SshServerConfig::default_config()).unwrap();
        assert!(!replacement.is_closed());
        assert!(MAX_SSH_SESSIONS > 0);
    }

    #[test]
    fn ring_buffer_push_pop_wraps() {
        let mut ring = RingBuffer::<8>::new();
        let mut out = [0u8; 8];
        assert_eq!(ring.push(b"abcdef"), 6);
        assert_eq!(ring.pop(&mut out[..4]), 4);
        assert_eq!(&out[..4], b"abcd");
        assert_eq!(ring.push(b"ghijkl"), 6);
        assert_eq!(ring.available(), 0);
        assert_eq!(ring.pop(&mut out), 8);
        assert_eq!(&out, b"efghijkl");
        assert_eq!(ring.pop(&mut out), 0);
    }

    #[test]
    fn password_hash_config_and_format_roundtrip() {
        let salt = derive_salt(b"ops", b"correct-horse");
        let hash = hash_password(&salt, b"correct-horse");
        let config = SshServerConfig::with_password_hash("ops", salt, hash).unwrap();
        assert!(config.password_hashed);
        assert_eq!(config.password_len, 0);
        assert_eq!(config.password, [0u8; 32]);
        assert_eq!(config.password_salt, salt);
        assert_eq!(config.password_hash, hash);
        assert_ne!(
            hash_password(&config.password_salt, b"wrong-horse"),
            config.password_hash
        );

        let mut encoded = String::new();
        format_encrypted_password(&salt, &hash, &mut encoded).unwrap();
        assert!(encoded.starts_with("$5$"));
        assert_eq!(encoded.len(), 3 + 16 + 1 + 64);
        assert_eq!(parse_encrypted_password(&encoded), Some((salt, hash)));
        let quoted = format!("\"{}\"", encoded);
        assert_eq!(parse_encrypted_password(&quoted), Some((salt, hash)));
        assert_eq!(parse_encrypted_password("$5$nothex"), None);
    }

    #[test]
    fn constant_time_compare_matches_semantics() {
        assert!(ct_eq(b"admin", b"admin"));
        assert!(!ct_eq(b"admin", b"admi"));
        assert!(!ct_eq(b"admin", b"admiN"));
        assert!(!ct_eq(b"", b"x"));
        assert!(ct_eq(b"", b""));
    }
}
