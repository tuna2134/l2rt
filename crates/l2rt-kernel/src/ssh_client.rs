//! Minimal in-kernel SSH-2.0 client used to exercise the sunset-backed
//! [`l2rt_core::ssh::SshServerSession`] without any heap allocation.
//!
//! It implements just enough of SSH-2.0 (curve25519-sha256 key exchange,
//! chacha20-poly1305@openssh.com transport encryption, password userauth,
//! session channel and shell channel data) to talk to the kernel's own SSH
//! server in memory.

use crate::crypto::{Sha256, chacha20_xor, poly1305, x25519, x25519_base};
use crate::rng::rdtsc;

const CLIENT_VERSION: &[u8] = b"SSH-2.0-l2rt_selftest";
const INBUF_CAPACITY: usize = 8192;
const OUTBUF_CAPACITY: usize = 8192;
const KEX_CAPACITY: usize = 512;
const RECEIVED_CAPACITY: usize = 4096;

fn random_bytes(out: &mut [u8]) {
    let mut state = rdtsc() ^ 0x9e37_79b9_7f4a_7c15;
    for byte in out.iter_mut() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state >> 24) as u8;
    }
}

fn seq_nonce(seq: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[8..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn hash_string(hash: &mut Sha256, bytes: &[u8]) {
    hash.update(&(bytes.len() as u32).to_be_bytes());
    hash.update(bytes);
}

fn push_string(out: &mut [u8], len: &mut usize, bytes: &[u8]) -> bool {
    if *len + 4 + bytes.len() > out.len() {
        return false;
    }
    out[*len..*len + 4].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
    *len += 4;
    out[*len..*len + bytes.len()].copy_from_slice(bytes);
    *len += bytes.len();
    true
}

fn push_u32(out: &mut [u8], len: &mut usize, value: u32) -> bool {
    if *len + 4 > out.len() {
        return false;
    }
    out[*len..*len + 4].copy_from_slice(&value.to_be_bytes());
    *len += 4;
    true
}

fn read_string<'a>(payload: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
    if *offset + 4 > payload.len() {
        return None;
    }
    let len = u32::from_be_bytes([
        payload[*offset],
        payload[*offset + 1],
        payload[*offset + 2],
        payload[*offset + 3],
    ]) as usize;
    *offset += 4;
    if *offset + len > payload.len() {
        return None;
    }
    let out = &payload[*offset..*offset + len];
    *offset += len;
    Some(out)
}

fn read_u32(payload: &[u8], offset: &mut usize) -> Option<u32> {
    if *offset + 4 > payload.len() {
        return None;
    }
    let value = u32::from_be_bytes([
        payload[*offset],
        payload[*offset + 1],
        payload[*offset + 2],
        payload[*offset + 3],
    ]);
    *offset += 4;
    Some(value)
}

pub struct SshTestClient {
    inbuf: [u8; INBUF_CAPACITY],
    in_len: usize,
    outbuf: [u8; OUTBUF_CAPACITY],
    out_len: usize,
    recv_seq: u32,
    send_seq: u32,
    got_server_version: bool,
    server_version: [u8; 128],
    server_version_len: usize,
    client_kexinit: [u8; KEX_CAPACITY],
    client_kexinit_len: usize,
    server_kexinit: [u8; KEX_CAPACITY],
    server_kexinit_len: usize,
    client_private: [u8; 32],
    client_public: [u8; 32],
    send_key: Option<[u8; 64]>,
    recv_key: Option<[u8; 64]>,
    pending_recv_key: Option<[u8; 64]>,
    authenticated: bool,
    shell_requested: bool,
    server_channel: u32,
    received: [u8; RECEIVED_CAPACITY],
    received_len: usize,
    failed: bool,
}

impl SshTestClient {
    pub fn new() -> Self {
        let mut client = Self {
            inbuf: [0u8; INBUF_CAPACITY],
            in_len: 0,
            outbuf: [0u8; OUTBUF_CAPACITY],
            out_len: 0,
            recv_seq: 0,
            send_seq: 0,
            got_server_version: false,
            server_version: [0u8; 128],
            server_version_len: 0,
            client_kexinit: [0u8; KEX_CAPACITY],
            client_kexinit_len: 0,
            server_kexinit: [0u8; KEX_CAPACITY],
            server_kexinit_len: 0,
            client_private: [0u8; 32],
            client_public: [0u8; 32],
            send_key: None,
            recv_key: None,
            pending_recv_key: None,
            authenticated: false,
            shell_requested: false,
            server_channel: 0,
            received: [0u8; RECEIVED_CAPACITY],
            received_len: 0,
            failed: false,
        };
        client.queue_version();
        client.queue_kexinit();
        client
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn authenticated(&self) -> bool {
        self.authenticated
    }

    pub fn shell_requested(&self) -> bool {
        self.shell_requested
    }

    pub fn received(&self) -> &[u8] {
        &self.received[..self.received_len]
    }

    pub fn clear_received(&mut self) {
        self.received_len = 0;
    }

    pub fn drain_out(&mut self, out: &mut [u8]) -> usize {
        let count = self.out_len.min(out.len());
        out[..count].copy_from_slice(&self.outbuf[..count]);
        if count < self.out_len {
            self.outbuf.copy_within(count..self.out_len, 0);
        }
        self.out_len -= count;
        count
    }

    fn push_out(&mut self, bytes: &[u8]) {
        if self.out_len + bytes.len() > self.outbuf.len() {
            self.failed = true;
            return;
        }
        self.outbuf[self.out_len..self.out_len + bytes.len()].copy_from_slice(bytes);
        self.out_len += bytes.len();
    }

    fn queue_version(&mut self) {
        self.push_out(CLIENT_VERSION);
        self.push_out(b"\r\n");
    }

    fn queue_kexinit(&mut self) {
        let mut payload = [0u8; KEX_CAPACITY];
        let mut len = 0usize;
        payload[len] = 20;
        len += 1;
        let mut cookie = [0u8; 16];
        random_bytes(&mut cookie);
        payload[len..len + 16].copy_from_slice(&cookie);
        len += 16;

        let mut ok = push_string(&mut payload, &mut len, b"curve25519-sha256")
            && push_string(&mut payload, &mut len, b"ssh-ed25519")
            && push_string(
                &mut payload,
                &mut len,
                b"chacha20-poly1305@openssh.com",
            )
            && push_string(
                &mut payload,
                &mut len,
                b"chacha20-poly1305@openssh.com",
            )
            && push_string(&mut payload, &mut len, b"hmac-sha2-256")
            && push_string(&mut payload, &mut len, b"hmac-sha2-256")
            && push_string(&mut payload, &mut len, b"none")
            && push_string(&mut payload, &mut len, b"none")
            && push_string(&mut payload, &mut len, b"")
            && push_string(&mut payload, &mut len, b"");
        if ok {
            if len >= payload.len() {
                ok = false;
            } else {
                payload[len] = 0; // first_kex_packet_follows
                len += 1;
                ok = push_u32(&mut payload, &mut len, 0);
            }
        }
        if !ok || len > KEX_CAPACITY {
            self.failed = true;
            return;
        }
        self.client_kexinit[..len].copy_from_slice(&payload[..len]);
        self.client_kexinit_len = len;
        self.send_clear_packet(&payload[..len]);
    }

    fn send_clear_packet(&mut self, payload: &[u8]) {
        let base = 4 + 1 + payload.len();
        let mut pad = 8 - (base % 8);
        if pad < 4 {
            pad += 8;
        }
        let packet_len = 1 + payload.len() + pad;
        let total = 4 + packet_len;
        let mut packet = [0u8; 1024];
        if total > packet.len() {
            self.failed = true;
            return;
        }
        packet[0..4].copy_from_slice(&(packet_len as u32).to_be_bytes());
        packet[4] = pad as u8;
        packet[5..5 + payload.len()].copy_from_slice(payload);
        self.push_out(&packet[..total]);
        self.send_seq = self.send_seq.wrapping_add(1);
    }

    fn send_encrypted_packet(&mut self, payload: &[u8]) {
        let Some(key) = self.send_key else {
            self.failed = true;
            return;
        };
        let content = 1 + payload.len();
        let mut pad = 8 - (content % 8);
        if pad < 4 {
            pad += 8;
        }
        let packet_len = content + pad;
        let enc_len = 4 + packet_len;
        let total = enc_len + 16;
        let mut packet = [0u8; 1152];
        if total > packet.len() {
            self.failed = true;
            return;
        }
        packet[0..4].copy_from_slice(&(packet_len as u32).to_be_bytes());
        packet[4] = pad as u8;
        packet[5..5 + payload.len()].copy_from_slice(payload);

        let mut k1 = [0u8; 32];
        let mut k2 = [0u8; 32];
        k1.copy_from_slice(&key[32..64]);
        k2.copy_from_slice(&key[0..32]);
        let nonce = seq_nonce(self.send_seq);

        chacha20_xor(&k1, 0, &nonce, &mut packet[0..4]);
        chacha20_xor(&k2, 1, &nonce, &mut packet[4..enc_len]);

        let mut poly_key = [0u8; 32];
        chacha20_xor(&k2, 0, &nonce, &mut poly_key);
        let tag = poly1305(&poly_key, &packet[..enc_len]);
        packet[enc_len..total].copy_from_slice(&tag);

        self.push_out(&packet[..total]);
        self.send_seq = self.send_seq.wrapping_add(1);
    }

    fn send_packet(&mut self, payload: &[u8]) {
        if self.send_key.is_some() {
            self.send_encrypted_packet(payload);
        } else {
            self.send_clear_packet(payload);
        }
    }

    pub fn feed(&mut self, data: &[u8]) {
        if self.failed || data.is_empty() {
            return;
        }
        if self.in_len + data.len() > self.inbuf.len() {
            self.failed = true;
            return;
        }
        self.inbuf[self.in_len..self.in_len + data.len()].copy_from_slice(data);
        self.in_len += data.len();
        while !self.failed && self.process_one() {}
    }

    fn consume_inbuf(&mut self, count: usize) {
        if count >= self.in_len {
            self.in_len = 0;
        } else {
            self.inbuf.copy_within(count..self.in_len, 0);
            self.in_len -= count;
        }
    }

    fn process_one(&mut self) -> bool {
        if !self.got_server_version {
            let Some(pos) = self.inbuf[..self.in_len].iter().position(|&b| b == b'\n') else {
                return false;
            };
            let mut end = pos;
            if end > 0 && self.inbuf[end - 1] == b'\r' {
                end -= 1;
            }
            if end > self.server_version.len() {
                self.failed = true;
                return false;
            }
            self.server_version[..end].copy_from_slice(&self.inbuf[..end]);
            self.server_version_len = end;
            self.got_server_version = true;
            self.consume_inbuf(pos + 1);
            return true;
        }

        if self.recv_key.is_none() {
            if self.in_len < 4 {
                return false;
            }
            let packet_len = u32::from_be_bytes([
                self.inbuf[0],
                self.inbuf[1],
                self.inbuf[2],
                self.inbuf[3],
            ]) as usize;
            if packet_len < 5 || packet_len > 4096 {
                self.failed = true;
                return false;
            }
            let total = 4 + packet_len;
            if self.in_len < total {
                return false;
            }
            let pad = self.inbuf[4] as usize;
            if pad < 4 || 1 + pad > packet_len {
                self.failed = true;
                return false;
            }
            let payload_start = 5;
            let payload_end = 4 + packet_len - pad;
            let payload_len = payload_end - payload_start;
            if payload_len > 2048 {
                self.failed = true;
                return false;
            }
            let mut payload = [0u8; 2048];
            payload[..payload_len]
                .copy_from_slice(&self.inbuf[payload_start..payload_end]);
            self.consume_inbuf(total);
            self.recv_seq = self.recv_seq.wrapping_add(1);
            self.handle_payload(&payload[..payload_len]);
            return true;
        }

        if self.in_len < 4 {
            return false;
        }
        let key = self.recv_key.unwrap_or([0u8; 64]);
        let mut k1 = [0u8; 32];
        let mut k2 = [0u8; 32];
        k1.copy_from_slice(&key[32..64]);
        k2.copy_from_slice(&key[0..32]);
        let nonce = seq_nonce(self.recv_seq);

        let mut len_bytes = [self.inbuf[0], self.inbuf[1], self.inbuf[2], self.inbuf[3]];
        chacha20_xor(&k1, 0, &nonce, &mut len_bytes);
        let packet_len = u32::from_be_bytes(len_bytes) as usize;
        if packet_len < 5 || packet_len > 2048 {
            self.failed = true;
            return false;
        }
        let enc_len = 4 + packet_len;
        let total = enc_len + 16;
        if total > 2048 || self.in_len < total {
            if total > 2048 {
                self.failed = true;
            }
            return false;
        }

        let mut packet = [0u8; 2048];
        packet[..total].copy_from_slice(&self.inbuf[..total]);
        self.consume_inbuf(total);

        let mut poly_key = [0u8; 32];
        chacha20_xor(&k2, 0, &nonce, &mut poly_key);
        let expected_tag = poly1305(&poly_key, &packet[..enc_len]);
        if expected_tag[..] != packet[enc_len..total] {
            self.failed = true;
            return false;
        }

        chacha20_xor(&k2, 1, &nonce, &mut packet[4..enc_len]);
        let pad = packet[4] as usize;
        if pad < 4 || 1 + pad > packet_len {
            self.failed = true;
            return false;
        }
        let payload_start = 5;
        let payload_end = enc_len - pad;
        let payload_len = payload_end - payload_start;
        let mut payload = [0u8; 2048];
        payload[..payload_len].copy_from_slice(&packet[payload_start..payload_end]);

        self.recv_seq = self.recv_seq.wrapping_add(1);
        self.handle_payload(&payload[..payload_len]);
        true
    }

    fn handle_payload(&mut self, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        match payload[0] {
            20 => self.handle_kexinit(payload),
            31 => self.handle_kexdhreply(payload),
            21 => self.handle_newkeys(),
            51 => {
                self.failed = true;
            }
            52 => self.handle_userauth_success(),
            91 => self.handle_channel_open_confirmation(payload),
            94 => self.handle_channel_data(payload),
            1 => {
                self.failed = true;
            }
            _ => {}
        }
    }

    fn handle_kexinit(&mut self, payload: &[u8]) {
        if payload.len() > KEX_CAPACITY {
            self.failed = true;
            return;
        }
        self.server_kexinit[..payload.len()].copy_from_slice(payload);
        self.server_kexinit_len = payload.len();

        let old0 = rdtsc() as u8;
        let old1 = (rdtsc() >> 8) as u8;
        let old2 = (rdtsc() >> 16) as u8;
        let mut private = [0u8; 32];
        random_bytes(&mut private);
        // Vary the scalar slightly per handshake while remaining deterministic
        // enough for the test, and clamp it as X25519 requires.
        private[0] ^= old0;
        private[1] ^= old1;
        private[2] ^= old2;
        private[0] &= 248;
        private[31] = (private[31] & 127) | 64;
        let public = x25519_base(&private);
        self.client_private = private;
        self.client_public = public;

        let mut reply = [0u8; 64];
        reply[0] = 30;
        reply[1..5].copy_from_slice(&32u32.to_be_bytes());
        reply[5..37].copy_from_slice(&public);
        self.send_packet(&reply[..37]);
    }

    fn derive_key(&self, letter: u8, mpint_encoded: &[u8], hash_h: &[u8; 32]) -> [u8; 64] {
        let mut partial = Sha256::new();
        partial.update(mpint_encoded);
        partial.update(hash_h);

        let mut first = partial.clone();
        first.update(&[letter]);
        first.update(hash_h);
        let block1 = first.finalize();

        let mut second = partial;
        second.update(&block1);
        let block2 = second.finalize();

        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&block1);
        out[32..].copy_from_slice(&block2);
        out
    }

    fn handle_kexdhreply(&mut self, payload: &[u8]) {
        let mut offset = 1usize;
        let Some(k_s) = read_string(payload, &mut offset) else {
            self.failed = true;
            return;
        };
        let Some(q_s) = read_string(payload, &mut offset) else {
            self.failed = true;
            return;
        };
        let Some(_sig) = read_string(payload, &mut offset) else {
            self.failed = true;
            return;
        };
        if q_s.len() != 32 {
            self.failed = true;
            return;
        }
        let mut peer = [0u8; 32];
        peer.copy_from_slice(q_s);
        let shared = x25519(&self.client_private, &peer);

        let mut start = 0usize;
        while start < 32 && shared[start] == 0 {
            start += 1;
        }
        let body = if start == 32 { &shared[31..32] } else { &shared[start..] };
        let mut mpint_buf = [0u8; 40];
        let mpint_len;
        if body[0] & 0x80 != 0 {
            mpint_buf[0..4].copy_from_slice(&((body.len() + 1) as u32).to_be_bytes());
            mpint_buf[4] = 0;
            mpint_buf[5..5 + body.len()].copy_from_slice(body);
            mpint_len = 5 + body.len();
        } else {
            mpint_buf[0..4].copy_from_slice(&(body.len() as u32).to_be_bytes());
            mpint_buf[4..4 + body.len()].copy_from_slice(body);
            mpint_len = 4 + body.len();
        }
        let mpint_encoded = &mpint_buf[..mpint_len];

        let mut hash = Sha256::new();
        hash_string(&mut hash, CLIENT_VERSION);
        hash_string(&mut hash, &self.server_version[..self.server_version_len]);
        hash_string(&mut hash, &self.client_kexinit[..self.client_kexinit_len]);
        hash_string(&mut hash, &self.server_kexinit[..self.server_kexinit_len]);
        hash_string(&mut hash, k_s);
        hash_string(&mut hash, &self.client_public);
        hash_string(&mut hash, q_s);
        hash.update(mpint_encoded);
        let hash_h = hash.finalize();

        let send_key = self.derive_key(b'C', mpint_encoded, &hash_h);
        let recv_key = self.derive_key(b'D', mpint_encoded, &hash_h);
        self.pending_recv_key = Some(recv_key);

        self.send_packet(&[21]);
        self.send_key = Some(send_key);
    }

    fn handle_newkeys(&mut self) {
        if let Some(key) = self.pending_recv_key.take() {
            self.recv_key = Some(key);
        } else {
            self.failed = true;
            return;
        }

        let mut service = [0u8; 64];
        let mut len = 0usize;
        service[len] = 5;
        len += 1;
        if !push_string(&mut service, &mut len, b"ssh-userauth") {
            self.failed = true;
            return;
        }
        self.send_packet(&service[..len]);

        let mut auth = [0u8; 256];
        let mut alen = 0usize;
        auth[alen] = 50;
        alen += 1;
        let ok = push_string(&mut auth, &mut alen, b"admin")
            && push_string(&mut auth, &mut alen, b"ssh-connection")
            && push_string(&mut auth, &mut alen, b"password")
            && {
                if alen + 1 > auth.len() {
                    false
                } else {
                    auth[alen] = 0; // password change = false
                    alen += 1;
                    push_string(&mut auth, &mut alen, b"l2rt")
                }
            };
        if !ok {
            self.failed = true;
            return;
        }
        self.send_packet(&auth[..alen]);
    }

    fn handle_userauth_success(&mut self) {
        if self.authenticated {
            return;
        }
        self.authenticated = true;
        let mut open = [0u8; 64];
        let mut len = 0usize;
        open[len] = 90;
        len += 1;
        if !push_string(&mut open, &mut len, b"session")
            || !push_u32(&mut open, &mut len, 0)
            || !push_u32(&mut open, &mut len, 65_536)
            || !push_u32(&mut open, &mut len, 4096)
        {
            self.failed = true;
            return;
        }
        self.send_packet(&open[..len]);
    }

    fn handle_channel_open_confirmation(&mut self, payload: &[u8]) {
        let mut offset = 1usize;
        let Some(_recipient) = read_u32(payload, &mut offset) else {
            self.failed = true;
            return;
        };
        let Some(sender) = read_u32(payload, &mut offset) else {
            self.failed = true;
            return;
        };
        let Some(_window) = read_u32(payload, &mut offset) else {
            self.failed = true;
            return;
        };
        let Some(_max_packet) = read_u32(payload, &mut offset) else {
            self.failed = true;
            return;
        };
        self.server_channel = sender;

        let mut request = [0u8; 64];
        let mut len = 0usize;
        request[len] = 98;
        len += 1;
        if !push_u32(&mut request, &mut len, sender)
            || !push_string(&mut request, &mut len, b"shell")
        {
            self.failed = true;
            return;
        }
        if len >= request.len() {
            self.failed = true;
            return;
        }
        request[len] = 0; // want_reply = false
        len += 1;
        self.send_packet(&request[..len]);
        self.shell_requested = true;
    }

    fn handle_channel_data(&mut self, payload: &[u8]) {
        let mut offset = 1usize;
        let Some(_recipient) = read_u32(payload, &mut offset) else {
            return;
        };
        let Some(data) = read_string(payload, &mut offset) else {
            return;
        };
        let room = self.received.len() - self.received_len;
        let count = room.min(data.len());
        self.received[self.received_len..self.received_len + count]
            .copy_from_slice(&data[..count]);
        self.received_len += count;
    }

    pub fn send_channel_data(&mut self, data: &[u8]) {
        let mut payload = [0u8; 512];
        if data.len() > 400 {
            self.failed = true;
            return;
        }
        let mut len = 0usize;
        payload[len] = 94;
        len += 1;
        if !push_u32(&mut payload, &mut len, self.server_channel)
            || !push_string(&mut payload, &mut len, data)
        {
            self.failed = true;
            return;
        }
        self.send_packet(&payload[..len]);
    }
}
