//! IPsec ESP (Transport Mode over IPv6) with RFC 7634 ChaCha20-Poly1305 AEAD.
//!
//! This module is `#![no_std]` compatible and uses no heap allocation.

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use poly1305::universal_hash::{KeyInit, UniversalHash};
use poly1305::Poly1305;
use subtle::ConstantTimeEq;

use crate::types::{
    Ipv6Addr, PacketBuf, RouterError, ETHERTYPE_IPV6, ETH_HEADER_LEN, IPV6_HEADER_LEN,
    MAX_PACKET_SIZE,
};

/// IPv6 Next Header value for ESP (RFC 4303).
pub const IPPROTO_ESP: u8 = 50;

/// Fixed ESP header length (`SPI: u32 BE || Seq: u32 BE`).
pub const ESP_HEADER_LEN: usize = 8;

/// RFC 7634 explicit 8-byte IV length.
pub const ESP_IV_LEN: usize = 8;

/// Poly1305 128-bit integrity check value (ICV) length.
pub const ESP_ICV_LEN: usize = 16;

/// ESP trailer length (`pad_len: u8 || next_header: u8`).
pub const ESP_TRAILER_LEN: usize = 2;

/// ChaCha20 key length.
pub const ESP_KEY_LEN: usize = 32;

/// RFC 7634 4-byte salt length (appended to the 8-byte IV to form the nonce).
pub const ESP_SALT_LEN: usize = 4;

/// Maximum ESP overhead for a transport-mode IPv6 packet.
///
/// Header (8) + IV (8) + maximum padding (3) + trailer (2) + ICV (16).
pub const ESP_MAX_OVERHEAD: usize =
    ESP_HEADER_LEN + ESP_IV_LEN + 3 + ESP_TRAILER_LEN + ESP_ICV_LEN;

/// Compute the RFC 8439 Poly1305 tag for AAD and ciphertext data.
fn compute_tag(poly_key: &[u8; 32], aad: &[u8], data: &[u8]) -> [u8; 16] {
    let key: poly1305::Key = (*poly_key).into();
    let mut mac = Poly1305::new(&key);

    mac.update_padded(aad);
    mac.update_padded(data);

    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(data.len() as u64).to_le_bytes());
    mac.update_padded(&lengths);

    let tag = mac.finalize();
    tag.into()
}

/// RFC 8439 Section 2.8: ChaCha20-Poly1305 AEAD encryption in place.
///
/// Returns the 16-byte authentication tag.
pub fn aead_chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; 16] {
    let mut cipher = ChaCha20::new(&(*key).into(), &(*nonce).into());
    // Counter 0 produces the one-time Poly1305 key; subsequent stream bytes
    // start at block counter 1 without reinitializing the cipher state.
    let mut block = [0u8; 64];
    cipher.apply_keystream(&mut block);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block[..32]);

    cipher.apply_keystream(data);

    compute_tag(&poly_key, aad, data)
}

/// RFC 8439 Section 2.8: ChaCha20-Poly1305 AEAD decryption in place.
///
/// Verifies the tag in constant time before modifying `data`. Returns `false`
/// without touching `data` when authentication fails.
pub fn aead_chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let mut cipher = ChaCha20::new(&(*key).into(), &(*nonce).into());
    let mut block = [0u8; 64];
    cipher.apply_keystream(&mut block);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block[..32]);

    let expected = compute_tag(&poly_key, aad, data);
    let authenticated: bool = expected[..].ct_eq(&tag[..]).into();
    if !authenticated {
        return false;
    }

    cipher.apply_keystream(data);
    true
}

/// 64-bit sliding anti-replay window for inbound ESP sequence numbers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayWindow {
    max_seq: u32,
    bitmap: u64,
}

impl ReplayWindow {
    /// Create an empty replay window.
    pub const fn new() -> Self {
        Self {
            max_seq: 0,
            bitmap: 0,
        }
    }

    /// Returns true if `seq` has not been seen and falls within the window.
    pub fn check(&self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.max_seq {
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    /// Commit `seq` into the window. Call only after AEAD verification succeeds.
    pub fn update(&mut self, seq: u32) {
        if seq == 0 {
            return;
        }
        if seq > self.max_seq {
            let delta = seq - self.max_seq;
            if delta >= 64 {
                self.bitmap = 0;
            } else {
                self.bitmap <<= delta;
            }
            self.bitmap |= 1;
            self.max_seq = seq;
        } else {
            let diff = self.max_seq - seq;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

/// Configuration for an outbound/inbound ESP security association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EspSaConfig {
    pub spi_out: u32,
    pub spi_in: u32,
    pub key_out: [u8; ESP_KEY_LEN],
    pub salt_out: [u8; ESP_SALT_LEN],
    pub key_in: [u8; ESP_KEY_LEN],
    pub salt_in: [u8; ESP_SALT_LEN],
    pub local_ipv6: Ipv6Addr,
    pub remote_ipv6: Ipv6Addr,
}

impl EspSaConfig {
    /// Create a symmetric SA using the same SPI, key, and salt in both directions.
    pub const fn symmetric(
        spi: u32,
        key: [u8; 32],
        salt: [u8; 4],
        local_ipv6: Ipv6Addr,
        remote_ipv6: Ipv6Addr,
    ) -> Self {
        Self {
            spi_out: spi,
            spi_in: spi,
            key_out: key,
            salt_out: salt,
            key_in: key,
            salt_in: salt,
            local_ipv6,
            remote_ipv6,
        }
    }
}

/// ESP traffic and error statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EspStats {
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub auth_failures: u64,
    pub replay_drops: u64,
}

/// Mutable runtime state for an ESP security association.
#[derive(Debug, Clone, Copy)]
pub struct EspSaState {
    pub config: EspSaConfig,
    tx_seq: u32,
    replay: ReplayWindow,
    pub stats: EspStats,
}

impl EspSaState {
    /// Create a fresh SA state from configuration.
    pub const fn new(config: EspSaConfig) -> Self {
        Self {
            config,
            tx_seq: 0,
            replay: ReplayWindow::new(),
            stats: EspStats {
                tx_packets: 0,
                rx_packets: 0,
                auth_failures: 0,
                replay_drops: 0,
            },
        }
    }

    /// Allocate the next outbound sequence number (1..=u32::MAX).
    pub fn next_tx_seq(&mut self) -> Result<u32, RouterError> {
        if self.tx_seq == u32::MAX {
            return Err(RouterError::BufferFull);
        }
        self.tx_seq += 1;
        Ok(self.tx_seq)
    }
}

/// Encapsulate an Ethernet/IPv6 transport-mode frame with ESP.
///
/// The IPv6 header is retained in place, its Next Header is changed to ESP,
/// and the original payload is encrypted after the ESP header and IV.
pub fn encapsulate_ipv6_eth_into(
    eth_ipv6_frame: &[u8],
    sa: &mut EspSaState,
    out: &mut PacketBuf,
) -> Result<(), RouterError> {
    let ip_offset = ETH_HEADER_LEN;
    if eth_ipv6_frame.len() < ip_offset + IPV6_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let ether_type = u16::from_be_bytes([eth_ipv6_frame[12], eth_ipv6_frame[13]]);
    if ether_type != ETHERTYPE_IPV6 {
        return Err(RouterError::InvalidEtherType);
    }

    let ip = &eth_ipv6_frame[ip_offset..ip_offset + IPV6_HEADER_LEN];
    if (ip[0] >> 4) != 6 {
        return Err(RouterError::InvalidIpVersion);
    }

    let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let packet_end = ip_offset + IPV6_HEADER_LEN + payload_len;
    if eth_ipv6_frame.len() < packet_end {
        return Err(RouterError::PacketTooShort);
    }

    let orig_next_hdr = ip[6];
    let payload = &eth_ipv6_frame[ip_offset + IPV6_HEADER_LEN..packet_end];

    // RFC 4303 padding: 1, 2, ..., pad_len, pad_len, next_header, aligned to 4 bytes.
    let pad_len = (4 - ((payload.len() + 2) % 4)) % 4;
    let plaintext_len = payload.len() + pad_len + ESP_TRAILER_LEN;
    let esp_payload_len =
        ESP_HEADER_LEN + ESP_IV_LEN + plaintext_len + ESP_ICV_LEN;
    let total_out_len = ip_offset + IPV6_HEADER_LEN + esp_payload_len;
    if total_out_len > MAX_PACKET_SIZE {
        return Err(RouterError::PacketTooLarge);
    }

    let seq = sa.next_tx_seq()?;
    let seq_be = seq.to_be_bytes();
    let iv = [0u8, 0, 0, 0, seq_be[0], seq_be[1], seq_be[2], seq_be[3]];

    let mut nonce = [0u8; ESP_SALT_LEN + ESP_IV_LEN];
    nonce[..ESP_SALT_LEN].copy_from_slice(&sa.config.salt_out);
    nonce[ESP_SALT_LEN..].copy_from_slice(&iv);

    let mut aad = [0u8; ESP_HEADER_LEN];
    aad[..4].copy_from_slice(&sa.config.spi_out.to_be_bytes());
    aad[4..].copy_from_slice(&seq_be);

    // Ethernet header (preserved).
    out.data[..ETH_HEADER_LEN].copy_from_slice(&eth_ipv6_frame[..ETH_HEADER_LEN]);

    // IPv6 header (preserved, with ESP Next Header and updated payload length).
    out.data[ip_offset..ip_offset + IPV6_HEADER_LEN].copy_from_slice(ip);
    out.data[ip_offset + 4..ip_offset + 6]
        .copy_from_slice(&(esp_payload_len as u16).to_be_bytes());
    out.data[ip_offset + 6] = IPPROTO_ESP;

    // ESP header (SPI || Seq).
    let esp_start = ip_offset + IPV6_HEADER_LEN;
    out.data[esp_start..esp_start + 4].copy_from_slice(&sa.config.spi_out.to_be_bytes());
    out.data[esp_start + 4..esp_start + ESP_HEADER_LEN].copy_from_slice(&seq_be);

    // Explicit IV.
    let iv_start = esp_start + ESP_HEADER_LEN;
    out.data[iv_start..iv_start + ESP_IV_LEN].copy_from_slice(&iv);

    // Payload || padding || pad_len || original Next Header.
    let pt_start = iv_start + ESP_IV_LEN;
    out.data[pt_start..pt_start + payload.len()].copy_from_slice(payload);
    for i in 0..pad_len {
        out.data[pt_start + payload.len() + i] = (i + 1) as u8;
    }
    let trailer_start = pt_start + payload.len() + pad_len;
    out.data[trailer_start] = pad_len as u8;
    out.data[trailer_start + 1] = orig_next_hdr;

    let pt_end = pt_start + plaintext_len;
    let tag = aead_chacha20_poly1305_encrypt(
        &sa.config.key_out,
        &nonce,
        &aad,
        &mut out.data[pt_start..pt_end],
    );
    out.data[pt_end..pt_end + ESP_ICV_LEN].copy_from_slice(&tag);

    out.len = total_out_len;
    sa.stats.tx_packets += 1;
    Ok(())
}

/// Decapsulate a raw IPv6 ESP transport-mode packet (no Ethernet header).
///
/// The packet starts at byte 0 with the IPv6 header, so this also works on
/// packets produced directly by IPv6 fragment reassembly.
pub fn decapsulate_ipv6_packet_into(
    ipv6_esp_packet: &[u8],
    sa: &mut EspSaState,
    out_ipv6: &mut PacketBuf,
) -> Result<(), RouterError> {
    if ipv6_esp_packet.len() < IPV6_HEADER_LEN {
        return Err(RouterError::PacketTooShort);
    }

    let ipv6 = &ipv6_esp_packet[..IPV6_HEADER_LEN];
    if (ipv6[0] >> 4) != 6 {
        return Err(RouterError::InvalidIpVersion);
    }
    if ipv6[6] != IPPROTO_ESP {
        return Err(RouterError::InvalidProtocol);
    }

    let payload_len = u16::from_be_bytes([ipv6[4], ipv6[5]]) as usize;
    let min_esp_len = ESP_HEADER_LEN + ESP_IV_LEN + ESP_TRAILER_LEN + ESP_ICV_LEN;
    if payload_len < min_esp_len {
        return Err(RouterError::PacketTooShort);
    }

    let packet_end = IPV6_HEADER_LEN + payload_len;
    if ipv6_esp_packet.len() < packet_end {
        return Err(RouterError::PacketTooShort);
    }

    if ipv6[8..24] != sa.config.remote_ipv6.0[..]
        || ipv6[24..40] != sa.config.local_ipv6.0[..]
    {
        return Err(RouterError::AddressMismatch);
    }

    let esp_start = IPV6_HEADER_LEN;
    let spi = u32::from_be_bytes([
        ipv6_esp_packet[esp_start],
        ipv6_esp_packet[esp_start + 1],
        ipv6_esp_packet[esp_start + 2],
        ipv6_esp_packet[esp_start + 3],
    ]);
    let seq = u32::from_be_bytes([
        ipv6_esp_packet[esp_start + 4],
        ipv6_esp_packet[esp_start + 5],
        ipv6_esp_packet[esp_start + 6],
        ipv6_esp_packet[esp_start + 7],
    ]);

    if spi != sa.config.spi_in {
        sa.stats.auth_failures += 1;
        return Err(RouterError::InvalidHeaderLength);
    }

    if !sa.replay.check(seq) {
        sa.stats.replay_drops += 1;
        return Err(RouterError::InvalidHeaderLength);
    }

    let iv_start = esp_start + ESP_HEADER_LEN;
    let mut iv = [0u8; ESP_IV_LEN];
    iv.copy_from_slice(&ipv6_esp_packet[iv_start..iv_start + ESP_IV_LEN]);

    let ct_start = iv_start + ESP_IV_LEN;
    let ct_len = payload_len - ESP_HEADER_LEN - ESP_IV_LEN - ESP_ICV_LEN;
    let ct_end = ct_start + ct_len;
    let icv_start = ct_end;

    let mut icv = [0u8; ESP_ICV_LEN];
    icv.copy_from_slice(&ipv6_esp_packet[icv_start..icv_start + ESP_ICV_LEN]);

    let mut nonce = [0u8; ESP_SALT_LEN + ESP_IV_LEN];
    nonce[..ESP_SALT_LEN].copy_from_slice(&sa.config.salt_in);
    nonce[ESP_SALT_LEN..].copy_from_slice(&iv);

    let mut aad = [0u8; ESP_HEADER_LEN];
    aad[..4].copy_from_slice(&sa.config.spi_in.to_be_bytes());
    aad[4..].copy_from_slice(&seq.to_be_bytes());

    if IPV6_HEADER_LEN + ct_len > MAX_PACKET_SIZE {
        return Err(RouterError::PacketTooLarge);
    }

    out_ipv6.data[IPV6_HEADER_LEN..IPV6_HEADER_LEN + ct_len]
        .copy_from_slice(&ipv6_esp_packet[ct_start..ct_end]);

    let ok = aead_chacha20_poly1305_decrypt(
        &sa.config.key_in,
        &nonce,
        &aad,
        &mut out_ipv6.data[IPV6_HEADER_LEN..IPV6_HEADER_LEN + ct_len],
        &icv,
    );
    if !ok {
        sa.stats.auth_failures += 1;
        return Err(RouterError::InvalidHeaderLength);
    }

    // Validate the decrypted ESP trailer and sequential padding.
    let ct_base = IPV6_HEADER_LEN;
    let pad_len = out_ipv6.data[ct_base + ct_len - ESP_TRAILER_LEN] as usize;
    let inner_next_hdr = out_ipv6.data[ct_base + ct_len - 1];
    if ct_len < ESP_TRAILER_LEN + pad_len {
        sa.stats.auth_failures += 1;
        return Err(RouterError::InvalidHeaderLength);
    }

    let pad_start = ct_base + ct_len - ESP_TRAILER_LEN - pad_len;
    for i in 0..pad_len {
        if out_ipv6.data[pad_start + i] != (i + 1) as u8 {
            sa.stats.auth_failures += 1;
            return Err(RouterError::InvalidHeaderLength);
        }
    }

    let inner_payload_len = ct_len - ESP_TRAILER_LEN - pad_len;

    // Restore the inner IPv6 header fields.
    let mut restored = [0u8; IPV6_HEADER_LEN];
    restored.copy_from_slice(ipv6);
    restored[4..6].copy_from_slice(&(inner_payload_len as u16).to_be_bytes());
    restored[6] = inner_next_hdr;
    out_ipv6.data[..IPV6_HEADER_LEN].copy_from_slice(&restored);
    out_ipv6.len = IPV6_HEADER_LEN + inner_payload_len;

    sa.replay.update(seq);
    sa.stats.rx_packets += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::IPPROTO_ETHERIP;

    const LOCAL_IP: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    const REMOTE_IP: Ipv6Addr = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
    const TEST_SPI: u32 = 0xDEAD_BEEF;
    const TEST_KEY: [u8; ESP_KEY_LEN] = [0x11; ESP_KEY_LEN];
    const TEST_SALT: [u8; ESP_SALT_LEN] = [0x22; ESP_SALT_LEN];

    fn build_eth_ipv6_etherip_frame(frame: &mut [u8], inner_len: usize) -> usize {
        let total = ETH_HEADER_LEN + IPV6_HEADER_LEN + inner_len;
        frame[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

        let ip = &mut frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV6_HEADER_LEN];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&(inner_len as u16).to_be_bytes());
        ip[6] = IPPROTO_ETHERIP;
        ip[7] = 64;
        ip[8..24].copy_from_slice(&LOCAL_IP.0);
        ip[24..40].copy_from_slice(&REMOTE_IP.0);

        for (i, b) in frame[ETH_HEADER_LEN + IPV6_HEADER_LEN..total]
            .iter_mut()
            .enumerate()
        {
            *b = (i as u8).wrapping_mul(7).wrapping_add(0x30);
        }
        total
    }

    #[test]
    fn rfc8439_section_2_8_2_vector() {
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ciphertext: [u8; 114] = [
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
            0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
            0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
            0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
            0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
            0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
            0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
            0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
            0x61, 0x16,
        ];
        let expected_tag: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];

        let mut data = [0u8; 114];
        data.copy_from_slice(plaintext);
        let tag = aead_chacha20_poly1305_encrypt(&key, &nonce, &aad, &mut data);
        assert_eq!(data, expected_ciphertext);
        assert_eq!(tag, expected_tag);

        assert!(aead_chacha20_poly1305_decrypt(
            &key,
            &nonce,
            &aad,
            &mut data,
            &expected_tag
        ));
        assert_eq!(&data[..], plaintext);
    }

    #[test]
    fn transport_mode_ipv6_esp_roundtrip_all_lengths() {
        let sender_cfg =
            EspSaConfig::symmetric(TEST_SPI, TEST_KEY, TEST_SALT, LOCAL_IP, REMOTE_IP);
        let receiver_cfg =
            EspSaConfig::symmetric(TEST_SPI, TEST_KEY, TEST_SALT, REMOTE_IP, LOCAL_IP);
        let mut sender = EspSaState::new(sender_cfg);
        let mut receiver = EspSaState::new(receiver_cfg);

        let mut frame = [0u8; ETH_HEADER_LEN + IPV6_HEADER_LEN + 30];
        let mut seen_pads = [false; 4];

        for inner_len in 14..=30 {
            let frame_len = build_eth_ipv6_etherip_frame(&mut frame, inner_len);
            let expected_pad = (4 - ((inner_len + 2) % 4)) % 4;
            seen_pads[expected_pad] = true;

            let mut enc = PacketBuf::new();
            encapsulate_ipv6_eth_into(&frame[..frame_len], &mut sender, &mut enc).unwrap();

            let expected_overhead =
                ESP_HEADER_LEN + ESP_IV_LEN + expected_pad + ESP_TRAILER_LEN + ESP_ICV_LEN;
            assert_eq!(
                enc.len,
                ETH_HEADER_LEN + IPV6_HEADER_LEN + expected_overhead + inner_len
            );
            assert_eq!(&enc.data[12..14], &ETHERTYPE_IPV6.to_be_bytes());
            assert_eq!(enc.data[ETH_HEADER_LEN] >> 4, 6);
            assert_eq!(enc.data[ETH_HEADER_LEN + 6], IPPROTO_ESP);
            assert_eq!(
                u16::from_be_bytes([
                    enc.data[ETH_HEADER_LEN + 4],
                    enc.data[ETH_HEADER_LEN + 5]
                ]) as usize,
                expected_overhead + inner_len
            );
            assert_eq!(&enc.data[ETH_HEADER_LEN + 8..ETH_HEADER_LEN + 24], &LOCAL_IP.0);
            assert_eq!(&enc.data[ETH_HEADER_LEN + 24..ETH_HEADER_LEN + 40], &REMOTE_IP.0);

            let raw_ipv6 = &enc.as_slice()[ETH_HEADER_LEN..];
            let mut dec = PacketBuf::new();
            decapsulate_ipv6_packet_into(raw_ipv6, &mut receiver, &mut dec).unwrap();

            assert_eq!(dec.as_slice(), &frame[ETH_HEADER_LEN..frame_len]);
            assert_eq!(dec.as_slice()[6], IPPROTO_ETHERIP);
            assert_eq!(
                u16::from_be_bytes([dec.as_slice()[4], dec.as_slice()[5]]) as usize,
                inner_len
            );
        }

        assert!(seen_pads.iter().all(|&seen| seen));
        assert_eq!(sender.stats.tx_packets, 17);
        assert_eq!(receiver.stats.rx_packets, 17);
        assert_eq!(sender.stats.rx_packets, 0);
        assert_eq!(receiver.stats.auth_failures, 0);
        assert_eq!(receiver.stats.replay_drops, 0);
    }

    #[test]
    fn tampered_packets_fail_auth_without_advancing_replay() {
        let sender_cfg =
            EspSaConfig::symmetric(TEST_SPI, TEST_KEY, TEST_SALT, LOCAL_IP, REMOTE_IP);
        let receiver_cfg =
            EspSaConfig::symmetric(TEST_SPI, TEST_KEY, TEST_SALT, REMOTE_IP, LOCAL_IP);
        let mut sender = EspSaState::new(sender_cfg);

        let mut frame = [0u8; ETH_HEADER_LEN + IPV6_HEADER_LEN + 30];
        let frame_len = build_eth_ipv6_etherip_frame(&mut frame, 20);
        let mut enc = PacketBuf::new();
        encapsulate_ipv6_eth_into(&frame[..frame_len], &mut sender, &mut enc).unwrap();

        let raw_len = enc.len - ETH_HEADER_LEN;
        let mut valid = [0u8; MAX_PACKET_SIZE];
        valid[..raw_len].copy_from_slice(&enc.as_slice()[ETH_HEADER_LEN..]);

        let ct_offset = IPV6_HEADER_LEN + ESP_HEADER_LEN + ESP_IV_LEN;
        let spi_offset = IPV6_HEADER_LEN;
        let seq_last_offset = IPV6_HEADER_LEN + ESP_HEADER_LEN - 1;

        for kind in 0..4 {
            let mut receiver = EspSaState::new(receiver_cfg);
            let mut tampered = valid;

            match kind {
                0 => tampered[ct_offset] ^= 0x01,
                1 => tampered[spi_offset] ^= 0x01,
                2 => tampered[seq_last_offset] ^= 0x02,
                _ => tampered[raw_len - 1] ^= 0x01,
            }

            let mut out = PacketBuf::new();
            assert_eq!(
                decapsulate_ipv6_packet_into(
                    &tampered[..raw_len],
                    &mut receiver,
                    &mut out
                ),
                Err(RouterError::InvalidHeaderLength)
            );
            assert_eq!(receiver.stats.auth_failures, 1);
            assert_eq!(receiver.stats.replay_drops, 0);
            assert_eq!(receiver.stats.rx_packets, 0);

            // The original sequence number must still be accepted: the replay
            // window was not advanced by the failed authentication.
            let mut accepted = PacketBuf::new();
            decapsulate_ipv6_packet_into(
                &valid[..raw_len],
                &mut receiver,
                &mut accepted,
            )
            .unwrap();
            assert_eq!(receiver.stats.auth_failures, 1);
            assert_eq!(receiver.stats.replay_drops, 0);
            assert_eq!(receiver.stats.rx_packets, 1);
            assert_eq!(accepted.as_slice(), &frame[ETH_HEADER_LEN..frame_len]);
        }
    }

    #[test]
    fn replay_window_rules() {
        let mut window = ReplayWindow::new();

        assert!(!window.check(0));

        assert!(window.check(1));
        window.update(1);
        assert!(!window.check(1));

        // Advance to 100, which is more than 64 ahead of the previous max.
        assert!(window.check(100));
        window.update(100);

        // Out-of-order packets within 64 are accepted if unseen.
        assert!(window.check(50));
        window.update(50);
        assert!(!window.check(50));

        assert!(window.check(37));
        window.update(37);
        assert!(!window.check(37));

        // Sequence <= max - 64 is outside the window.
        assert!(!window.check(36));
        assert!(!window.check(1));
        // New packets above max are always accepted.
        assert!(window.check(101));
        window.update(101);
        assert!(!window.check(101));
        assert!(window.check(38));
        assert!(!window.check(37));
    }
}
