//! Minimal no_std cryptographic primitives used by the in-kernel SSH-2.0
//! self-test client (SHA-256, X25519, ChaCha20 and Poly1305).
//!
//! All primitives are backed by the RustCrypto `no_std` crates.

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

/// Streaming SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    inner: sha2::Sha256,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            inner: sha2::Sha256::default(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        sha2::Digest::update(&mut self.inner, data);
    }

    pub fn finalize(self) -> [u8; 32] {
        let digest = sha2::Digest::finalize(self.inner);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

// ---------------------------------------------------------------------------
// X25519
// ---------------------------------------------------------------------------

pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*scalar, *point)
}

pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*scalar, x25519_dalek::X25519_BASEPOINT_BYTES)
}

// ---------------------------------------------------------------------------
// ChaCha20 (IETF 96-bit nonce, 32-bit block counter)
// ---------------------------------------------------------------------------

pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};

    let key = chacha20::Key::from(*key);
    let nonce = chacha20::Nonce::from(*nonce);
    let mut cipher = chacha20::ChaCha20::new(&key, &nonce);
    cipher.seek(u64::from(counter) * 64);
    cipher.apply_keystream(data);
}

// ---------------------------------------------------------------------------
// Poly1305
// ---------------------------------------------------------------------------

pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    use poly1305::universal_hash::KeyInit;

    let key = poly1305::Key::from(*key);
    let tag = poly1305::Poly1305::new(&key).compute_unpadded(msg);
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag);
    out
}
