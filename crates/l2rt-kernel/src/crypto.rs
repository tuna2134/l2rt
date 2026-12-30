//! Minimal no_std cryptographic primitives used by the in-kernel SSH-2.0
//! self-test client (SHA-256, X25519, ChaCha20 and Poly1305).

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f,
                0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }

        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7)
                ^ w[i - 15].rotate_right(18)
                ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17)
                ^ w[i - 2].rotate_right(19)
                ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for byte in self.buf[self.buf_len..64].iter_mut() {
                *byte = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }

        for byte in self.buf[self.buf_len..56].iter_mut() {
            *byte = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_be_bytes());
        }
        out
    }
}

// ---------------------------------------------------------------------------
// X25519 (Curve25519 Montgomery ladder, TweetNaCl-style 16x16-bit field)
// ---------------------------------------------------------------------------

type Gf = [i64; 16];

fn car25519(o: &mut Gf) {
    for i in 0..16 {
        let c = o[i] >> 16;
        o[i] &= 0xffff;
        if i < 15 {
            o[i + 1] += c;
        } else {
            o[0] += c * 38;
        }
    }
}

fn fe_add(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    car25519(&mut o);
    o
}

fn fe_sub(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn fe_mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = t[i];
    }
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn fe_sq(a: &Gf) -> Gf {
    fe_mul(a, a)
}

fn fe_mul_small(a: &Gf, k: i64) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] * k;
    }
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn fe_sel(p: &mut Gf, q: &mut Gf, b: i64) {
    let mask = 0i64.wrapping_sub(b);
    for i in 0..16 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_inv(i: &Gf) -> Gf {
    let mut c = *i;
    let mut a = 253i32;
    loop {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
        if a == 0 {
            break;
        }
        a -= 1;
    }
    c
}

fn fe_unpack(s: &[u8; 32]) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = u16::from_le_bytes([s[i * 2], s[i * 2 + 1]]) as i64;
    }
    o[15] &= 0x7fff;
    o
}

fn fe_pack(a: &Gf) -> [u8; 32] {
    let mut t = *a;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_sel(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[i * 2] = (t[i] & 0xff) as u8;
        out[i * 2 + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    let x1 = fe_unpack(point);
    let mut x2: Gf = [0; 16];
    let mut z2: Gf = [0; 16];
    let mut x3 = x1;
    let mut z3: Gf = [0; 16];
    x2[0] = 1;
    z3[0] = 1;

    let mut swap = 0i64;
    let mut t = 254i32;
    loop {
        let bit = ((z[(t >> 3) as usize] >> (t & 7)) & 1) as i64;
        swap ^= bit;
        fe_sel(&mut x2, &mut x3, swap);
        fe_sel(&mut z2, &mut z3, swap);
        swap = bit;

        let a = fe_add(&x2, &z2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        let x3_new = fe_sq(&fe_add(&da, &cb));
        let z3_new = fe_mul(&x1, &fe_sq(&fe_sub(&da, &cb)));
        let x2_new = fe_mul(&aa, &bb);
        let a24e = fe_mul_small(&e, 121665);
        let z2_new = fe_mul(&e, &fe_add(&aa, &a24e));

        x2 = x2_new;
        z2 = z2_new;
        x3 = x3_new;
        z3 = z3_new;

        if t == 0 {
            break;
        }
        t -= 1;
    }
    fe_sel(&mut x2, &mut x3, swap);
    fe_sel(&mut z2, &mut z3, swap);

    let zinv = fe_inv(&z2);
    fe_pack(&fe_mul(&x2, &zinv))
}

pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

// ---------------------------------------------------------------------------
// ChaCha20 (IETF 96-bit nonce, 32-bit block counter)
// ---------------------------------------------------------------------------

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] =
            u32::from_le_bytes([nonce[i * 4], nonce[i * 4 + 1], nonce[i * 4 + 2], nonce[i * 4 + 3]]);
    }

    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }
    for i in 0..16 {
        working[i] = working[i].wrapping_add(state[i]);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&working[i].to_le_bytes());
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut offset = 0usize;
    let mut block_counter = counter;
    while offset < data.len() {
        let block = chacha20_block(key, block_counter, nonce);
        let take = (data.len() - offset).min(64);
        for i in 0..take {
            data[offset + i] ^= block[i];
        }
        offset += take;
        block_counter = block_counter.wrapping_add(1);
    }
}

// ---------------------------------------------------------------------------
// Poly1305 (26-bit limbs, poly1305-donna style)
// ---------------------------------------------------------------------------

fn load32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let r0 = (load32_le(&key[0..4]) as u64) & 0x3ffffff;
    let r1 = ((load32_le(&key[3..7]) as u64) >> 2) & 0x3ffff03;
    let r2 = ((load32_le(&key[6..10]) as u64) >> 4) & 0x3ffc0ff;
    let r3 = ((load32_le(&key[9..13]) as u64) >> 6) & 0x3f03fff;
    let r4 = ((load32_le(&key[12..16]) as u64) >> 8) & 0x00fffff;
    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;
    let mask26 = 0x3ffffffu64;

    let mut h0 = 0u64;
    let mut h1 = 0u64;
    let mut h2 = 0u64;
    let mut h3 = 0u64;
    let mut h4 = 0u64;

    let mut offset = 0usize;
    while offset < msg.len() {
        let take = (msg.len() - offset).min(16);
        let mut m = [0u8; 16];
        m[..take].copy_from_slice(&msg[offset..offset + take]);
        let hibit;
        if take == 16 {
            hibit = 1u64 << 24;
        } else {
            m[take] = 1;
            hibit = 0;
        }

        h0 += (load32_le(&m[0..4]) as u64) & mask26;
        h1 += ((load32_le(&m[3..7]) as u64) >> 2) & mask26;
        h2 += ((load32_le(&m[6..10]) as u64) >> 4) & mask26;
        h3 += ((load32_le(&m[9..13]) as u64) >> 6) & mask26;
        h4 += ((load32_le(&m[12..16]) as u64) >> 8) | hibit;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        h0 = d0 & mask26;
        let d1 = d1 + c;
        c = d1 >> 26;
        h1 = d1 & mask26;
        let d2 = d2 + c;
        c = d2 >> 26;
        h2 = d2 & mask26;
        let d3 = d3 + c;
        c = d3 >> 26;
        h3 = d3 & mask26;
        let d4 = d4 + c;
        c = d4 >> 26;
        h4 = d4 & mask26;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= mask26;
        h1 += c;

        offset += take;
    }

    let mut c = h1 >> 26;
    h1 &= mask26;
    h2 += c;
    c = h2 >> 26;
    h2 &= mask26;
    h3 += c;
    c = h3 >> 26;
    h3 &= mask26;
    h4 += c;
    c = h4 >> 26;
    h4 &= mask26;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= mask26;
    h1 += c;

    let mut g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= mask26;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= mask26;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= mask26;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= mask26;
    let mut g4 = (h4 + c).wrapping_sub(1u64 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    let inv_mask = !mask;
    h0 = (h0 & inv_mask) | g0;
    h1 = (h1 & inv_mask) | g1;
    h2 = (h2 & inv_mask) | g2;
    h3 = (h3 & inv_mask) | g3;
    h4 = (h4 & inv_mask) | g4;

    let h0 = (h0 | (h1 << 26)) & 0xffff_ffff;
    let h1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
    let h2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
    let h3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

    let mut f = h0 + load32_le(&key[16..20]) as u64;
    let o0 = f as u32;
    f = (f >> 32) + h1 + load32_le(&key[20..24]) as u64;
    let o1 = f as u32;
    f = (f >> 32) + h2 + load32_le(&key[24..28]) as u64;
    let o2 = f as u32;
    f = (f >> 32) + h3 + load32_le(&key[28..32]) as u64;
    let o3 = f as u32;

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&o0.to_le_bytes());
    out[4..8].copy_from_slice(&o1.to_le_bytes());
    out[8..12].copy_from_slice(&o2.to_le_bytes());
    out[12..16].copy_from_slice(&o3.to_le_bytes());
    out
}
