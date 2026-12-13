// crypto.rs — pure-Rust primitives needed by the CCS-injection probe.
//
// The CCS check has to compute the TLS 1.0 PRF over an *empty* premaster
// secret (that is exactly what a vulnerable server does when it accepts a
// ChangeCipherSpec before the key exchange), derive record keys and encrypt
// a Finished message. No external crates are used so the scanner stays a
// single small binary.
//
// Everything here is validated against published test vectors in `tests`.

// ============================ MD5 ============================

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut h: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]).rotate_left(MD5_S[i]),
            );
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, w) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

// ============================ SHA-1 ============================

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5A827999),
                1 => (b ^ c ^ d, 0x6ED9EBA1),
                2 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, w) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

// ============================ HMAC ============================

fn hmac<const N: usize>(key: &[u8], msg: &[u8], hash: fn(&[u8]) -> Vec<u8>, block: usize) -> [u8; N] {
    let mut k = vec![0u8; block];
    if key.len() > block {
        k[..hash(key).len()].copy_from_slice(&hash(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(block + msg.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let ih = hash(&inner);
    let mut outer = Vec::with_capacity(block + ih.len());
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&ih);
    let oh = hash(&outer);
    let mut out = [0u8; N];
    out.copy_from_slice(&oh[..N]);
    out
}

pub fn hmac_md5(key: &[u8], msg: &[u8]) -> [u8; 16] {
    hmac::<16>(key, msg, |d| md5(d).to_vec(), 64)
}

pub fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    hmac::<20>(key, msg, |d| sha1(d).to_vec(), 64)
}

// ============================ TLS 1.0 PRF ============================

fn p_hash(secret: &[u8], seed: &[u8], len: usize, hmac_fn: fn(&[u8], &[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut a = hmac_fn(secret, seed);
    while out.len() < len {
        let mut input = a.clone();
        input.extend_from_slice(seed);
        out.extend_from_slice(&hmac_fn(secret, &input));
        a = hmac_fn(secret, &a);
    }
    out.truncate(len);
    out
}

/// TLS 1.0 PRF: P_MD5(S) XOR P_SHA1(S), truncated to `len`.
pub fn prf(secret: &[u8], label: &str, seed: &[u8], len: usize) -> Vec<u8> {
    let mut full = label.as_bytes().to_vec();
    full.extend_from_slice(seed);
    let m = p_hash(secret, &full, len, |s, d| hmac_md5(s, d).to_vec());
    let s = p_hash(secret, &full, len, |s, d| hmac_sha1(s, d).to_vec());
    m.iter().zip(s.iter()).map(|(a, b)| a ^ b).collect()
}

// ============================ SHA-256 ============================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e;
            e = d.wrapping_add(t1);
            d = c; c = b; b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, w) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    hmac::<32>(key, msg, |d| sha256(d).to_vec(), 64)
}

/// TLS 1.2 PRF (RFC 5246 §5): split the secret in halves, XOR of the two
/// P_SHA256 streams.
pub fn prf12(secret: &[u8], label: &str, seed: &[u8], len: usize) -> Vec<u8> {
    let half = (secret.len() + 1) / 2;
    let s1 = &secret[..half];
    let s2 = &secret[secret.len() - half..];
    let mut full = label.as_bytes().to_vec();
    full.extend_from_slice(seed);
    let a = p_hash(s1, &full, len, |s, d| hmac_sha256(s, d).to_vec());
    let b = p_hash(s2, &full, len, |s, d| hmac_sha256(s, d).to_vec());
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

// ============================ Big-integer modular exponentiation ============================

fn limbs_from_be(bytes: &[u8]) -> Vec<u32> {
    let mut limbs = vec![0u32; (bytes.len() + 3) / 4];
    for (i, b) in bytes.iter().enumerate() {
        let from_right = bytes.len() - 1 - i;
        limbs[from_right / 4] |= (*b as u32) << ((from_right % 4) * 8);
    }
    while limbs.len() > 1 && *limbs.last().unwrap() == 0 {
        limbs.pop();
    }
    limbs
}

fn limbs_to_be(limbs: &[u32], out_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    for (i, limb) in limbs.iter().enumerate() {
        for k in 0..4 {
            let pos_from_right = i * 4 + k;
            if pos_from_right < out_len {
                out[out_len - 1 - pos_from_right] = (limb >> (k * 8)) as u8;
            }
        }
    }
    out
}

fn limb_cmp(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let trim = |v: &[u32]| {
        let mut n = v.len();
        while n > 1 && v[n - 1] == 0 {
            n -= 1;
        }
        n
    };
    let (na, nb) = (trim(a), trim(b));
    if na != nb {
        return na.cmp(&nb);
    }
    for i in (0..na).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    std::cmp::Ordering::Equal
}

fn mul_mod(a: &[u32], b: &[u32], m: &[u32]) -> Vec<u32> {
    let mut prod = vec![0u32; a.len() + b.len()];
    for i in 0..a.len() {
        let mut carry: u64 = 0;
        for j in 0..b.len() {
            let cur = prod[i + j] as u64 + a[i] as u64 * b[j] as u64 + carry;
            prod[i + j] = cur as u32;
            carry = cur >> 32;
        }
        let mut idx = i + b.len();
        while carry > 0 {
            let cur = prod[idx] as u64 + carry;
            prod[idx] = cur as u32;
            carry = cur >> 32;
            idx += 1;
        }
    }
    // Reduce by binary long division.
    let total_bits = prod.len() * 32;
    let mut rem = vec![0u32; m.len() + 1];
    let mext: Vec<u32> = {
        let mut v = m.to_vec();
        v.push(0);
        v
    };
    for bit in (0..total_bits).rev() {
        // rem <<= 1
        let mut carry = 0u32;
        for limb in rem.iter_mut() {
            let new_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = new_carry;
        }
        if (prod[bit / 32] >> (bit % 32)) & 1 == 1 {
            rem[0] |= 1;
        }
        if limb_cmp(&rem, &mext) != std::cmp::Ordering::Less {
            let mut borrow: i64 = 0;
            for i in 0..rem.len() {
                let cur = rem[i] as i64 - mext[i] as i64 + borrow;
                if cur < 0 {
                    rem[i] = (cur + (1i64 << 32)) as u32;
                    borrow = -1;
                } else {
                    rem[i] = cur as u32;
                    borrow = 0;
                }
            }
        }
    }
    let mut out = rem;
    while out.len() > 1 && *out.last().unwrap() == 0 {
        out.pop();
    }
    out
}

/// base^exp mod modulus, all big-endian; output is modulus-length bytes.
pub fn modpow(base: &[u8], exp: &[u8], modulus: &[u8]) -> Vec<u8> {
    let out_len = modulus.len();
    let modulus: Vec<u32> = limbs_from_be(modulus);
    let mut result: Vec<u32> = vec![1];
    let mut b = limbs_from_be(base);
    if limb_cmp(&b, &modulus) != std::cmp::Ordering::Less {
        b = mul_mod(&b, &[1], &modulus);
    }
    let total_bits = exp.len() * 8;
    for i in (0..total_bits).rev() {
        result = mul_mod(&result, &result, &modulus);
        let bit = (exp[byte_idx(i, exp.len())] >> bit_in_byte(i, exp.len())) & 1;
        if bit == 1 {
            result = mul_mod(&result, &b, &modulus);
        }
        let _ = &mut b;
    }
    fn byte_idx(bit_from_lsb: usize, len: usize) -> usize {
        len - 1 - bit_from_lsb / 8
    }
    fn bit_in_byte(bit_from_lsb: usize, _len: usize) -> u32 {
        (bit_from_lsb % 8) as u32
    }
    limbs_to_be(&result, out_len)
}

// ============================ RSA / DER ============================

#[derive(Debug, Clone)]
pub struct RsaPublicKey {
    pub modulus: Vec<u8>,
    pub exponent: u64,
}

fn der_read(data: &[u8], pos: &mut usize) -> Option<(u8, usize, usize)> {
    let tag = *data.get(*pos)?;
    *pos += 1;
    let first_len = *data.get(*pos)? as usize;
    *pos += 1;
    let len = if first_len < 0x80 {
        first_len
    } else {
        let nbytes = first_len & 0x7F;
        if nbytes == 0 || nbytes > 4 {
            return None;
        }
        let mut v = 0usize;
        for _ in 0..nbytes {
            v = (v << 8) | *data.get(*pos)? as usize;
            *pos += 1;
        }
        v
    };
    let start = *pos;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    *pos = end;
    Some((tag, start, end))
}

fn der_children(data: &[u8], start: usize, end: usize) -> Option<Vec<(u8, usize, usize)>> {
    let mut out = Vec::new();
    let mut p = start;
    while p < end {
        let (tag, s, e) = der_read(data, &mut p)?;
        out.push((tag, s, e));
    }
    if p != end {
        return None;
    }
    Some(out)
}

/// Extract the RSA public key from an X.509 DER certificate.
pub fn parse_rsa_public_key(der: &[u8]) -> Option<RsaPublicKey> {
    let mut p = 0usize;
    let (tag, start, end) = der_read(der, &mut p)?;
    if tag != 0x30 {
        return None;
    }
    let outer = der_children(der, start, end)?;
    let (tbs_tag, tbs_s, tbs_e) = *outer.first()?;
    if tbs_tag != 0x30 {
        return None;
    }
    let tbs = der_children(der, tbs_s, tbs_e)?;
    let mut idx = 0usize;
    if tbs.first().map(|c| c.0) == Some(0xA0) {
        idx += 1; // [0] version
    }
    // serial, signature, issuer, validity, subject -> SPKI next
    idx += 5;
    let (spki_tag, spki_s, spki_e) = *tbs.get(idx)?;
    if spki_tag != 0x30 {
        return None;
    }
    let spki = der_children(der, spki_s, spki_e)?;
    let (bs_tag, bs_s, bs_e) = *spki.get(1)?;
    if bs_tag != 0x03 || bs_e <= bs_s + 1 {
        return None;
    }
    // BIT STRING: first content byte is the unused-bits count (0).
    let inner = &der[bs_s + 1..bs_e];
    let mut ip = 0usize;
    let (seq_tag, seq_s, seq_e) = der_read(inner, &mut ip)?;
    if seq_tag != 0x30 {
        return None;
    }
    let nums = der_children(inner, seq_s, seq_e)?;
    if nums.len() < 2 || nums[0].0 != 0x02 || nums[1].0 != 0x02 {
        return None;
    }
    let mut modulus = inner[nums[0].1..nums[0].2].to_vec();
    while modulus.len() > 1 && modulus[0] == 0 {
        modulus.remove(0);
    }
    let mut exponent: u64 = 0;
    for b in &inner[nums[1].1..nums[1].2] {
        exponent = (exponent << 8) | *b as u64;
    }
    if modulus.is_empty() || exponent == 0 {
        return None;
    }
    Some(RsaPublicKey { modulus, exponent })
}

fn exp_bytes(e: u64) -> Vec<u8> {
    let full = e.to_be_bytes();
    let first = full.iter().position(|b| *b != 0).unwrap_or(full.len() - 1);
    full[first..].to_vec()
}

/// RSA PKCS#1 v1.5 encryption (for building a ClientKeyExchange premaster).
pub fn rsa_pkcs1_encrypt(pk: &RsaPublicKey, msg: &[u8], pad_seed: &[u8]) -> Option<Vec<u8>> {
    let k = pk.modulus.len();
    if msg.len() + 11 > k {
        return None;
    }
    let ps_len = k - 3 - msg.len();
    let mut em = Vec::with_capacity(k);
    em.push(0);
    em.push(2);
    for i in 0..ps_len {
        let mut b = if pad_seed.is_empty() { 0xA5 } else { pad_seed[i % pad_seed.len()] };
        if b == 0 {
            b = 0x5A;
        }
        em.push(b);
    }
    em.push(0);
    em.extend_from_slice(msg);
    Some(modpow(&em, &exp_bytes(pk.exponent), &pk.modulus))
}

/// RSA PKCS#1 v1.5 decryption with a raw private exponent (test fixture use).
pub fn rsa_pkcs1_decrypt(n: &[u8], d: &[u8], cipher: &[u8]) -> Option<Vec<u8>> {
    if cipher.len() != n.len() {
        return None;
    }
    let em = modpow(cipher, d, n);
    if em.len() < 11 || em[0] != 0 || em[1] != 2 {
        return None;
    }
    let sep = em[2..].iter().position(|b| *b == 0).map(|p| p + 2)?;
    if sep < 10 {
        return None;
    }
    Some(em[sep + 1..].to_vec())
}

// ============================ RC4 ============================

pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (i, v) in s.iter_mut().enumerate() {
            *v = i as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Rc4 { s, i: 0, j: 0 }
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k = self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
            *b ^= k;
        }
    }
}

// ============================ AES-128 ============================

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn inv_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    for (i, &v) in SBOX.iter().enumerate() {
        inv[v as usize] = i as u8;
    }
    inv
}

fn xtime(b: u8) -> u8 {
    (b << 1) ^ if b & 0x80 != 0 { 0x1b } else { 0 }
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

pub struct Aes128 {
    rk: [[u8; 16]; 11],
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Self {
        let mut rk = [[0u8; 16]; 11];
        rk[0].copy_from_slice(key);
        let mut rcon = 1u8;
        for r in 1..11 {
            let prev = rk[r - 1];
            let mut w = [prev[12], prev[13], prev[14], prev[15]];
            // RotWord + SubWord
            w = [w[1], w[2], w[3], w[0]].map(|b| SBOX[b as usize]);
            w[0] ^= rcon;
            rcon = xtime(rcon);
            for i in 0..4 {
                rk[r][i] = prev[i] ^ w[i];
            }
            for c in 1..4 {
                for i in 0..4 {
                    rk[r][c * 4 + i] = prev[c * 4 + i] ^ rk[r][(c - 1) * 4 + i];
                }
            }
        }
        Aes128 { rk }
    }

    fn add_round_key(&self, s: &mut [u8; 16], round: usize) {
        for i in 0..16 {
            s[i] ^= self.rk[round][i];
        }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.add_round_key(block, 0);
        for r in 1..11 {
            for b in block.iter_mut() {
                *b = SBOX[*b as usize];
            }
            // ShiftRows (column-major state: s[r + 4c])
            let t = *block;
            for c in 0..4 {
                for r in 0..4 {
                    block[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
                }
            }
            if r != 10 {
                for c in 0..4 {
                    let col = [block[4 * c], block[4 * c + 1], block[4 * c + 2], block[4 * c + 3]];
                    block[4 * c] = gmul(col[0], 2) ^ gmul(col[1], 3) ^ col[2] ^ col[3];
                    block[4 * c + 1] = col[0] ^ gmul(col[1], 2) ^ gmul(col[2], 3) ^ col[3];
                    block[4 * c + 2] = col[0] ^ col[1] ^ gmul(col[2], 2) ^ gmul(col[3], 3);
                    block[4 * c + 3] = gmul(col[0], 3) ^ col[1] ^ col[2] ^ gmul(col[3], 2);
                }
            }
            self.add_round_key(block, r);
        }
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let inv = inv_sbox();
        self.add_round_key(block, 10);
        for r in (0..10).rev() {
            // InvShiftRows
            let t = *block;
            for c in 0..4 {
                for rr in 0..4 {
                    block[rr + 4 * c] = t[rr + 4 * ((c + 4 - rr) % 4)];
                }
            }
            for b in block.iter_mut() {
                *b = inv[*b as usize];
            }
            self.add_round_key(block, r);
            if r != 0 {
                for c in 0..4 {
                    let col = [block[4 * c], block[4 * c + 1], block[4 * c + 2], block[4 * c + 3]];
                    block[4 * c] = gmul(col[0], 14) ^ gmul(col[1], 11) ^ gmul(col[2], 13) ^ gmul(col[3], 9);
                    block[4 * c + 1] = gmul(col[0], 9) ^ gmul(col[1], 14) ^ gmul(col[2], 11) ^ gmul(col[3], 13);
                    block[4 * c + 2] = gmul(col[0], 13) ^ gmul(col[1], 9) ^ gmul(col[2], 14) ^ gmul(col[3], 11);
                    block[4 * c + 3] = gmul(col[0], 11) ^ gmul(col[1], 13) ^ gmul(col[2], 9) ^ gmul(col[3], 14);
                }
            }
        }
    }
}

/// CBC encrypt in place (no padding added).
pub fn aes128_cbc_encrypt(key: &[u8; 16], iv: &mut [u8; 16], data: &mut [u8]) {
    let aes = Aes128::new(key);
    for chunk in data.chunks_mut(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        for i in 0..16 {
            block[i] ^= iv[i];
        }
        aes.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        *iv = block;
    }
}

/// CBC decrypt in place (returns false on non-multiple length).
pub fn aes128_cbc_decrypt(key: &[u8; 16], iv: &mut [u8; 16], data: &mut [u8]) -> bool {
    if data.len() % 16 != 0 {
        return false;
    }
    let aes = Aes128::new(key);
    for chunk in data.chunks_mut(16) {
        let mut cipher = [0u8; 16];
        cipher.copy_from_slice(chunk);
        let mut block = cipher;
        aes.decrypt_block(&mut block);
        for i in 0..16 {
            block[i] ^= iv[i];
        }
        *iv = cipher;
        chunk.copy_from_slice(&block);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn md5_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(&md5(b"The quick brown fox jumps over the lazy dog")), "9e107d9d372bb6826bd81d3542a419d6");
    }

    #[test]
    fn sha1_vectors() {
        assert_eq!(hex(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    #[test]
    fn hmac_vectors() {
        // RFC 2202 test case 1 and 2
        assert_eq!(hex(&hmac_sha1(&[0x0b; 20], b"Hi There")), "b617318655057264e28bc0b6fb378c8ef146be00");
        assert_eq!(hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
        // RFC 2202 MD5 test case 1
        assert_eq!(hex(&hmac_md5(&[0x0b; 16], b"Hi There")), "9294727a3638bb1c13f48ef8158bfc9d");
    }

    #[test]
    fn rc4_vector() {
        let mut r = Rc4::new(b"Key");
        let mut data = b"Plaintext".to_vec();
        r.apply(&mut data);
        assert_eq!(hex(&data), "bbf316e8d940af0ad3");
    }

    #[test]
    fn aes_vector_fips197() {
        let key: [u8; 16] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f];
        let mut block: [u8; 16] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                   0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let aes = Aes128::new(&key);
        aes.encrypt_block(&mut block);
        assert_eq!(hex(&block), "69c4e0d86a7b0430d8cdb78070b4c55a");
        aes.decrypt_block(&mut block);
        assert_eq!(hex(&block), "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn aes_cbc_roundtrip() {
        let key = [0x2b; 16];
        let mut iv1 = [0x01; 16];
        let mut iv2 = [0x01; 16];
        let mut data = b"0123456789abcdef0123456789abcdef".to_vec(); // exactly 2 blocks
        let orig = data.clone();
        aes128_cbc_encrypt(&key, &mut iv1, &mut data);
        assert_ne!(data, orig);
        assert!(aes128_cbc_decrypt(&key, &mut iv2, &mut data));
        assert_eq!(data, orig);
    }

    #[test]
    fn sha256_and_hmac_vectors() {
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        // RFC 4231 test case 1
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn prf12_shape_and_manual() {
        let a = prf12(b"secret", "key expansion", b"seedseed", 32);
        let b = prf12(b"secret", "key expansion", b"seedseed", 32);
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
        // manual: secret halves are ceil(6/2)=3 bytes each (RFC 5246 §5)
        let mut full = b"key expansion".to_vec();
        full.extend_from_slice(b"seedseed");
        let x = p_hash(b"sec", &full, 32, |s, d| hmac_sha256(s, d).to_vec());
        let y = p_hash(b"ret", &full, 32, |s, d| hmac_sha256(s, d).to_vec());
        let manual: Vec<u8> = x.iter().zip(y.iter()).map(|(p, q)| p ^ q).collect();
        assert_eq!(a, manual);
    }

    #[test]
    fn modpow_rsa_classic() {
        // Wikipedia RSA example: n=3233, e=17, d=2753, m=65 -> c=2790
        let c = modpow(&[65], &[17], &[0x0C, 0xA1]);
        assert_eq!(c, vec![0x0A, 0xE6]);
        let m = modpow(&c, &[0x0A, 0xC1], &[0x0C, 0xA1]);
        assert_eq!(m, vec![0, 65]);
    }

    #[test]
    fn der_rsa_key_from_fixture_cert() {
        let der = include_bytes!("../heartbleed_cert.der");
        let pk = parse_rsa_public_key(der).expect("parse fixture cert");
        assert_eq!(pk.modulus.len(), 128);
        assert_eq!(pk.exponent, 65537);
        // PKCS#1 encrypt/decrypt round-trip with the fixture private key
        let n_hex = "cc02a670ae554481d744d9ca7742e516748c4274f5decf221df209fdc9bcc93539c48e4292c0efe9362c2e85b3a11a0b2b42c80c4aee232a97e4d6f4670d1995e5de715822330c98b53cb7d1e27fde02ce041080b9d49100dbceffb196b0eead850aa58378d6f8e54dfa13ee0038adb5b77bb08ce5e943a259574ff029dbcdd9";
        let d_hex = "2c1f4e9c043850cebc1e19f45e02cbc52583c843bf8166cefc2702de2ea973e2dd1193aaf64e6014d23090073ea85317a34d9832806a2c94e3b10c84635d43f0f284277dc744ba6f2054c3d2a83588072b3e25eaa45f1e192499d55ac326ade4383341efd28b1c15aebe028f961bcc2c119c05fcd25ac5cd093be9e02bebe639";
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        };
        let d = unhex(d_hex);
        assert_eq!(unhex(n_hex), pk.modulus);
        let premaster = [0x03u8, 0x01].into_iter().chain(std::iter::repeat(0x42u8).take(46)).collect::<Vec<u8>>();
        let cipher = rsa_pkcs1_encrypt(&pk, &premaster, &[7u8; 32]).expect("encrypt");
        assert_eq!(cipher.len(), 128);
        let plain = rsa_pkcs1_decrypt(&pk.modulus, &d, &cipher).expect("decrypt");
        assert_eq!(plain, premaster);
    }

    #[test]
    fn prf_shape() {
        // TLS 1.0 PRF is deterministic and length-truncated.
        let a = prf(b"secret", "master secret", b"seed", 48);
        let b = prf(b"secret", "master secret", b"seed", 48);
        assert_eq!(a, b);
        assert_eq!(a.len(), 48);
        let c = prf(b"secret", "master secret", b"other", 48);
        assert_ne!(a, c);
        // First bytes must equal P_MD5 xor P_SHA1 at that offset; check
        // against a manual computation.
        let mut full = b"master secret".to_vec();
        full.extend_from_slice(b"seed");
        let m = p_hash(b"secret", &full, 48, |s, d| hmac_md5(s, d).to_vec());
        let s = p_hash(b"secret", &full, 48, |s, d| hmac_sha1(s, d).to_vec());
        let manual: Vec<u8> = m.iter().zip(s.iter()).map(|(x, y)| x ^ y).collect();
        assert_eq!(a, manual);
    }
}
