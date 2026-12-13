// ccs.rs — definitive ChangeCipherSpec injection check (CVE-2014-0224).
//
// Behaviour of a vulnerable server (OpenSSL before 1.0.1h/1.0.0m): when a
// ChangeCipherSpec arrives *before* the key exchange, it switches to
// encrypted mode and derives the master secret from the still-empty
// premaster secret.  The attacker knows both randoms from the wire, so it
// can derive the same keys and send a valid Finished.  A patched server
// answers the early CCS with an `unexpected_message` alert.
//
// We do exactly that, for TLS 1.0, 1.1 and 1.2 (negotiated-version aware:
// TLS 1.2 uses the P_SHA256 PRF, SHA-256 transcript hash and explicit CBC
// IVs; TLS 1.1 uses explicit IVs with the TLS 1.0 PRF):
//   1. ClientHello (RSA suites we can implement locally)
//   2. read ServerHello/Certificate/ServerHelloDone
//   3. send CCS
//   4. master = PRF("", "master secret", client_random + server_random)
//   5. derive client write keys, encrypt Finished, send it
//   6. a CCS/handshake response (or a decrypt alert) => vulnerable;
//      `unexpected_message`/`handshake_failure` => not vulnerable.

use crate::checks::Verdict;
use crate::crypto;
use crate::tls;
use anyhow::Result;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub(crate) fn pseudo_random(n: usize) -> Vec<u8> {
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x1234_5678)
        ^ ((std::process::id() as u64) << 32);
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        // xorshift64
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.extend_from_slice(&seed.to_le_bytes());
    }
    out.truncate(n);
    out
}

async fn read_exact_to(stream: &mut TcpStream, buf: &mut [u8], timeout: Duration) -> Result<bool> {
    match tokio::time::timeout(timeout, stream.read_exact(buf)).await {
        Ok(Ok(_)) => Ok(true),
        Ok(Err(_)) => Ok(false), // EOF / reset
        Err(_) => Ok(false),     // timeout
    }
}

pub(crate) async fn read_record(stream: &mut TcpStream, timeout: Duration) -> Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 5];
    if !read_exact_to(stream, &mut hdr, timeout).await? {
        return Ok(None);
    }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len];
    if !read_exact_to(stream, &mut body, timeout).await? {
        return Ok(None);
    }
    Ok(Some((hdr[0], body)))
}

fn is_cbc(cipher: u16) -> bool {
    matches!(cipher, 0x002F | 0x003C)
}

fn mac_len(cipher: u16) -> usize {
    if cipher == 0x003C { 32 } else { 20 }
}

fn key_block_len(cipher: u16) -> usize {
    // mac + mac + enc + enc (+ iv + iv for CBC)
    let base = mac_len(cipher) * 2 + 32;
    if is_cbc(cipher) { base + 32 } else { base }
}

fn compute_mac(cipher: u16, mac_key: &[u8], seq: u64, rec_type: u8, version: u16, plain: &[u8]) -> Vec<u8> {
    let mut mac_input = Vec::with_capacity(13 + plain.len());
    mac_input.extend_from_slice(&seq.to_be_bytes());
    mac_input.push(rec_type);
    mac_input.extend_from_slice(&version.to_be_bytes());
    mac_input.extend_from_slice(&(plain.len() as u16).to_be_bytes());
    mac_input.extend_from_slice(plain);
    if cipher == 0x003C {
        crypto::hmac_sha256(mac_key, &mac_input).to_vec()
    } else {
        crypto::hmac_sha1(mac_key, &mac_input).to_vec()
    }
}

/// Encrypt one TLS record with the client write keys. `explicit_iv` is used
/// for TLS 1.1/1.2 CBC (prepended to the ciphertext); TLS 1.0 CBC uses the
/// implicit IV carried in `iv` (updated in place).
pub(crate) fn encrypt_record2(
    version: u16,
    cipher: u16,
    mac_key: &[u8],
    enc_key: &[u8],
    iv: &mut [u8; 16],
    explicit_iv: Option<[u8; 16]>,
    rec_type: u8,
    plain: &[u8],
) -> Vec<u8> {
    let mac = compute_mac(cipher, mac_key, 0, rec_type, version, plain);
    let mut payload = plain.to_vec();
    payload.extend_from_slice(&mac);
    if is_cbc(cipher) {
        let pad = (16 - (payload.len() + 1) % 16) % 16;
        payload.extend(std::iter::repeat(pad as u8).take(pad + 1));
        let key: [u8; 16] = enc_key.try_into().unwrap();
        if let Some(ivb) = explicit_iv {
            let mut framed = ivb.to_vec();
            framed.extend_from_slice(&payload);
            let mut local_iv = ivb;
            crypto::aes128_cbc_encrypt(&key, &mut local_iv, &mut framed);
            payload = framed;
        } else {
            crypto::aes128_cbc_encrypt(&key, iv, &mut payload);
        }
    } else {
        // RC4: stream cipher, no padding.
        let mut rc4 = crypto::Rc4::new(enc_key);
        rc4.apply(&mut payload);
    }
    let mut rec = vec![rec_type, (version >> 8) as u8, (version & 0xFF) as u8];
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(&payload);
    rec
}

/// TLS 1.0 record encryption (used by the Heartbleed probe).
pub(crate) fn encrypt_record(cipher: u16, mac_key: &[u8], enc_key: &[u8], iv: &mut [u8; 16], rec_type: u8, plain: &[u8]) -> Vec<u8> {
    encrypt_record2(0x0301, cipher, mac_key, enc_key, iv, None, rec_type, plain)
}

pub(crate) fn prf_for(version: u16, secret: &[u8], label: &str, seed: &[u8], len: usize) -> Vec<u8> {
    if version == 0x0303 {
        crypto::prf12(secret, label, seed, len)
    } else {
        crypto::prf(secret, label, seed, len)
    }
}

pub(crate) fn transcript_hash(version: u16, transcript: &[u8]) -> Vec<u8> {
    if version == 0x0303 {
        crypto::sha256(transcript).to_vec()
    } else {
        let mut v = crypto::md5(transcript).to_vec();
        v.extend_from_slice(&crypto::sha1(transcript));
        v
    }
}

enum AttemptOutcome {
    Vulnerable(Verdict),
    Rejected(Verdict),
    NotApplicable(Verdict),
    Failed(String),
}

pub async fn check(host: &str, port: u16, timeout: Duration, sni: &str) -> Verdict {
    let mut rejected: Option<Verdict> = None;
    let mut not_applicable: Option<Verdict> = None;
    let mut last_failed = String::new();
    for offer in [0x0303u16, 0x0302, 0x0301] {
        match run_attempt(host, port, timeout, sni, offer).await {
            Ok(AttemptOutcome::Vulnerable(v)) => return v,
            Ok(AttemptOutcome::Rejected(v)) => {
                if rejected.is_none() {
                    rejected = Some(v);
                }
            }
            Ok(AttemptOutcome::NotApplicable(v)) => {
                if not_applicable.is_none() {
                    not_applicable = Some(v);
                }
            }
            Ok(AttemptOutcome::Failed(m)) => last_failed = m,
            Err(e) => last_failed = format!("ccs probe error: {}", e),
        }
    }
    if let Some(v) = rejected {
        return v;
    }
    if let Some(v) = not_applicable {
        return v;
    }
    Verdict::Unknown(format!("ccs probe could not complete on any version ({})", last_failed))
}

async fn run_attempt(host: &str, port: u16, timeout: Duration, sni: &str, offer: u16) -> Result<AttemptOutcome> {
    let addr = format!("{}:{}", host, port);
    let mut stream = match tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Ok(AttemptOutcome::Failed(format!("connect failed: {}", e))),
        Err(_) => return Ok(AttemptOutcome::Failed("connect timeout".to_string())),
    };

    let ciphers: &[u16] = if offer == 0x0303 { &[0x003C, 0x0005] } else { &[0x002F, 0x0005] };

    // ---- 1. ClientHello with a fresh client_random ----
    let mut hello = tls::client_hello(offer, ciphers, false, false, false, Some(sni));
    let client_random = pseudo_random(32);
    hello[11..43].copy_from_slice(&client_random); // record(5) + hs hdr(4) + version(2)
    let client_hs = hello[5..].to_vec(); // handshake message for the transcript
    stream.write_all(&hello).await?;

    // ---- 2. read until ServerHelloDone ----
    let mut server_hs: Vec<u8> = Vec::new();
    let mut server_random: Option<[u8; 32]> = None;
    let mut cipher: u16 = 0;
    let mut version: u16 = 0;
    loop {
        let (rtype, body) = match read_record(&mut stream, timeout).await? {
            Some(r) => r,
            None => {
                return Ok(AttemptOutcome::Failed(
                    "connection closed during handshake".to_string(),
                ))
            }
        };
        if rtype == tls::REC_ALERT {
            let desc = body.get(1).copied().unwrap_or(0);
            return Ok(AttemptOutcome::NotApplicable(Verdict::Ok(format!(
                "server refused the TLS 0x{:04x} handshake (alert {})",
                offer,
                tls::alert_name(desc)
            ))));
        }
        if rtype != tls::REC_HANDSHAKE {
            continue;
        }
        server_hs.extend_from_slice(&body);
        // Parse complete handshake messages seen so far.
        let mut p = 0usize;
        let mut done = false;
        while p + 4 <= server_hs.len() {
            let mtype = server_hs[p];
            let mlen = ((server_hs[p + 1] as usize) << 16) | ((server_hs[p + 2] as usize) << 8) | server_hs[p + 3] as usize;
            if p + 4 + mlen > server_hs.len() {
                break;
            }
            if mtype == 2 && mlen >= 38 {
                let b = &server_hs[p + 4..p + 4 + mlen];
                version = u16::from_be_bytes([b[0], b[1]]);
                let mut r = [0u8; 32];
                r.copy_from_slice(&b[2..34]);
                server_random = Some(r);
                let mut q = 34;
                let sid = b[q] as usize;
                q += 1 + sid;
                if q + 1 < b.len() {
                    cipher = u16::from_be_bytes([b[q], b[q + 1]]);
                }
            }
            if mtype == 14 {
                done = true;
            }
            p += 4 + mlen;
        }
        if done {
            break;
        }
    }

    let server_random = match server_random {
        Some(r) => r,
        None => return Ok(AttemptOutcome::Failed("no ServerHello received".to_string())),
    };
    if !matches!(version, 0x0301 | 0x0302 | 0x0303) {
        return Ok(AttemptOutcome::NotApplicable(Verdict::Ok(format!(
            "server negotiated 0x{:04x}; CCS injection probe covers TLS 1.0-1.2",
            version
        ))));
    }
    let acceptable: &[u16] = if version == 0x0303 { &[0x003C, 0x0005] } else { &[0x002F, 0x0005] };
    if !acceptable.contains(&cipher) {
        return Ok(AttemptOutcome::NotApplicable(Verdict::Info(format!(
            "server chose cipher 0x{:04x} which the CCS probe does not implement (TLS 0x{:04x})",
            cipher, version
        ))));
    }

    // ---- 3. master secret from an EMPTY premaster (the vulnerable case) ----
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(&client_random);
    seed.extend_from_slice(&server_random);
    let master = prf_for(version, &[], "master secret", &seed, 48);

    let mut kseed = Vec::with_capacity(64);
    kseed.extend_from_slice(&server_random);
    kseed.extend_from_slice(&client_random);
    let kb = prf_for(version, &master, "key expansion", &kseed, key_block_len(cipher));
    let ml = mac_len(cipher);
    let client_mac = &kb[0..ml];
    let client_key = &kb[ml * 2..ml * 2 + 16];
    let mut client_iv = [0u8; 16];
    if version == 0x0301 && is_cbc(cipher) {
        client_iv.copy_from_slice(&kb[ml * 2 + 32..ml * 2 + 48]);
    }

    // ---- 4. Finished over the transcript ----
    let mut transcript = client_hs;
    transcript.extend_from_slice(&server_hs);
    let th = transcript_hash(version, &transcript);
    let verify = prf_for(version, &master, "client finished", &th, 12);
    let mut finished = vec![20u8, 0, 0, 12];
    finished.extend_from_slice(&verify);

    // ---- 5. CCS + encrypted Finished ----
    stream
        .write_all(&[0x14, (version >> 8) as u8, (version & 0xFF) as u8, 0x00, 0x01, 0x01])
        .await?;
    let explicit_iv = if version != 0x0301 && is_cbc(cipher) {
        let v = pseudo_random(16);
        let mut a = [0u8; 16];
        a.copy_from_slice(&v);
        Some(a)
    } else {
        None
    };
    let rec = encrypt_record2(version, cipher, client_mac, client_key, &mut client_iv, explicit_iv, 22, &finished);
    stream.write_all(&rec).await?;

    // ---- 6. verdict from the server's reaction ----
    Ok(match read_record(&mut stream, timeout).await? {
        Some((rtype, _)) if rtype == 0x14 => AttemptOutcome::Vulnerable(Verdict::Vulnerable(format!(
            "server accepted an early ChangeCipherSpec at TLS 0x{:04x} (CVE-2014-0224)",
            version
        ))),
        Some((rtype, _)) if rtype == tls::REC_HANDSHAKE => AttemptOutcome::Vulnerable(Verdict::Vulnerable(format!(
            "server continued the handshake after an early ChangeCipherSpec at TLS 0x{:04x}",
            version
        ))),
        Some((rtype, body)) if rtype == tls::REC_ALERT => {
            let desc = body.get(1).copied().unwrap_or(0);
            match desc {
                10 | 40 | 70 | 47 => AttemptOutcome::Rejected(Verdict::Ok(format!(
                    "server rejected the early ChangeCipherSpec at TLS 0x{:04x} (alert {})",
                    version,
                    tls::alert_name(desc)
                ))),
                // The CCS was processed (decryption attempted) => vulnerable.
                20 | 21 | 51 => AttemptOutcome::Vulnerable(Verdict::Vulnerable(format!(
                    "server processed the early ChangeCipherSpec but the Finished did not decrypt at TLS 0x{:04x} (alert {})",
                    version,
                    tls::alert_name(desc)
                ))),
                _ => AttemptOutcome::Failed(format!("unexpected alert {}", tls::alert_name(desc))),
            }
        }
        Some(_) => AttemptOutcome::Failed("unexpected record after CCS".to_string()),
        None => AttemptOutcome::Failed("no response after CCS (connection closed or timeout)".to_string()),
    })
}
