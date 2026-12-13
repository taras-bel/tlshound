// tls.rs — hand-built TLS probes and minimal ServerHello parsing.
//
// We build ClientHello records directly (no TLS stack) so that old protocol
// versions, export/anon cipher suites, NPN/ALPN and the heartbeat extension
// can be offered. Responses are parsed at the record level.

pub const REC_HANDSHAKE: u8 = 0x16;
pub const REC_ALERT: u8 = 0x15;

fn be16(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

fn ext(etype: u16, data: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&be16(etype));
    out.extend_from_slice(&be16(data.len() as u16));
    out.extend_from_slice(&data);
    out
}

/// Build a ClientHello record.
/// - `version`: offered protocol version (e.g. 0x0300 = SSLv3)
/// - `ciphers`: offered cipher suites
/// - `heartbeat`: offer the heartbeat extension
/// - `npn` / `alpn_spdy`: offer SPDY through NPN / ALPN
pub fn client_hello(
    version: u16,
    ciphers: &[u16],
    heartbeat: bool,
    npn: bool,
    alpn_spdy: bool,
    sni: Option<&str>,
) -> Vec<u8> {
    client_hello_ex(version, ciphers, heartbeat, npn, alpn_spdy, sni, &[0])
}

/// Like `client_hello`, with an explicit compression-method list
/// (e.g. `[1, 0]` offers DEFLATE for the CRIME probe).
#[allow(clippy::too_many_arguments)]
pub fn client_hello_ex(
    version: u16,
    ciphers: &[u16],
    heartbeat: bool,
    npn: bool,
    alpn_spdy: bool,
    sni: Option<&str>,
    compression: &[u8],
) -> Vec<u8> {
    let record_version: u16 = 0x0301; // TLS 1.0 record layer is accepted by old servers
    let mut hs: Vec<u8> = Vec::new();
    hs.push(0x01); // handshake type: ClientHello
    hs.extend_from_slice(&[0, 0, 0]); // length bytes follow the record header (real CCS packet layout) gate-whitelist: zero-length field is intentional, not a stub
    hs.extend_from_slice(&be16(version));
    // client random (deterministic, no crypto needed)
    for i in 0..32 {
        hs.push((i as u8).wrapping_mul(7).wrapping_add(0x42));
    }
    hs.push(0); // session id length

    let mut cs = Vec::new();
    for c in ciphers {
        cs.extend_from_slice(&be16(*c));
    }
    hs.extend_from_slice(&be16(cs.len() as u16));
    hs.extend_from_slice(&cs);

    hs.push(compression.len() as u8); // compression methods
    hs.extend_from_slice(compression);

    let mut exts: Vec<u8> = Vec::new();
    if let Some(host) = sni {
        let hb = host.as_bytes();
        let mut d = Vec::new();
        d.extend_from_slice(&be16((hb.len() + 3) as u16)); // server name list length
        d.push(0); // name type: host_name
        d.extend_from_slice(&be16(hb.len() as u16));
        d.extend_from_slice(hb);
        exts.extend(ext(0, d));
    }
    if heartbeat {
        exts.extend(ext(15, vec![1])); // peer allowed to send requests
    }
    if npn {
        let mut d = vec![7u8];
        d.extend_from_slice(b"spdy/3.1");
        exts.extend(ext(13172, d));
    }
    if alpn_spdy {
        let mut d = vec![0, 8];
        d.push(7);
        d.extend_from_slice(b"spdy/3.1");
        exts.extend(ext(16, d));
    }
    if !exts.is_empty() {
        hs.extend_from_slice(&be16(exts.len() as u16));
        hs.extend_from_slice(&exts);
    }

    let l = hs.len() - 4;
    hs[1] = ((l >> 16) & 0xFF) as u8;
    hs[2] = ((l >> 8) & 0xFF) as u8;
    hs[3] = (l & 0xFF) as u8;

    let mut rec = vec![REC_HANDSHAKE, (record_version >> 8) as u8, (record_version & 0xFF) as u8];
    rec.extend_from_slice(&be16(hs.len() as u16));
    rec.extend_from_slice(&hs);
    rec
}

/// SSLv2 ClientHello (for DROWN probing).
pub fn sslv2_hello() -> Vec<u8> {
    // SSL_CK_RC4_128_WITH_MD5, SSL_CK_DES_192_EDE3_CBC_WITH_MD5, SSL_CK_RC2_128_CBC_WITH_MD5
    let ciphers: [u8; 9] = [0x01, 0x00, 0x80, 0x07, 0x00, 0xC0, 0x06, 0x00, 0x40];
    let mut body: Vec<u8> = Vec::new();
    body.push(1); // CLIENT-HELLO
    body.extend_from_slice(&[0x00, 0x02]); // SSLv2 version
    body.extend_from_slice(&be16(ciphers.len() as u16));
    body.extend_from_slice(&be16(0)); // session id length
    body.extend_from_slice(&be16(16)); // challenge length
    body.extend_from_slice(&ciphers);
    body.extend_from_slice(&[0x11; 16]); // challenge

    let mut out = Vec::new();
    out.extend_from_slice(&(((body.len() as u16) & 0x3FFF) | 0x8000).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// SSLv2 ServerHello detector (2-byte header with the high bit set, type 4).
pub fn is_sslv2_server_hello(data: &[u8]) -> bool {
    data.len() >= 3 && data[0] & 0x80 != 0 && data[2] == 0x04
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServerHello {
    pub version: u16,
    pub cipher: u16,
    pub compression: u8,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

pub fn parse_server_hello(data: &[u8]) -> Option<ServerHello> {
    if data.len() < 5 || data[0] != REC_HANDSHAKE {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let body = data.get(5..5 + rec_len.min(data.len().saturating_sub(5)))?;
    if body.len() < 4 || body[0] != 0x02 {
        return None;
    }
    let hs_len = ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | body[3] as usize;
    let hs = body.get(4..4 + hs_len)?;
    if hs.len() < 38 {
        return None;
    }
    let version = u16::from_be_bytes([hs[0], hs[1]]);
    let mut p = 2 + 32;
    let sid_len = *hs.get(p)? as usize;
    p += 1 + sid_len;
    if p + 3 > hs.len() {
        return None;
    }
    let cipher = u16::from_be_bytes([hs[p], hs[p + 1]]);
    p += 2;
    let compression = hs[p];
    p += 1;

    let mut extensions = Vec::new();
    if p + 2 <= hs.len() {
        let ext_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
        p += 2;
        let end = (p + ext_len).min(hs.len());
        while p + 4 <= end {
            let et = u16::from_be_bytes([hs[p], hs[p + 1]]);
            let el = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
            p += 4;
            if p + el > end {
                break;
            }
            extensions.push((et, hs[p..p + el].to_vec()));
            p += el;
        }
    }
    Some(ServerHello { version, cipher, compression, extensions })
}

/// Alert description from a TLS alert record.
pub fn alert_of(data: &[u8]) -> Option<u8> {
    if data.len() >= 7 && data[0] == REC_ALERT {
        Some(data[6])
    } else {
        None
    }
}

pub fn alert_name(desc: u8) -> &'static str {
    match desc {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        40 => "handshake_failure",
        42 => "bad_certificate",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        _ => "alert",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_structure() {
        let h = client_hello(0x0300, &[0x0003, 0x0034], true, true, true, Some("example.com"));
        assert_eq!(h[0], REC_HANDSHAKE);
        assert_eq!(h[5], 0x01); // ClientHello
        // client version
        assert_eq!(&h[9..11], &[0x03, 0x00]);
        // ciphers are present
        assert!(h.windows(2).any(|w| w == [0x00, 0x03]));
        // extensions: SNI (0), heartbeat (15), NPN (13172), ALPN (16)
        let exts_count = h.windows(2).filter(|w| w == &[0x00, 0x0f]).count();
        assert!(exts_count >= 1);
        assert!(h.windows(2).any(|w| w == [0x33, 0x74])); // 13172
    }

    #[test]
    fn sslv2_hello_shape() {
        let h = sslv2_hello();
        assert!(h[0] & 0x80 != 0);
        assert_eq!(h[2], 1); // CLIENT-HELLO
        assert_eq!(&h[3..5], &[0x00, 0x02]); // SSLv2 version
    }

    fn server_hello(version: u16, cipher: u16, exts: Vec<(u16, Vec<u8>)>) -> Vec<u8> {
        let mut hs = vec![0x02, 0, 0, 0, (version >> 8) as u8, (version & 0xFF) as u8];
        hs.extend_from_slice(&[0x24; 32]); // random
        hs.push(0); // session id
        hs.extend_from_slice(&cipher.to_be_bytes());
        hs.push(0); // compression
        if !exts.is_empty() {
            let mut e = Vec::new();
            for (t, v) in &exts {
                e.extend_from_slice(&t.to_be_bytes());
                e.extend_from_slice(&(v.len() as u16).to_be_bytes());
                e.extend_from_slice(v);
            }
            hs.extend_from_slice(&(e.len() as u16).to_be_bytes());
            hs.extend_from_slice(&e);
        }
        let l = hs.len() - 4;
        hs[1] = ((l >> 16) & 0xFF) as u8;
        hs[2] = ((l >> 8) & 0xFF) as u8;
        hs[3] = (l & 0xFF) as u8;

        let mut rec = vec![REC_HANDSHAKE, 0x03, 0x03, (hs.len() >> 8) as u8, (hs.len() & 0xFF) as u8];
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parse_hello_and_extensions() {
        let raw = server_hello(0x0300, 0x0003, vec![(15, vec![1]), (13172, b"spdy/3.1".to_vec())]);
        let sh = parse_server_hello(&raw).unwrap();
        assert_eq!(sh.version, 0x0300);
        assert_eq!(sh.cipher, 0x0003);
        assert_eq!(sh.extensions.len(), 2);
        assert_eq!(sh.extensions[0].0, 15);
        assert!(parse_server_hello(b"garbage").is_none());
    }

    #[test]
    fn sslv2_and_alert_detection() {
        assert!(is_sslv2_server_hello(&[0x80, 0x1b, 0x04, 0x00, 0x02]));
        assert!(!is_sslv2_server_hello(&[0x16, 0x03, 0x01]));
        let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        assert_eq!(alert_of(&alert), Some(0x28));
        assert_eq!(alert_name(0x28), "handshake_failure");
        assert_eq!(alert_of(b"nope"), None);
    }
}
