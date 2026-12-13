// vuln_tls.rs — test fixture: a TCP server that answers TLS probes with
// deliberately vulnerable or hardened responses, depending on the ClientHello.
// The `vuln`/`hardened` modes are just enough of the protocol to verify the
// record-level checks. The `tls10-vuln`/`tls10-hardened` modes implement a
// real TLS 1.0 server handshake with RC4-SHA and emulate CVE-2014-0224:
// accepting a ChangeCipherSpec that arrives before the key exchange and
// deriving the master secret from the (empty) premaster secret.
//
// Usage: vuln_tls <port> <vuln|hardened|tls10-vuln|tls10-hardened>

use tlshound::crypto;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::net::TcpListener;

fn be16(v: u16) -> [u8; 2] { v.to_be_bytes() }

fn server_hello(version: u16, cipher: u16, exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
    server_hello_c(version, cipher, exts, 0)
}

fn server_hello_c(version: u16, cipher: u16, exts: &[(u16, Vec<u8>)], compression: u8) -> Vec<u8> {
    let mut hs = vec![0x02, 0, 0, 0, (version >> 8) as u8, (version & 0xFF) as u8];
    hs.extend_from_slice(&[0x24; 32]);
    hs.push(0);
    hs.extend_from_slice(&be16(cipher));
    hs.push(compression);
    if !exts.is_empty() {
        let mut e = Vec::new();
        for (t, v) in exts {
            e.extend_from_slice(&be16(*t));
            e.extend_from_slice(&be16(v.len() as u16));
            e.extend_from_slice(v);
        }
        hs.extend_from_slice(&be16(e.len() as u16));
        hs.extend_from_slice(&e);
    }
    let l = hs.len() - 4;
    hs[1] = ((l >> 16) & 0xFF) as u8;
    hs[2] = ((l >> 8) & 0xFF) as u8;
    hs[3] = (l & 0xFF) as u8;
    let mut rec = vec![0x16, 0x03, 0x03, (hs.len() >> 8) as u8, (hs.len() & 0xFF) as u8];
    rec.extend_from_slice(&hs);
    rec
}

fn alert(desc: u8) -> Vec<u8> {
    vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, desc]
}

fn sslv2_server_hello() -> Vec<u8> {
    let mut body = vec![0x04, 0x00, 0x02]; // SERVER-HELLO, SSLv2
    body.extend_from_slice(&be16(0)); // certificate length
    body.extend_from_slice(&be16(0)); // cipher length
    body.extend_from_slice(&be16(0)); // connection id length
    body.extend_from_slice(&be16(16)); // challenge length
    body.extend_from_slice(&[0x33; 16]);
    let len = body.len() as u16;
    let mut out = Vec::new();
    out.extend_from_slice(&((len & 0x3FFF) | 0x8000).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn decide(data: &[u8]) -> Vec<u8> {
    let mut p = 5 + 4 + 2 + 32; // record + handshake + client version + random
    if p >= data.len() {
        return alert(0x28);
    }
    let sid = data[p] as usize;
    p += 1 + sid;
    if p + 2 > data.len() {
        return alert(0x28);
    }
    let cs_len = u16::from_be_bytes([data[p], data[p + 1]]) as usize;
    p += 2;
    let ciphers = data.get(p..(p + cs_len).min(data.len())).unwrap_or(&[]);
    p += cs_len;
    if p >= data.len() {
        return alert(0x28);
    }
    let comp_len = data[p] as usize;
    let comp_methods: Vec<u8> = data.get(p + 1..(p + 1 + comp_len).min(data.len())).map(|s| s.to_vec()).unwrap_or_default();
    p += 1 + comp_len;

    let mut exts: Vec<u16> = Vec::new();
    if p + 2 <= data.len() {
        let ext_len = u16::from_be_bytes([data[p], data[p + 1]]) as usize;
        p += 2;
        let end = (p + ext_len).min(data.len());
        while p + 4 <= end {
            let t = u16::from_be_bytes([data[p], data[p + 1]]);
            let l = u16::from_be_bytes([data[p + 2], data[p + 3]]) as usize;
            exts.push(t);
            p += 4 + l;
        }
    }

    let version = u16::from_be_bytes([data[9], data[10]]);
    let has = |c: u16| ciphers.windows(2).any(|w| u16::from_be_bytes([w[0], w[1]]) == c);

    if version == 0x0300 {
        return server_hello(0x0300, 0x002F, &[]);
    }
    if has(0x0003) {
        return server_hello(0x0301, 0x0003, &[]);
    }
    if has(0x0014) {
        return server_hello(0x0301, 0x0014, &[]);
    }
    if has(0x0034) {
        return server_hello(0x0301, 0x0034, &[]);
    }
    if comp_methods.contains(&1) {
        return server_hello_c(0x0303, 0x002F, &[], 1);
    }
    if exts.contains(&13172) || exts.contains(&16) {
        return server_hello(0x0301, 0x002F, &[(13172, b"spdy/3.1".to_vec())]);
    }
    if exts.contains(&15) {
        return server_hello(0x0301, 0x002F, &[(15, vec![1])]);
    }
    server_hello(0x0303, 0x002F, &[])
}

// ---------------- real TLS 1.0 CCS server ----------------

fn read_record(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).ok()?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).ok()?;
    Some((hdr[0], body))
}

fn record(rtype: u8, payload: &[u8]) -> Vec<u8> {
    let mut r = vec![rtype, 0x03, 0x01];
    r.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    r.extend_from_slice(payload);
    r
}

fn hmac(seq: u64, rtype: u8, plain: &[u8], mac_key: &[u8]) -> [u8; 20] {
    let mut inp = Vec::with_capacity(13 + plain.len());
    inp.extend_from_slice(&seq.to_be_bytes());
    inp.push(rtype);
    inp.extend_from_slice(&0x0301u16.to_be_bytes());
    inp.extend_from_slice(&(plain.len() as u16).to_be_bytes());
    inp.extend_from_slice(plain);
    crypto::hmac_sha1(mac_key, &inp)
}

fn handle_tls10(mut s: TcpStream, hardened: bool) {
    // --- ClientHello ---
    let (rtype, hello) = match read_record(&mut s) {
        Some(r) if r.0 == 0x16 => r,
        _ => return,
    };
    let _ = rtype;
    if hello.len() < 43 || hello[0] != 1 {
        return;
    }
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&hello[6..38]); // hs hdr(4) + version(2)

    let mut p = 6 + 32;
    let sid = hello[p] as usize;
    p += 1 + sid;
    let cs_len = u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
    p += 2;
    let ciphers = &hello[p..(p + cs_len).min(hello.len())];
    let has = |c: u16| ciphers.windows(2).any(|w| u16::from_be_bytes([w[0], w[1]]) == c);
    // RC4 keeps the fixture decrypt path simple and exercises the client's
    // stream-cipher path end to end.
    let cipher: u16 = if has(0x0005) {
        0x0005
    } else if has(0x002F) {
        0x002F
    } else {
        let _ = s.write_all(&alert(0x28));
        return;
    };

    let server_random = [0x5Au8; 32];

    // --- ServerHello + Certificate + ServerHelloDone ---
    let mut sh = vec![0x02, 0, 0, 0, 0x03, 0x01];
    sh.extend_from_slice(&server_random);
    sh.push(0); // session id
    sh.extend_from_slice(&cipher.to_be_bytes());
    sh.push(0); // compression
    let l = sh.len() - 4;
    sh[1] = ((l >> 16) & 0xFF) as u8;
    sh[2] = ((l >> 8) & 0xFF) as u8;
    sh[3] = (l & 0xFF) as u8;
    let cert = vec![11u8, 0, 0, 3, 0, 0, 0]; // empty certificate list
    let shd = vec![14u8, 0, 0, 0];

    let mut out = Vec::new();
    out.extend_from_slice(&record(0x16, &sh));
    out.extend_from_slice(&record(0x16, &cert));
    out.extend_from_slice(&record(0x16, &shd));
    if s.write_all(&out).is_err() {
        return;
    }

    let mut transcript = hello.clone(); // ClientHello handshake message
    transcript.extend_from_slice(&sh);
    transcript.extend_from_slice(&cert);
    transcript.extend_from_slice(&shd);

    // --- early ChangeCipherSpec ---
    match read_record(&mut s) {
        Some((0x14, _)) => {}
        _ => return,
    }
    if hardened {
        let _ = s.write_all(&alert(10)); // unexpected_message
        return;
    }

    // Vulnerable path: master secret from the EMPTY premaster.
    let mut seed = Vec::new();
    seed.extend_from_slice(&client_random);
    seed.extend_from_slice(&server_random);
    let master = crypto::prf(&[], "master secret", &seed, 48);
    let mut kseed = Vec::new();
    kseed.extend_from_slice(&server_random);
    kseed.extend_from_slice(&client_random);
    let kb = crypto::prf(&master, "key expansion", &kseed, 72);
    let client_mac = &kb[0..20];
    let server_mac = &kb[20..40];
    let client_key = &kb[40..56];
    let server_key = &kb[56..72];

    // --- client Finished (encrypted) ---
    let (rtype, mut payload) = match read_record(&mut s) {
        Some(r) => r,
        None => return,
    };
    if rtype != 0x16 {
        return;
    }
    let mut rc4 = crypto::Rc4::new(client_key);
    rc4.apply(&mut payload);
    if payload.len() < 16 + 20 {
        let _ = s.write_all(&alert(20));
        return;
    }
    let fin = payload[..16].to_vec();
    let got_mac = &payload[16..36];
    let want_mac = hmac(0, 22, &fin, client_mac);
    let mut th = Vec::new();
    th.extend_from_slice(&crypto::md5(&transcript));
    th.extend_from_slice(&crypto::sha1(&transcript));
    let want_verify = crypto::prf(&master, "client finished", &th, 12);
    let ok = got_mac == want_mac
        && fin.len() == 16
        && fin[0] == 20
        && fin[4..16] == want_verify[..];
    if !ok {
        let _ = s.write_all(&alert(20));
        return;
    }

    // --- server CCS + Finished ---
    let mut t2 = transcript.clone();
    t2.extend_from_slice(&fin);
    let mut th2 = Vec::new();
    th2.extend_from_slice(&crypto::md5(&t2));
    th2.extend_from_slice(&crypto::sha1(&t2));
    let verify = crypto::prf(&master, "server finished", &th2, 12);
    let mut sfin = vec![20u8, 0, 0, 12];
    sfin.extend_from_slice(&verify);
    let mac = hmac(0, 22, &sfin, server_mac);
    sfin.extend_from_slice(&mac);
    let mut rc4s = crypto::Rc4::new(server_key);
    rc4s.apply(&mut sfin);
    let mut out = record(0x14, &[1]);
    out.extend_from_slice(&record(0x16, &sfin));
    let _ = s.write_all(&out);
}

// ---------------- generalized CCS server (TLS 1.1 / 1.2, RC4-SHA) ----------------

fn record_v(rtype: u8, payload: &[u8], version: u16) -> Vec<u8> {
    let mut r = vec![rtype, (version >> 8) as u8, (version & 0xFF) as u8];
    r.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    r.extend_from_slice(payload);
    r
}

fn mac_v(seq: u64, rtype: u8, plain: &[u8], mac_key: &[u8], version: u16) -> [u8; 20] {
    let mut inp = Vec::with_capacity(13 + plain.len());
    inp.extend_from_slice(&seq.to_be_bytes());
    inp.push(rtype);
    inp.extend_from_slice(&version.to_be_bytes());
    inp.extend_from_slice(&(plain.len() as u16).to_be_bytes());
    inp.extend_from_slice(plain);
    crypto::hmac_sha1(mac_key, &inp)
}

fn prf_v(version: u16, secret: &[u8], label: &str, seed: &[u8], len: usize) -> Vec<u8> {
    if version == 0x0303 {
        crypto::prf12(secret, label, seed, len)
    } else {
        crypto::prf(secret, label, seed, len)
    }
}

fn thash_v(version: u16, transcript: &[u8]) -> Vec<u8> {
    if version == 0x0303 {
        crypto::sha256(transcript).to_vec()
    } else {
        let mut v = crypto::md5(transcript).to_vec();
        v.extend_from_slice(&crypto::sha1(transcript));
        v
    }
}

fn handle_ccs_gen(mut s: TcpStream, hardened: bool, version: u16) {
    let (rtype, hello) = match read_record(&mut s) {
        Some(r) if r.0 == 0x16 => r,
        _ => return,
    };
    let _ = rtype;
    if hello.len() < 43 || hello[0] != 1 {
        return;
    }
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&hello[6..38]);
    let mut p = 6 + 32;
    let sid = hello[p] as usize;
    p += 1 + sid;
    if p + 2 > hello.len() {
        return;
    }
    let cs_len = u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
    p += 2;
    let ciphers = &hello[p..(p + cs_len).min(hello.len())];
    let has = |c: u16| ciphers.windows(2).any(|w| u16::from_be_bytes([w[0], w[1]]) == c);
    if !has(0x0005) {
        let _ = s.write_all(&alert(0x28));
        return;
    }
    let cipher: u16 = 0x0005; // RC4-SHA in every TLS 1.0-1.2 profile here
    let server_random = [0x5Au8; 32];

    let mut sh = vec![0x02, 0, 0, 0, (version >> 8) as u8, (version & 0xFF) as u8];
    sh.extend_from_slice(&server_random);
    sh.push(0);
    sh.extend_from_slice(&be16(cipher));
    sh.push(0);
    let l = sh.len() - 4;
    sh[1] = ((l >> 16) & 0xFF) as u8;
    sh[2] = ((l >> 8) & 0xFF) as u8;
    sh[3] = (l & 0xFF) as u8;
    let cert = vec![11u8, 0, 0, 3, 0, 0, 0];
    let shd = vec![14u8, 0, 0, 0];
    let mut out = Vec::new();
    out.extend_from_slice(&record_v(0x16, &sh, version));
    out.extend_from_slice(&record_v(0x16, &cert, version));
    out.extend_from_slice(&record_v(0x16, &shd, version));
    if s.write_all(&out).is_err() {
        return;
    }
    let mut transcript = hello.clone();
    transcript.extend_from_slice(&sh);
    transcript.extend_from_slice(&cert);
    transcript.extend_from_slice(&shd);

    match read_record(&mut s) {
        Some((0x14, _)) => {}
        _ => return,
    }
    if hardened {
        let _ = s.write_all(&alert(10));
        return;
    }
    let mut seed = Vec::new();
    seed.extend_from_slice(&client_random);
    seed.extend_from_slice(&server_random);
    let master = prf_v(version, &[], "master secret", &seed, 48);
    let mut kseed = Vec::new();
    kseed.extend_from_slice(&server_random);
    kseed.extend_from_slice(&client_random);
    let kb = prf_v(version, &master, "key expansion", &kseed, 72);
    let client_mac = &kb[0..20];
    let server_mac = &kb[20..40];
    let client_key = &kb[40..56];
    let server_key = &kb[56..72];

    let (rtype, mut payload) = match read_record(&mut s) {
        Some(r) => r,
        None => return,
    };
    if rtype != 0x16 {
        return;
    }
    let mut rc4 = crypto::Rc4::new(client_key);
    rc4.apply(&mut payload);
    if payload.len() < 16 + 20 {
        let _ = s.write_all(&alert(20));
        return;
    }
    let fin = payload[..16].to_vec();
    let got_mac = &payload[16..36];
    let want_mac = mac_v(0, 22, &fin, client_mac, version);
    let want_verify = prf_v(version, &master, "client finished", &thash_v(version, &transcript), 12);
    let ok = got_mac == want_mac && fin[0] == 20 && fin[4..16] == want_verify[..];
    if !ok {
        let _ = s.write_all(&alert(20));
        return;
    }
    let mut t2 = transcript.clone();
    t2.extend_from_slice(&fin);
    let verify = prf_v(version, &master, "server finished", &thash_v(version, &t2), 12);
    let mut sfin = vec![20u8, 0, 0, 12];
    sfin.extend_from_slice(&verify);
    let mac = mac_v(0, 22, &sfin, server_mac, version);
    sfin.extend_from_slice(&mac);
    let mut rc4s = crypto::Rc4::new(server_key);
    rc4s.apply(&mut sfin);
    let mut out = record_v(0x14, &[1], version);
    out.extend_from_slice(&record_v(0x16, &sfin, version));
    let _ = s.write_all(&out);
}

// ---------------- Heartbleed server (real RSA handshake) ----------------

fn unhex(s: &str) -> Vec<u8> {
    let padded: String = if s.len() % 2 == 1 { format!("0{}", s) } else { s.to_string() };
    (0..padded.len()).step_by(2).map(|i| u8::from_str_radix(&padded[i..i + 2], 16).unwrap_or(0)).collect()
}

const HB_N_HEX: &str = "cc02a670ae554481d744d9ca7742e516748c4274f5decf221df209fdc9bcc93539c48e4292c0efe9362c2e85b3a11a0b2b42c80c4aee232a97e4d6f4670d1995e5de715822330c98b53cb7d1e27fde02ce041080b9d49100dbceffb196b0eead850aa58378d6f8e54dfa13ee0038adb5b77bb08ce5e943a259574ff029dbcdd9";
const HB_D_HEX: &str = "2c1f4e9c043850cebc1e19f45e02cbc52583c843bf8166cefc2702de2ea973e2dd1193aaf64e6014d23090073ea85317a34d9832806a2c94e3b10c84635d43f0f284277dc744ba6f2054c3d2a83588072b3e25eaa45f1e192499d55ac326ade4383341efd28b1c15aebe028f961bcc2c119c05fcd25ac5cd093be9e02bebe639";
const HB_CERT_DER: &[u8] = include_bytes!("../../heartbleed_cert.der");

fn hs_msg(mtype: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![mtype, ((body.len() >> 16) & 0xFF) as u8, ((body.len() >> 8) & 0xFF) as u8, (body.len() & 0xFF) as u8];
    m.extend_from_slice(body);
    m
}

fn handle_heartbleed(mut s: TcpStream, vulnerable: bool) {
    let (rtype, hello) = match read_record(&mut s) {
        Some(r) if r.0 == 0x16 => r,
        _ => return,
    };
    let _ = rtype;
    if hello.len() < 43 || hello[0] != 1 {
        return;
    }
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&hello[6..38]);
    // heartbeat extension offered?
    let mut p = 38;
    let sid = hello[p] as usize;
    p += 1 + sid;
    if p + 2 > hello.len() {
        return;
    }
    let cs_len = u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
    p += 2 + cs_len;
    if p >= hello.len() {
        return;
    }
    let comp_len = hello[p] as usize;
    p += 1 + comp_len;
    let mut has_hb = false;
    if p + 2 <= hello.len() {
        let ext_len = u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
        p += 2;
        let end = (p + ext_len).min(hello.len());
        while p + 4 <= end {
            let t = u16::from_be_bytes([hello[p], hello[p + 1]]);
            let l = u16::from_be_bytes([hello[p + 2], hello[p + 3]]) as usize;
            if t == 15 {
                has_hb = true;
            }
            p += 4 + l;
        }
    }
    if !has_hb {
        let _ = s.write_all(&alert(40));
        return;
    }

    let server_random = [0x5Au8; 32];
    // ServerHello with heartbeat extension (peer may send)
    let mut sh_body = vec![0x03, 0x01];
    sh_body.extend_from_slice(&server_random);
    sh_body.push(0);
    sh_body.extend_from_slice(&0x0005u16.to_be_bytes());
    sh_body.push(0);
    sh_body.extend_from_slice(&7u16.to_be_bytes()); // extensions length: 2+2+3? computed below
    // extension: type 15, len 1, value [1]  -> 5 bytes; fix total:
    let ext_total: u16 = 5;
    let n = sh_body.len();
    sh_body[n - 2] = (ext_total >> 8) as u8;
    sh_body[n - 1] = (ext_total & 0xFF) as u8;
    sh_body.extend_from_slice(&15u16.to_be_bytes());
    sh_body.extend_from_slice(&1u16.to_be_bytes());
    sh_body.push(1);
    let sh = hs_msg(2, &sh_body);
    // Certificate
    let mut cert_list = Vec::new();
    let clen = HB_CERT_DER.len();
    cert_list.extend_from_slice(&[((clen + 3) >> 16) as u8, ((clen + 3) >> 8) as u8, (clen + 3) as u8]);
    cert_list.extend_from_slice(&[(clen >> 16) as u8, (clen >> 8) as u8, clen as u8]);
    cert_list.extend_from_slice(HB_CERT_DER);
    let cert_msg = hs_msg(11, &cert_list);
    let shd = vec![14u8, 0, 0, 0];
    let mut out = Vec::new();
    out.extend_from_slice(&record(0x16, &sh));
    out.extend_from_slice(&record(0x16, &cert_msg));
    out.extend_from_slice(&record(0x16, &shd));
    if s.write_all(&out).is_err() {
        return;
    }
    let mut transcript = hello.clone();
    transcript.extend_from_slice(&sh);
    transcript.extend_from_slice(&cert_msg);
    transcript.extend_from_slice(&shd);

    // ClientKeyExchange
    let (rtype, cke) = match read_record(&mut s) {
        Some(r) => r,
        None => return,
    };
    if rtype != 0x16 || cke.len() < 4 || cke[0] != 16 {
        return;
    }
    let encrypted = &cke[4..];
    let n_bytes = unhex(HB_N_HEX);
    let d_bytes = unhex(HB_D_HEX);
    let premaster = match crypto::rsa_pkcs1_decrypt(&n_bytes, &d_bytes, encrypted) {
        Some(pm) => pm,
        None => {
            let _ = s.write_all(&alert(47));
            return;
        }
    };
    transcript.extend_from_slice(&cke);

    let mut seed = Vec::new();
    seed.extend_from_slice(&client_random);
    seed.extend_from_slice(&server_random);
    let master = crypto::prf(&premaster, "master secret", &seed, 48);
    let mut kseed = Vec::new();
    kseed.extend_from_slice(&server_random);
    kseed.extend_from_slice(&client_random);
    let kb = crypto::prf(&master, "key expansion", &kseed, 72);
    let client_mac = &kb[0..20];
    let server_mac = &kb[20..40];
    let client_key = &kb[40..56];
    let server_key = &kb[56..72];

    match read_record(&mut s) {
        Some((0x14, _)) => {}
        _ => return,
    }
    let (rtype, mut payload) = match read_record(&mut s) {
        Some(r) => r,
        None => return,
    };
    if rtype != 0x16 {
        return;
    }
    let mut rc4 = crypto::Rc4::new(client_key);
    rc4.apply(&mut payload);
    if payload.len() < 16 + 20 {
        let _ = s.write_all(&alert(20));
        return;
    }
    let fin = payload[..16].to_vec();
    let want_mac = hmac(0, 22, &fin, client_mac);
    let mut th = Vec::new();
    th.extend_from_slice(&crypto::md5(&transcript));
    th.extend_from_slice(&crypto::sha1(&transcript));
    let want_verify = crypto::prf(&master, "client finished", &th, 12);
    if &payload[16..36] != want_mac.as_slice() || fin[0] != 20 || fin[4..16] != want_verify[..] {
        let _ = s.write_all(&alert(20));
        return;
    }
    // server Finished
    let mut t2 = transcript.clone();
    t2.extend_from_slice(&fin);
    let mut th2 = Vec::new();
    th2.extend_from_slice(&crypto::md5(&t2));
    th2.extend_from_slice(&crypto::sha1(&t2));
    let verify = crypto::prf(&master, "server finished", &th2, 12);
    let mut sfin = vec![20u8, 0, 0, 12];
    sfin.extend_from_slice(&verify);
    let mac = hmac(0, 22, &sfin, server_mac);
    sfin.extend_from_slice(&mac);
    let mut rc4s = crypto::Rc4::new(server_key);
    rc4s.apply(&mut sfin);
    let mut out = record(0x14, &[1]);
    out.extend_from_slice(&record(0x16, &sfin));
    if s.write_all(&out).is_err() {
        return;
    }

    // heartbeat request (plaintext record type 24)
    let (rtype, body) = match read_record(&mut s) {
        Some(r) => r,
        None => return,
    };
    if rtype != 24 || body.len() < 3 || body[0] != 1 {
        return;
    }
    let claimed = u16::from_be_bytes([body[1], body[2]]) as usize;
    let actual = body.len().saturating_sub(3 + 16); // strip 16-byte padding
    let received: Vec<u8> = body[3..3 + actual.min(body.len() - 3)].to_vec();
    let rbody: Vec<u8> = if vulnerable {
        let mut payload = received.clone();
        let pat = b"HEARTBLEED-LEAK-";
        while payload.len() < claimed {
            payload.extend_from_slice(pat);
        }
        payload.truncate(claimed);
        let mut rb = vec![2u8];
        rb.extend_from_slice(&(claimed as u16).to_be_bytes());
        rb.extend_from_slice(&payload);
        rb
    } else {
        let mut rb = vec![2u8];
        rb.extend_from_slice(&(actual as u16).to_be_bytes());
        rb.extend_from_slice(&received);
        rb
    };
    let _ = s.write_all(&record(24, &rbody));
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let port: u16 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(18500);
    let mode = args.get(2).cloned().unwrap_or_else(|| "vuln".to_string());
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind vuln_tls");
    println!("vuln_tls fixture on 127.0.0.1:{} ({})", port, mode);
    for stream in listener.incoming() {
        let mut s = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mode = mode.clone();
        std::thread::spawn(move || {
            if mode == "hb-vuln" {
                handle_heartbleed(s, true);
                return;
            }
            if mode == "hb-hardened" {
                handle_heartbleed(s, false);
                return;
            }
            if mode == "tls11-vuln" {
                handle_ccs_gen(s, false, 0x0302);
                return;
            }
            if mode == "tls12-vuln" {
                handle_ccs_gen(s, false, 0x0303);
                return;
            }
            if mode == "tls12-hardened" {
                handle_ccs_gen(s, true, 0x0303);
                return;
            }
            if mode == "tls10-vuln" {
                handle_tls10(s, false);
                return;
            }
            if mode == "tls10-hardened" {
                handle_tls10(s, true);
                return;
            }
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            if n == 0 {
                return;
            }
            let data = &buf[..n];
            let resp = if mode == "hardened" {
                alert(0x28)
            } else if data[0] & 0x80 != 0 && data.get(2) == Some(&1) {
                sslv2_server_hello()
            } else if data[0] == 0x16 {
                decide(data)
            } else {
                alert(0x28)
            };
            let _ = s.write_all(&resp);
        });
    }
}
