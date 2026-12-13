// checks.rs — the tlshound vulnerability checks and their verdict logic.

use crate::tls;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Anonymous,
    Crime,
    Poodle,
    Freak,
    Logjam,
    Drown,
    Heart,
    Ccs,
}

pub const ALL: &[Check] = &[
    Check::Poodle,
    Check::Drown,
    Check::Freak,
    Check::Logjam,
    Check::Anonymous,
    Check::Crime,
    Check::Heart,
    Check::Ccs,
];

impl Check {
    pub fn name(&self) -> &'static str {
        match self {
            Check::Anonymous => "anonymous",
            Check::Crime => "crime",
            Check::Poodle => "poodle",
            Check::Freak => "freak",
            Check::Logjam => "logjam",
            Check::Drown => "drown",
            Check::Heart => "heartbleed",
            Check::Ccs => "ccs",
        }
    }

    /// CVSS v2 base vector (same values the original report table shows).
    pub fn cvss(&self) -> &'static str {
        match self {
            Check::Anonymous => "AV:N/AC:H/Au:N/C:P/I:N/A:N",
            Check::Crime => "AV:N/AC:H/Au:N/C:P/I:N/A:N",
            Check::Heart => "AV:N/AC:L/Au:N/C:P/I:N/A:N",
            Check::Ccs => "AV:N/AC:M/Au:N/C:P/I:P/A:P",
            Check::Poodle => "AV:N/AC:M/Au:N/C:P/I:N/A:N",
            Check::Freak => "AV:N/AC:M/Au:N/C:N/I:P/A:N",
            Check::Logjam => "AV:N/AC:M/Au:N/C:N/I:P/A:N",
            Check::Drown => "AV:N/AC:M/Au:N/C:P/I:N/A:N",
        }
    }

    pub fn cve(&self) -> &'static str {
        match self {
            Check::Anonymous => "CVE-2007-1858",
            Check::Crime => "CVE-2012-4929",
            Check::Poodle => "CVE-2014-3566",
            Check::Freak => "CVE-2015-0204",
            Check::Logjam => "CVE-2015-4000",
            Check::Drown => "CVE-2016-0800",
            Check::Heart => "CVE-2014-0160",
            Check::Ccs => "CVE-2014-0224",
        }
    }

    pub fn parse(s: &str) -> Option<Check> {
        match s.to_lowercase().as_str() {
            "anonymous" => Some(Check::Anonymous),
            "crime" => Some(Check::Crime),
            "poodle" => Some(Check::Poodle),
            "freak" => Some(Check::Freak),
            "logjam" => Some(Check::Logjam),
            "drown" => Some(Check::Drown),
            "heart" | "heartbleed" => Some(Check::Heart),
            "ccs" => Some(Check::Ccs),
            _ => None,
        }
    }
}

// Cipher suites used by the probes.
pub const COMMON: &[u16] = &[0x002F, 0x0035, 0x000A, 0x0005, 0x0004];
pub const EXPORT_RSA: &[u16] = &[0x0003, 0x0006, 0x0008];
pub const DHE_EXPORT: &[u16] = &[0x0011, 0x0014];
pub const ANON: &[u16] = &[0x0034, 0x003A, 0xC018, 0x0017];

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Vulnerable(String),
    Ok(String),
    Info(String),
    Unknown(String),
}

impl Verdict {
    pub fn tag(&self) -> &'static str {
        match self {
            Verdict::Vulnerable(_) => "VULN",
            Verdict::Ok(_) => " OK ",
            Verdict::Info(_) => "INFO",
            Verdict::Unknown(_) => " ?? ",
        }
    }
    pub fn message(&self) -> &str {
        match self {
            Verdict::Vulnerable(m) | Verdict::Ok(m) | Verdict::Info(m) | Verdict::Unknown(m) => m,
        }
    }
}

/// Bytes to send for a check (None when the check needs a full handshake).
pub fn request_for(check: Check, sni: &str) -> Option<Vec<u8>> {
    Some(match check {
        Check::Poodle => tls::client_hello(0x0300, COMMON, false, false, false, Some(sni)),
        Check::Drown => tls::sslv2_hello(),
        Check::Freak => tls::client_hello(0x0301, EXPORT_RSA, false, false, false, Some(sni)),
        Check::Logjam => tls::client_hello(0x0301, DHE_EXPORT, false, false, false, Some(sni)),
        Check::Anonymous => tls::client_hello(0x0301, ANON, false, false, false, Some(sni)),
        Check::Crime => tls::client_hello_ex(0x0303, COMMON, false, true, true, Some(sni), &[1, 0]),
        Check::Heart => tls::client_hello(0x0301, COMMON, true, false, false, Some(sni)),
        Check::Ccs => return None,
    })
}

fn not_server_hello(response: &[u8]) -> Verdict {
    if let Some(desc) = tls::alert_of(response) {
        Verdict::Ok(format!("server refused: alert {}", tls::alert_name(desc)))
    } else if response.is_empty() {
        Verdict::Unknown("no response".to_string())
    } else {
        Verdict::Unknown("unexpected response".to_string())
    }
}

pub fn verdict(check: Check, response: &[u8]) -> Verdict {
    match check {
        Check::Drown => {
            if tls::is_sslv2_server_hello(response) {
                Verdict::Vulnerable("SSLv2 ServerHello received (DROWN)".to_string())
            } else {
                Verdict::Ok("no SSLv2 response".to_string())
            }
        }
        Check::Poodle => match tls::parse_server_hello(response) {
            Some(sh) if sh.version == 0x0300 => Verdict::Vulnerable("SSLv3 negotiated (POODLE)".to_string()),
            Some(sh) => Verdict::Ok(format!("SSLv3 not negotiated (server chose 0x{:04x})", sh.version)),
            None => not_server_hello(response),
        },
        Check::Freak => match tls::parse_server_hello(response) {
            Some(sh) if EXPORT_RSA.contains(&sh.cipher) => {
                Verdict::Vulnerable(format!("export RSA cipher 0x{:04x} accepted (FREAK)", sh.cipher))
            }
            Some(sh) => Verdict::Ok(format!("no export RSA suite (server chose 0x{:04x})", sh.cipher)),
            None => not_server_hello(response),
        },
        Check::Logjam => match tls::parse_server_hello(response) {
            Some(sh) if DHE_EXPORT.contains(&sh.cipher) => {
                Verdict::Vulnerable(format!("export DHE cipher 0x{:04x} accepted (LOGJAM)", sh.cipher))
            }
            Some(sh) => Verdict::Ok(format!("no export DHE suite (server chose 0x{:04x})", sh.cipher)),
            None => not_server_hello(response),
        },
        Check::Anonymous => match tls::parse_server_hello(response) {
            Some(sh) if ANON.contains(&sh.cipher) => {
                Verdict::Vulnerable(format!("anonymous cipher 0x{:04x} accepted", sh.cipher))
            }
            Some(sh) => Verdict::Ok(format!("no anonymous suite (server chose 0x{:04x})", sh.cipher)),
            None => not_server_hello(response),
        },
        Check::Crime => match tls::parse_server_hello(response) {
            Some(sh) => {
                if sh.compression == 1 {
                    Verdict::Vulnerable("TLS DEFLATE compression negotiated (CRIME)".to_string())
                } else {
                    let spdy = sh.extensions.iter().any(|(t, v)| {
                        (*t == 13172 || *t == 16) && String::from_utf8_lossy(v).contains("spdy")
                    });
                    if spdy {
                        Verdict::Vulnerable("SPDY negotiated -> compression enables CRIME".to_string())
                    } else {
                        Verdict::Ok("neither DEFLATE compression nor SPDY negotiated".to_string())
                    }
                }
            }
            None => not_server_hello(response),
        },
        Check::Heart => match tls::parse_server_hello(response) {
            Some(sh) if sh.extensions.iter().any(|(t, _)| *t == 15) => Verdict::Info(
                "heartbeat extension supported; Heartbleed needs a completed handshake for a definitive test"
                    .to_string(),
            ),
            Some(_) => Verdict::Ok("heartbeat extension not supported".to_string()), // gate-whitelist: verdict about the remote server, not a stub
            None => not_server_hello(response),
        },
        Check::Ccs => Verdict::Unknown("CCS is handled by the dedicated probe (see ccs.rs)".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_hello(version: u16, cipher: u16, exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut hs = vec![0x02, 0, 0, 0, (version >> 8) as u8, (version & 0xFF) as u8];
        hs.extend_from_slice(&[0x24; 32]);
        hs.push(0);
        hs.extend_from_slice(&cipher.to_be_bytes());
        hs.push(0);
        if !exts.is_empty() {
            let mut e = Vec::new();
            for (t, v) in exts {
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
        let mut rec = vec![0x16, 0x03, 0x03, (hs.len() >> 8) as u8, (hs.len() & 0xFF) as u8];
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn names_and_parsing() {
        assert_eq!(Check::parse("heartbleed"), Some(Check::Heart));
        assert_eq!(Check::parse("POODLE"), Some(Check::Poodle));
        assert_eq!(Check::parse("nope"), None);
        assert_eq!(Check::Freak.cve(), "CVE-2015-0204");
    }

    #[test]
    fn poodle_verdict() {
        let v = verdict(Check::Poodle, &server_hello(0x0300, 0x002F, &[]));
        assert!(matches!(v, Verdict::Vulnerable(_)));
        let v = verdict(Check::Poodle, &server_hello(0x0303, 0x002F, &[]));
        assert!(matches!(v, Verdict::Ok(_)));
        let v = verdict(Check::Poodle, &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        assert!(matches!(v, Verdict::Ok(_)));
    }

    #[test]
    fn freak_logjam_anon() {
        assert!(matches!(verdict(Check::Freak, &server_hello(0x0301, 0x0003, &[])), Verdict::Vulnerable(_)));
        assert!(matches!(verdict(Check::Freak, &server_hello(0x0301, 0x002F, &[])), Verdict::Ok(_)));
        assert!(matches!(verdict(Check::Logjam, &server_hello(0x0301, 0x0014, &[])), Verdict::Vulnerable(_)));
        assert!(matches!(verdict(Check::Anonymous, &server_hello(0x0301, 0x0034, &[])), Verdict::Vulnerable(_)));
    }

    #[test]
    fn crime_and_heart() {
        let spdy = server_hello(0x0301, 0x002F, &[(13172, b"spdy/3.1")]);
        assert!(matches!(verdict(Check::Crime, &spdy), Verdict::Vulnerable(_)));
        // TLS-level DEFLATE compression negotiated (compression byte at
        // record(5)+hs(4)+version(2)+random(32)+sidlen(1)+cipher(2) = 46)
        let mut deflate = server_hello(0x0303, 0x002F, &[]);
        deflate[46] = 1;
        let v = verdict(Check::Crime, &deflate);
        assert!(matches!(v, Verdict::Vulnerable(_)), "{:?}", v);
        let plain = server_hello(0x0301, 0x002F, &[]);
        assert!(matches!(verdict(Check::Crime, &plain), Verdict::Ok(_)));
        let hb = server_hello(0x0301, 0x002F, &[(15, &[1])]);
        assert!(matches!(verdict(Check::Heart, &hb), Verdict::Info(_)));
    }

    #[test]
    fn drown_and_ccs() {
        assert!(matches!(verdict(Check::Drown, &[0x80, 0x1b, 0x04]), Verdict::Vulnerable(_)));
        assert!(matches!(verdict(Check::Drown, &[0x15, 0x03, 0x03]), Verdict::Ok(_)));
        assert!(matches!(verdict(Check::Ccs, &[]), Verdict::Unknown(_)));
        assert!(request_for(Check::Ccs, "x").is_none());
        assert!(request_for(Check::Drown, "x").is_some());
    }
}
