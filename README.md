# TlsHound

SSL/TLS vulnerability scanner written in Rust: it sends hand-built
ClientHello messages (chosen protocol versions, ciphers, extensions), parses
the server's replies and decides whether a legacy vulnerability is present.

> **Authorized testing only.** Scan only hosts you own or have written
> permission to test.

## Checks

| Module | CVE | Detection |
|---|---|---|
| `poodle` | CVE-2014-3566 | SSLv3 ClientHello -> server selected SSLv3 (0x0300) |
| `drown` | CVE-2016-0800 | SSLv2 ClientHello -> SSLv2 ServerHello received |
| `freak` | CVE-2015-0204 | export RSA suites offered -> server accepted one |
| `logjam` | CVE-2015-4000 | export DHE suites offered -> server accepted one |
| `anonymous` | CVE-2007-1858 | anonymous cipher suites offered -> server accepted one |
| `crime` | CVE-2012-4929 | DEFLATE compression and SPDY (NPN/ALPN) offered -> server agreed (compression=1 or SPDY) |
| `heartbleed` | CVE-2014-0160 | full TLS 1.0 RSA handshake (premaster encrypted with the server certificate key) -> malformed heartbeat claiming 0x4000 bytes for a 1-byte payload; a response claiming more than sent means memory disclosure |
| `ccs` | CVE-2014-0224 | full handshake on TLS 1.0/1.1/1.2 -> early ChangeCipherSpec -> Finished encrypted with keys from an empty premaster (TLS 1.2: P_SHA256 PRF, SHA-256 transcript, explicit IV). Server accepts -> VULN, alert -> OK |

Plus `--info`: protocol support analysis (SSLv3/TLS1.0/1.1/1.2) showing the
negotiated version and cipher per target.

## CLI

```
tlshound -t <target> [-p 443] [-m all|anonymous|crime|poodle|freak|logjam|drown|heart|ccs|info]
         [-o out.txt] [-d y|n] [--timeout ms] [--json results.json]
tlshound -f targets.txt [...]
```

| Option | Meaning |
|---|---|
| `-t, --target` | host or IP (`host[:port]`) |
| `-f, --targetfile` | file with one target per line |
| `-p, --port` | port (443) |
| `-m, --module` | module or `all` |
| `-o, --out` | result file |
| `-d, --display` | `y` everything, `n` only problems |
| `--timeout` | timeout in milliseconds (5000) |
| `--info` | TLS version support analysis |
| `--json` | write machine-readable results |

## Output

```
[+] example.com:443
    [VULN] poodle     (CVE-2014-3566) SSLv3 negotiated (POODLE)
    [ OK ] freak      (CVE-2015-0204) no export RSA suite (server chose 0x002f)
    [INFO] heartbleed (CVE-2014-0160) heartbeat extension supported; ...
    [ OK ] ccs        (CVE-2014-0224) server rejected the early ChangeCipherSpec (alert unexpected_message)

TARGET                       MODULE      CVE             CVSS                        RESULT
example.com:443              poodle      CVE-2014-3566   AV:N/AC:M/Au:N/C:P/I:N/A:N    VULN SSLv3 negotiated (POODLE)
```

`--json` writes the same rows as objects
(`target, port, module, cve, cvss, result, message`).

## Build

Windows:

```powershell
.\build.ps1
```

Linux / macOS:

```bash
cargo build --release
```

Output: `tlshound` (`tlshound.exe`); the test fixture `vuln_tls` is built too.

## Tests

```bash
cargo test --release
```

The local verification harness runs the vulnerable and hardened TLS fixtures,
the CCS and Heartbleed handshake fixtures, and live checks against
`example.com:443`.

## Limitations

- No STARTTLS negotiation (SMTP/IMAP/POP3/FTP/LDAP servers are not scanned yet).
- `--info` covers SSLv3 through TLS 1.2; TLS 1.3 needs a supported_versions
  handshake and is not reported.
- The Heartbleed probe uses RSA key exchange; servers that only accept other
  cipher families report `INFO`.
- The CCS probe uses AES128-SHA / AES128-SHA256 / RC4-SHA.
- CRIME is decided by negotiated DEFLATE/SPDY, without HTTP-level confirmation.
- Single-threaded per target; very large target lists run sequentially.

## License

GPL-3.0-or-later.
