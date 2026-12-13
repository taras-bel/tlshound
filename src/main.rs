// TlsHound - SSL/TLS vulnerability scanner.
// FOR AUTHORIZED TESTING ONLY: scan only hosts you own or may test.
//
// Usage:
//   tlshound -t <target> [-p 443] [-m all|anonymous|crime|poodle|freak|logjam|drown|heart|ccs|info]
//        [-o out.txt] [-d y|n] [--timeout ms]
//   tlshound -f targets.txt [...]
//

use anyhow::Result;
use tlshound::checks::{self, Check, Verdict};
use tlshound::tls;
use clap::Parser;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Parser, Debug)]
#[command(name = "tlshound", version = "1.0.0",
          about = "SSL/TLS vulnerability scanner (authorized testing only)")]
struct Args {
    /// Target host or IP
    #[arg(short = 't', long)]
    target: Option<String>,
    /// File with one target per line
    #[arg(short = 'f', long = "targetfile")]
    targetfile: Option<PathBuf>,
    /// Port
    #[arg(short = 'p', long, default_value_t = 443)]
    port: u16,
    /// Module: all|anonymous|crime|poodle|freak|logjam|drown|heart|ccs|info
    #[arg(short = 'm', long, default_value = "all")]
    module: String,
    /// Result file
    #[arg(short = 'o', long)]
    out: Option<PathBuf>,
    /// Display output: y (all) or n (only problems)
    #[arg(short = 'd', long, default_value = "y")]
    display: String,
    /// Timeout in milliseconds
    #[arg(long, default_value_t = 5000)]
    timeout: u64,
    /// SSL information analysis (supported protocol versions)
    #[arg(long)]
    info: bool,
    /// Write results as JSON to this file
    #[arg(long)]
    json: Option<PathBuf>,
}

/// One result row, shared by the text table and the JSON output.
struct Row {
    target: String,
    port: u16,
    module: String,
    cve: String,
    cvss: String,
    tag: String,
    message: String,
}

async fn probe(host: &str, port: u16, req: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    let addr = format!("{}:{}", host, port);
    let stream = tokio::time::timeout(timeout, TcpStream::connect(&addr)).await??;
    let mut stream = stream;
    stream.write_all(req).await?;
    let mut buf = vec![0u8; 16384];
    let n = tokio::time::timeout(timeout, stream.read(&mut buf)).await??;
    buf.truncate(n);
    Ok(buf)
}

fn emit(lines: &mut Vec<String>, display_all: bool, line: String, is_problem: bool) {
    if display_all || is_problem {
        println!("{}", line);
    }
    lines.push(line);
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let timeout = Duration::from_millis(args.timeout.max(100));
    let display_all = args.display.to_lowercase() != "n";

    let mut targets: Vec<String> = Vec::new();
    if let Some(t) = &args.target {
        targets.push(t.clone());
    }
    if let Some(f) = &args.targetfile {
        for line in std::fs::read_to_string(f)?.lines() {
            let l = line.trim();
            if !l.is_empty() && !l.starts_with('#') {
                targets.push(l.to_string());
            }
        }
    }
    if targets.is_empty() {
        anyhow::bail!("no target (-t <host> or -f <file>)");
    }

    let mut lines: Vec<String> = Vec::new();
    let mut rows: Vec<Row> = Vec::new();

    for target in &targets {
        let (host, port) = match target.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse::<u16>().unwrap()),
            _ => (target.clone(), args.port),
        };
        emit(&mut lines, true, format!("[+] {}:{}", host, port), true);

        // ---- information analysis ----
        if args.info || args.module.eq_ignore_ascii_case("info") {
            for (label, ver) in [("SSLv3", 0x0300u16), ("TLS1.0", 0x0301), ("TLS1.1", 0x0302), ("TLS1.2", 0x0303)] {
                let req = tls::client_hello(ver, checks::COMMON, false, false, false, Some(&host));
                let msg = match probe(&host, port, &req, timeout).await {
                    Ok(resp) => match tls::parse_server_hello(&resp) {
                        Some(sh) => format!("{:<7} supported (server 0x{:04x}, cipher 0x{:04x})",
                                            label, sh.version, sh.cipher),
                        None => format!("{:<7} no ServerHello{}", label,
                            tls::alert_of(&resp)
                                .map(|d| format!(" (alert {})", tls::alert_name(d)))
                                .unwrap_or_default()),
                    },
                    Err(e) => format!("{:<7} error: {}", label, e),
                };
                rows.push(Row {
                    target: host.clone(),
                    port,
                    module: format!("info:{}", label),
                    cve: String::new(),
                    cvss: String::new(),
                    tag: if msg.contains("supported") { "SUPPORTED".to_string() } else { "NO".to_string() },
                    message: msg.clone(),
                });
                emit(&mut lines, display_all, format!("    {}", msg), true);
            }
            continue;
        }

        // ---- checks ----
        let selected: Vec<Check> = if args.module.eq_ignore_ascii_case("all") {
            checks::ALL.to_vec()
        } else {
            match Check::parse(&args.module) {
                Some(c) => vec![c],
                None => anyhow::bail!("unknown module '{}'", args.module),
            }
        };

        for check in selected {
            let verdict: Verdict = if check == Check::Ccs {
                tlshound::ccs::check(&host, port, timeout, &host).await
            } else if check == Check::Heart {
                tlshound::heart::check(&host, port, timeout, &host).await
            } else {
                match checks::request_for(check, &host) {
                    Some(req) => match probe(&host, port, &req, timeout).await {
                        Ok(resp) => checks::verdict(check, &resp),
                        Err(e) => Verdict::Unknown(format!("connection error: {}", e)),
                    },
                    None => checks::verdict(check, &[]),
                }
            };
            let is_problem = matches!(&verdict, Verdict::Vulnerable(_) | Verdict::Unknown(_));
            rows.push(Row {
                target: host.clone(),
                port,
                module: check.name().to_string(),
                cve: check.cve().to_string(),
                cvss: check.cvss().to_string(),
                tag: verdict.tag().to_string(),
                message: verdict.message().to_string(),
            });
            emit(&mut lines, display_all,
                 format!("    [{}] {:<10} ({}) {}", verdict.tag(), check.name(), check.cve(), verdict.message()),
                 is_problem);
        }
    }

    // ---- summary table (CVE/CVSS like the original report) ----
    if !rows.is_empty() {
        println!("\n{:<28} {:<11} {:<15} {:<27} RESULT", "TARGET", "MODULE", "CVE", "CVSS");
        for r in &rows {
            println!("{:<28} {:<11} {:<15} {:<27} {} {}",
                     format!("{}:{}", r.target, r.port), r.module, r.cve, r.cvss, r.tag, r.message);
        }
    }

    // ---- JSON output ----
    if let Some(path) = &args.json {
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let mut out = String::from("[\n");
        for (i, r) in rows.iter().enumerate() {
            if i > 0 { out.push_str(",\n"); }
            out.push_str(&format!(
                "  {{\"target\": \"{}\", \"port\": {}, \"module\": \"{}\", \"cve\": \"{}\", \"cvss\": \"{}\", \"result\": \"{}\", \"message\": \"{}\"}}",
                esc(&r.target), r.port, esc(&r.module), esc(&r.cve), esc(&r.cvss), esc(&r.tag), esc(&r.message)
            ));
        }
        out.push_str("\n]\n");
        std::fs::write(path, out)?;
        println!("[+] JSON written to {}", path.display());
    }

    if let Some(path) = &args.out {
        std::fs::write(path, lines.join("\n") + "\n")?;
        println!("[+] results written to {}", path.display());
    }
    Ok(())
}
