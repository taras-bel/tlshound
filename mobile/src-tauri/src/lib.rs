//! TlsHound mobile shell: Tauri commands that launch the TlsHound engine.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanConfig {
    pub target: String,
    pub port: u16,
    pub module: String,
    pub timeout: u64,
}

#[derive(Clone, Serialize)]
pub struct LineEvent {
    pub line: String,
    pub kind: String,
}

#[derive(Default)]
pub struct ScanState {
    child: Arc<Mutex<Option<Child>>>,
    running: Arc<AtomicBool>,
}

fn engine_path(app: &AppHandle) -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("TLSHOUND_BIN") {
        return Some(std::path::PathBuf::from(p));
    }
    let exe_name = if cfg!(windows) { "tlshound.exe" } else { "tlshound" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [dir.join(exe_name), dir.join("resources").join(exe_name)] {
                if cand.exists() {
                    return Some(cand);
                }
            }
        }
    }
    if let Ok(res) = app.path().resource_dir() {
        let cand = res.join(exe_name);
        if cand.exists() {
            return Some(cand);
        }
    }
    None
}

fn build_args(cfg: &ScanConfig) -> Vec<String> {
    vec![
        "-t".to_string(),
        cfg.target.clone(),
        "-p".to_string(),
        cfg.port.max(1).to_string(),
        "-m".to_string(),
        cfg.module.clone(),
        "--timeout".to_string(),
        cfg.timeout.max(100).to_string(),
        "-d".to_string(),
        "y".to_string(),
    ]
}

fn spawn_engine(app: &AppHandle, args: &[String]) -> Result<Child, String> {
    let bin = engine_path(app)
        .ok_or_else(|| "TlsHound engine binary not found (set TLSHOUND_BIN or bundle it)".to_string())?;
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Command::new(&bin)
        .args(args)
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", bin.display()))
}

fn spawn_reader<R: std::io::Read + Send + 'static>(app: AppHandle, stream: R, kind: &'static str) {
    std::thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(Result::ok) {
            let _ = app.emit("scan-line", LineEvent { line, kind: kind.to_string() });
        }
    });
}

#[tauri::command]
async fn start_scan(app: AppHandle, state: State<'_, ScanState>, cfg: ScanConfig) -> Result<(), String> {
    if state.running.swap(true, Ordering::SeqCst) {
        return Err("a scan is already running".to_string());
    }
    let args = build_args(&cfg);
    let mut child = match spawn_engine(&app, &args) {
        Ok(c) => c,
        Err(e) => {
            state.running.store(false, Ordering::SeqCst);
            return Err(e);
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let child_slot = state.child.clone();
    if let Ok(mut slot) = child_slot.lock() {
        *slot = Some(child);
    }
    if let Some(out) = stdout {
        spawn_reader(app.clone(), out, "out");
    }
    if let Some(err) = stderr {
        spawn_reader(app.clone(), err, "err");
    }

    let running = state.running.clone();
    let waiter_slot = state.child.clone();
    let app2 = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut guard = match waiter_slot.lock() {
            Ok(g) => g,
            Err(_) => break,
        };
        match guard.as_mut() {
            Some(c) => match c.try_wait() {
                Ok(Some(status)) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    let msg = if status.success() {
                        String::new()
                    } else {
                        format!("exit code {:?}", status.code())
                    };
                    let _ = app2.emit("scan-finished", msg);
                    break;
                }
                Ok(None) => {}
                Err(_) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    break;
                }
            },
            None => break,
        }
    });
    Ok(())
}

#[tauri::command]
fn stop_scan(state: State<'_, ScanState>) -> Result<(), String> {
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.as_mut() {
            let _ = child.kill();
        }
    }
    Ok(())
}

#[tauri::command]
fn export_log(app: AppHandle, text: String) -> Result<String, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("tlshound-log-{}.txt", ts));
    std::fs::write(&path, text).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .manage(ScanState::default())
        .invoke_handler(tauri::generate_handler![start_scan, stop_scan, export_log])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("tlshound-mobile: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_reflect_config() {
        let cfg = ScanConfig { target: "example.com".into(), port: 8443, module: "poodle".into(), timeout: 2500 };
        assert_eq!(
            build_args(&cfg).join(" "),
            "-t example.com -p 8443 -m poodle --timeout 2500 -d y"
        );
    }
}
