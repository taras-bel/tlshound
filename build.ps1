$ErrorActionPreference = 'Continue'
Set-Location 'D:\kali_blackarch_tools\implemented\rust\a2sv'
$env:CARGO_TARGET_DIR = 'C:\Users\user\AppData\Local\Temp\opencode\a2sv_target'
& cargo build --release 2>&1 | Select-Object -Last 25
Write-Host ("exit: " + $LASTEXITCODE)
foreach ($n in @('tlshound.exe', 'vuln_tls.exe')) {
  $src = "$env:CARGO_TARGET_DIR\release\$n"
  if (Test-Path $src) {
    Copy-Item $src ".\$n" -Force
    Get-Item ".\$n" | Select-Object Name, Length
  }
}
