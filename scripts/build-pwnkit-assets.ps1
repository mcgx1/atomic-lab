param(
    [string]$Zig = ''
)
# Rebuild the embedded PwnKit (CVE-2021-4034) gconv module shared objects from
# internal\agent\assets\pwnkit_gconv.c. Requires a Zig toolchain (zig cc can
# cross-compile glibc shared objects from Windows).
#   Download: https://ziglang.org/download/  ->  extracted to ..\.tools\zig
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tools = Join-Path (Split-Path -Parent $root) '.tools'
if (-not $Zig) { $Zig = Join-Path $tools 'zig\zig.exe' }
if (-not (Test-Path $Zig)) { throw "zig not found at $Zig (pass -Zig <path-to-zig.exe>)" }
$assets = Join-Path $root 'internal\agent\assets'
Push-Location $assets
try {
    & $Zig cc -target x86_64-linux-gnu -shared -fPIC -O2 -o pwnkit_amd64.so pwnkit_gconv.c
    if ($LASTEXITCODE -ne 0) { throw 'zig cc failed: pwnkit_amd64.so' }
    & $Zig cc -target aarch64-linux-gnu -shared -fPIC -O2 -o pwnkit_arm64.so pwnkit_gconv.c
    if ($LASTEXITCODE -ne 0) { throw 'zig cc failed: pwnkit_arm64.so' }
} finally {
    Pop-Location
}
Get-ChildItem (Join-Path $assets 'pwnkit_*.so') | Select-Object Name, Length
