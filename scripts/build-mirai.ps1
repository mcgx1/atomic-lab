param(
    [string]$OutputDir = '',
    [switch]$SkipCNC,
    [switch]$SkipBot,
    [switch]$SkipLoader,
    [switch]$SkipTools
)

# Build the optimized Mirai lab edition without requiring WSL/MSYS on Windows.
# The C components are cross-compiled for x86_64 Linux (musl) with Zig; the CNC
# and scanListen are Go programs.  All outputs stay under bin\mirai by default.
$ErrorActionPreference = 'Stop'
$root = [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
if (-not $OutputDir) { $OutputDir = Join-Path $root 'bin\mirai' }
$OutputDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

function Find-Executable {
    param([string[]]$Candidates, [string]$CommandName)
    foreach ($c in $Candidates) {
        if ($c -and (Test-Path -LiteralPath $c -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    $cmd = Get-Command $CommandName -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

$parent1 = Split-Path -Parent $root
$parent2 = Split-Path -Parent $parent1
$zig = Find-Executable @(
    $env:ZIG,
    (Join-Path $parent1 '.tools\zig\zig.exe'),
    (Join-Path $parent2 '.tools\zig\zig.exe'),
    (Join-Path $parent1 '.tools\zig.exe'),
    (Join-Path $parent2 '.tools\zig.exe')
) 'zig'
$go = Find-Executable @(
    $env:GO,
    (Join-Path $parent1 '.tools\go\bin\go.exe'),
    (Join-Path $parent2 '.tools\go\bin\go.exe')
) 'go'

if ((-not $SkipBot -or -not $SkipLoader -or -not $SkipTools) -and -not $zig) {
    throw 'Zig is required for the C bot/loader/tools builds; set ZIG or install zig'
}
if ((-not $SkipCNC -or -not $SkipTools) -and -not $go) { throw 'Go is required for CNC/scanListen; set GO or install go' }

if ($zig) {
    & $zig version
    if ($LASTEXITCODE -ne 0) { throw 'zig version failed' }
}
if ($go) {
    & $go version
    if ($LASTEXITCODE -ne 0) { throw 'go version failed' }
}

if ($go) {
    $goRoot = Split-Path -Parent (Split-Path -Parent $go)
    $toolsRoot = Split-Path -Parent $goRoot
    if (-not $env:GOPATH) { $env:GOPATH = Join-Path $toolsRoot 'gopath' }
    if (-not $env:GOMODCACHE) { $env:GOMODCACHE = Join-Path $toolsRoot 'gomodcache' }
    if (-not $env:GOCACHE) { $env:GOCACHE = Join-Path $toolsRoot 'gocache' }
    if (-not $env:GOPROXY) { $env:GOPROXY = 'https://goproxy.cn,direct' }
    $env:GOTOOLCHAIN = 'local'
    $env:GOENV = 'off'
}
if ($zig) {
    $cacheRoot = Join-Path $root 'mirai\build\cache'
    if (-not $env:ZIG_GLOBAL_CACHE_DIR) { $env:ZIG_GLOBAL_CACHE_DIR = Join-Path $cacheRoot 'zig-global' }
    if (-not $env:ZIG_LOCAL_CACHE_DIR) { $env:ZIG_LOCAL_CACHE_DIR = Join-Path $cacheRoot 'zig-local' }
    New-Item -ItemType Directory -Force -Path $env:ZIG_GLOBAL_CACHE_DIR, $env:ZIG_LOCAL_CACHE_DIR | Out-Null
}

function Invoke-ZigCC {
    param([string[]]$Arguments)
    & $zig @Arguments
    if ($LASTEXITCODE -ne 0) { throw "zig cc failed: $($Arguments -join ' ')" }
}

if (-not $SkipBot) {
    $botDir = Join-Path $root 'mirai\mirai\bot'
    $botSrc = @(Get-ChildItem -LiteralPath $botDir -Filter '*.c' | Sort-Object Name | ForEach-Object { $_.FullName })
    $botArgs = @('cc', '-target', 'x86_64-linux-musl', '-std=c99', '-O2', '-fdata-sections',
        '-ffunction-sections', '-Wl,--gc-sections', '-DMIRAI_TELNET', '-DKILLER_REBIND_SSH') +
        $botSrc + @('-o', (Join-Path $OutputDir 'mirai.x86_64'))
    Invoke-ZigCC $botArgs
    Write-Output "built mirai.x86_64 ($((Get-Item (Join-Path $OutputDir 'mirai.x86_64')).Length) bytes)"
}

if (-not $SkipLoader) {
    $loaderDir = Join-Path $root 'mirai\loader\src'
    $loaderSrc = @(Get-ChildItem -LiteralPath $loaderDir -Filter '*.c' | Sort-Object Name | ForEach-Object { $_.FullName })
    $loaderArgs = @('cc', '-target', 'x86_64-linux-musl', '-std=c11', '-O2', '-pthread',
        '-I', $loaderDir) + $loaderSrc + @('-o', (Join-Path $OutputDir 'loader'))
    Invoke-ZigCC $loaderArgs

    $dlrArgs = @('cc', '-target', 'x86_64-linux-musl', '-std=gnu99', '-Os', '-Wall', '-Wextra',
        '-static', '-fdata-sections', '-ffunction-sections', '-Wl,--gc-sections',
        '-e', '__start', '-DBOT_ARCH=\"x86\"', '-DMIRAI_LOADER_ADDR=\"127.0.0.1\"',
        '-DMIRAI_LOADER_PORT=8080', (Join-Path $root 'mirai\dlr\main.c'),
        '-o', (Join-Path $OutputDir 'dlr.host-x86_64'))
    Invoke-ZigCC $dlrArgs
    Write-Output 'built loader and dlr.host-x86_64'
}

if (-not $SkipTools) {
    $toolsOut = Join-Path $OutputDir 'tools'
    New-Item -ItemType Directory -Force -Path $toolsOut | Out-Null
    $toolsDir = Join-Path $root 'mirai\mirai\tools'
    foreach ($tool in @(
        @{ Name = 'enc'; Std = 'c11' },
        @{ Name = 'nogdb'; Std = 'c11' },
        @{ Name = 'badbot'; Std = 'c11' },
        @{ Name = 'single_load'; Std = 'gnu11' },
        @{ Name = 'wget'; Std = 'gnu11' }
    )) {
        $argsTool = @('cc', '-target', 'x86_64-linux-musl', "-std=$($tool.Std)", '-O2',
            (Join-Path $toolsDir ($tool.Name + '.c')), '-o', (Join-Path $toolsOut $tool.Name), '-pthread')
        Invoke-ZigCC $argsTool
    }
    Write-Output "built C tools under $toolsOut"
}

if (-not $SkipCNC) {
    Push-Location (Join-Path $root 'mirai\mirai\cnc')
    try {
        $env:CGO_ENABLED = '0'
        Remove-Item Env:GOOS -ErrorAction SilentlyContinue
        Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
        & $go build -trimpath -ldflags '-s -w' -o (Join-Path $OutputDir 'cnc.exe') .
        if ($LASTEXITCODE -ne 0) { throw 'CNC Windows build failed' }
        $env:GOOS = 'linux'; $env:GOARCH = 'amd64'
        & $go build -trimpath -ldflags '-s -w' -o (Join-Path $OutputDir 'cnc-linux-amd64') .
        if ($LASTEXITCODE -ne 0) { throw 'CNC Linux build failed' }
    } finally {
        Pop-Location
        Remove-Item Env:GOOS -ErrorAction SilentlyContinue
        Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    }
    Write-Output 'built cnc.exe and cnc-linux-amd64'
}

if (-not $SkipTools -and $go) {
    Push-Location (Join-Path $root 'mirai\mirai\tools')
    try {
        $env:CGO_ENABLED = '0'
        Remove-Item Env:GOOS -ErrorAction SilentlyContinue
        Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
        & $go build -trimpath -ldflags '-s -w' -o (Join-Path $OutputDir 'scanListen.exe') scanListen.go
        if ($LASTEXITCODE -ne 0) { throw 'scanListen Windows build failed' }
        $env:GOOS = 'linux'; $env:GOARCH = 'amd64'
        & $go build -trimpath -ldflags '-s -w' -o (Join-Path $OutputDir 'scanListen-linux-amd64') scanListen.go
        if ($LASTEXITCODE -ne 0) { throw 'scanListen Linux build failed' }
    } finally {
        Pop-Location
        Remove-Item Env:GOOS -ErrorAction SilentlyContinue
        Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    }
    Write-Output 'built scanListen.exe and scanListen-linux-amd64'
}

Write-Output ''
Write-Output "Mirai lab edition artifacts are under $OutputDir"
Get-ChildItem -LiteralPath $OutputDir -Recurse -File | ForEach-Object {
    $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower()
    Write-Output ("{0}  {1}  {2}" -f $hash, $_.Length, $_.FullName.Substring($OutputDir.Length + 1))
}
