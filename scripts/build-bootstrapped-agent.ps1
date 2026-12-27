param(
    [Parameter(Mandatory = $true)][string]$C2,
    [Parameter(Mandatory = $true)][string]$EnrollID,
    [Parameter(Mandatory = $true)][string]$EnrollToken,
    [Parameter(Mandatory = $true)][string]$Pin,
    [string]$GOOS = 'linux',
    [string]$GOARCH = 'amd64',
    [string]$GOARM = '',
    [string]$GOMIPS = '',
    [string]$Out = '',
    [switch]$Experimental
)
# Build an agent whose C2 address, enrollment id/token and SPKI pin are compiled
# in via -ldflags -X. A binary delivered as a bare `nohup <path>` (propagation
# artifact delivery) can then register without any command-line argument or env.
# Flags/env still override the compiled defaults when supplied.
# Lab VMs only. The embedded enrollment token is a secret at rest in the binary.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tools = Join-Path (Split-Path -Parent $root) '.tools'
if (-not $env:GOROOT) { $env:GOROOT = Join-Path $tools 'go' }
if (-not $env:GOPATH) { $env:GOPATH = Join-Path $tools 'gopath' }
if (-not $env:GOMODCACHE) { $env:GOMODCACHE = Join-Path $env:GOPATH 'pkg\mod' }
if (-not $env:GOCACHE) { $env:GOCACHE = Join-Path $tools 'gocache' }
if (-not $env:GOPROXY) { $env:GOPROXY = 'https://goproxy.cn,direct' }
if (-not $env:GOSUMDB) { $env:GOSUMDB = 'sum.golang.google.cn' }
if (-not $env:GOFLAGS) { $env:GOFLAGS = '-mod=mod' }
$go = Join-Path $env:GOROOT 'bin\go.exe'
if (-not (Test-Path $go)) { throw "Go toolchain not found at $go" }
Set-Location $root
if ($Out -eq '') {
    $suffix = ''
    if ($GOARCH -eq 'arm' -and $GOARM) { $suffix = "v$GOARM" }
    $Out = "bin\agent-bootstrapped-$GOOS-$GOARCH$suffix"
    if ($GOOS -eq 'windows') { $Out += '.exe' }
}
$ldflags = "-s -w -X main.defaultC2=$C2 -X main.defaultEnrollID=$EnrollID -X main.defaultEnrollToken=$EnrollToken -X main.defaultPin=$Pin"
$saved = @{ GOOS = $env:GOOS; GOARCH = $env:GOARCH; CGO_ENABLED = $env:CGO_ENABLED; GOARM = $env:GOARM; GOMIPS = $env:GOMIPS }
try {
    $env:GOOS = $GOOS
    $env:GOARCH = $GOARCH
    $env:CGO_ENABLED = '0'
    if ($GOARM) { $env:GOARM = $GOARM } else { Remove-Item Env:GOARM -ErrorAction SilentlyContinue }
    if ($GOMIPS) { $env:GOMIPS = $GOMIPS } else { Remove-Item Env:GOMIPS -ErrorAction SilentlyContinue }
    $buildArgs = @('build', '-trimpath', '-ldflags', $ldflags)
    if ($Experimental) { $buildArgs += @('-tags', 'atomicexperimental') }
    $buildArgs += @('-o', $Out, './cmd/agent')
    & $go @buildArgs
    if ($LASTEXITCODE -ne 0) { throw "bootstrapped agent build failed: $Out" }
} finally {
    foreach ($k in @('GOOS', 'GOARCH', 'CGO_ENABLED', 'GOARM', 'GOMIPS')) {
        if ($null -ne $saved[$k] -and $saved[$k] -ne '') { Set-Item -Path "Env:$k" -Value $saved[$k] }
        else { Remove-Item "Env:$k" -ErrorAction SilentlyContinue }
    }
}
Write-Output "built bootstrapped agent: $Out"
