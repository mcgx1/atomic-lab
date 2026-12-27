param([switch]$SkipTests)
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
$gofmt = Join-Path $env:GOROOT 'bin\gofmt.exe'
Set-Location $root
$unformatted = & $gofmt -l internal cmd
if ($unformatted) { throw "gofmt needed: $unformatted" }
& $go build ./...
if ($LASTEXITCODE -ne 0) { throw "go build failed ($LASTEXITCODE)" }
& $go vet -unsafeptr=false ./...
if ($LASTEXITCODE -ne 0) { throw "go vet failed ($LASTEXITCODE)" }
if (-not $SkipTests) {
    & $go test ./...
    if ($LASTEXITCODE -ne 0) { throw "go test failed ($LASTEXITCODE)" }
}
Write-Output 'check-all: OK'
