# Dot-source this file in PowerShell to use the portable Go toolchain that is
# stored next to the repository:  . .\scripts\goenv.ps1
$repoRoot = Split-Path -Parent $PSScriptRoot
$workspaceRoot = Split-Path -Parent $repoRoot
$toolsRoot = Join-Path $workspaceRoot '.tools'
$env:GOROOT = Join-Path $toolsRoot 'go'
$env:GOPATH = Join-Path $toolsRoot 'gopath'
$env:GOMODCACHE = Join-Path $env:GOPATH 'pkg\mod'
$env:GOCACHE = Join-Path $toolsRoot 'gocache'
$env:GOPROXY = 'https://goproxy.cn,direct'
$env:GOSUMDB = 'sum.golang.google.cn'
$env:GOFLAGS = '-mod=mod'
$env:Path = (Join-Path $env:GOROOT 'bin') + ';' + $env:Path
Write-Host "Go: $(& go version)"
