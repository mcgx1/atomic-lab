param(
    [string]$PackKey = '',
    [int]$PackPad = 0,
    [switch]$Matrix
)
# Rebuild every Windows binary plus the Linux agent/loader/stress artifacts.
# With -Matrix also cross-compile the full agent for linux/386, armv5, armv7 and
# arm64, the small core profile (agent-core-linux-amd64, -tags atomiccore) and
# the MIPS core agents (agent-core-linux-mips, agent-core-linux-mipsle).
# With -PackKey the Linux amd64 agent is
# additionally wrapped into bin\agent-linux-amd64.packed (AES-256-GCM container
# appended to loader).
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
New-Item -ItemType Directory -Force -Path (Join-Path $root 'bin') | Out-Null

$win = [ordered]@{
    'c2'                = './cmd/c2'
    'c2-tool'           = './cmd/c2-tool'
    'agent'             = './cmd/agent'
    'enumerator'        = './cmd/enumerator'
    'propagator'        = './cmd/propagator'
    'propagator-worker' = './cmd/propagator-worker'
    'packer'            = './cmd/packer'
    'loader'            = './cmd/loader'
    'stress'            = './cmd/stress'
    'ransom'            = './cmd/ransom'
    'toxrelayd'         = './cmd/toxrelayd'
    'botnet-catalog'    = './cmd/botnet-catalog'
}
foreach ($name in $win.Keys) {
    & $go build -trimpath -ldflags '-s -w' -o "bin\$name.exe" $win[$name]
    if ($LASTEXITCODE -ne 0) { throw "build failed: $name" }
}
& $go vet -unsafeptr=false ./...
if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }

$saved = @{ GOOS = $env:GOOS; GOARCH = $env:GOARCH; CGO_ENABLED = $env:CGO_ENABLED; GOARM = $env:GOARM; GOMIPS = $env:GOMIPS }
try {
    $env:GOOS = 'linux'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
    Remove-Item Env:GOARM -ErrorAction SilentlyContinue
    Remove-Item Env:GOMIPS -ErrorAction SilentlyContinue
    & $go build -trimpath -ldflags '-s -w' -o 'bin\agent-linux-amd64' './cmd/agent'
    if ($LASTEXITCODE -ne 0) { throw 'build failed: agent-linux-amd64' }
    & $go build -trimpath -ldflags '-s -w' -tags atomicexperimental -o 'bin\agent-linux-amd64-experimental' './cmd/agent'
    if ($LASTEXITCODE -ne 0) { throw 'build failed: agent-linux-amd64-experimental' }
    & $go build -trimpath -ldflags '-s -w' -o 'bin\loader-linux-amd64' './cmd/loader'
    if ($LASTEXITCODE -ne 0) { throw 'build failed: loader-linux-amd64' }
    & $go build -trimpath -ldflags '-s -w' -o 'bin\stress-linux-amd64' './cmd/stress'
    if ($LASTEXITCODE -ne 0) { throw 'build failed: stress-linux-amd64' }
    if ($Matrix) {
        # Full-profile agent matrix (includes post-exploitation modules; the
        # stealer's modernc.org/sqlite dependency blocks mips/mipsle here).
        $matrixTargets = @(
            @{ Arch = '386'; Arm = ''; Mips = ''; Suffix = '386' },
            @{ Arch = 'arm'; Arm = '5'; Mips = ''; Suffix = 'armv5' },
            @{ Arch = 'arm'; Arm = '7'; Mips = ''; Suffix = 'armv7' },
            @{ Arch = 'arm64'; Arm = ''; Mips = ''; Suffix = 'arm64' }
        )
        foreach ($m in $matrixTargets) {
            $env:GOARCH = $m.Arch
            if ($m.Arm) { $env:GOARM = $m.Arm } else { Remove-Item Env:GOARM -ErrorAction SilentlyContinue }
            if ($m.Mips) { $env:GOMIPS = $m.Mips } else { Remove-Item Env:GOMIPS -ErrorAction SilentlyContinue }
            $out = "bin\agent-linux-$($m.Suffix)"
            & $go build -trimpath -ldflags '-s -w' -o $out './cmd/agent'
            if ($LASTEXITCODE -ne 0) { throw "build failed: agent-linux-$($m.Suffix)" }
            Write-Output "built $out"
        }
        # Core profile (-tags atomiccore): no post-exploitation modules, so
        # the stealer/modernc sqlite dependency is absent. This enables the
        # MIPS router architectures and yields a much smaller agent.
        $env:GOARCH = 'amd64'
        Remove-Item Env:GOARM -ErrorAction SilentlyContinue
        Remove-Item Env:GOMIPS -ErrorAction SilentlyContinue
        $coreOut = 'bin\agent-core-linux-amd64'
        & $go build -trimpath -ldflags '-s -w' -tags atomiccore -o $coreOut './cmd/agent'
        if ($LASTEXITCODE -ne 0) { throw 'build failed: agent-core-linux-amd64' }
        Write-Output "built $coreOut"
        foreach ($m in @(@{ Arch = 'mips'; Suffix = 'mips' }, @{ Arch = 'mipsle'; Suffix = 'mipsle' })) {
            $env:GOARCH = $m.Arch
            $env:GOMIPS = 'softfloat'
            Remove-Item Env:GOARM -ErrorAction SilentlyContinue
            $out = "bin\agent-core-linux-$($m.Suffix)"
            & $go build -trimpath -ldflags '-s -w' -tags atomiccore -o $out './cmd/agent'
            if ($LASTEXITCODE -ne 0) { throw "build failed: agent-core-linux-$($m.Suffix)" }
            Write-Output "built $out"
        }
    }
} finally {
    foreach ($k in @('GOOS', 'GOARCH', 'CGO_ENABLED', 'GOARM', 'GOMIPS')) {
        if ($null -ne $saved[$k] -and $saved[$k] -ne '') { Set-Item -Path "Env:$k" -Value $saved[$k] }
        else { Remove-Item "Env:$k" -ErrorAction SilentlyContinue }
    }
}

if ($PackKey) {
    & .\bin\packer.exe -stub bin\loader-linux-amd64 -in bin\agent-linux-amd64 -out bin\agent-linux-amd64.packed -key $PackKey -pad $PackPad
    if ($LASTEXITCODE -ne 0) { throw 'packing agent-linux-amd64 failed' }
    Write-Output 'packed: bin\agent-linux-amd64.packed (run with ALPK_KEY=<your PackKey>)'
}
Write-Output 'build-all: OK'
