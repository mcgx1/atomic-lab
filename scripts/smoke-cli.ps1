$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$smoke = Join-Path $root '.smoke'
$tool = Join-Path $root 'bin\c2-tool.exe'
$agentBin = Join-Path $root 'bin\agent.exe'
if (-not (Test-Path $tool)) { throw "missing $tool; build binaries first" }
Remove-Item -LiteralPath $smoke -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $smoke -Force | Out-Null
try {
    & $tool rpccerts -dir "$smoke\certs" -hosts '127.0.0.1,localhost' -client-cn worker-1
    if ($LASTEXITCODE -ne 0) { throw 'rpccerts failed' }
    & $tool artifact-keygen -dir "$smoke\secrets"
    if ($LASTEXITCODE -ne 0) { throw 'artifact-keygen failed' }
    & $tool artifact-add -dir "$smoke\artifacts" -key "$smoke\secrets\artifact-signing.key" -id agent-test -version 0.1.0 -goos linux -goarch amd64 -file $agentBin
    if ($LASTEXITCODE -ne 0) { throw 'artifact-add failed' }
    & $tool profile-create -out "$smoke\profile.json" -profile lab -vault-key "$smoke\vault.key" -cred 'labuser:labpass'
    if ($LASTEXITCODE -ne 0) { throw 'profile-create failed' }
    & $tool create-job -db "$smoke\c2.sqlite3" -name smoke -mode exploit -cidrs '127.0.0.0/32' -ports 80 -protocol http -plugin-ids V-01-shellshock -check-only=false -targets '127.0.0.1:80'
    if ($LASTEXITCODE -ne 0) { throw 'create-job failed' }
    & $tool list-jobs -db "$smoke\c2.sqlite3"
    if ($LASTEXITCODE -ne 0) { throw 'list-jobs failed' }
    Write-Output 'smoke-cli: OK'
} finally {
    Remove-Item -LiteralPath $smoke -Recurse -Force -ErrorAction SilentlyContinue
}
