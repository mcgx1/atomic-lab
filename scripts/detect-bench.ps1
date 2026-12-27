param(
    [string]$ArtifactDir = 'bin',
    [string]$RulesDir = '',
    [string]$OutFile = 'detect-report.json'
)
# Offline detection-regression baseline for artifacts produced by this repo.
# External tools only; nothing is packed into the agent. Missing tools are
# recorded as skipped. Never point this at real malware samples.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$artDir = if ([System.IO.Path]::IsPathRooted($ArtifactDir)) { $ArtifactDir } else { Join-Path $root $ArtifactDir }
$outPath = if ([System.IO.Path]::IsPathRooted($OutFile)) { $OutFile } else { Join-Path $root $OutFile }

function Find-Tool([string[]]$names) {
    foreach ($n in $names) {
        $c = Get-Command $n -ErrorAction SilentlyContinue
        if ($c) { return $c.Source }
    }
    return $null
}

$capa = Find-Tool @('capa.exe', 'capa')
$yara = Find-Tool @('yara-x.exe', 'yr.exe', 'yara64.exe', 'yara.exe', 'yara')
$report = [ordered]@{
    generated_at = (Get-Date).ToString('o')
    artifact_dir = $artDir
    tools = [ordered]@{ capa = $capa; yara = $yara }
    skipped = @()
    artifacts = @()
}
if (-not $capa) { $report.skipped += 'capa not installed: capability mapping skipped' }
if (-not $yara) { $report.skipped += 'yara/yara-x not installed: rule hits skipped' }
if ($yara -and -not $RulesDir) { $report.skipped += 'RulesDir not provided: rule hits skipped' }
if (-not (Test-Path $artDir)) { throw "artifact dir not found: $artDir" }

foreach ($f in (Get-ChildItem $artDir -File | Sort-Object Name)) {
    $item = [ordered]@{
        name = $f.Name
        size = $f.Length
        sha256 = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
        capa = 'skipped'
        capa_capabilities = @()
        yara = 'skipped'
        yara_hits = @()
    }
    if ($capa -and $f.Length -gt 0) {
        try {
            $json = & $capa -j $f.FullName 2>$null | Out-String
            if ($LASTEXITCODE -eq 0 -and $json.TrimStart().StartsWith('{')) {
                $item.capa = 'ok'
                try {
                    $doc = $json | ConvertFrom-Json
                    $rules = @()
                    if ($doc.rules) { $rules = @($doc.rules.PSObject.Properties.Name) }
                    $item.capa_capabilities = $rules | Select-Object -First 200
                } catch { $item.capa = 'parse_error' }
            } else {
                $item.capa = 'unsupported_or_failed'
            }
        } catch { $item.capa = 'error' }
    }
    if ($yara -and $RulesDir -and $f.Length -gt 0) {
        try {
            $rulesPath = if (Test-Path $RulesDir) { (Resolve-Path $RulesDir).Path } else { $RulesDir }
            $out = & $yara $rulesPath $f.FullName 2>$null | Out-String
            if ($LASTEXITCODE -eq 0) {
                $item.yara = 'ok'
                $item.yara_hits = @($out -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 200)
            } else {
                $item.yara = 'failed'
            }
        } catch { $item.yara = 'error' }
    }
    $report.artifacts += $item
}
$report | ConvertTo-Json -Depth 6 | Set-Content -Path $outPath -Encoding UTF8
Write-Output "detect-bench: wrote $outPath ($($report.artifacts.Count) artifacts; skipped: $($report.skipped -join '; '))"
