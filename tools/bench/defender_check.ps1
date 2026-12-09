# What Microsoft Defender says about each sample of the bench set. ONLY on the isolated test machine.
#   defender_check.ps1 -Dir C:\bench\def -Meta C:\bench\set\meta.json -Out C:\bench\defender.json
# -Dir is a folder WITHOUT a Defender exclusion, filled by extract_samples.ps1. For every sample of the set:
#   gone       real-time protection removed the file while it was being unpacked
#   on_access  opening the file for reading was blocked
#   on_demand  a custom scan (MpCmdRun -Scan -ScanType 3 -DisableRemediation) reported a threat
#   missed     none of the above
# Samples are never started. With the network off this measures Defender WITHOUT its cloud.
param([Parameter(Mandatory)][string]$Dir, [Parameter(Mandatory)][string]$Meta, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Continue'
$mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
$set = Get-Content $Meta -Raw -Encoding UTF8 | ConvertFrom-Json
$st = Get-MpComputerStatus
$rows = @()
foreach ($m in $set) {
    $f = Get-ChildItem $Dir -File -Filter "$($m.sha256)*" -ErrorAction SilentlyContinue | Select-Object -First 1
    $how = 'missed'
    if (-not $f) { $how = 'gone' }
    else {
        try { $s = [IO.File]::OpenRead($f.FullName); $null = $s.ReadByte(); $s.Close() } catch { $how = 'on_access' }
        if ($how -eq 'missed' -and -not (Test-Path $f.FullName)) { $how = 'gone' }
        if ($how -eq 'missed') {
            & $mp -Scan -ScanType 3 -File $f.FullName -DisableRemediation | Out-Null
            if ($LASTEXITCODE -eq 2) { $how = 'on_demand' }
        }
    }
    $rows += [pscustomobject]@{ sha256 = $m.sha256; file_type = $m.file_type; family = $m.signature; result = $how }
}
$by = $rows | Group-Object file_type | ForEach-Object {
    $d = @($_.Group | Where-Object { $_.result -ne 'missed' }).Count
    [pscustomobject]@{ file_type = $_.Name; files = $_.Count; detected = $d; pct = [math]::Round(100.0 * $d / $_.Count, 1) }
}
$det = @($rows | Where-Object { $_.result -ne 'missed' }).Count
$summary = [pscustomobject]@{
    files = $rows.Count; detected = $det; pct = if ($rows.Count) { [math]::Round(100.0 * $det / $rows.Count, 1) } else { 0 }
    by_result = ($rows | Group-Object result | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
    engine = $st.AMEngineVersion; signatures = $st.AntivirusSignatureVersion; signatures_date = "$($st.AntivirusSignatureLastUpdated)"
    realtime = $st.RealTimeProtectionEnabled; by_type = $by
}
[pscustomobject]@{ summary = $summary; rows = $rows } | ConvertTo-Json -Depth 5 | Set-Content $Out -Encoding UTF8
$summary | ConvertTo-Json -Depth 4
