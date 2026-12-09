# Unpack downloaded sample archives for the detection bench. ONLY on the isolated test machine, network off.
#   extract_samples.ps1 -Zips C:\bench\set\zips -Out C:\bench\ours [-SevenZip "C:\Program Files\7-Zip\7z.exe"]
# Refuses to run while the machine can reach the network. Samples are never started: the bench only scans them.
param([Parameter(Mandatory)][string]$Zips, [Parameter(Mandatory)][string]$Out,
      [string]$SevenZip = 'C:\Program Files\7-Zip\7z.exe', [switch]$AllowNetwork)
$ErrorActionPreference = 'Stop'
if (-not $AllowNetwork) {
    $online = Test-Connection -ComputerName 1.1.1.1 -Count 1 -Quiet -ErrorAction SilentlyContinue
    if ($online) { throw 'network is reachable: switch the VM network off before unpacking live samples' }
}
New-Item -ItemType Directory -Force $Out | Out-Null
$n = 0; $bad = 0
foreach ($z in Get-ChildItem $Zips -Filter *.zip) {
    & $SevenZip x "-pinfected" "-o$Out" -y $z.FullName | Out-Null
    if ($LASTEXITCODE -eq 0) { $n++ } else { $bad++ }
}
$left = @(Get-ChildItem $Out -File).Count
"unpacked archives: $n, failed: $bad, files now in ${Out}: $left"
