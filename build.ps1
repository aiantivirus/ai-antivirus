<#
Сборка AI Antivirus одной командой (0.2.11): окно dist\AIAntivirus.exe, служба dist\AIAntivirusService\ и манифест.

    powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1 [-BuildDir D:\ai-antivirus-build] [-Python <python.exe 3.12>] [-Sync]

1. venv сборки (<BuildDir>\venv). Нет — создаётся из Python 3.12 (py -3.12 или -Python) и ставится
   pip install --require-hashes -r requirements-build.txt. Есть — сверяется с requirements*.txt: расхождение — отказ
   (-Sync переставит пакеты по файлам).
2. python -m aiav.service.bundle --prepare: исходники, dist и папка сборки закрыты до PyInstaller (FR-02, P2 №9, P2-7: исходники первыми).
3. PyInstaller --clean: окно (onefile) и служба (onedir) — каждый раз заново, без кэша прошлой сборки
   (иначе при тех же исходниках PyInstaller оставляет прежний exe, и свежесть сборки не видна).
4. python -m aiav.service.bundle dist: манифест bundle-manifest.json и закрытие dist.

Останавливает только окно, запущенное из этой dist (иначе PyInstaller не перезапишет exe). Окно из Program Files
и служба не трогаются: сборка ничего живого не ломает. Итог шага — строка «<шаг> exit <код>» (её читает release.py),
код выхода скрипта — 0 только если все шаги прошли.
#>
param(
    [string]$BuildDir = $(if ($env:AIAV_BUILD_DIR) { $env:AIAV_BUILD_DIR } else { 'D:\ai-antivirus-build' }),
    [string]$Python = '',
    [switch]$Sync
)
$ErrorActionPreference = 'Continue'
$env:PYTHONIOENCODING = 'utf-8'
$src = $PSScriptRoot
$dist = Join-Path $src 'dist'
$ui = Join-Path $src 'aiav\window\ui'
$venv = Join-Path $BuildDir 'venv'
$py = Join-Path $venv 'Scripts\python.exe'
Set-Location $src

function Get-Pins([string[]]$lines) {
    # имя==версия; имена — в нижнем регистре, «_» и «.» как «-» (так их пишет и pip freeze)
    $pins = @{}
    foreach ($line in $lines) {
        if ($line -match '^([A-Za-z0-9_.\-]+)==([^\s\\]+)') { $pins[($Matches[1] -replace '[_.]', '-').ToLower()] = $Matches[2] }
    }
    $pins
}

# 1. venv
if (-not (Test-Path $py)) {
    if (-not $Python) { $Python = (& py -3.12 -c 'import sys; print(sys.executable)' 2>$null) }
    if (-not $Python -or -not (Test-Path $Python)) {
        'venv exit 2'
        'Python 3.12 not found: pass -Python <path to python.exe 3.12>'
        exit 2
    }
    New-Item -ItemType Directory -Force $BuildDir | Out-Null
    & $Python -m venv $venv
    $Sync = $true
}
if ($Sync) {
    & $py -m pip install --disable-pip-version-check --require-hashes --no-deps -r (Join-Path $src 'requirements-build.txt')
    if ($LASTEXITCODE -ne 0) { "venv exit $LASTEXITCODE"; exit 1 }
}
$want = Get-Pins ((Get-Content (Join-Path $src 'requirements.txt')) + (Get-Content (Join-Path $src 'requirements-build.txt')))
$have = Get-Pins (& $py -m pip freeze --disable-pip-version-check)
$drift = @($want.Keys | Where-Object { $have[$_] -ne $want[$_] } | ForEach-Object { "  $_ $($have[$_]) -> $($want[$_])" }) +
         @($have.Keys | Where-Object { -not $want.ContainsKey($_) } | ForEach-Object { "  $_ $($have[$_]) (not in requirements)" })
if ($drift.Count) {
    'venv exit 1'
    "venv $venv differs from requirements*.txt (build.ps1 -Sync reinstalls):"
    $drift
    exit 1
}
'venv exit 0'

# 2-4. сборка
Get-Process AIAntivirus -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path.StartsWith("$dist\", [StringComparison]::OrdinalIgnoreCase) } |
    Stop-Process -Force
Start-Sleep 2
& $py -m aiav.service.bundle --prepare "$src" "$dist" "$BuildDir"
"prepare exit $LASTEXITCODE"
if ($LASTEXITCODE -ne 0) { exit 1 }
# Ресурс версии (ProductName, ProductVersion…) в обоих exe: без него SignPath не подпишет (CODE_SIGNING_POLICY.md)
$verUi = Join-Path $BuildDir 'version-ui.txt'
$verSvc = Join-Path $BuildDir 'version-svc.txt'
& $py tools\version_info.py $verUi AIAntivirus 'AI Antivirus window'
$c1 = $LASTEXITCODE
& $py tools\version_info.py $verSvc AIAntivirusService 'AI Antivirus service'
"version exit $([Math]::Max($c1, $LASTEXITCODE))"
if ($c1 -ne 0 -or $LASTEXITCODE -ne 0) { exit 1 }
$failed = $false
& $py -m PyInstaller --noconfirm --clean --onefile --windowed --name AIAntivirus --icon "$ui\aiav.ico" --add-data "$ui;ui" --exclude-module aiav.compat `
    --add-data "$PSScriptRoot\aiav\core\pe_model.npz;aiav\core" `
    --version-file "$verUi" `
    --distpath "$dist" --workpath "$BuildDir\work" --specpath "$BuildDir" run_window.py *> "$BuildDir\build-ui.log"
"ui exit $LASTEXITCODE"
if ($LASTEXITCODE -ne 0) { $failed = $true }
& $py -m PyInstaller --noconfirm --clean --onedir --windowed --name AIAntivirusService --icon "$ui\aiav.ico" `
    --hidden-import win32timezone --hidden-import servicemanager --exclude-module aiav.window --exclude-module aiav.checks --exclude-module aiav.compat `
    --exclude-module webview --exclude-module pystray --exclude-module PIL --exclude-module tkinter --exclude-module clr `
    --add-data "$PSScriptRoot\aiav\core\pe_model.npz;aiav\core" `
    --version-file "$verSvc" `
    --distpath "$dist" --workpath "$BuildDir\work-svc" --specpath "$BuildDir" run_service.py *> "$BuildDir\build-svc.log"
"svc exit $LASTEXITCODE"
if ($LASTEXITCODE -ne 0) { $failed = $true }
if ($failed) { 'bundle exit 1'; 'no manifest: PyInstaller failed (see build-ui.log / build-svc.log)'; exit 1 }
& $py -m aiav.service.bundle "$dist"
"bundle exit $LASTEXITCODE"
if ($LASTEXITCODE -ne 0) { exit 1 }
exit 0
