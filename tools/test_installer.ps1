$ErrorActionPreference = "Stop"
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw "This test is for disposable hosted runners only."
}
$version = python -c "from importlib.metadata import version; print(version('pii-guard'))"
if ($LASTEXITCODE -or $version -notmatch '^\d+\.\d+\.\d+$') { throw "Version missing" }
$compiler = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
if (-not (Test-Path $compiler)) {
    choco install innosetup --version=6.4.3 --yes --no-progress
    if ($LASTEXITCODE) { throw "Inno Setup unavailable" }
}
$defines = @("/DAppVersion=$version")
if (Test-Path (Join-Path (Split-Path $compiler) "Languages\Korean.isl")) { $defines += "/DHasKorean" }
& $compiler /Qp @defines tools\windows.iss
if ($LASTEXITCODE) { throw "Installer compilation failed" }
$file = (Resolve-Path "dist\PII-Guard-Setup-$version.exe").Path
$folder = Join-Path $env:ProgramFiles "pii-guard"
$exe = Join-Path $folder "pii-guard.exe"
$managed = Join-Path $env:ProgramFiles 'ClaudeCode\managed-settings.json'
if ((Test-Path $folder) -or (Test-Path $managed)) { throw "Pre-existing install" }
$env:PII_GUARD_HOME = Join-Path $env:RUNNER_TEMP "installer-profile"
function Invoke-Installer([string]$Program) {
    $result = Start-Process -FilePath $Program -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-' -Wait -PassThru
    if ($result.ExitCode) { throw "Setup returned $($result.ExitCode)" }
}
$python = (Get-Command python).Source
function Confirm-InstalledVersion([string]$Expected) {
    & $python tools\verify_published_update.py --check-installed $Expected
    if ($LASTEXITCODE) { throw "Unexpected installed version" }
}
function Confirm-AutoUpdate([string]$Expected) {
    $actual = & $exe update --status
    if ($LASTEXITCODE -or $actual -cne $Expected) { throw "Unexpected automatic update preference: $actual" }
    Write-Host "Verified automatic updates $Expected (installed application)."
}
$old = Join-Path $env:RUNNER_TEMP 'PII-Guard-Setup-2.0.0.exe'
if ($env:CHECK_PREVIOUS_RELEASE -eq 'true') {
    Invoke-WebRequest -Uri 'https://github.com/kindsusu/pii-guard-windows/releases/download/v2.0.0/PII-Guard-Setup-2.0.0.exe' -OutFile $old
    if ((Get-FileHash $old).Hash -ne '2ff4e7b293cdab1a86dc909a509fc8bb00cadc750ebe0b0af4c2f1d2caf0e89e') {
        throw "Previous installer digest mismatch"
    }
}
Invoke-Installer $file
Confirm-InstalledVersion $version
Confirm-AutoUpdate 'on'
if (-not (Test-Path $exe) -or -not (Test-Path $managed)) { throw "Install incomplete" }
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$notices = Get-Content (Join-Path $folder 'THIRD-PARTY-NOTICES.txt') -Raw
if ($notices -notmatch '@tesseract.js-data/kor' -or $notices -notmatch 'Node.js' -or $notices -notmatch 'CPython') {
    throw "Bundled runtime notices missing"
}
& $exe doctor
if ($LASTEXITCODE) { throw "Doctor failed" }
$inputFile = Join-Path $env:RUNNER_TEMP 'synthetic.txt'
'010-1234-5678' | Set-Content -Path $inputFile -Encoding utf8
& $exe mask $inputFile
if ($LASTEXITCODE) { throw "Mask failed" }
$map = Join-Path $env:PII_GUARD_HOME 'tokenmap.bin'
$before = (Get-FileHash $map).Hash
$updateDir = Join-Path $env:PII_GUARD_HOME 'updates'
New-Item -ItemType Directory -Force -Path $updateDir | Out-Null
New-Item -ItemType File -Path (Join-Path $updateDir 'disabled') | Out-Null
Confirm-AutoUpdate 'off'
# Reproduce the metadata left by an older bundle without changing the user profile.
$stale = Join-Path $folder '_internal\pii_guard-1.5.0.dist-info'
New-Item -ItemType Directory -Path $stale -ErrorAction Stop | Out-Null
"Metadata-Version: 2.1`nName: pii-guard`nVersion: 1.5.0`n" | Set-Content (Join-Path $stale 'METADATA') -Encoding ascii
& $python tools\verify_published_update.py --idle-upgrade $file
if ($LASTEXITCODE) { throw "Native connection blocked reinstallation" }
Confirm-InstalledVersion $version
Confirm-AutoUpdate 'off'
& $exe restore (Join-Path $env:RUNNER_TEMP 'synthetic.masked.txt')
if ($LASTEXITCODE) { throw "Restore after upgrade failed" }
$restored = Join-Path $env:RUNNER_TEMP 'synthetic.restored.txt'
if ((Get-FileHash $restored).Hash -ne (Get-FileHash $inputFile).Hash) { throw "Round trip changed" }
Invoke-Installer (Join-Path $folder 'unins000.exe')
if ((Test-Path $exe) -or (Test-Path $managed) -or (Get-FileHash $map).Hash -ne $before) {
    throw "Uninstall did not preserve user data or clean registration"
}
if ($env:CHECK_PREVIOUS_RELEASE -eq 'true') {
    $env:PII_GUARD_HOME = Join-Path $env:RUNNER_TEMP 'previous-installer-profile'
    Invoke-Installer $old
    Confirm-InstalledVersion '2.0.0'
    $settings = Join-Path $folder '설정.json'
    $settingsHash = (Get-FileHash $settings).Hash
    & $exe config --strict-protection on
    if ($LASTEXITCODE) { throw "Could not enable strict protection" }
    $policy = Join-Path $env:PII_GUARD_HOME 'protection.bin'
    $policyHash = (Get-FileHash $policy).Hash
    $previousInput = Join-Path $env:RUNNER_TEMP 'previous.txt'
    '010-3344-5566' | Set-Content -Path $previousInput -Encoding utf8
    & $exe mask $previousInput
    if ($LASTEXITCODE) { throw "Previous installer mask failed" }
    if (Test-Path (Join-Path $env:PII_GUARD_HOME 'updates\enabled')) { throw "Expected unconfigured profile" }
    Invoke-Installer $file
    Confirm-InstalledVersion $version
    Confirm-AutoUpdate 'on'
    if ((Get-FileHash $settings).Hash -ne $settingsHash) { throw "Installer overwrote existing settings" }
    $origins = (Get-Content (Join-Path $folder 'native\pii_guard.native.json') -Raw | ConvertFrom-Json).allowed_origins
    foreach ($id in @('cbgnbnkcajfegcacinppmajoebdfploc', 'feckhiejbgkfnoeikdjeijeoeeganfbh')) {
        if ($origins -cnotcontains "chrome-extension://$id/") { throw "Store origin missing after upgrade" }
    }
    Write-Host "Both store origins added with existing settings intact."
    & $exe restore (Join-Path $env:RUNNER_TEMP 'previous.masked.txt')
    if ($LASTEXITCODE) { throw "Previous installer upgrade restore failed" }
    if ((Get-FileHash (Join-Path $env:RUNNER_TEMP 'previous.restored.txt')).Hash -ne (Get-FileHash $previousInput).Hash) {
        throw "Previous installer upgrade round trip changed"
    }
    & $exe config
    if ($LASTEXITCODE -or (Get-FileHash $policy).Hash -ne $policyHash) { throw "Protection settings changed during upgrade" }
    Write-Host "Verified existing encrypted protection settings after upgrade."
    & $exe log --verify
    if ($LASTEXITCODE) { throw "Audit verification after upgrade failed" }
    Invoke-Installer (Join-Path $folder 'unins000.exe')
    Write-Host "Verified upgrade from published 2.0.0 installer to $version including automatic updates and original token restoration."
}
Write-Host "Installer verification complete. Install, reinstall, restore, uninstall, retained map."
(Get-FileHash $file -Algorithm SHA256).Hash
