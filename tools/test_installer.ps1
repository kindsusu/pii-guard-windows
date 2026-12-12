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
Invoke-Installer $file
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
Invoke-Installer $file
& $exe restore (Join-Path $env:RUNNER_TEMP 'synthetic.masked.txt')
if ($LASTEXITCODE) { throw "Restore after upgrade failed" }
$restored = Join-Path $env:RUNNER_TEMP 'synthetic.restored.txt'
if ((Get-FileHash $restored).Hash -ne (Get-FileHash $inputFile).Hash) { throw "Round trip changed" }
Invoke-Installer (Join-Path $folder 'unins000.exe')
if ((Test-Path $exe) -or (Test-Path $managed) -or (Get-FileHash $map).Hash -ne $before) {
    throw "Uninstall did not preserve user data or clean registration"
}
Write-Host "Installer verification complete. Install, reinstall, restore, uninstall, retained map."
(Get-FileHash $file -Algorithm SHA256).Hash
