# Builds dist\switchscan.exe and checks it. Needs Python 3.10+ from python.org.
#   powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot)

function Invoke-Checked($Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "failed: $Command" }
}

Invoke-Checked { python -m venv build\venv }
$python = "build\venv\Scripts\python.exe"
Invoke-Checked { & $python -m pip install --quiet . pyinstaller }
Invoke-Checked { & $python -m PyInstaller --noconfirm --clean packaging\switchscan.spec }

# The app has no console, so it writes its self-test result to a file
$result = Join-Path (Get-Location) "build\selftest.txt"
if (Test-Path $result) { Remove-Item $result }
$check = Start-Process dist\switchscan.exe -ArgumentList "--selftest", "`"$result`"" -Wait -PassThru
if (Test-Path $result) { Get-Content $result }
if ($check.ExitCode -ne 0) { throw "the built app failed its self-test" }
Write-Host "Built dist\switchscan.exe"
