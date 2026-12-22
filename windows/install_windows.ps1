# Authentix installer for Windows. Started by install.bat, which bypasses the script policy.
#   install.bat              install or update, add Desktop and Start Menu shortcuts
#   install.bat -Uninstall   remove the shortcuts (your files stay)
param([switch]$Uninstall)
# 'Continue': in Windows PowerShell 5.1, 'Stop' turns any stderr line from pip or py into a fatal error.
# Native commands are checked with $LASTEXITCODE; cmdlets use -ErrorAction Stop.
$ErrorActionPreference = 'Continue'

$AppDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$Venv     = Join-Path $AppDir '.venv'
$VenvPy   = Join-Path $Venv 'Scripts\python.exe'
$VenvPyw  = Join-Path $Venv 'Scripts\pythonw.exe'
$Main     = Join-Path $AppDir 'frontend\main.py'
$Icon     = Join-Path $AppDir 'assets\icons\authentix.ico'
$EnvFile  = Join-Path $AppDir '.env'
$Links    = @(
    (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Authentix.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Programs')) 'Authentix.lnk')
)

function Say($Message)  { Write-Host "==> $Message" -ForegroundColor Cyan }
function Warn($Message) { Write-Host "Warning: $Message" -ForegroundColor Yellow }
function Has-Winget     { [bool](Get-Command winget -ErrorAction SilentlyContinue) }

function Get-Python {
    # Path of a Python 3.11 to 3.13 interpreter, or $null. PySide6 has Windows wheels for these.
    if (Get-Command py -ErrorAction SilentlyContinue) {
        foreach ($v in '3.13', '3.12', '3.11') {
            $found = & py "-$v" -c 'import sys; print(sys.executable)' 2>$null
            if ($LASTEXITCODE -eq 0 -and $found) { return $found.Trim() }
        }
    }
    $candidates = @()
    foreach ($name in 'python', 'python3') {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        # Skip the Microsoft Store placeholder in WindowsApps.
        if ($cmd -and $cmd.Source -notlike '*WindowsApps*') { $candidates += $cmd.Source }
    }
    foreach ($v in '313', '312', '311') {
        $candidates += Join-Path $env:LOCALAPPDATA "Programs\Python\Python$v\python.exe"
    }
    foreach ($c in $candidates) {
        if (Test-Path $c) {
            & $c -c 'import sys; sys.exit(0 if (3, 11) <= sys.version_info[:2] <= (3, 13) else 1)' 2>$null
            if ($LASTEXITCODE -eq 0) { return $c }
        }
    }
    return $null
}

try {
    if ($Uninstall) {
        foreach ($link in $Links) { if (Test-Path $link) { Remove-Item $link -ErrorAction Stop } }
        Say 'Removed the Authentix shortcuts. Delete this folder to remove everything else.'
        exit 0
    }

    # 1. Python
    $Python = Get-Python
    if (-not $Python -and (Has-Winget)) {
        Say 'Python 3.11 to 3.13 was not found. Installing Python 3.12 with winget.'
        winget install -e --id Python.Python.3.12 --scope user --accept-package-agreements --accept-source-agreements
        $Python = Get-Python
    }
    if (-not $Python) {
        throw 'Python 3.11 to 3.13 was not found. Install Python 3.12 from https://www.python.org/downloads/ (tick "Add python.exe to PATH"), then run install.bat again.'
    }
    Say "Using Python: $Python"

    # 2. Visual C++ 2013 runtime, needed by the zbar library that reads QR codes
    if (-not (Test-Path (Join-Path $env:WINDIR 'System32\msvcr120.dll'))) {
        if (Has-Winget) {
            Say 'Installing the Visual C++ 2013 runtime needed for QR scanning'
            winget install -e --id Microsoft.VCRedist.2013.x64 --accept-package-agreements --accept-source-agreements
        } else {
            Warn 'QR scanning needs the Microsoft Visual C++ 2013 Redistributable (x64). Everything else works without it.'
        }
    }

    # 3. Virtual environment and packages
    if (-not (Test-Path $VenvPy)) {
        Say 'Creating the virtual environment in .venv'
        & $Python -m venv $Venv
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the virtual environment in .venv.' }
    }
    Say 'Installing Python packages (this can take a few minutes the first time)'
    & $VenvPy -m pip install --upgrade pip
    & $VenvPy -m pip install -r (Join-Path $AppDir 'requirements.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Package installation failed. Check your internet connection and run install.bat again.' }

    # 4. Private API key file (.env is in .gitignore and never uploaded)
    if (-not (Test-Path $EnvFile)) {
        Copy-Item (Join-Path $AppDir '.env.example') $EnvFile -ErrorAction Stop
        Say 'Created .env. Add your Google Safe Browsing key there if you have one (optional).'
    }

    # 5. Desktop and Start Menu shortcuts with the Authentix icon
    $shell = New-Object -ComObject WScript.Shell
    foreach ($link in $Links) {
        $shortcut = $shell.CreateShortcut($link)
        $shortcut.TargetPath = $VenvPyw
        $shortcut.Arguments = '"' + $Main + '"'
        $shortcut.WorkingDirectory = $AppDir
        $shortcut.IconLocation = "$Icon,0"
        $shortcut.Description = 'Authentix: Verify Before You Trust'
        $shortcut.Save()
    }
    Say 'Added Authentix shortcuts to the Desktop and the Start Menu.'
    exit 0
}
catch {
    Write-Host ""
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
