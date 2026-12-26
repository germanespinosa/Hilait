# Installs Hilait on Windows. In PowerShell:
#   irm https://raw.githubusercontent.com/hilait-dev/hilait/main/install.ps1 | iex
# It finds (or offers to install) Python 3.11 or newer, then runs deploy/install.py,
# which asks the questions.
& {
    $ErrorActionPreference = 'Stop'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $base = if ($env:HILAIT_BASE) { $env:HILAIT_BASE } else { 'https://raw.githubusercontent.com/hilait-dev/hilait/main' }

    # The full path of a Python 3.11 or newer, or nothing.
    function Find-Python {
        $check = 'import sys, venv, ensurepip; print(sys.executable if sys.version_info >= (3, 11) else 0)'
        $tries = @()
        if (Get-Command py -ErrorAction SilentlyContinue) { foreach ($v in '3.14', '3.13', '3.12', '3.11') { $tries += , @('py', "-$v") } }
        $tries += , @('python')
        foreach ($folder in "$env:LOCALAPPDATA\Programs\Python", $env:ProgramFiles) {
            Get-ChildItem "$folder\Python3*\python.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending |
                ForEach-Object { $tries += , @($_.FullName) }
        }
        $ErrorActionPreference = 'SilentlyContinue'  # a missing version writes to stderr
        foreach ($try in $tries) {
            if (-not (Get-Command $try[0] -ErrorAction SilentlyContinue)) { continue }
            $arguments = @($try | Select-Object -Skip 1) + @('-c', $check)
            $found = & $try[0] @arguments 2>$null
            if ($LASTEXITCODE -eq 0 -and $found -and (Test-Path "$found")) { return "$found" }
        }
    }

    Write-Host "`nHilait installer`n"
    $python = Find-Python
    if (-not $python) {
        Write-Host 'Hilait needs Python 3.11 or newer, and it is not on this computer.'
        if (Get-Command winget -ErrorAction SilentlyContinue) {
            $yes = ($args -contains '--yes') -or ((Read-Host 'Install Python with winget? [Y/n]') -match '^\s*(y.*)?$')
            if ($yes) {
                winget install --id Python.Python.3.13 --exact --source winget --scope user --accept-package-agreements --accept-source-agreements | Out-Host
                $python = Find-Python
            }
        }
        if (-not $python) {
            Write-Host 'Install Python from https://www.python.org/downloads/ and run this again.' -ForegroundColor Yellow
            return
        }
    }
    Write-Host "Python: $(& $python -c 'import platform; print(platform.python_version())') ($python)"

    $local = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'deploy\install.py' }
    if ($local -and (Test-Path $local)) { & $python $local @args; return }  # started from a copy of the repository
    $folder = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory $folder | Out-Null
    try {
        foreach ($wait in 1, 3, 6, 0) {  # GitHub is sometimes busy for a moment
            try { Invoke-WebRequest "$base/deploy/install.py" -OutFile "$folder\install.py" -UseBasicParsing; break }
            catch { if (-not $wait) { throw }; Start-Sleep $wait }
        }
        $env:HILAIT_BASE = $base
        & $python "$folder\install.py" @args
    } finally { Remove-Item -Recurse -Force $folder -ErrorAction SilentlyContinue }
} @args
