#!/usr/bin/env pwsh
$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Py = Get-Command python -ErrorAction SilentlyContinue
if (-not $Py) { $Py = Get-Command python3 -ErrorAction SilentlyContinue }
if (-not $Py) {
    Write-Error "Python 3.10+ is required on PATH."
    exit 1
}
& $Py.Source (Join-Path $ScriptDir "elevate.py") @args
exit $LASTEXITCODE
