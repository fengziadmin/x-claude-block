# One-shot installer for native Windows PowerShell.
#   irm https://raw.githubusercontent.com/fengziadmin/x-claude-block/main/install.ps1 | iex
# or:
#   git clone https://github.com/fengziadmin/x-claude-block.git
#   cd x-claude-block
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
$ErrorActionPreference = "Stop"

$Root = $PSScriptRoot
if (-not $Root -or -not (Test-Path (Join-Path $Root "plugins\claudelock"))) {
    $temp = Join-Path $env:TEMP ("claudelock-" + [guid]::NewGuid().ToString("N"))
    git clone --depth 1 https://github.com/fengziadmin/x-claude-block.git $temp
    $Root = $temp
}

$Dest = Join-Path $HOME ".claudelock\app"
$Bin = Join-Path $HOME ".local\bin"
$Python = (Get-Command python.exe -ErrorAction Stop).Source

New-Item -ItemType Directory -Force -Path $Dest, $Bin | Out-Null
Remove-Item -Recurse -Force (Join-Path $Dest "claudelock") -ErrorAction SilentlyContinue
Copy-Item -Recurse (Join-Path $Root "plugins\claudelock\claudelock") $Dest
Copy-Item (Join-Path $Root "plugins\claudelock\entry.py") $Dest

$cmd = "@echo off`r`n`"$Python`" -I `"$Dest\entry.py`" %*"
Set-Content -Path (Join-Path $Bin "claudelock.cmd") -Value $cmd -Encoding ASCII

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($userPath -split ';') -notcontains $Bin) {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$Bin", "User")
    $env:Path = "$env:Path;$Bin"
}

& (Join-Path $Bin "claudelock.cmd") install @args
