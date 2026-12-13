<#
.SYNOPSIS
Installs the Hyperdrive command line tools on Windows and registers Hyperdrive with AI coding agents.

.DESCRIPTION
Copies hyp.exe, hyperdrive-helper.exe and hyperdrive-mcp.exe into the install
directory (default: %LOCALAPPDATA%\FastFinder\bin), creates hd.exe, hgrep.exe
and hfind.exe NTFS hardlinks, adds that directory to the User PATH and runs
`hyp.exe --setup --agents`.

.PARAMETER From
Directory holding the built binaries. Default: this script's directory, else
..\..\target\release relative to it.

.PARAMETER Prefix
Install directory. Default: %LOCALAPPDATA%\FastFinder\bin.

.PARAMETER NoSetup
Do not run `hyp.exe --setup --agents`.

.PARAMETER DryRun
Print what would happen; nothing is copied or changed.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File install.ps1 -From .\target\release
#>
[CmdletBinding()]
param(
    [string]$From = '',
    [string]$Prefix = '',
    [switch]$NoSetup,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Bins = @('hyp.exe', 'hd.exe', 'hyperdrive-helper.exe', 'hyperdrive-mcp.exe')

function Test-Cli([string]$Dir) {
    return (Test-Path -LiteralPath (Join-Path $Dir 'hyp.exe') -PathType Leaf) -or
        (Test-Path -LiteralPath (Join-Path $Dir 'hd.exe') -PathType Leaf)
}

function Get-NormalDir([string]$Dir) {
    return [System.IO.Path]::GetFullPath($Dir).TrimEnd('\')
}

# Copies via a temporary file. A running exe cannot be overwritten on Windows, but it can be
# renamed, so an existing target is moved aside first and removed when no longer in use.
function Install-Bin([string]$SrcFile, [string]$Name) {
    $dst = Join-Path $Prefix $Name
    if ($DryRun) {
        Write-Host "[dry-run] copy $SrcFile -> $dst"
        return
    }
    $tmp = Join-Path $Prefix (".{0}.install.{1}" -f $Name, $PID)
    Copy-Item -LiteralPath $SrcFile -Destination $tmp -Force
    if (Test-Path -LiteralPath $dst) {
        $old = Join-Path $Prefix (".{0}.old.{1}" -f $Name, $PID)
        Move-Item -LiteralPath $dst -Destination $old -Force
        Move-Item -LiteralPath $tmp -Destination $dst -Force
        Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
    } else {
        Move-Item -LiteralPath $tmp -Destination $dst -Force
    }
    Unblock-File -LiteralPath $dst -ErrorAction SilentlyContinue
    Write-Host "  installed $dst"
}

if (-not $Prefix) {
    if (-not $env:LOCALAPPDATA) {
        throw 'LOCALAPPDATA is not set; pass -Prefix DIR'
    }
    $Prefix = Join-Path $env:LOCALAPPDATA 'FastFinder\bin'
}
$Prefix = Get-NormalDir $Prefix

$scriptDir = $PSScriptRoot
if (-not $scriptDir) {
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}

if ($From) {
    if (-not (Test-Path -LiteralPath $From -PathType Container)) {
        throw "-From: '$From' is not a directory"
    }
    if (-not (Test-Cli $From)) {
        throw "neither hyp.exe nor hd.exe found in '$From'"
    }
    $src = Get-NormalDir (Resolve-Path -LiteralPath $From).ProviderPath
} elseif (Test-Cli $scriptDir) {
    $src = Get-NormalDir $scriptDir
} else {
    $release = Join-Path $scriptDir '..\..\target\release'
    if ((Test-Path -LiteralPath $release -PathType Container) -and (Test-Cli $release)) {
        $src = Get-NormalDir (Resolve-Path -LiteralPath $release).ProviderPath
    } else {
        throw "no hyp.exe or hd.exe found next to this script or in target\release (build with 'cargo build --release -p hd -p hyperdrive-helper -p hyperdrive-mcp' or pass -From DIR)"
    }
}

Write-Host "Installing Hyperdrive from $src to $Prefix"
if ($DryRun) {
    Write-Host "[dry-run] create directory $Prefix"
} else {
    New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
}

$sameDir = $src -ieq $Prefix
if ($sameDir) {
    Write-Host '  source and prefix are the same directory; nothing to copy'
}

$missing = @()
if (-not $sameDir) {
    foreach ($name in $Bins) {
        $file = Join-Path $src $name
        if (Test-Path -LiteralPath $file -PathType Leaf) {
            Install-Bin $file $name
        } elseif ($name -ne 'hyp.exe' -and $name -ne 'hd.exe') {
            $missing += $name
        }
    }
}

# hd.exe, hgrep.exe, and hfind.exe share the hyp.exe binary via NTFS hardlinks (copy fallback across volumes).
$srcHyp = Join-Path $src 'hyp.exe'
$srcHd = Join-Path $src 'hd.exe'
$hasHyp = Test-Path -LiteralPath $srcHyp -PathType Leaf
$hasHd = Test-Path -LiteralPath $srcHd -PathType Leaf
if ($hasHd -and -not $hasHyp) {
    Install-Bin $srcHd 'hyp.exe'
}

$cliTarget = Join-Path $Prefix 'hyp.exe'
if (-not (Test-Path -LiteralPath $cliTarget -PathType Leaf)) {
    $cliTarget = if ($hasHyp) { $srcHyp } else { $srcHd }
}

function Install-AliasLink([string]$AliasName, [bool]$OverwriteExisting) {
    $aliasDst = Join-Path $Prefix $AliasName
    if (-not $OverwriteExisting -and (Test-Path -LiteralPath $aliasDst)) {
        return
    }
    if ($DryRun) {
        Write-Host "[dry-run] hardlink $aliasDst -> $cliTarget"
        return
    }
    try {
        New-Item -ItemType HardLink -Path $aliasDst -Target $cliTarget -Force -ErrorAction Stop | Out-Null
    } catch {
        Copy-Item -LiteralPath $cliTarget -Destination $aliasDst -Force
    }
    Unblock-File -LiteralPath $aliasDst -ErrorAction SilentlyContinue
    Write-Host "  linked $aliasDst -> $cliTarget"
}

if ($hasHyp -and -not $hasHd) {
    Install-AliasLink 'hd.exe' $true
}
foreach ($aliasExe in @('hgrep.exe', 'hfind.exe')) {
    Install-AliasLink $aliasExe $false
}

if ($missing.Count -gt 0) {
    Write-Warning ("not found in {0}: {1} (build them or pass -From DIR)" -f $src, ($missing -join ', '))
}

# Make sure the prefix is on the User PATH (persistent) and on this session's PATH.
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$userParts = @()
if ($userPath) {
    $userParts = @($userPath.Split(';') | Where-Object { $_ })
}
$onUserPath = $false
foreach ($part in $userParts) {
    $expanded = [Environment]::ExpandEnvironmentVariables($part).TrimEnd('\')
    if ($expanded -ieq $Prefix) {
        $onUserPath = $true
    }
}
if ($onUserPath) {
    Write-Host "  $Prefix is already on the User PATH"
} elseif ($DryRun) {
    Write-Host "[dry-run] add $Prefix to the User PATH"
} else {
    $newPath = (@($userParts) + $Prefix) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    Write-Host "  added $Prefix to the User PATH (new terminals pick it up)"
}
$sessionParts = @($env:Path.Split(';') | ForEach-Object { $_.TrimEnd('\') })
if ($sessionParts -notcontains $Prefix) {
    $env:Path = "$Prefix;$env:Path"
}

if ($NoSetup) {
    Write-Host "Skipping agent setup (-NoSetup). Run 'hyp --setup --agents' later."
    exit 0
}

# In dry-run mode nothing was copied, so run setup from the source directory.
if ($DryRun -and -not $sameDir) {
    $setupDir = $src
} else {
    $setupDir = $Prefix
}
$setupBin = $null
foreach ($name in @('hyp.exe', 'hd.exe')) {
    $cand = Join-Path $setupDir $name
    if (-not $setupBin -and (Test-Path -LiteralPath $cand -PathType Leaf)) {
        $setupBin = $cand
    }
}
if (-not $setupBin) {
    throw "cannot find hyp.exe in $setupDir to run setup"
}

Write-Host "Configuring AI coding agents: $setupBin --setup --agents"
if ($DryRun) {
    & $setupBin --setup --agents --dry-run
} else {
    & $setupBin --setup --agents
}
if ($LASTEXITCODE -ne 0) {
    throw "hyp setup failed with exit code $LASTEXITCODE"
}
