<#
.SYNOPSIS
    Installs or removes a per-user Windows Startup shortcut for Wirewarden.

.DESCRIPTION
    Creates or removes Wirewarden.lnk in the current user's Startup folder
    without requiring administrator privileges.

.PARAMETER ExePath
    Path to wirewarden.exe. Defaults to wirewarden.exe in the parent folder
    of this script, or in the current working directory.

.PARAMETER Uninstall
    Removes the per-user Wirewarden Startup shortcut if it exists.
#>
[CmdletBinding()]
param(
    [string]$ExePath = "",
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$startupDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup"
$shortcutPath = Join-Path $startupDir "Wirewarden.lnk"

if ($Uninstall) {
    if (Test-Path -LiteralPath $shortcutPath) {
        Remove-Item -LiteralPath $shortcutPath -Force
        Write-Host "Removed Startup shortcut: $shortcutPath"
    } else {
        Write-Host "Startup shortcut not found: $shortcutPath"
    }
    return
}

if ([string]::IsNullOrWhiteSpace($ExePath)) {
    $parentDir = Split-Path -Parent $PSScriptRoot
    $candidates = @(
        (Join-Path $parentDir "wirewarden.exe"),
        (Join-Path (Get-Location).Path "wirewarden.exe")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $ExePath = $candidate
            break
        }
    }
}

if ([string]::IsNullOrWhiteSpace($ExePath) -or -not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    throw "wirewarden.exe was not found. Pass -ExePath <path-to-wirewarden.exe> explicitly."
}

$resolvedExe = (Resolve-Path -LiteralPath $ExePath).Path
$workingDir = Split-Path -Parent $resolvedExe

if (-not (Test-Path -LiteralPath $startupDir -PathType Container)) {
    New-Item -ItemType Directory -Path $startupDir -Force | Out-Null
}

$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $resolvedExe
$shortcut.WorkingDirectory = $workingDir
$shortcut.Description = "Wirewarden local network security dashboard"
$shortcut.Save()

Write-Host "Installed Startup shortcut: $shortcutPath"
Write-Host "Target: $resolvedExe"
Write-Host "To remove later, run: .\install-windows-startup.ps1 -Uninstall"
