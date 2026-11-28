<#
.SYNOPSIS
    Backwards-compatible entry point for Sentinel autostart.

.DESCRIPTION
    Autostart is now handled by two scheduled tasks (protection at boot, toast
    daemon at logon). This wrapper keeps the old command-line interface and
    forwards to setup_autostart.ps1.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install_autostart.ps1
    powershell -ExecutionPolicy Bypass -File .\install_autostart.ps1 -Status
    powershell -ExecutionPolicy Bypass -File .\install_autostart.ps1 -Uninstall
#>
param(
    [switch]$Uninstall,
    [switch]$Status
)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$setup = Join-Path $here 'setup_autostart.ps1'
if (-not (Test-Path $setup)) {
    Write-Error "setup_autostart.ps1 not found next to this script."
    exit 1
}

if ($Status) {
    & $setup -Status
    return
}

if ($Uninstall) {
    $current = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent()
    )
    if ($current.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        & $setup -Uninstall
    } else {
        $proc = Start-Process powershell.exe -Verb RunAs -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $setup, '-Uninstall'
        ) -Wait -PassThru
        if ($proc.ExitCode -ne 0) { Write-Error "Uninstall failed (exit $($proc.ExitCode))." }
    }
    return
}

# Installing needs elevation (boot-time task, S4U principal): re-launch elevated.
$proc = Start-Process powershell.exe -Verb RunAs -ArgumentList @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $setup
) -Wait -PassThru
if ($proc.ExitCode -ne 0) {
    Write-Error "Autostart setup failed (exit $($proc.ExitCode))."
    exit $proc.ExitCode
}
& $setup -Status
