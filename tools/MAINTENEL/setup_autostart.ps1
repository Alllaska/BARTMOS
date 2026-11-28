<#
.SYNOPSIS
    Sentinel Antivirus вЂ” autostart configuration (boot + logon).

.DESCRIPTION
    Two scheduled tasks keep Sentinel running without manual help:

      * "Sentinel Antivirus Service" вЂ” detection engine, starts when Windows
        boots (before anyone logs in), runs as the current user with highest
        privileges (S4U: no password stored, local resources only).
      * "Sentinel Antivirus Alerts" вЂ” toast daemon, starts in the interactive
        session at logon, restarts itself if it crashes.

    Both tasks are idempotent: re-running this script replaces them.
    Legacy HKCU\...\Run entries are removed so nothing starts twice.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\setup_autostart.ps1
    powershell -ExecutionPolicy Bypass -File .\setup_autostart.ps1 -Status
    powershell -ExecutionPolicy Bypass -File .\setup_autostart.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [switch]$Status,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

$ServiceTask = 'Sentinel Antivirus Service'
$AlertsTask = 'Sentinel Antivirus Alerts'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$PythonW = Join-Path $Root '.venv\Scripts\pythonw.exe'
$ServiceScript = Join-Path $Root 'sentinel_main.py'
$DaemonScript = Join-Path $Root 'run_alert_daemon.py'
$User = "$env:USERDOMAIN\$env:USERNAME"

function Assert-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent()
    )
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges required. Run this script elevated.'
    }
}

function Show-Status {
    foreach ($name in @($ServiceTask, $AlertsTask)) {
        Write-Host "`n=== $name ===" -ForegroundColor Cyan
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if (-not $task) {
            Write-Host 'NOT INSTALLED' -ForegroundColor Red
            continue
        }
        $info = Get-ScheduledTaskInfo -TaskName $name
        $triggers = ($task.Triggers | ForEach-Object {
            $kind = $_.CimClass.CimClassName -replace 'MSFT_Task', '' -replace 'Trigger$', ''
            if ($_.Repetition.Interval) { "$kind (every $($_.Repetition.Interval))" } else { $kind }
        }) -join ', '
        Write-Host ("State          : {0}" -f $task.State)
        Write-Host ("Triggers       : {0}" -f $triggers)
        Write-Host ("Runs as        : {0} ({1}, {2})" -f $task.Principal.UserId, $task.Principal.LogonType, $task.Principal.RunLevel)
        Write-Host ("Last run       : {0}" -f $info.LastRunTime)
        Write-Host ("Last result    : 0x{0:X}" -f $info.LastTaskResult)
        Write-Host ("Restart policy : {0} attempt(s) every {1}" -f $task.Settings.RestartCount, $task.Settings.RestartInterval)
    }

    Write-Host "`n=== Legacy Run entries ===" -ForegroundColor Cyan
    foreach ($item in @(
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'SentinelAlerts' },
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'SentinelAntivirus' },
        @{ Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'SentinelAntivirusTray' }
    )) {
        $value = (Get-ItemProperty -Path $item.Path -Name $item.Name -ErrorAction SilentlyContinue).($item.Name)
        if ($value) { Write-Host ("  {0} = {1}" -f $item.Name, $value) -ForegroundColor Yellow }
    }
}

if ($Status) {
    Show-Status
    return
}

Assert-Admin

if ($Uninstall) {
    foreach ($name in @($ServiceTask, $AlertsTask)) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "Removed task: $name" -ForegroundColor Yellow
    }
    Write-Host 'Autostart disabled. Run setup_autostart.ps1 to enable it again.' -ForegroundColor Green
    return
}

if (-not (Test-Path $PythonW)) { throw "pythonw.exe not found: $PythonW" }
if (-not (Test-Path $ServiceScript)) { throw "sentinel_main.py not found: $ServiceScript" }
if (-not (Test-Path $DaemonScript)) { throw "run_alert_daemon.py not found: $DaemonScript" }

$commonSettings = @{
    AllowStartIfOnBatteries    = $true
    DontStopIfGoingOnBatteries = $true
    StartWhenAvailable         = $true
    RestartCount               = 3
    RestartInterval            = (New-TimeSpan -Minutes 1)
    MultipleInstances          = 'IgnoreNew'
    ExecutionTimeLimit         = ([TimeSpan]::Zero)
}

# --- 1. Detection service: start at boot, before logon ---------------------
$serviceAction = New-ScheduledTaskAction `
    -Execute $PythonW `
    -Argument 'sentinel_main.py --service' `
    -WorkingDirectory $Root

$bootTrigger = New-ScheduledTaskTrigger -AtStartup
# Give disks/network a few seconds after boot so sensors start cleanly.
$bootTrigger.Delay = 'PT20S'

# Watchdog: a time trigger honours repetition (boot/logon triggers do not), so
# this re-launches the task within 5 minutes if the process died. While it is
# alive, MultipleInstances=IgnoreNew skips these starts.
$serviceWatchdog = New-ScheduledTaskTrigger -Once -At (Get-Date) `
    -RepetitionInterval (New-TimeSpan -Minutes 5)

$servicePrincipal = New-ScheduledTaskPrincipal `
    -UserId $User `
    -LogonType S4U `
    -RunLevel Highest

$serviceSettings = New-ScheduledTaskSettingsSet @commonSettings

Write-Host "[+] Registering '$ServiceTask' (at startup, $User)..." -ForegroundColor Cyan
Register-ScheduledTask `
    -TaskName $ServiceTask `
    -Action $serviceAction `
    -Trigger @($bootTrigger, $serviceWatchdog) `
    -Principal $servicePrincipal `
    -Settings $serviceSettings `
    -Description 'Sentinel Antivirus detection engine. Starts at boot, before logon.' `
    -Force -ErrorAction Stop | Out-Null

# --- 2. Alert daemon: start at logon, restart on crash --------------------
$daemonAction = New-ScheduledTaskAction `
    -Execute $PythonW `
    -Argument "`"$DaemonScript`"" `
    -WorkingDirectory $Root

$logonTrigger = New-ScheduledTaskTrigger -AtLogOn -User $User
# Watchdog: if the daemon is killed or crashes, the next repetition brings it
# back within 2 minutes. While it is alive, IgnoreNew skips these starts.
$daemonWatchdog = New-ScheduledTaskTrigger -Once -At (Get-Date) `
    -RepetitionInterval (New-TimeSpan -Minutes 2)

$daemonPrincipal = New-ScheduledTaskPrincipal `
    -UserId $User `
    -LogonType Interactive `
    -RunLevel Limited

$daemonSettings = New-ScheduledTaskSettingsSet @commonSettings

Write-Host "[+] Registering '$AlertsTask' (at logon, interactive)..." -ForegroundColor Cyan
Register-ScheduledTask `
    -TaskName $AlertsTask `
    -Action $daemonAction `
    -Trigger @($logonTrigger, $daemonWatchdog) `
    -Principal $daemonPrincipal `
    -Settings $daemonSettings `
    -Description 'Sentinel Antivirus toast daemon with action buttons. Restarts if it crashes.' `
    -Force -ErrorAction Stop | Out-Null

# --- 3. Remove legacy Run entries so nothing starts twice -----------------
foreach ($item in @(
    @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'SentinelAlerts' },
    @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'SentinelAntivirus' },
    @{ Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'SentinelAntivirusTray' }
)) {
    if (Get-ItemProperty -Path $item.Path -Name $item.Name -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -Path $item.Path -Name $item.Name -ErrorAction SilentlyContinue
        Write-Host "[+] Removed legacy Run entry: $($item.Name)" -ForegroundColor Yellow
    }
}

Write-Host "`n[OK] Autostart configured." -ForegroundColor Green
Write-Host '  Detection starts at boot; toasts start at logon.' -ForegroundColor Gray
Show-Status

