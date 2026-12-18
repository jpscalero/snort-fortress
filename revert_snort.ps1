#Requires -Version 5.1
<#
.SYNOPSIS
    Reversion limpia de Snort IDS (Snort Fortress) en Windows 10/11.

.DESCRIPTION
    Detiene y elimina el servicio SnortIDS, las tareas programadas de Snort
    (Snort_Notify_Watcher, Snort_LogRotate, Snort_Health), el watcher de alertas,
    los procesos snort.exe, las entradas de PATH anadidas por el instalador y la
    carpeta C:\Snort.

    NO toca Npcap, WinDivert, AdGuard Home, Tor ni GoodbyeDPI. Si The Fortress
    esta instalado, restaura su watchdog.ps1 y su manifiesto de integridad desde
    C:\AdGuardHome\backup-pre-snort (si existe) y limpia solo las variables
    SNORT_* del .env.

.PARAMETER KeepLogs
    Conserva C:\Snort\log en un respaldo C:\Snort-logs-backup-<fecha> antes de borrar.

.PARAMETER KeepSnortDir
    Detiene servicio y tareas, pero deja C:\Snort intacto.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\revert_snort.ps1

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\revert_snort.ps1 -KeepLogs
#>

[CmdletBinding()]
param(
    [switch]$KeepLogs,
    [switch]$KeepSnortDir
)

$ErrorActionPreference = 'Continue'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error 'Este script debe ejecutarse como Administrador (o usa DESINSTALAR_SNORT.cmd).'
    exit 1
}

$AdGuardDir = 'C:\AdGuardHome'
$SnortDir = 'C:\Snort'
$BackupDir = Join-Path $AdGuardDir 'backup-pre-snort'
$fortressPresent = (Test-Path -LiteralPath $AdGuardDir) -and ((Test-Path -LiteralPath (Join-Path $AdGuardDir 'watchdog.ps1')) -or (Get-Service -Name 'AdGuardHome' -ErrorAction SilentlyContinue))

function Write-Step {
    param([string]$Msg)
    Write-Host "[REVERT] $Msg" -ForegroundColor Cyan
}

# 1. Tareas programadas de Snort
foreach ($taskName in @('Snort_Notify_Watcher', 'Snort_LogRotate', 'Snort_Health', 'SnortIDS_Start')) {
    $t = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($t) {
        Write-Step "Deteniendo y eliminando tarea programada: $taskName"
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }
}

# 2. Procesos residuales del watcher y de snort
Write-Step 'Deteniendo procesos residuales de snort-notify.ps1 y snort.exe...'
$notifyProcs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -and ($_.CommandLine -like '*snort-notify.ps1*')
})
foreach ($p in $notifyProcs) {
    try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch { $null = $_ }
}

# 3. Servicios de Snort
$nssmExe = $null
foreach ($cand in @(
    (Join-Path $SnortDir 'tools\nssm.exe'),
    (Join-Path $SnortDir 'bin\nssm.exe'),
    (Join-Path $AdGuardDir 'tools\nssm.exe')
)) {
    if (Test-Path -LiteralPath $cand) { $nssmExe = $cand; break }
}
if (-not $nssmExe) {
    $nssmComm = Get-Command nssm.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($nssmComm) { $nssmExe = $nssmComm.Source }
}

foreach ($svcName in @('SnortIDS', 'SnortLoopback', 'SnortNotify', 'Snort')) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc) {
        Write-Step "Deteniendo y eliminando servicio Windows: $svcName"
        if ($svc.Status -ne 'Stopped') {
            Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        }
        if ($nssmExe) {
            & $nssmExe stop $svcName 2>&1 | Out-Null
            & $nssmExe remove $svcName confirm 2>&1 | Out-Null
        } else {
            & sc.exe stop $svcName 2>&1 | Out-Null
            Start-Sleep -Seconds 1
            & sc.exe delete $svcName 2>&1 | Out-Null
        }
    }
}

Get-Process -Name 'snort' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# 4. Reglas de firewall exclusivas de Snort (si existieran)
$fwRules = @(Get-NetFirewallRule -Name 'Snort_*' -ErrorAction SilentlyContinue)
foreach ($r in $fwRules) {
    Write-Step "Eliminando regla de firewall: $($r.Name)"
    Remove-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue
}

# 5. PATH de maquina: quitar solo lo que anadio el instalador
$preflightCandidates = @(
    (Join-Path $SnortDir 'backup-pre-install\preflight-state.json'),
    (Join-Path $BackupDir 'preflight-state.json')
)
$preflight = $null
foreach ($pf in $preflightCandidates) {
    if (Test-Path -LiteralPath $pf) {
        try {
            $preflight = Get-Content -Path $pf -Raw -ErrorAction Stop | ConvertFrom-Json
            break
        } catch { $null = $_ }
    }
}
if ($preflight -and $preflight.machine_path) {
    $origParts = @($preflight.machine_path -split ';' | Where-Object { $_ })
    # Conservar el PATH original y anadir solo lo que siga siendo necesario (Npcap si ya estaba)
    $keep = @($origParts | Where-Object { $_ })
    $newPath = ($keep | Select-Object -Unique) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'Machine')
    Write-Step 'Variable Machine PATH restaurada a su valor previo a Snort.'
} else {
    $curPath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $filtered = @($curPath -split ';' | Where-Object { $_ -and ($_ -notmatch '^[Cc]:\\Snort(\\bin)?$') })
    [Environment]::SetEnvironmentVariable('Path', ($filtered -join ';'), 'Machine')
    Write-Step 'Variable Machine PATH limpiada de C:\Snort\bin.'
}

# 6. The Fortress (opcional): restaurar watchdog/manifiesto si habia respaldo
if ($fortressPresent -and (Test-Path -LiteralPath $BackupDir)) {
    $origWatchdog = Join-Path $BackupDir 'watchdog.ps1'
    $origBaselineWatchdog = Join-Path $BackupDir 'baseline-watchdog.ps1'
    $origManifest = Join-Path $BackupDir 'fortress.manifest.json'

    if (Test-Path $origWatchdog) {
        Write-Step 'Restaurando C:\AdGuardHome\watchdog.ps1 desde backup-pre-snort...'
        Copy-Item -Path $origWatchdog -Destination (Join-Path $AdGuardDir 'watchdog.ps1') -Force
    }
    if (Test-Path $origBaselineWatchdog) {
        $baseDst = Join-Path $AdGuardDir 'config\baseline\watchdog.ps1'
        if (Test-Path (Split-Path $baseDst -Parent)) {
            Copy-Item -Path $origBaselineWatchdog -Destination $baseDst -Force
        }
    }
    if (Test-Path $origManifest) {
        Write-Step 'Restaurando C:\AdGuardHome\fortress.manifest.json...'
        Copy-Item -Path $origManifest -Destination (Join-Path $AdGuardDir 'fortress.manifest.json') -Force
    }

    # Reiniciar el proceso del watchdog para que tome la version restaurada
    $wdProcs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ProcessId -ne $PID -and $_.CommandLine -and ($_.CommandLine -like '*-File*watchdog.ps1*')
    })
    foreach ($wp in $wdProcs) {
        try { Stop-Process -Id $wp.ProcessId -Force -ErrorAction SilentlyContinue } catch { $null = $_ }
    }
    $wdTask = Get-ScheduledTask -TaskName 'AdGuardHome_Fortress_Watchdog' -ErrorAction SilentlyContinue
    if ($wdTask) {
        Start-ScheduledTask -TaskName 'AdGuardHome_Fortress_Watchdog' -ErrorAction SilentlyContinue
    }

    # Limpiar claves SNORT_* de C:\AdGuardHome\config\.env sin tocar el resto
    $envFile = Join-Path $AdGuardDir 'config\.env'
    if (Test-Path -LiteralPath $envFile) {
        $lines = @(Get-Content -Path $envFile -ErrorAction SilentlyContinue)
        $cleaned = @($lines | Where-Object { $_ -notmatch '^\s*(SNORT_|# --- Snort IDS)' })
        if ($cleaned.Count -ne $lines.Count) {
            Write-Step "Eliminando variables SNORT_* de $envFile..."
            [System.IO.File]::WriteAllLines($envFile, $cleaned, (New-Object System.Text.UTF8Encoding($false)))
        }
    }
} elseif (Test-Path -LiteralPath $BackupDir) {
    # Sin The Fortress operativo: el respaldo no se necesita
    Write-Step 'The Fortress no esta operativo: se omite la restauracion de su watchdog.'
}

# 7. Respaldar logs si se pidio y eliminar C:\Snort
if ((Test-Path -LiteralPath $SnortDir) -and (-not $KeepSnortDir)) {
    if ($KeepLogs -and (Test-Path (Join-Path $SnortDir 'log'))) {
        $logBackup = 'C:\Snort-logs-backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
        New-Item -ItemType Directory -Path $logBackup -Force | Out-Null
        Copy-Item -Path (Join-Path $SnortDir 'log\*') -Destination $logBackup -Recurse -Force -ErrorAction SilentlyContinue
        Write-Step "Logs conservados en $logBackup"
    }
    Write-Step "Eliminando directorio $SnortDir..."
    Remove-Item -Path $SnortDir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $SnortDir) {
        Write-Warning "Algunos ficheros en $SnortDir no pudieron borrarse (revisa procesos abiertos o permisos)."
    }
} elseif ($KeepSnortDir) {
    Write-Step "Se conserva $SnortDir (-KeepSnortDir)."
}

# 8. Estado final
Write-Step 'Estado final de los servicios relacionados:'
Get-Service -Name 'SnortIDS', 'npcap', 'AdGuardHome', 'tor', 'GoodbyeDPI' -ErrorAction SilentlyContinue | Select-Object Name, Status | Format-Table -AutoSize | Out-String | Write-Host
$snortLeft = Get-Service -Name 'SnortIDS' -ErrorAction SilentlyContinue
if ($snortLeft) {
    Write-Warning 'El servicio SnortIDS sigue existiendo; puede requerir reiniciar o eliminarlo con nssm/sc.'
}
Write-Host '[OK] Snort IDS retirado sin tocar Npcap, AdGuard Home, Tor ni GoodbyeDPI.' -ForegroundColor Green
exit 0
