#Requires -Version 5.1
<#
.SYNOPSIS
    Vigila SnortIDS, el proceso snort, alert.ids y las tareas de integracion.

.DESCRIPTION
    Comprueba el servicio, el proceso y las tareas Snort_Notify_Watcher /
    Snort_LogRotate. Reinicia SnortIDS solo si el servicio esta parado o el
    proceso snort no existe, con un maximo de 3 reinicios por hora. Una red
    tranquila puede dejar alert.ids sin cambios: eso no es un fallo. Escribe
    en C:\Snort\log\snort-health.log.
#>

$ErrorActionPreference = 'Continue'
$logFile = 'C:\Snort\log\snort-health.log'
$stateFile = 'C:\Snort\log\snort-health-state.json'
$alertFile = 'C:\Snort\log\alert.ids'
$rotateLock = 'C:\Snort\log\.rotating'

function Write-HealthLog {
    param([string]$Level, [string]$Message)
    $line = '[{0}] [{1}] {2}' -f ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')), $Level, $Message
    try {
        if ((Test-Path $logFile) -and ((Get-Item $logFile).Length -gt 1MB)) {
            Move-Item -Path $logFile -Destination ($logFile + '.old') -Force -ErrorAction SilentlyContinue
        }
        Add-Content -Path $logFile -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue
    } catch { $null = $_ }
}

if (Test-Path $rotateLock) {
    Write-HealthLog 'SKIP' 'Rotacion de alert.ids en curso.'
    exit 0
}

$svc = Get-Service -Name 'SnortIDS' -ErrorAction SilentlyContinue
if (-not $svc) {
    Write-HealthLog 'ERROR' 'El servicio SnortIDS no existe.'
    exit 1
}

$proc = Get-Process -Name 'snort' -ErrorAction SilentlyContinue
$alert = Get-Item -Path $alertFile -ErrorAction SilentlyContinue
$age = if ($alert) { [int]((Get-Date) - $alert.LastWriteTime).TotalMinutes } else { -1 }
$needRestart = ($svc.Status -ne 'Running') -or (-not $proc)
if (-not $alert) { Write-HealthLog 'WARN' 'alert.ids no existe; puede ser normal si no hay alertas.' }

$restarts = @()
if (Test-Path $stateFile) {
    try {
        $raw = Get-Content -Path $stateFile -Raw -ErrorAction Stop
        if ($raw) { $restarts = @($raw | ConvertFrom-Json) }
    } catch { $restarts = @() }
}
$cutoff = (Get-Date).AddHours(-1)
$restarts = @($restarts | Where-Object { $_ -and ([datetime]$_ -gt $cutoff) })

if ($needRestart) {
    if ($restarts.Count -ge 3) {
        Write-HealthLog 'ERROR' 'Tres reinicios en una hora; no se reinicia otra vez. Revisa SnortIDS y alert.ids.'
        exit 1
    }
    $svcMutex = New-Object System.Threading.Mutex($false, 'Global\FortressSnortService')
    $svcMutexGot = $false
    try { $svcMutexGot = $svcMutex.WaitOne(15000) } catch [System.Threading.AbandonedMutexException] { $svcMutexGot = $true } catch { $svcMutexGot = $false }
    if (-not $svcMutexGot) {
        Write-HealthLog 'SKIP' 'El watchdog u otro proceso esta operando SnortIDS; se omite el reinicio.'
        $svcMutex.Dispose()
        exit 0
    }
    try {
        $svc = Get-Service -Name 'SnortIDS' -ErrorAction SilentlyContinue
        $procNow = Get-Process -Name 'snort' -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running' -and $procNow) {
            Write-HealthLog 'SKIP' 'SnortIDS ya recuperado por otro componente (watchdog); no se reinicia.'
        } else {
            Write-HealthLog 'WARN' "Reiniciando SnortIDS (estado=$($svc.Status), proceso=$([bool]$procNow), alertAgeMin=$age)."
            try {
                Restart-Service -Name 'SnortIDS' -Force -ErrorAction Stop
                (Get-Service -Name 'SnortIDS').WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
                $restarts += (Get-Date)
                $restarts | ConvertTo-Json | Set-Content -Path $stateFile -Encoding UTF8
                Write-HealthLog 'INFO' 'SnortIDS arrancado correctamente.'
            } catch {
                Write-HealthLog 'ERROR' "No se pudo arrancar SnortIDS: $($_.Exception.Message)"
                exit 1
            }
        }
    } finally {
        try { $svcMutex.ReleaseMutex() } catch { $null = $_ }
        $svcMutex.Dispose()
    }
}

foreach ($name in @('Snort_Notify_Watcher', 'Snort_LogRotate')) {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if (-not $task) {
        Write-HealthLog 'ERROR' "La tarea $name no existe."
    } elseif ($task.State -eq 'Disabled') {
        Write-HealthLog 'ERROR' "La tarea $name esta deshabilitada."
    }
}

try {
    $free = (Get-PSDrive -Name C -ErrorAction Stop).Free
    if ($free -lt 2GB) { Write-HealthLog 'ERROR' 'Menos de 2 GB libres en C:.' }
} catch { $null = $_ }

Write-HealthLog 'OK' "servicio=$($svc.Status) proceso=$([bool]$proc) alertAgeMin=$age"
exit 0
