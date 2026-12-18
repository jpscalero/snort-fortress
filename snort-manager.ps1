#Requires -Version 5.1
<#
.SYNOPSIS
    Gestor de Snort IDS (Snort Fortress): programa de consola con menu.

.DESCRIPTION
    Reune en un solo programa toda la operacion de Snort 2.9.x Win64 IDS en Windows:
    estado general, alertas, reglas, filtros anti-ruido, configuracion, verificacion
    integral, control del servicio, rotacion de logs, notificaciones ntfy,
    diagnostico de red/Npcap y sistema (con integridad de The Fortress si existe),
    informe completo, tareas programadas y ayuda detallada.

    Funciona en modo autonomo (solo Snort + Npcap) y en modo conjunto con The
    Fortress (AdGuard Home + Tor + GoodbyeDPI). El modo se detecta solo.

    Sin parametros abre el menu interactivo (recomendado: GESTOR_SNORT.cmd).
    Con -Opcion N ejecuta una opcion y termina (para automatizacion y pruebas).

.PARAMETER Opcion
    Numero de opcion (1-12). Si se omite, se muestra el menu interactivo.

.PARAMETER Lineas
    Numero de alertas recientes a mostrar en la opcion 2 (por defecto 20).

.PARAMETER Sid
    Filtro por SID para la opcion 2 (alertas) o la opcion 3 (reglas).

.PARAMETER VerifyArgs
    Argumentos extra para verify_snort.ps1 en la opcion 5 (por ejemplo -SkipNtfyTest).

.EXAMPLE
    .\GESTOR_SNORT.cmd
    Abre el menu interactivo con permisos de administrador.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File snort-manager.ps1 -Opcion 1
    Muestra el estado general y termina.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File snort-manager.ps1 -Opcion 10
    Genera el informe completo en C:\Snort\log\informe-snort-FECHA.txt.
#>

[CmdletBinding()]
param(
    [string]$Opcion = '',
    [int]$Lineas = 20,
    [string]$Sid = '',
    [string]$VerifyArgs = ''
)

$ErrorActionPreference = 'Stop'

# Parametros de automatizacion expuestos al ambito de script para funciones internas.
$script:LineasParam = $Lineas
$script:SidParam = $Sid
$script:VerifyArgsParam = $VerifyArgs

# --- Comprobacion de permisos de administrador ---
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Este programa necesita permisos de administrador. Ejecuta GESTOR_SNORT.cmd.' -ForegroundColor Red
    exit 1
}

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { $null = $_ }

$script:SnortBase = 'C:\Snort'
$script:LogDir = Join-Path $script:SnortBase 'log'
$script:AlertFile = Join-Path $script:LogDir 'alert.ids'
$script:ArchiveDir = Join-Path $script:LogDir 'archive'
$script:NotifyLog = Join-Path $script:LogDir 'notify\snort-notify.log'
$script:RulesFile = Join-Path $script:SnortBase 'rules\local.rules'
$script:ConfFile = Join-Path $script:SnortBase 'etc\snort.conf'
$script:ThresholdFile = Join-Path $script:SnortBase 'etc\threshold.conf'
$script:AdGuardDir = 'C:\AdGuardHome'
$script:HeartbeatFile = Join-Path $script:AdGuardDir 'watchdog.heartbeat'
if ($PSScriptRoot) { $script:ScriptDir = $PSScriptRoot } else { $script:ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$script:Version = '1.0.0'
$script:FortressPresent = $false
if (Test-Path -LiteralPath $script:AdGuardDir) {
    if ((Test-Path -LiteralPath (Join-Path $script:AdGuardDir 'watchdog.ps1')) -or (Get-Service -Name 'AdGuardHome' -ErrorAction SilentlyContinue)) {
        $script:FortressPresent = $true
    }
}
$script:ModeLabel = if ($script:FortressPresent) { 'Conjunto con The Fortress' } else { 'Autonomo (solo Snort)' }
$script:NonInteractive = $false
$script:LastExit = 0

# =====================================================================
# Utilidades de presentacion
# =====================================================================

function Write-Sep {
    param([string]$Char = '=')
    Write-Host ($Char * 78) -ForegroundColor DarkCyan
}

function Write-Title {
    param([string]$Text)
    Write-Host ''
    Write-Sep '='
    Write-Host ('  ' + $Text) -ForegroundColor Cyan
    Write-Sep '='
}

function Write-Sub {
    param([string]$Text)
    Write-Host ''
    $pad = 70 - $Text.Length
    if ($pad -lt 2) { $pad = 2 }
    Write-Host ('-- ' + $Text + ' ' + ('-' * $pad)) -ForegroundColor Yellow
}

function Format-Size {
    param([double]$Bytes)
    if ($Bytes -ge 1MB) { return ('{0:N2} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N1} KB' -f ($Bytes / 1KB)) }
    return ('{0:N0} B' -f $Bytes)
}

# =====================================================================
# Lectura de datos del sistema
# =====================================================================

function Get-SvcState {
    param([string]$Name)
    $status = 'No existe'
    $mode = '-'
    $account = '-'
    $pathName = '-'
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) {
        $status = [string]$svc.Status
        $cim = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f $Name) -ErrorAction SilentlyContinue
        if ($cim) {
            $mode = [string]$cim.StartMode
            $account = [string]$cim.StartName
            $pathName = [string]$cim.PathName
        }
    }
    [pscustomobject]@{ Name = $Name; Status = $status; StartMode = $mode; StartName = $account; PathName = $pathName }
}

function Get-TaskRows {
    param([string]$Filter = 'Snort_*')
    $rows = @()
    $tasks = @(Get-ScheduledTask -TaskName $Filter -ErrorAction SilentlyContinue)
    foreach ($t in $tasks) {
        $info = $t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
        $lastRun = '-'
        $nextRun = '-'
        $result = '-'
        if ($info) {
            if ($info.LastRunTime -and $info.LastRunTime.Year -gt 2000) { $lastRun = $info.LastRunTime.ToString('yyyy-MM-dd HH:mm:ss') }
            if ($info.NextRunTime -and $info.NextRunTime.Year -gt 2000) { $nextRun = $info.NextRunTime.ToString('yyyy-MM-dd HH:mm:ss') }
            $result = [string]$info.LastTaskResult
            if ($result -eq '267009') { $result = 'En ejecucion' }
        }
        $rows += [pscustomobject]@{
            Name = [string]$t.TaskName
            State = [string]$t.State
            LastRun = $lastRun
            Result = $result
            NextRun = $nextRun
        }
    }
    return $rows
}

function Get-Rules {
    $rules = @()
    if (-not (Test-Path -LiteralPath $script:RulesFile)) { return $rules }
    $lines = @(Get-Content -LiteralPath $script:RulesFile -ErrorAction SilentlyContinue)
    foreach ($line in $lines) {
        $trim = ([string]$line).Trim()
        if ($trim -eq '' -or $trim.StartsWith('#')) { continue }
        $rSid = '?'
        $rRev = '?'
        $rMsg = '(sin mensaje)'
        $rClass = '-'
        if ($trim -match '\bsid:(\d+)') { $rSid = $Matches[1] }
        if ($trim -match '\brev:(\d+)') { $rRev = $Matches[1] }
        if ($trim -match 'msg:"([^"]+)"') { $rMsg = $Matches[1] }
        if ($trim -match '\bclasstype:([^;]+);') { $rClass = $Matches[1] }
        $proto = 'TCP/UDP'
        if ($trim -match '^alert\s+tcp\s') { $proto = 'TCP' }
        elseif ($trim -match '^alert\s+udp\s') { $proto = 'UDP' }
        elseif ($trim -match '^alert\s+icmp\s') { $proto = 'ICMP' }
        $rules += [pscustomobject]@{ Sid = $rSid; Rev = $rRev; Proto = $proto; Class = $rClass; Msg = $rMsg; Line = $trim }
    }
    return $rules
}

function Get-Filters {
    $filters = @()
    if (-not (Test-Path -LiteralPath $script:ThresholdFile)) { return $filters }
    $lines = @(Get-Content -LiteralPath $script:ThresholdFile -ErrorAction SilentlyContinue)
    foreach ($line in $lines) {
        if ($line -match '^\s*event_filter\s+gen_id\s+1,\s*sig_id\s+(\d+),\s*type\s+(\w+),\s*track\s+(\w+),\s*count\s+(\d+),\s*seconds\s+(\d+)') {
            $filters += [pscustomobject]@{ Sid = $Matches[1]; Type = $Matches[2]; Track = $Matches[3]; Count = $Matches[4]; Seconds = $Matches[5] }
        }
    }
    return $filters
}

function Get-Alerts {
    param([int]$Max = 0)
    $list = New-Object System.Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $script:AlertFile)) { return $list }
    $lines = @(Get-Content -LiteralPath $script:AlertFile -Tail 5000 -ErrorAction SilentlyContinue)
    foreach ($line in $lines) {
        $m = [regex]::Match([string]$line, '^(?<time>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[1:(?<sid>\d+):(?<rev>\d+)\]\s+(?<msg>.*?)\s+\[\*\*\]\s+\[Classification:\s*(?<class>.*?)\]\s+\[Priority:\s*(?<prio>\d+)\]\s+\{(?<proto>[^}]+)\}\s+(?<src>\S+)\s+->\s+(?<dst>\S+)')
        if (-not $m.Success) { continue }
        $list.Add([pscustomobject]@{
            Time = $m.Groups['time'].Value
            Sid = $m.Groups['sid'].Value
            Rev = $m.Groups['rev'].Value
            Msg = $m.Groups['msg'].Value
            Class = $m.Groups['class'].Value
            Priority = $m.Groups['prio'].Value
            Proto = $m.Groups['proto'].Value
            Src = $m.Groups['src'].Value
            Dst = $m.Groups['dst'].Value
        })
    }
    if ($Max -gt 0 -and $list.Count -gt $Max) {
        return $list.GetRange($list.Count - $Max, $Max)
    }
    return $list
}

function Convert-AlertTime {
    param([string]$Text)
    try {
        $now = Get-Date
        $full = ('{0}/{1}' -f $now.Year, $Text)
        $dt = [datetime]::ParseExact($full, 'yyyy/MM/dd-HH:mm:ss.ffffff', [System.Globalization.CultureInfo]::InvariantCulture)
        if ($dt -gt $now.AddDays(1)) { $dt = $dt.AddYears(-1) }
        return $dt
    } catch { return $null }
}

function Get-ConfVars {
    $vars = @{}
    if (-not (Test-Path -LiteralPath $script:ConfFile)) { return $vars }
    foreach ($line in @(Get-Content -LiteralPath $script:ConfFile -ErrorAction SilentlyContinue)) {
        if ($line -match '^ipvar\s+(\w+)\s+(.+)$') { $vars[$Matches[1]] = $Matches[2].Trim() }
    }
    return $vars
}

function Get-Preprocessors {
    $list = @()
    if (-not (Test-Path -LiteralPath $script:ConfFile)) { return $list }
    foreach ($line in @(Get-Content -LiteralPath $script:ConfFile -ErrorAction SilentlyContinue)) {
        if ($line -match '^preprocessor\s+([^:\s]+)') {
            $name = $Matches[1]
            if ($list -notcontains $name) { $list += $name }
        }
    }
    return $list
}

function Find-FortressScript {
    param([string]$Name)
    $candidates = @(
        (Join-Path $script:ScriptDir $Name),
        (Join-Path $script:AdGuardDir $Name),
        (Join-Path $script:SnortBase $Name),
        (Join-Path (Join-Path $script:ScriptDir 'scripts') $Name)
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { return $c }
    }
    return ''
}

function Invoke-ChildPowerShell {
    param([string]$ScriptPath, [string[]]$ScriptArguments = @())
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath) + @($ScriptArguments)
    & powershell.exe @argList | Out-Host
    return $LASTEXITCODE
}

# =====================================================================
# Bloque 1: estado general
# =====================================================================

function Get-StatusReport {
    $out = New-Object System.Collections.Generic.List[string]
    $now = Get-Date

    $out.Add(('MODO DE USO: {0}' -f $script:ModeLabel))
    $out.Add('')
    $out.Add('SERVICIOS')
    $svcNames = @('SnortIDS', 'npcap')
    if ($script:FortressPresent) { $svcNames += @('GoodbyeDPI', 'AdGuardHome', 'tor') }
    foreach ($n in $svcNames) {
        $s = Get-SvcState -Name $n
        $out.Add(('  {0,-14} {1,-12} inicio: {2,-10} cuenta: {3}' -f $s.Name, $s.Status, $s.StartMode, $s.StartName))
    }

    $out.Add('')
    $out.Add('PROCESO SNORT')
    $procs = @(Get-Process -Name 'snort' -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) {
        $out.Add('  No hay ningun proceso snort.exe en ejecucion.')
    } else {
        $out.Add(('  Procesos snort.exe en ejecucion: {0}' -f $procs.Count))
        $p = $procs | Sort-Object StartTime | Select-Object -First 1
        $up = $now - $p.StartTime
        $out.Add(('  PID {0} | inicio {1} | uptime {2} h {3} min | CPU {4} s | memoria {5} MB' -f $p.Id, $p.StartTime.ToString('yyyy-MM-dd HH:mm:ss'), [int][math]::Floor($up.TotalHours), $up.Minutes, [math]::Round($p.CPU, 1), [math]::Round($p.WorkingSet64 / 1MB, 1)))
    }

    $out.Add('')
    $out.Add('ALERTAS')
    if (Test-Path -LiteralPath $script:AlertFile) {
        $fi = Get-Item -LiteralPath $script:AlertFile
        $lineCount = 0
        try { $lineCount = @(Get-Content -LiteralPath $script:AlertFile -ErrorAction SilentlyContinue).Count } catch { $lineCount = 0 }
        $out.Add(('  alert.ids: {0} | {1} lineas | modificado {2}' -f (Format-Size $fi.Length), $lineCount, $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))
        $all = @(Get-Alerts)
        $recent = 0
        foreach ($a in $all) {
            $dt = Convert-AlertTime -Text $a.Time
            if ($dt -and $dt -ge $now.AddHours(-24)) { $recent++ }
        }
        $out.Add(('  Alertas en las ultimas 24 h (ultimas 5000 lineas): {0}' -f $recent))
        if ($all.Count -gt 0) {
            $last = $all[$all.Count - 1]
            $out.Add(('  Ultima alerta: {0} [1:{1}:{2}] {3} ({4} -> {5})' -f $last.Time, $last.Sid, $last.Rev, $last.Msg, $last.Src, $last.Dst))
        } else {
            $out.Add('  Sin alertas registradas en alert.ids.')
        }
    } else {
        $out.Add(('  No existe {0}' -f $script:AlertFile))
    }

    $out.Add('')
    $out.Add('TAREAS PROGRAMADAS SNORT')
    $tasks = @(Get-TaskRows -Filter 'Snort_*')
    if ($tasks.Count -eq 0) { $out.Add('  No hay tareas Snort_* registradas.') }
    foreach ($t in $tasks) {
        $out.Add(('  {0,-20} {1,-10} ultima {2}  resultado {3}  proxima {4}' -f $t.Name, $t.State, $t.LastRun, $t.Result, $t.NextRun))
    }

    $out.Add('')
    $out.Add('VIGILANCIA Y NOTIFICACIONES')
    if ($script:FortressPresent) {
        if (Test-Path -LiteralPath $script:HeartbeatFile) {
            $hb = Get-Item -LiteralPath $script:HeartbeatFile
            $out.Add(('  Latido del watchdog de The Fortress: {0}' -f $hb.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))
        } else {
            $out.Add('  Latido del watchdog de The Fortress: no encontrado.')
        }
    } else {
        $out.Add('  Modo autonomo: vigilancia por la tarea Snort_Health (cada 5 minutos).')
    }
    if (Test-Path -LiteralPath $script:NotifyLog) {
        $nl = @(Get-Content -LiteralPath $script:NotifyLog -Tail 1 -ErrorAction SilentlyContinue)
        if ($nl.Count -gt 0) { $out.Add(('  Ultimo aviso ntfy: {0}' -f $nl[0])) }
    } else {
        $out.Add('  Registro del notificador: no encontrado.')
    }

    $out.Add('')
    $out.Add('ROTACION Y DISCO')
    $archives = @()
    if (Test-Path -LiteralPath $script:ArchiveDir) {
        $archives = @(Get-ChildItem -LiteralPath $script:ArchiveDir -Filter 'alert-*.zip' -File -ErrorAction SilentlyContinue)
    }
    $pktLogs = @(Get-ChildItem -LiteralPath $script:LogDir -Filter 'snort.log.*' -File -ErrorAction SilentlyContinue)
    $pktBytes = 0
    foreach ($pl in $pktLogs) { $pktBytes += $pl.Length }
    $out.Add(('  Archivos comprimidos de alertas: {0}' -f $archives.Count))
    $out.Add(('  Capturas binarias snort.log.*: {0} ({1})' -f $pktLogs.Count, (Format-Size $pktBytes)))
    try {
        $drive = Get-PSDrive -Name 'C' -ErrorAction SilentlyContinue
        if ($drive) { $out.Add(('  Disco C: libre {0} GB' -f [math]::Round($drive.Free / 1GB, 1))) }
    } catch { $null = $_ }

    $out.Add('')
    $out.Add('CONFIGURACION')
    $vars = Get-ConfVars
    foreach ($k in @('HOME_NET', 'LOCAL_IP', 'GATEWAY_IP', 'EXTERNAL_NET')) {
        if ($vars.ContainsKey($k)) { $out.Add(('  {0} = {1}' -f $k, $vars[$k])) }
    }
    $out.Add(('  Reglas locales cargadas desde local.rules: {0}' -f @(Get-Rules).Count))
    $out.Add(('  Filtros anti-ruido (event_filter): {0}' -f @(Get-Filters).Count))

    return $out
}

function Show-Status {
    Write-Title 'ESTADO GENERAL DE SNORT IDS'
    foreach ($l in @(Get-StatusReport)) {
        if ($l -match '^[A-Z][A-Z ]+$') { Write-Host $l -ForegroundColor Yellow }
        else { Write-Host $l }
    }
}

# =====================================================================
# Bloque 2: alertas
# =====================================================================

function Show-Alerts {
    param([int]$Count = 20, [string]$OnlySid = '')
    Write-Title 'ALERTAS DE SNORT IDS'
    if (-not (Test-Path -LiteralPath $script:AlertFile)) {
        Write-Host ('  No existe {0}' -f $script:AlertFile) -ForegroundColor Red
        return
    }
    $alerts = @(Get-Alerts)
    if ($OnlySid -ne '') {
        $alerts = @($alerts | Where-Object { $_.Sid -eq $OnlySid })
        Write-Host ('  Filtro activo: SID {0}' -f $OnlySid) -ForegroundColor Cyan
    }
    Write-Sub ('Resumen por SID (alertas analizadas: {0})' -f $alerts.Count)
    if ($alerts.Count -eq 0) {
        Write-Host '  Sin alertas para mostrar.'
    } else {
        $rules = @{}
        foreach ($r in @(Get-Rules)) { $rules[$r.Sid] = $r.Msg }
        $groups = @($alerts | Group-Object -Property Sid | Sort-Object Count -Descending)
        $shown = 0
        foreach ($g in $groups) {
            if ($shown -ge 15) { break }
            $last = $g.Group[$g.Group.Count - 1]
            $desc = $last.Msg
            if ($rules.ContainsKey($g.Name) -and $rules[$g.Name] -ne $desc) { $desc = $rules[$g.Name] }
            Write-Host ('  {0}  x{1,-5}  ultima {2}  {3}' -f ([string]$g.Name).PadRight(8), $g.Count, $last.Time, $desc)
            $shown++
        }
        if ($groups.Count -gt 15) {
            Write-Host ('  ... y {0} SID mas. Usa la opcion 10 para el informe completo.' -f ($groups.Count - 15)) -ForegroundColor Gray
        }
    }
    Write-Sub ('Ultimas {0} alertas' -f $Count)
    if ($alerts.Count -eq 0) { return }
    foreach ($a in @($alerts | Select-Object -Last $Count)) {
        Write-Host ('  {0}  [1:{1}:{2}] {3,-5} {4} -> {5}' -f $a.Time, $a.Sid, $a.Rev, $a.Proto, $a.Src, $a.Dst)
        Write-Host ('      {0}  (prioridad {1})' -f $a.Msg, $a.Priority) -ForegroundColor Gray
    }
}

# =====================================================================
# Bloque 3: reglas y filtros
# =====================================================================

function Show-Rules {
    param([string]$OnlySid = '')
    Write-Title 'REGLAS LOCALES Y FILTROS ANTI-RUIDO'
    $rules = @(Get-Rules)
    $filters = @(Get-Filters)
    if ($OnlySid -ne '') {
        Write-Sub ('Busqueda del SID {0}' -f $OnlySid)
        $found = @($rules | Where-Object { $_.Sid -eq $OnlySid })
        if ($found.Count -eq 0) { Write-Host ('  No hay ninguna regla con SID {0}.' -f $OnlySid) -ForegroundColor Yellow }
        foreach ($r in $found) {
            Write-Host ('  SID {0}  rev {1}  protocolo {2}' -f $r.Sid, $r.Rev, $r.Proto) -ForegroundColor Cyan
            Write-Host ('  Mensaje: {0}' -f $r.Msg)
            Write-Host ('  Clase: {0}' -f $r.Class) -ForegroundColor Gray
            Write-Host ('  Regla: {0}' -f $r.Line) -ForegroundColor DarkGray
            $fs = @($filters | Where-Object { $_.Sid -eq $r.Sid })
            if ($fs.Count -gt 0) {
                foreach ($f in $fs) { Write-Host ('  Filtro: max {0} cada {1} s por {2}' -f $f.Count, $f.Seconds, $f.Track) -ForegroundColor Gray }
            } else {
                Write-Host '  Filtro: sin event_filter propio.' -ForegroundColor Gray
            }
        }
        return
    }
    Write-Sub ('Reglas locales cargadas: {0}' -f $rules.Count)
    foreach ($r in $rules) {
        Write-Host ('  {0}  r{1,-2} {2,-4} {3}' -f $r.Sid, $r.Rev, $r.Proto, $r.Msg)
    }
    Write-Sub ('Filtros anti-ruido (event_filter): {0}' -f $filters.Count)
    foreach ($f in $filters) {
        Write-Host ('  SID {0}  tipo {1}  por {2}  max {3} cada {4} s' -f $f.Sid, $f.Type, $f.Track, $f.Count, $f.Seconds)
    }
}

# =====================================================================
# Bloque 4: configuracion
# =====================================================================

function Show-Config {
    Write-Title 'CONFIGURACION ACTUAL DE SNORT'
    Write-Host ('  Modo: {0}' -f $script:ModeLabel) -ForegroundColor Cyan
    Write-Sub 'Variables de red (snort.conf)'
    $vars = Get-ConfVars
    foreach ($k in @('HOME_NET', 'EXTERNAL_NET', 'LOCAL_IP', 'GATEWAY_IP', 'DNS_SERVERS', 'HTTP_SERVERS', 'SSH_SERVERS')) {
        if ($vars.ContainsKey($k)) { Write-Host ('  {0,-12} = {1}' -f $k, $vars[$k]) }
    }
    Write-Sub 'Motor y salida'
    if (Test-Path -LiteralPath $script:ConfFile) {
        foreach ($line in @(Get-Content -LiteralPath $script:ConfFile -ErrorAction SilentlyContinue)) {
            if ($line -match '^config\s+(checksum_mode|logdir|detection|event_queue|paf_max|pcre_match_limit)') {
                Write-Host ('  ' + $line.Trim())
            }
            if ($line -match '^include\s+') { Write-Host ('  ' + $line.Trim()) }
        }
    } else {
        Write-Host ('  No existe {0}' -f $script:ConfFile) -ForegroundColor Red
    }
    Write-Sub 'Preprocesadores activos'
    $pp = @(Get-Preprocessors)
    Write-Host ('  Total: {0}' -f $pp.Count)
    Write-Host ('  ' + ($pp -join ', '))
    Write-Sub 'Servicio SnortIDS'
    $svc = Get-SvcState -Name 'SnortIDS'
    Write-Host ('  Estado: {0} | inicio: {1} | cuenta: {2}' -f $svc.Status, $svc.StartMode, $svc.StartName)
    Write-Host ('  Linea de servicio: {0}' -f $svc.PathName)
    $snortExe = Join-Path $script:SnortBase 'bin\snort.exe'
    if (Test-Path -LiteralPath $snortExe) {
        $vi = (Get-Item -LiteralPath $snortExe).VersionInfo
        Write-Host ('  Binario: {0} | version {1}' -f $snortExe, $vi.FileVersion)
    }
    Write-Sub 'Ficheros clave'
    foreach ($f in @($script:ConfFile, $script:RulesFile, $script:ThresholdFile, $script:AlertFile, (Join-Path $script:SnortBase 'etc\notify.env'), (Join-Path $script:SnortBase 'snort-notify.ps1'), (Join-Path $script:SnortBase 'snort-logrotate.ps1'), (Join-Path $script:SnortBase 'snort-health.ps1'), (Join-Path $script:SnortBase 'snort-manager.ps1'), (Join-Path $script:SnortBase 'verify_snort.ps1'))) {
        if (Test-Path -LiteralPath $f) {
            $fi = Get-Item -LiteralPath $f
            Write-Host ('  {0,-46} {1,10}  {2}' -f $fi.FullName, (Format-Size $fi.Length), $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
        } else {
            Write-Host ('  {0,-46} NO EXISTE' -f $f) -ForegroundColor Yellow
        }
    }
}

# =====================================================================
# Bloque 5: verificacion integral
# =====================================================================

function Invoke-VerifyOption {
    Write-Title 'VERIFICACION INTEGRAL DE SNORT'
    $verify = Find-FortressScript -Name 'verify_snort.ps1'
    if (-not $verify) {
        Write-Host '  No se encontro verify_snort.ps1 (junto al gestor, en C:\Snort o en C:\AdGuardHome).' -ForegroundColor Red
        return
    }
    $mode = '1'
    if (-not $script:NonInteractive) {
        Write-Host ('  Script: {0}' -f $verify)
        Write-Host ('  Modo actual: {0}' -f $script:ModeLabel)
        Write-Host '  1) Verificacion completa (modo automatico: 28 checks conjunto / 23 autonomo)'
        Write-Host '  2) Verificacion sin prueba ntfy (-SkipNtfyTest)'
        Write-Host '  3) Verificacion sin Loopback (-SkipLoopback)'
        Write-Host '  4) Verificacion con prueba de recuperacion (-TestRecovery)'
        Write-Host '  5) Forzar modo autonomo (-Standalone)'
        Write-Host '  6) Volver'
        $mode = Read-Host '  Elige [1]'
        if ([string]::IsNullOrWhiteSpace($mode)) { $mode = '1' }
        if ($mode -eq '6') { return }
    } elseif ($script:VerifyArgsParam -ne '') {
        $mode = 'custom'
    }
    $verifyArgList = @()
    switch ($mode) {
        '1' { $verifyArgList = @() }
        '2' { $verifyArgList = @('-SkipNtfyTest') }
        '3' { $verifyArgList = @('-SkipLoopback') }
        '4' { $verifyArgList = @('-TestRecovery') }
        '5' { $verifyArgList = @('-Standalone') }
        'custom' { $verifyArgList = @($script:VerifyArgsParam -split '\s+' | Where-Object { $_ -ne '' }) }
        default { Write-Host '  Opcion no valida.' -ForegroundColor Yellow; return }
    }
    Write-Host ''
    $code = Invoke-ChildPowerShell -ScriptPath $verify -ScriptArguments $verifyArgList
    if ($code -ne 0) { $script:LastExit = $code }
    Write-Host ''
    if ($code -eq 0) {
        Write-Host '  Verificacion terminada: TODO OK (codigo 0).' -ForegroundColor Green
    } else {
        Write-Host ('  Verificacion terminada con avisos o fallos (codigo {0}).' -f $code) -ForegroundColor Yellow
    }
}

# =====================================================================
# Bloque 6: servicio
# =====================================================================

function Show-ServiceBrief {
    foreach ($n in @('SnortIDS', 'npcap')) {
        $s = Get-SvcState -Name $n
        $color = 'White'
        if ($s.Status -eq 'Running') { $color = 'Green' }
        elseif ($s.Status -eq 'Stopped') { $color = 'Red' }
        Write-Host ('  {0,-10} ' -f $s.Name) -NoNewline
        Write-Host ('{0,-10}' -f $s.Status) -ForegroundColor $color -NoNewline
        Write-Host (' inicio: {0}' -f $s.StartMode)
    }
    $procs = @(Get-Process -Name 'snort' -ErrorAction SilentlyContinue)
    Write-Host ('  Procesos snort.exe: {0}' -f $procs.Count)
}

function Invoke-ServiceOption {
    Write-Title 'SERVICIO SNORT IDS'
    Show-ServiceBrief
    if ($script:NonInteractive) { return }
    Write-Host ''
    Write-Host '  1) Iniciar SnortIDS'
    Write-Host '  2) Detener SnortIDS'
    Write-Host '  3) Reiniciar SnortIDS'
    Write-Host '  4) Volver'
    $sel = Read-Host '  Elige [4]'
    $done = $false
    try {
        if ($sel -eq '1') { Start-Service -Name 'SnortIDS'; $done = $true }
        elseif ($sel -eq '2') { Stop-Service -Name 'SnortIDS' -Force; $done = $true }
        elseif ($sel -eq '3') { Restart-Service -Name 'SnortIDS' -Force; $done = $true }
    } catch {
        Write-Host ('  Error: {0}' -f $_.Exception.Message) -ForegroundColor Red
        return
    }
    if ($done) {
        Start-Sleep -Seconds 4
        Write-Host ''
        Write-Host '  Estado tras la operacion:' -ForegroundColor Cyan
        Show-ServiceBrief
    }
}

# =====================================================================
# Bloque 7: rotacion de logs
# =====================================================================

function Invoke-RotateOption {
    Write-Title 'ROTACION DE LOGS DE SNORT'
    if (Test-Path -LiteralPath $script:AlertFile) {
        $fi = Get-Item -LiteralPath $script:AlertFile
        Write-Host ('  alert.ids actual: {0} | modificado {1}' -f (Format-Size $fi.Length), $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
    } else {
        Write-Host '  alert.ids: no existe.'
    }
    Write-Sub 'Archivos comprimidos de alertas (log\archive)'
    if (Test-Path -LiteralPath $script:ArchiveDir) {
        $archives = @(Get-ChildItem -LiteralPath $script:ArchiveDir -Filter 'alert-*.zip' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
        if ($archives.Count -eq 0) { Write-Host '  Sin archivos comprimidos.' }
        foreach ($a in @($archives | Select-Object -First 8)) {
            Write-Host ('  {0,-34} {1,10}  {2}' -f $a.Name, (Format-Size $a.Length), $a.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
        }
        if ($archives.Count -gt 8) { Write-Host ('  ... total {0} archivos' -f $archives.Count) -ForegroundColor Gray }
    } else {
        Write-Host '  El directorio archive no existe todavia.'
    }
    Write-Sub 'Capturas binarias snort.log.*'
    $pktLogs = @(Get-ChildItem -LiteralPath $script:LogDir -Filter 'snort.log.*' -File -ErrorAction SilentlyContinue)
    $pktBytes = 0
    foreach ($pl in $pktLogs) { $pktBytes += $pl.Length }
    Write-Host ('  Ficheros: {0} | tamano total: {1}' -f $pktLogs.Count, (Format-Size $pktBytes))
    if ($script:NonInteractive) { return }
    Write-Host ''
    $resp = Read-Host '  Rotar ahora alert.ids y limpiar capturas antiguas? (s/N)'
    if ($resp -match '^[sS]') {
        $rot = Join-Path $script:SnortBase 'snort-logrotate.ps1'
        if (-not (Test-Path -LiteralPath $rot)) { Write-Host ('  No existe {0}' -f $rot) -ForegroundColor Red; return }
        Write-Host ''
        $code = Invoke-ChildPowerShell -ScriptPath $rot -ScriptArguments @('-Force')
        if ($code -eq 0) { Write-Host '  Rotacion completada.' -ForegroundColor Green }
        else { Write-Host ('  La rotacion termino con codigo {0}.' -f $code) -ForegroundColor Yellow }
    } else {
        Write-Host '  Rotacion cancelada.'
    }
}

# =====================================================================
# Bloque 8: notificaciones ntfy
# =====================================================================

function Invoke-NotifyOption {
    Write-Title 'NOTIFICACIONES NTFY DE SNORT'
    $tasks = @(Get-TaskRows -Filter 'Snort_Notify_Watcher')
    foreach ($t in $tasks) {
        Write-Host ('  Tarea Snort_Notify_Watcher: {0} | ultima ejecucion {1} | resultado {2}' -f $t.State, $t.LastRun, $t.Result)
    }
    $envFile = Join-Path $script:SnortBase 'etc\notify.env'
    Write-Host ('  Topic cifrado (notify.env): {0}' -f (Test-Path -LiteralPath $envFile))
    Write-Sub 'Ultimas lineas de snort-notify.log'
    if (Test-Path -LiteralPath $script:NotifyLog) {
        foreach ($l in @(Get-Content -LiteralPath $script:NotifyLog -Tail 6 -ErrorAction SilentlyContinue)) { Write-Host ('  ' + $l) }
    } else {
        Write-Host '  Registro del notificador no encontrado.'
    }
    if ($script:NonInteractive) { return }
    $notify = Join-Path $script:SnortBase 'snort-notify.ps1'
    if (-not (Test-Path -LiteralPath $notify)) { Write-Host ('  No existe {0}' -f $notify) -ForegroundColor Red; return }
    Write-Host ''
    Write-Host '  1) Enviar push de prueba (-Test)'
    Write-Host '  2) Ver topic actual (-ShowTopic)'
    Write-Host '  3) Rotar topic (-RotateTopic)'
    Write-Host '  4) Volver'
    $sel = Read-Host '  Elige [4]'
    if ($sel -eq '1') { Write-Host ''; $null = Invoke-ChildPowerShell -ScriptPath $notify -ScriptArguments @('-Test'); Write-Host ''; $c1 = Read-Host '  Pulsa Enter para continuar' }
    elseif ($sel -eq '2') { Write-Host ''; $null = Invoke-ChildPowerShell -ScriptPath $notify -ScriptArguments @('-ShowTopic'); Write-Host ''; $c2 = Read-Host '  Pulsa Enter para continuar' }
    elseif ($sel -eq '3') {
        $conf = Read-Host '  Rotar el topic invalida las suscripciones actuales en ntfy. Continuar? (s/N)'
        if ($conf -match '^[sS]') { Write-Host ''; $null = Invoke-ChildPowerShell -ScriptPath $notify -ScriptArguments @('-RotateTopic'); Write-Host ''; $c3 = Read-Host '  Pulsa Enter para continuar' }
    }
}

# =====================================================================
# Bloque 9: diagnostico de red, Npcap y The Fortress (opcional)
# =====================================================================

function Show-Diagnostics {
    Write-Title 'DIAGNOSTICO DE RED, NPCAP Y SALUD DE SNORT'
    Write-Sub 'Npcap (HKLM\SOFTWARE\WOW6432Node\Npcap)'
    $np = Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Npcap' -ErrorAction SilentlyContinue
    if ($np) {
        foreach ($k in @('AdminOnly', 'LoopbackSupport', 'Dot11Support')) {
            $val = '(no definido)'
            if ($np.PSObject.Properties.Name -contains $k) { $val = [string]$np.$k }
            Write-Host ('  {0,-18} = {1}' -f $k, $val)
        }
    } else {
        Write-Host '  Clave de Npcap no encontrada en el registro.' -ForegroundColor Yellow
    }
    Write-Sub 'Red activa'
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
    if ($route) {
        $ad = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1
        $ip = Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($ad) { Write-Host ('  Adaptador: {0} | {1}' -f $ad.Name, $ad.InterfaceDescription) }
        if ($ip) { Write-Host ('  IP local : {0}/{1} | gateway {2}' -f $ip.IPAddress, $ip.PrefixLength, $route.NextHop) }
        if ($ad) { Write-Host ('  Interfaz NPF esperada: \Device\NPF_{0}' -f $ad.InterfaceGuid) }
    } else {
        Write-Host '  Sin ruta por defecto.' -ForegroundColor Yellow
    }
    Write-Sub 'Interfaces NPF visibles para Snort (snort -W)'
    $snortExe = Join-Path $script:SnortBase 'bin\snort.exe'
    if (Test-Path -LiteralPath $snortExe) {
        Push-Location (Join-Path $script:SnortBase 'bin')
        try {
            $wOut = (& cmd /c 'snort.exe -W 2>&1' | Out-String)
            foreach ($l in ($wOut -split "`r?`n")) {
                if ($l -match 'NPF_\{|NPF_Loopback|Index\s+Sensor') { Write-Host ('  ' + $l.Trim()) }
            }
        } finally {
            Pop-Location
        }
    } else {
        Write-Host ('  No existe {0}' -f $snortExe) -ForegroundColor Red
    }
    Write-Sub 'Servicio SnortIDS'
    $svc = Get-SvcState -Name 'SnortIDS'
    Write-Host ('  Estado: {0} | inicio: {1} | cuenta: {2}' -f $svc.Status, $svc.StartMode, $svc.StartName)
    Write-Host ('  Linea: {0}' -f $svc.PathName)
    Write-Sub 'Vigilancia Snort_Health (ultimas 5 lineas de snort-health.log)'
    $hl = Join-Path $script:LogDir 'snort-health.log'
    if (Test-Path -LiteralPath $hl) {
        foreach ($l in @(Get-Content -LiteralPath $hl -Tail 5 -ErrorAction SilentlyContinue)) { Write-Host ('  ' + $l) }
    } else {
        Write-Host '  snort-health.log aun no existe (la tarea se ejecuta cada 5 min).'
    }
    Write-Sub 'The Fortress'
    if ($script:FortressPresent) {
        Write-Host '  Detectado: modo conjunto (AdGuard Home + Tor + GoodbyeDPI).'
        Write-Host '  Usa las opciones 2 y 3 de este menu para integridad SHA-256 y test_fortress.ps1.'
    } else {
        Write-Host '  No detectado: modo autonomo (solo Snort + Npcap).'
    }
}

function Invoke-IntegrityOption {
    Write-Title 'DIAGNOSTICO DEL SISTEMA Y THE FORTRESS (OPCIONAL)'
    $mode = '1'
    if (-not $script:NonInteractive) {
        Write-Host ('  Modo actual: {0}' -f $script:ModeLabel)
        Write-Host '  1) Diagnostico de red, Npcap y salud de Snort'
        Write-Host '  2) Integridad SHA-256 de AdGuard Home (solo The Fortress)'
        Write-Host '  3) Suite test_fortress.ps1 (solo The Fortress)'
        Write-Host '  4) Volver'
        $mode = Read-Host '  Elige [1]'
        if ([string]::IsNullOrWhiteSpace($mode)) { $mode = '1' }
        if ($mode -eq '4') { return }
    }
    if ($mode -eq '1') {
        Show-Diagnostics
        return
    }
    if ($mode -eq '2' -or $mode -eq '3') {
        if (-not $script:FortressPresent) {
            Write-Host '  The Fortress no esta instalado (modo autonomo): esta opcion no aplica.' -ForegroundColor Yellow
            return
        }
    }
    if ($mode -eq '2') {
        $integrity = Join-Path $script:AdGuardDir 'integrity-check.ps1'
        if (-not (Test-Path -LiteralPath $integrity)) { Write-Host ('  No existe {0}' -f $integrity) -ForegroundColor Red; return }
        Write-Host ''
        Write-Host '  Ejecutando integrity-check.ps1 -Verify...' -ForegroundColor Cyan
        $c = Invoke-ChildPowerShell -ScriptPath $integrity -ScriptArguments @('-Verify')
        if ($c -ne 0) { $script:LastExit = $c }
        Write-Host ('  Resultado integridad: codigo {0}' -f $c)
    }
    if ($mode -eq '3') {
        $suite = Find-FortressScript -Name 'test_fortress.ps1'
        if (-not $suite) { Write-Host '  No se encontro test_fortress.ps1.' -ForegroundColor Red; return }
        Write-Host ''
        Write-Host '  Ejecutando test_fortress.ps1...' -ForegroundColor Cyan
        $c = Invoke-ChildPowerShell -ScriptPath $suite -ScriptArguments @()
        if ($c -ne 0) { $script:LastExit = $c }
        Write-Host ('  Resultado suite: codigo {0}' -f $c)
    }
}

# =====================================================================
# Bloque 10: informe completo
# =====================================================================

function New-Report {
    Write-Title 'INFORME COMPLETO DE SNORT'
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $path = Join-Path $script:LogDir ('informe-snort-{0}.txt' -f $stamp)
    $sb = New-Object System.Collections.Generic.List[string]
    $sb.Add('INFORME SNORT IDS - SNORT FORTRESS')
    $sb.Add(('Generado: {0}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
    $sb.Add(('Modo: {0}' -f $script:ModeLabel))
    $sb.Add('')
    $sb.Add('== 1. ESTADO GENERAL ==')
    foreach ($l in @(Get-StatusReport)) { $sb.Add($l) }
    $sb.Add('')
    $sb.Add('== 2. ALERTAS ==')
    $alerts = @(Get-Alerts)
    $sb.Add(('Alertas analizadas (ultimas 5000 lineas de alert.ids): {0}' -f $alerts.Count))
    $groups = @($alerts | Group-Object -Property Sid | Sort-Object Count -Descending)
    $rules = @{}
    foreach ($r in @(Get-Rules)) { $rules[$r.Sid] = $r.Msg }
    $sb.Add('Resumen por SID:')
    $shown = 0
    foreach ($g in $groups) {
        if ($shown -ge 30) { break }
        $last = $g.Group[$g.Group.Count - 1]
        $desc = $last.Msg
        if ($rules.ContainsKey($g.Name) -and $rules[$g.Name] -ne $desc) { $desc = $rules[$g.Name] }
        $sb.Add(('  {0}  x{1,-5}  ultima {2}  {3}' -f ([string]$g.Name).PadRight(8), $g.Count, $last.Time, $desc))
        $shown++
    }
    $sb.Add('Ultimas 20 alertas:')
    foreach ($a in @($alerts | Select-Object -Last 20)) {
        $sb.Add(('  {0}  [1:{1}:{2}] {3} {4} -> {5} | {6}' -f $a.Time, $a.Sid, $a.Rev, $a.Proto, $a.Src, $a.Dst, $a.Msg))
    }
    $sb.Add('')
    $sb.Add('== 3. REGLAS LOCALES ==')
    foreach ($r in @(Get-Rules)) {
        $sb.Add(('  [{0}] rev {1} {2} ({3}) {4}' -f $r.Sid, $r.Rev, $r.Proto, $r.Class, $r.Msg))
    }
    $sb.Add('')
    $sb.Add('== 4. FILTROS ANTI-RUIDO ==')
    foreach ($f in @(Get-Filters)) {
        $sb.Add(('  SID {0} tipo {1} por {2} max {3} cada {4} s' -f $f.Sid, $f.Type, $f.Track, $f.Count, $f.Seconds))
    }
    $sb.Add('')
    $sb.Add('== 5. CONFIGURACION ==')
    $vars = Get-ConfVars
    foreach ($k in @('HOME_NET', 'EXTERNAL_NET', 'LOCAL_IP', 'GATEWAY_IP')) {
        if ($vars.ContainsKey($k)) { $sb.Add(('  {0} = {1}' -f $k, $vars[$k])) }
    }
    if (Test-Path -LiteralPath $script:ConfFile) {
        foreach ($line in @(Get-Content -LiteralPath $script:ConfFile -ErrorAction SilentlyContinue)) {
            if ($line -match '^config\s+(checksum_mode|logdir|detection|event_queue|paf_max)') { $sb.Add('  ' + $line.Trim()) }
            if ($line -match '^include\s+') { $sb.Add('  ' + $line.Trim()) }
        }
    }
    $sb.Add(('  Preprocesadores: {0}' -f ((@(Get-Preprocessors)) -join ', ')))
    $svc = Get-SvcState -Name 'SnortIDS'
    $sb.Add(('  Servicio: {0} | inicio: {1} | cuenta: {2}' -f $svc.Status, $svc.StartMode, $svc.StartName))
    $sb.Add(('  Linea de servicio: {0}' -f $svc.PathName))
    $sb.Add('')
    $sb.Add('== 6. TAREAS PROGRAMADAS ==')
    foreach ($t in @(Get-TaskRows -Filter 'Snort_*')) {
        $sb.Add(('  {0,-20} {1,-10} ultima {2}  resultado {3}  proxima {4}' -f $t.Name, $t.State, $t.LastRun, $t.Result, $t.NextRun))
    }
    if ($script:FortressPresent) {
        foreach ($t in @(Get-TaskRows -Filter 'AdGuardHome_Fortress_*')) {
            $sb.Add(('  {0,-32} {1,-10} ultima {2}  resultado {3}' -f $t.Name, $t.State, $t.LastRun, $t.Result))
        }
    } else {
        $sb.Add('  The Fortress no instalado (modo autonomo).')
    }
    $sb.Add('')
    $sb.Add('== 7. NOTIFICACIONES ==')
    if (Test-Path -LiteralPath $script:NotifyLog) {
        foreach ($l in @(Get-Content -LiteralPath $script:NotifyLog -Tail 10 -ErrorAction SilentlyContinue)) { $sb.Add('  ' + $l) }
    } else {
        $sb.Add('  snort-notify.log no encontrado.')
    }
    $sb.Add('')
    $sb.Add('== 8. ARCHIVOS DE LOG ==')
    if (Test-Path -LiteralPath $script:ArchiveDir) {
        foreach ($a in @(Get-ChildItem -LiteralPath $script:ArchiveDir -Filter 'alert-*.zip' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 10)) {
            $sb.Add(('  {0} | {1} | {2}' -f $a.Name, (Format-Size $a.Length), $a.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))
        }
    }
    $pktLogs = @(Get-ChildItem -LiteralPath $script:LogDir -Filter 'snort.log.*' -File -ErrorAction SilentlyContinue)
    $pktBytes = 0
    foreach ($pl in $pktLogs) { $pktBytes += $pl.Length }
    $sb.Add(('  Capturas snort.log.*: {0} ficheros, {1}' -f $pktLogs.Count, (Format-Size $pktBytes)))
    Set-Content -LiteralPath $path -Value $sb -Encoding UTF8
    $fi = Get-Item -LiteralPath $path
    Write-Host ('  Informe generado: {0} ({1}, {2} lineas)' -f $fi.FullName, (Format-Size $fi.Length), $sb.Count) -ForegroundColor Green
}

# =====================================================================
# Bloque 11: tareas programadas
# =====================================================================

function Show-Tasks {
    Write-Title 'TAREAS PROGRAMADAS'
    Write-Sub 'Tareas de Snort'
    $snortTasks = @(Get-TaskRows -Filter 'Snort_*')
    if ($snortTasks.Count -eq 0) { Write-Host '  No hay tareas Snort_*.' }
    foreach ($t in $snortTasks) {
        Write-Host ('  {0,-20} {1,-9} ultima {2}  resultado {3}' -f $t.Name, $t.State, $t.LastRun, $t.Result)
        Write-Host ('      proxima ejecucion: {0}' -f $t.NextRun) -ForegroundColor Gray
    }
    Write-Sub 'Tareas de The Fortress (AdGuardHome_Fortress_*)'
    if (-not $script:FortressPresent) {
        Write-Host '  The Fortress no instalado (modo autonomo): no hay tareas AdGuardHome_Fortress_*.' -ForegroundColor Gray
        return
    }
    $fgTasks = @(Get-TaskRows -Filter 'AdGuardHome_Fortress_*')
    if ($fgTasks.Count -eq 0) { Write-Host '  No hay tareas AdGuardHome_Fortress_*.' }
    foreach ($t in $fgTasks) {
        Write-Host ('  {0,-36} {1,-9} ultima {2}  resultado {3}' -f $t.Name, $t.State, $t.LastRun, $t.Result)
        Write-Host ('      proxima ejecucion: {0}' -f $t.NextRun) -ForegroundColor Gray
    }
}

# =====================================================================
# Bloque 12: ayuda detallada
# =====================================================================

function Show-Help {
    Write-Title 'AYUDA DETALLADA DEL GESTOR DE SNORT'
    $help = @'
QUE HACE SNORT EN SNORT FORTRESS
  Snort 2.9.x Win64 inspecciona de forma pasiva el trafico del adaptador de red
  fisico mediante Npcap. No bloquea paquetes: detecta y escribe alertas.

DOS MODOS DE USO (la deteccion es automatica)
  A) AUTONOMO: solo Snort IDS + Npcap. No necesita AdGuard Home, Tor ni
     GoodbyeDPI. Los avisos ntfy salen por HTTPS directo (si hay Tor, usa Tor
     SOCKS5). La vigilancia la hace la tarea Snort_Health cada 5 minutos.
  B) CONJUNTO CON THE FORTRESS: si C:\AdGuardHome existe, Snort convive con
     AdGuard Home (DNS local), Tor y GoodbyeDPI (WinDivert). Los avisos salen
     por Tor SOCKS5, el watchdog de The Fortress supervisa SnortIDS y se
     comprueban integrity-check.ps1 y test_fortress.ps1.
  El mismo instalador y el mismo gestor sirven para los dos modos. No hace falta
  reinstalar Snort si The Fortress se instala despues.

FICHEROS IMPORTANTES
  C:\Snort\etc\snort.conf        configuracion (HOME_NET, LOCAL_IP, GATEWAY_IP, preprocesadores)
  C:\Snort\etc\threshold.conf    filtros anti-ruido (event_filter)
  C:\Snort\rules\local.rules     55 reglas locales (SID 1000001-1000112)
  C:\Snort\log\alert.ids         alertas en texto (una linea por alerta)
  C:\Snort\log\archive\          alertas rotadas y comprimidas (.zip)
  C:\Snort\log\notify\           estado y registro del notificador ntfy
  C:\Snort\etc\notify.env        topic ntfy cifrado con DPAPI
  C:\Snort\snort-notify.ps1      watcher que envia alertas push
  C:\Snort\snort-logrotate.ps1   rota alert.ids y limpia capturas snort.log.*
  C:\Snort\snort-health.ps1      vigilancia periodica y autorrecuperacion del servicio
  C:\Snort\snort-manager.ps1     este programa
  C:\Snort\verify_snort.ps1      verificador integral (23 checks autonomo / 28 con conjunto)

OPCIONES DEL MENU
  1) Estado general: modo de uso, servicios, proceso snort.exe (PID, inicio,
     CPU, memoria), tamano de alert.ids, alertas de las ultimas 24 h, ultima
     alerta, tareas Snort, watchdog o Snort_Health, ultimo aviso ntfy, archivos
     de rotacion, disco libre y variables de red.
  2) Alertas: resumen por SID (top 15 con contador y ultima vez) y las ultimas N
     alertas con hora, SID, revision, protocolo, origen y destino.
     Acepta -Lineas N para cambiar la cantidad y -Sid NNNNNNN para filtrar.
  3) Reglas: lista las 55 reglas locales (SID, revision, protocolo, mensaje),
     muestra los filtros anti-ruido event_filter y permite buscar una regla
     por SID con su linea completa, clase y filtro.
  4) Configuracion: variables de red, checksum_mode, logdir, detection,
     event_queue, includes, preprocesadores activos, datos del servicio,
     version del binario y estado de los ficheros clave.
  5) Verificacion: ejecuta verify_snort.ps1 (completa, sin ntfy, sin Loopback,
     con recuperacion o forzando modo autonomo con -Standalone).
     IMPORTANTE: no repitas la verificacion antes de 5 minutos; los
     event_filter limitan cada SID por origen y darian avisos.
  6) Servicio: ver estado, iniciar, detener o reiniciar SnortIDS.
  7) Rotacion: estado de alert.ids, archivos comprimidos y capturas
     snort.log.*; permite ejecutar snort-logrotate.ps1 -Force.
  8) Notificaciones: estado del watcher, ultimas lineas del registro, prueba
     de push ntfy, ver topic actual o rotar topic (cifrado DPAPI).
  9) Diagnostico: configuracion de Npcap (AdminOnly, LoopbackSupport), red
     activa, interfaces NPF visibles con snort -W, servicio, ultimas lineas de
     snort-health.log y, si The Fortress esta instalado, integridad SHA-256 y
     suite test_fortress.ps1.
 10) Informe: genera C:\Snort\log\informe-snort-FECHA.txt con estado, alertas,
     reglas, filtros, configuracion, tareas, notificaciones y logs.
 11) Tareas: tareas programadas Snort_* (y AdGuardHome_Fortress_* si existe
     The Fortress) con estado, ultima ejecucion, resultado y proxima ejecucion.
 12) Ayuda: esta guia.

QUE VIGILAN LAS REGLAS (55 en total)
  Base 2.2.3-2.2.6 (SID 1000001-1000081): fugas de DNS fuera del resolutor local
  y DNS-over-TLS (853), consultas facebook.com y pastebin.com, WPAD, mDNS/LLMNR,
  escaneos Nmap, SYN a puertos comunes, SSH y RDP, trafico ICMP, dominios de
  riesgo y acceso externo a puertos internos de The Fortress.
  Nota: en modo autonomo (sin AdGuard Home) las alertas 1000050/1000051 indican
  consultas DNS enviadas a servidores externos distintos del router y de la IP
  local; revisa ese trafico igualmente.
  Ampliacion 2.2.7 (SID 1000090-1000112):
    1000090  fuerza bruta SSH contra la maquina protegida (6 SYN en 60 s)
    1000091  fuerza bruta RDP contra la maquina protegida (6 SYN en 60 s)
    1000092  escaneo de puertos comunes a la maquina protegida (8 en 5 s)
    1000093  barrido SYN de puertos a la maquina protegida (25 en 10 s)
    1000094  flood ICMP contra la maquina protegida (20 en 5 s)
    1000095  intento de acceso remoto desde fuera de la LAN (21,22,23,445,3389)
    1000096  Telnet sin cifrar hacia Internet (23)
    1000097  FTP sin cifrar hacia Internet (21)
    1000098  conexion SMB (445) hacia Internet
    1000099  conexion RDP (3389) hacia Internet
    1000100  SSDP/UPnP hacia Internet (1900) fuera del multicast local
    1000101  conexion saliente a puerto de backdoor o C2 (1337,4444,4445,6667,31337)
    1000102  conexion entrante desde Internet a puerto de backdoor
    1000103  paquete ICMP grande hacia Internet (posible exfiltracion)
    1000104  conexion VNC (5900) hacia Internet
    1000105  User-Agent curl hacia Internet
    1000106  User-Agent wget hacia Internet
    1000107  User-Agent PowerShell hacia Internet
    1000108  User-Agent python-requests hacia Internet
    1000109  User-Agent Go-http-client hacia Internet
    1000110  descarga de ejecutable .exe por HTTP
    1000111  descarga de script .ps1 por HTTP
    1000112  descarga de script .bat por HTTP
  HOME_NET incluye la LAN, 127.0.0.1/32 y el multicast local 224.0.0.0/4 para no
  alertar del trafico SSDP/mDNS legitimo de la red.

FILTROS ANTI-RUIDO
  threshold.conf limita cada SID por origen (por ejemplo 1 alerta cada 60 o
  120 s). La deteccion sigue activa; solo se limita el registro y el push.
  Tras reiniciar SnortIDS los contadores vuelven a cero.

COMO ACTUAR ANTE UNA ALERTA
  1) Opcion 2 para ver la alerta y su SID; opcion 3 con ese SID para ver la regla.
  2) Revisa si el origen es la propia maquina, otro equipo de la LAN o Internet.
  3) Si es un equipo de la LAN, identifica el dispositivo y el proceso.
  4) Si es trafico hacia Internet no esperado, corta el proceso y revisa el equipo.
  5) El informe (opcion 10) guarda una copia para analisis posterior.

SOLUCION DE PROBLEMAS
  - SnortIDS detenido: opcion 6 -> iniciar; si falla, revisa servicio npcap y
    ejecuta opcion 5 (verificacion) para ver el detalle.
  - Sin alertas en una red tranquila: es normal; prueba con COMPROBAR_SNORT.cmd.
  - Sin notificaciones: opcion 8 para probar el push y ver el registro. En modo
    autonomo necesita salida HTTPS a ntfy.sh (o Tor si esta instalado).
  - Alertas duplicadas o ruido: revisa los filtros en la opcion 3/4.
  - Desinstalar: DESINSTALAR_SNORT.cmd (no toca Npcap ni The Fortress).
'@
    foreach ($l in ($help -split "`r?`n")) { Write-Host $l }
}

# =====================================================================
# Menu y despacho
# =====================================================================

function Show-Menu {
    $svc = Get-SvcState -Name 'SnortIDS'
    $svcColor = 'Red'
    if ($svc.Status -eq 'Running') { $svcColor = 'Green' }
    Write-Host ''
    Write-Sep '='
    Write-Host ('   SNORT FORTRESS {0} - GESTOR DE SNORT IDS 2.9.x' -f $script:Version) -ForegroundColor Cyan
    Write-Host ('   Modo: {0}' -f $script:ModeLabel) -ForegroundColor Cyan
    Write-Host '   Servicio SnortIDS: ' -NoNewline
    Write-Host ('{0,-10}' -f $svc.Status) -ForegroundColor $svcColor -NoNewline
    Write-Host (' | reglas: {0} | filtros: {1}' -f @(Get-Rules).Count, @(Get-Filters).Count)
    Write-Sep '='
    Write-Host '   1) Estado general y salud del IDS'
    Write-Host '   2) Alertas recientes y resumen por SID'
    Write-Host '   3) Reglas locales, filtros y busqueda por SID'
    Write-Host '   4) Configuracion actual (snort.conf y servicio)'
    Write-Host '   5) Verificacion integral (verify_snort.ps1)'
    Write-Host '   6) Servicio SnortIDS: iniciar, detener, reiniciar'
    Write-Host '   7) Rotacion de logs y archivos'
    Write-Host '   8) Notificaciones ntfy: prueba, topic'
    Write-Host '   9) Diagnostico de red, Npcap y sistema (e integridad si hay Fortress)'
    Write-Host '  10) Generar informe completo en C:\Snort\log'
    Write-Host '  11) Tareas programadas'
    Write-Host '  12) Ayuda detallada'
    Write-Host '   0) Salir'
    Write-Sep '-'
}

function Invoke-MenuOption {
    param([string]$Choice)
    switch ($Choice) {
        '1' { Show-Status }
        '2' {
            $n = $script:LineasParam
            if (-not $script:NonInteractive) {
                $inp = Read-Host ('  Numero de alertas a mostrar [{0}]' -f $n)
                if ($inp -match '^\d+$') { $n = [int]$inp }
            }
            Show-Alerts -Count $n -OnlySid $script:SidParam
        }
        '3' {
            $s = $script:SidParam
            if (-not $script:NonInteractive -and $s -eq '') {
                $s = Read-Host '  Buscar SID (Enter para listar todas las reglas)'
                if ($null -eq $s) { $s = '' }
            }
            Show-Rules -OnlySid $s.Trim()
        }
        '4' { Show-Config }
        '5' { Invoke-VerifyOption }
        '6' { Invoke-ServiceOption }
        '7' { Invoke-RotateOption }
        '8' { Invoke-NotifyOption }
        '9' { Invoke-IntegrityOption }
        '10' { New-Report }
        '11' { Show-Tasks }
        '12' { Show-Help }
        default { Write-Host ('  Opcion no valida: {0}' -f $Choice) -ForegroundColor Yellow }
    }
}

# --- Arranque ---
try {
    if ($Opcion -ne '') {
        $script:NonInteractive = $true
        $valid = @('1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12')
        if ($valid -notcontains $Opcion) {
            Write-Host ('Opcion no valida: {0}. Usa un numero del 1 al 12.' -f $Opcion) -ForegroundColor Red
            exit 2
        }
        Invoke-MenuOption -Choice $Opcion
        if ($script:LastExit -ne 0) { exit $script:LastExit }
        exit 0
    }
    while ($true) {
        Show-Menu
        $choice = Read-Host '  Elige una opcion'
        if ($null -eq $choice) { break }
        $choice = ([string]$choice).Trim()
        if ($choice -eq '0' -or $choice -eq 'q' -or $choice -eq 'Q') { break }
        if ($choice -eq '') { continue }
        try {
            Invoke-MenuOption -Choice $choice
        } catch {
            Write-Host ('  Error: {0}' -f $_.Exception.Message) -ForegroundColor Red
        }
        Write-Host ''
        $null = Read-Host '  Pulsa Enter para continuar'
    }
    Write-Host ''
    Write-Host '  Hasta luego.' -ForegroundColor Cyan
} catch {
    Write-Host ('ERROR: {0}' -f $_.Exception.Message) -ForegroundColor Red
    exit 1
}
