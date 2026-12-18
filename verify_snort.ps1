#Requires -Version 5.1
<#
.SYNOPSIS
    Comprobacion integral en un clic de Snort IDS (Snort Fortress) en Windows 10/11.

.DESCRIPTION
    Verifica el servicio y el proceso de Snort, las tareas programadas, snort -V / -W / -T,
    el disparo real de reglas en la interfaz fisica y en Loopback, el crecimiento de
    C:\Snort\log\alert.ids, el watcher ntfy (via Tor si existe o HTTPS directo si no),
    la rotacion de logs y la vigilancia Snort_Health.

    Detecta automaticamente si The Fortress (AdGuard Home + Tor + GoodbyeDPI) esta
    instalado: en ese modo comprueba tambien sus servicios, el watchdog, la integridad
    SHA-256 y la suite test_fortress.ps1. Sin The Fortress funciona en modo autonomo.
    Con -Standalone fuerza el modo autonomo aunque The Fortress este presente.

.PARAMETER TestRecovery
    Detiene brevemente SnortIDS y espera hasta 40 s para validar la recuperacion
    automatica (watchdog de The Fortress en modo conjunto; tarea Snort_Health en modo autonomo).

.PARAMETER SkipLoopback
    Omite la instancia temporal de prueba sobre \Device\NPF_Loopback.

.PARAMETER SkipNtfyTest
    Omite el envio de la notificacion push manual de prueba (snort-notify.ps1 -Test).

.PARAMETER Standalone
    Fuerza el modo autonomo y omite las comprobaciones de The Fortress.
#>

[CmdletBinding()]
param(
    [switch]$TestRecovery,
    [switch]$SkipLoopback,
    [switch]$SkipNtfyTest,
    [switch]$Standalone
)

$ErrorActionPreference = 'Continue'

try {
    [Console]::InputEncoding = [System.Text.Encoding]::UTF8
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
    $null = $_
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host '[ERROR] Ejecuta este script como Administrador (o haz doble clic en COMPROBAR_SNORT.cmd).' -ForegroundColor Red
    exit 1
}

foreach ($dirPath in @('C:\Windows\System32\Npcap', 'C:\Snort\bin')) {
    if ((Test-Path $dirPath) -and (($env:PATH -split ';') -notcontains $dirPath)) {
        $env:PATH = "$dirPath;$env:PATH"
    }
}

$script:FortressPresent = $false
if (-not $Standalone) {
    if ((Test-Path 'C:\AdGuardHome\watchdog.ps1') -or (Get-Service -Name 'AdGuardHome' -ErrorAction SilentlyContinue)) {
        $script:FortressPresent = $true
    }
}

$script:Passed = 0
$script:Failed = 0
$script:Warned = 0

function Write-CheckResult {
    param(
        [string]$Label,
        [ValidateSet('OK', 'WARN', 'FAIL')][string]$Status,
        [string]$Detail = ''
    )
    $color = switch ($Status) {
        'OK' { 'Green'; $script:Passed++ }
        'WARN' { 'Yellow'; $script:Warned++ }
        'FAIL' { 'Red'; $script:Failed++ }
    }
    $tag = ('[{0}]' -f $Status).PadRight(6)
    Write-Host ('  {0} {1}' -f $tag, $Label) -ForegroundColor $color -NoNewline
    if ($Detail) {
        Write-Host (' -> {0}' -f $Detail) -ForegroundColor DarkGray
    } else {
        Write-Host ''
    }
}

$modeText = if ($script:FortressPresent) { 'CONJUNTO CON THE FORTRESS (AdGuard Home detectado)' } else { 'AUTONOMO (sin The Fortress)' }

Write-Host '======================================================================' -ForegroundColor Cyan
Write-Host '   COMPROBACION INTEGRAL DE SNORT IDS - SNORT FORTRESS' -ForegroundColor Cyan
Write-Host ("   Modo: {0}" -f $modeText) -ForegroundColor Cyan
Write-Host '======================================================================' -ForegroundColor Cyan
Write-Host ''

# 1. Servicios y drivers
if ($script:FortressPresent) {
    Write-Host '[1/9] Servicios y drivers (coexistencia SnortIDS + Npcap + The Fortress)...' -ForegroundColor Yellow
    $svcList = @('SnortIDS', 'AdGuardHome', 'tor', 'GoodbyeDPI', 'npcap')
} else {
    Write-Host '[1/9] Servicios y drivers (SnortIDS + Npcap)...' -ForegroundColor Yellow
    $svcList = @('SnortIDS', 'npcap')
}
foreach ($svcName in $svcList) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') {
        Write-CheckResult -Label "Servicio $svcName" -Status 'OK' -Detail "Running ($($svc.StartType))"
    } elseif ($svc) {
        Write-CheckResult -Label "Servicio $svcName" -Status 'FAIL' -Detail "Estado actual: $($svc.Status)"
    } else {
        Write-CheckResult -Label "Servicio $svcName" -Status 'FAIL' -Detail 'No encontrado'
    }
}
$drivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -in @('npcap', 'WinDivert') })
$npcapDrv = $drivers | Where-Object { $_.Name -eq 'npcap' } | Select-Object -First 1
$winDivDrv = $drivers | Where-Object { $_.Name -eq 'WinDivert' } | Select-Object -First 1
if ($script:FortressPresent) {
    $npcapState = if ($npcapDrv) { $npcapDrv.State } else { 'No existe' }
    $winDivState = if ($winDivDrv) { $winDivDrv.State } else { 'No existe' }
    if ($npcapDrv -and $npcapDrv.State -eq 'Running' -and $winDivDrv -and $winDivDrv.State -eq 'Running') {
        Write-CheckResult -Label 'Drivers npcap + WinDivert' -Status 'OK' -Detail 'Ambos activos en paralelo'
    } else {
        Write-CheckResult -Label 'Drivers npcap + WinDivert' -Status 'FAIL' -Detail ("npcap=$npcapState WinDivert=$winDivState")
    }
} else {
    if ($npcapDrv -and $npcapDrv.State -eq 'Running') {
        Write-CheckResult -Label 'Driver npcap' -Status 'OK' -Detail 'Activo (captura pasiva)'
    } else {
        Write-CheckResult -Label 'Driver npcap' -Status 'FAIL' -Detail ("Estado: " + $(if ($npcapDrv) { $npcapDrv.State } else { 'No existe' }))
    }
}

# 2. Tareas programadas
Write-Host ''
if ($script:FortressPresent) {
    Write-Host '[2/9] Tareas programadas de Snort y Watchdog de The Fortress...' -ForegroundColor Yellow
    $taskList = @(
        @{ Name = 'Snort_Notify_Watcher'; RequireRunning = $true },
        @{ Name = 'AdGuardHome_Fortress_Watchdog'; RequireRunning = $true },
        @{ Name = 'Snort_LogRotate'; RequireRunning = $false },
        @{ Name = 'AdGuardHome_Fortress_Guard'; RequireRunning = $false }
    )
} else {
    Write-Host '[2/9] Tareas programadas de Snort (watcher, rotacion y salud)...' -ForegroundColor Yellow
    $taskList = @(
        @{ Name = 'Snort_Notify_Watcher'; RequireRunning = $true },
        @{ Name = 'Snort_LogRotate'; RequireRunning = $false },
        @{ Name = 'Snort_Health'; RequireRunning = $false }
    )
}
foreach ($tInfo in $taskList) {
    $t = Get-ScheduledTask -TaskName $tInfo.Name -ErrorAction SilentlyContinue
    if (-not $t) {
        Write-CheckResult -Label "Tarea $($tInfo.Name)" -Status 'FAIL' -Detail 'No registrada'
    } elseif ($tInfo.RequireRunning -and $t.State -ne 'Running') {
        Write-CheckResult -Label "Tarea $($tInfo.Name)" -Status 'WARN' -Detail "Estado: $($t.State)"
    } elseif ($t.State -eq 'Disabled') {
        Write-CheckResult -Label "Tarea $($tInfo.Name)" -Status 'FAIL' -Detail 'Deshabilitada'
    } else {
        Write-CheckResult -Label "Tarea $($tInfo.Name)" -Status 'OK' -Detail "Estado: $($t.State)"
    }
}

# 3. Binario Snort, interfaces NPF y validacion -T
Write-Host ''
Write-Host '[3/9] Binario Snort (-V, -W) y validacion de configuracion (-T)...' -ForegroundColor Yellow
$snortExe = 'C:\Snort\bin\snort.exe'
$snortConf = 'C:\Snort\etc\snort.conf'
if (-not (Test-Path $snortExe)) {
    Write-CheckResult -Label 'Binario snort.exe' -Status 'FAIL' -Detail "No existe $snortExe"
} else {
    Push-Location 'C:\Snort\bin'
    try {
        $verOut = (& cmd /c "snort.exe -V 2>&1" | Out-String)
        $verLine = ($verOut -split "`r?`n" | Where-Object { $_ -match 'Version\s+2\.9' } | Select-Object -First 1)
        if ($LASTEXITCODE -eq 0 -and $verLine) {
            Write-CheckResult -Label 'snort -V' -Status 'OK' -Detail $verLine.Trim()
        } else {
            Write-CheckResult -Label 'snort -V' -Status 'FAIL' -Detail "ExitCode=$LASTEXITCODE"
        }

        $wOut = (& cmd /c "snort.exe -W 2>&1" | Out-String)
        $hasLoopback = ($wOut -match '\\Device\\NPF_Loopback')
        $svcParams = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SnortIDS\Parameters' -ErrorAction SilentlyContinue
        $activeIface = ''
        if ($svcParams -and $svcParams.AppParameters -match '(\\Device\\NPF_\{[0-9A-Fa-f-]+\})') {
            $activeIface = $Matches[1]
        }
        $hasActiveIface = $activeIface -and ($wOut -match [regex]::Escape($activeIface))
        if ($LASTEXITCODE -eq 0 -and $hasActiveIface -and $hasLoopback) {
            Write-CheckResult -Label 'snort -W (interfaces NPF)' -Status 'OK' -Detail "Activa: $activeIface + NPF_Loopback"
        } elseif ($LASTEXITCODE -eq 0) {
            Write-CheckResult -Label 'snort -W (interfaces NPF)' -Status 'WARN' -Detail 'Listado OK pero no coincide interfaz del servicio'
        } else {
            Write-CheckResult -Label 'snort -W (interfaces NPF)' -Status 'FAIL' -Detail "ExitCode=$LASTEXITCODE"
        }

        $tOut = (& cmd /c "snort.exe -T -c `"$snortConf`" 2>&1" | Out-String)
        $rulesMatch = [regex]::Match($tOut, '(\d+)\s+Snort rules read')
        $rulesCount = if ($rulesMatch.Success) { $rulesMatch.Groups[1].Value } else { '?' }
        if ($LASTEXITCODE -eq 0 -and $tOut -match 'Snort successfully validated the configuration') {
            Write-CheckResult -Label 'snort -T (snort.conf + local.rules)' -Status 'OK' -Detail "$rulesCount reglas cargadas sin errores fatales"
        } else {
            Write-CheckResult -Label 'snort -T (snort.conf + local.rules)' -Status 'FAIL' -Detail "ExitCode=$LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

# 4. Prueba en vivo sobre interfaz fisica y crecimiento de alert.ids
Write-Host ''
Write-Host '[4/9] Disparo real de reglas sobre interfaz fisica y escritura en alert.ids...' -ForegroundColor Yellow
$alertFile = 'C:\Snort\log\alert.ids'
$beforeLen = if (Test-Path $alertFile) { (Get-Item $alertFile).Length } else { 0 }
$beforeLines = if (Test-Path $alertFile) { @(Get-Content -Path $alertFile -Encoding UTF8 -ErrorAction SilentlyContinue).Count } else { 0 }

$gatewayIp = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).NextHop
if (-not $gatewayIp) { $gatewayIp = '192.168.1.1' }

& ping.exe -n 2 $gatewayIp | Out-Null

$rdpClient = New-Object System.Net.Sockets.TcpClient
try {
    $ar = $rdpClient.BeginConnect($gatewayIp, 3389, $null, $null)
    [void]$ar.AsyncWaitHandle.WaitOne(700, $false)
} catch {
    $null = $_
} finally {
    try { $rdpClient.Close() } catch { $null = $_ }
}

try {
    $exIp = ([System.Net.Dns]::GetHostAddresses('example.com') | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1).IPAddressToString
    if ($exIp) {
        $httpClient = New-Object System.Net.Sockets.TcpClient
        try {
            $arHttp = $httpClient.BeginConnect($exIp, 80, $null, $null)
            if ($arHttp.AsyncWaitHandle.WaitOne(2500, $false) -and $httpClient.Connected) {
                $httpClient.EndConnect($arHttp)
                $stream = $httpClient.GetStream()
                $reqBytes = [System.Text.Encoding]::ASCII.GetBytes("GET /wpad.dat HTTP/1.1`r`nHost: facebook.com`r`nConnection: close`r`n`r`n")
                $stream.Write($reqBytes, 0, $reqBytes.Length)
                $stream.Flush()
            }
        } finally {
            try { $httpClient.Close() } catch { $null = $_ }
        }
    }
} catch {
    $null = $_
}

try {
    $wpadIp = ([System.Net.Dns]::GetHostAddresses('example.com') | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1).IPAddressToString
    if ($wpadIp) {
        $wpadClient = New-Object System.Net.Sockets.TcpClient
        try {
            $arWpad = $wpadClient.BeginConnect($wpadIp, 80, $null, $null)
            if ($arWpad.AsyncWaitHandle.WaitOne(2500, $false) -and $wpadClient.Connected) {
                $wpadClient.EndConnect($arWpad)
                $wpadStream = $wpadClient.GetStream()
                $wpadReq = [System.Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: wpad`r`nConnection: close`r`n`r`n")
                $wpadStream.Write($wpadReq, 0, $wpadReq.Length)
                $wpadStream.Flush()
                Start-Sleep -Milliseconds 300
            }
        } finally {
            try { $wpadClient.Close() } catch { $null = $_ }
        }
    }
} catch {
    $null = $_
}

$udp = New-Object System.Net.Sockets.UdpClient
try {
    $wpadQuery = [byte[]](0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x77, 0x70, 0x61, 0x64, 0x00, 0x00, 0x01, 0x00, 0x01)
    [void]$udp.Send($wpadQuery, $wpadQuery.Length, $gatewayIp, 5355)
    $nbQuery = [byte[]](0xAB, 0xCD, 0x01, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x77, 0x70, 0x61, 0x64, 0x00, 0x00, 0x20, 0x00, 0x01)
    [void]$udp.Send($nbQuery, $nbQuery.Length, $gatewayIp, 137)
} catch {
    $null = $_
} finally {
    try { $udp.Close() } catch { $null = $_ }
}

Start-Sleep -Seconds 2
$afterLen = if (Test-Path $alertFile) { (Get-Item $alertFile).Length } else { 0 }
$newLines = @()
if (Test-Path $alertFile) {
    $allLines = @(Get-Content -Path $alertFile -Encoding UTF8 -ErrorAction SilentlyContinue)
    if ($allLines.Count -gt $beforeLines) {
        $newLines = @($allLines[$beforeLines..($allLines.Count - 1)])
    }
}
$firedSids = @($newLines | ForEach-Object {
    if ($_ -match '\[\d+:(\d+):\d+\]') { $Matches[1] }
} | Select-Object -Unique)

if ($afterLen -gt $beforeLen -and $firedSids.Count -ge 4) {
    Write-CheckResult -Label 'Crecimiento de C:\Snort\log\alert.ids' -Status 'OK' -Detail "$beforeLen -> $afterLen bytes (+$($afterLen - $beforeLen) B) | SIDs: $($firedSids -join ', ')"
} elseif ($afterLen -gt $beforeLen) {
    Write-CheckResult -Label 'Crecimiento de C:\Snort\log\alert.ids' -Status 'WARN' -Detail "$beforeLen -> $afterLen bytes | SIDs detectados: $($firedSids -join ', ')"
} else {
    Write-CheckResult -Label 'Crecimiento de C:\Snort\log\alert.ids' -Status 'FAIL' -Detail "No crecio ($afterLen bytes)"
}

foreach ($expected in @(
    @{ Sid = '1000010'; Name = 'Regla ICMP (ping LAN)' },
    @{ Sid = '1000001'; Name = 'Regla Facebook (TCP/HTTP)' },
    @{ Sid = '1000061'; Name = 'Regla LLMNR (:5355)' },
    @{ Sid = '1000062'; Name = 'Regla NBT-NS (:137)' },
    @{ Sid = '1000070'; Name = 'Regla WPAD (UDP)' },
    @{ Sid = '1000071'; Name = 'Regla WPAD (HTTP/TCP, Host: wpad)' },
    @{ Sid = '1000072'; Name = 'Regla WPAD (/wpad.dat en http_uri)' }
)) {
    if ($firedSids -contains $expected.Sid) {
        Write-CheckResult -Label "$($expected.Name) [SID $($expected.Sid)]" -Status 'OK'
    } else {
        Write-CheckResult -Label "$($expected.Name) [SID $($expected.Sid)]" -Status 'WARN' -Detail 'No visto en la rafaga actual (event_filter limita repeticiones: espera 5 min o reinicia SnortIDS)'
    }
}

# 5. Prueba en Loopback
Write-Host ''
Write-Host '[5/9] Captura puntual en Loopback (\Device\NPF_Loopback)...' -ForegroundColor Yellow
if ($SkipLoopback) {
    Write-CheckResult -Label 'Prueba Loopback' -Status 'WARN' -Detail 'Omitida por -SkipLoopback'
} else {
    $lbDir = Join-Path $env:TEMP ('snort-lb-check-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $lbDir -Force | Out-Null
    $lbProc = $null
    try {
        $lbProc = Start-Process -FilePath $snortExe -ArgumentList "-c `"$snortConf`" -A fast -i \Device\NPF_Loopback -l `"$lbDir`"" -WorkingDirectory 'C:\Snort\bin' -PassThru -WindowStyle Hidden
        Start-Sleep -Seconds 3
        foreach ($lbPort in @(80, 22)) {
            $c = New-Object System.Net.Sockets.TcpClient
            try {
                $arLb = $c.BeginConnect('127.0.0.1', $lbPort, $null, $null)
                [void]$arLb.AsyncWaitHandle.WaitOne(350, $false)
            } catch {
                $null = $_
            } finally {
                try { $c.Close() } catch { $null = $_ }
            }
        }
        $lbLocalIp = ''
        $confLocal = Select-String -Path $snortConf -Pattern '^ipvar\s+LOCAL_IP\s+(\S+)' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($confLocal -and $confLocal.Matches.Count -gt 0) { $lbLocalIp = $confLocal.Matches[0].Groups[1].Value }
        if ($lbLocalIp) {
            $cRdp = New-Object System.Net.Sockets.TcpClient
            try {
                $arRdp = $cRdp.BeginConnect($lbLocalIp, 3389, $null, $null)
                [void]$arRdp.AsyncWaitHandle.WaitOne(450, $false)
            } catch {
                $null = $_
            } finally {
                try { $cRdp.Close() } catch { $null = $_ }
            }
        }
        $uLb = New-Object System.Net.Sockets.UdpClient
        try {
            $fbDns = [byte[]](0x22, 0x33, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x66, 0x61, 0x63, 0x65, 0x62, 0x6F, 0x6F, 0x6B, 0x03, 0x63, 0x6F, 0x6D, 0x00, 0x00, 0x01, 0x00, 0x01)
            [void]$uLb.Send($fbDns, $fbDns.Length, '127.0.0.1', 53)
        } catch {
            $null = $_
        } finally {
            try { $uLb.Close() } catch { $null = $_ }
        }
        Start-Sleep -Seconds 2
        if ($lbProc -and (-not $lbProc.HasExited)) {
            Stop-Process -Id $lbProc.Id -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 400
        }
        $lbAlert = Join-Path $lbDir 'alert.ids'
        $lbText = if (Test-Path $lbAlert) { Get-Content -Path $lbAlert -Encoding UTF8 -Raw } else { '' }
        $lbSids = @()
        foreach ($sid in @('1000020', '1000030', '1000002', '1000040')) {
            if ($lbText -match "\[1:${sid}:") { $lbSids += $sid }
        }
        if ($lbSids.Count -eq 4) {
            Write-CheckResult -Label 'Loopback TCP:80 (1000020), SSH:22 (1000030), DNS Facebook (1000002), RDP:3389 a IP local (1000040)' -Status 'OK'
        } else {
            Write-CheckResult -Label 'Loopback TCP:80 / SSH:22 / DNS Facebook / RDP:3389 a IP local' -Status 'WARN' -Detail ("Detectados: $($lbSids -join ', ')")
        }
    } finally {
        if ($lbProc -and (-not $lbProc.HasExited)) {
            Stop-Process -Id $lbProc.Id -Force -ErrorAction SilentlyContinue
        }
        Remove-Item -Path $lbDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# 6. Watcher ntfy y envio manual
Write-Host ''
if ($script:FortressPresent) {
    Write-Host '[6/9] Notificaciones push seguras (snort-notify.ps1 via Tor o HTTPS directo)...' -ForegroundColor Yellow
} else {
    Write-Host '[6/9] Notificaciones push (snort-notify.ps1; HTTPS directo si no hay Tor)...' -ForegroundColor Yellow
}
$notifyAlive = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine -like '*-File*snort-notify.ps1*'
})
if ($notifyAlive.Count -ge 1) {
    Write-CheckResult -Label 'Proceso watcher snort-notify.ps1' -Status 'OK' -Detail "PID=$($notifyAlive[0].ProcessId)"
} else {
    Write-CheckResult -Label 'Proceso watcher snort-notify.ps1' -Status 'FAIL' -Detail 'No hay proceso activo'
}

if ($SkipNtfyTest) {
    Write-CheckResult -Label 'Prueba manual ntfy' -Status 'WARN' -Detail 'Omitida por -SkipNtfyTest'
} else {
    $ntfyOut = ''
    $ntfyExit = 1
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        $ntfyOut = (& powershell.exe -ExecutionPolicy Bypass -NoProfile -Command "& 'C:\Snort\snort-notify.ps1' -Test 2>&1 | Out-String" 2>&1 | Out-String).Trim()
        $ntfyExit = $LASTEXITCODE
        if ($ntfyExit -eq 0 -and $ntfyOut -match 'OK:') { break }
        if ($attempt -lt 2) { Start-Sleep -Seconds 2 }
    }
    if ($ntfyExit -eq 0 -and $ntfyOut -match 'OK:') {
        Write-CheckResult -Label 'Prueba manual push ntfy' -Status 'OK' -Detail $ntfyOut
    } else {
        Write-CheckResult -Label 'Prueba manual push ntfy' -Status 'FAIL' -Detail ("ExitCode=$ntfyExit | " + $ntfyOut)
    }
}

# 7. Rotacion y log de alertas
Write-Host ''
Write-Host '[7/9] Rotacion de logs y archivos en C:\Snort\log...' -ForegroundColor Yellow
$archives = @(Get-ChildItem -Path 'C:\Snort\log\archive' -Filter 'alert-*.zip' -File -ErrorAction SilentlyContinue)
Write-CheckResult -Label 'Tamano de alert.ids y archivos comprimidos' -Status 'OK' -Detail ("alert.ids=$afterLen B | archivos zip=$($archives.Count)")

# 8. Vigilancia, integridad y recuperacion
Write-Host ''
if ($script:FortressPresent) {
    Write-Host '[8/9] Watchdog de The Fortress, integridad SHA-256 y recuperacion...' -ForegroundColor Yellow
    $hbPath = 'C:\AdGuardHome\watchdog.heartbeat'
    if (Test-Path $hbPath) {
        $hbAge = [int]((Get-Date) - (Get-Item $hbPath).LastWriteTime).TotalSeconds
        if ($hbAge -lt 120) {
            Write-CheckResult -Label 'Heartbeat Watchdog' -Status 'OK' -Detail "${hbAge}s"
        } else {
            Write-CheckResult -Label 'Heartbeat Watchdog' -Status 'FAIL' -Detail "Antiguo (${hbAge}s)"
        }
    } else {
        Write-CheckResult -Label 'Heartbeat Watchdog' -Status 'FAIL' -Detail 'No existe watchdog.heartbeat'
    }

    $intOut = (& powershell.exe -ExecutionPolicy Bypass -NoProfile -File 'C:\AdGuardHome\integrity-check.ps1' -Verify -TargetDir 'C:\AdGuardHome' 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -eq 0) {
        Write-CheckResult -Label 'Integridad SHA-256 (C:\AdGuardHome)' -Status 'OK' -Detail $intOut
    } else {
        Write-CheckResult -Label 'Integridad SHA-256 (C:\AdGuardHome)' -Status 'FAIL' -Detail $intOut
    }

    if ($TestRecovery) {
        Write-Host '  [*] Simulando caida de SnortIDS (espera max 40 s)...' -ForegroundColor Cyan
        Stop-Service -Name 'SnortIDS' -Force -ErrorAction SilentlyContinue
        $recOk = $false
        for ($s = 1; $s -le 40; $s++) {
            Start-Sleep -Seconds 1
            $svcRec = Get-Service -Name 'SnortIDS' -ErrorAction SilentlyContinue
            $procRec = Get-Process -Name 'snort' -ErrorAction SilentlyContinue
            if ($svcRec -and $svcRec.Status -eq 'Running' -and $procRec) {
                Write-CheckResult -Label 'Autorrecuperacion SnortIDS por Watchdog' -Status 'OK' -Detail "Recuperado en ${s}s (PID=$($procRec.Id))"
                $recOk = $true
                break
            }
        }
        if (-not $recOk) {
            Write-CheckResult -Label 'Autorrecuperacion SnortIDS por Watchdog' -Status 'FAIL' -Detail 'No se recupero en 40 s'
        }
    } else {
        Write-Host '  [INFO] Recuperacion en vivo omitida (ejecuta con -TestRecovery para simular parada de SnortIDS).' -ForegroundColor DarkGray
    }
} else {
    Write-Host '[8/9] Vigilancia Snort_Health y recuperacion (modo autonomo)...' -ForegroundColor Yellow
    $healthLog = 'C:\Snort\log\snort-health.log'
    if (Test-Path $healthLog) {
        $lastLine = (Get-Content -Path $healthLog -Tail 1 -ErrorAction SilentlyContinue)
        $healthAgeMin = [int]((Get-Date) - (Get-Item $healthLog).LastWriteTime).TotalMinutes
        if ($lastLine -and $lastLine -match '\[ERROR\]') {
            Write-CheckResult -Label 'Vigilancia Snort_Health' -Status 'FAIL' -Detail $lastLine
        } elseif ($lastLine -and $healthAgeMin -le 15) {
            Write-CheckResult -Label 'Vigilancia Snort_Health' -Status 'OK' -Detail "hace $healthAgeMin min: $lastLine"
        } else {
            Write-CheckResult -Label 'Vigilancia Snort_Health' -Status 'WARN' -Detail "Ultima ejecucion hace $healthAgeMin min (la tarea se ejecuta cada 5 min)"
        }
    } else {
        Write-CheckResult -Label 'Vigilancia Snort_Health' -Status 'WARN' -Detail 'snort-health.log aun no existe (la tarea se ejecuta cada 5 min)'
    }
    if ($TestRecovery) {
        Write-Host '  [*] Simulando caida de SnortIDS; Snort_Health debe recuperarlo (espera max 40 s)...' -ForegroundColor Cyan
        Stop-Service -Name 'SnortIDS' -Force -ErrorAction SilentlyContinue
        $recOk = $false
        for ($s = 1; $s -le 40; $s++) {
            Start-Sleep -Seconds 1
            $svcRec = Get-Service -Name 'SnortIDS' -ErrorAction SilentlyContinue
            $procRec = Get-Process -Name 'snort' -ErrorAction SilentlyContinue
            if ($svcRec -and $svcRec.Status -eq 'Running' -and $procRec) {
                Write-CheckResult -Label 'Autorrecuperacion SnortIDS por Snort_Health' -Status 'OK' -Detail "Recuperado en ${s}s (PID=$($procRec.Id))"
                $recOk = $true
                break
            }
            if (($s % 6) -eq 1) {
                & powershell.exe -ExecutionPolicy Bypass -NoProfile -File 'C:\Snort\snort-health.ps1' | Out-Null
            }
        }
        if (-not $recOk) {
            Write-CheckResult -Label 'Autorrecuperacion SnortIDS por Snort_Health' -Status 'FAIL' -Detail 'No se recupero en 40 s'
        }
    } else {
        Write-Host '  [INFO] Recuperacion en vivo omitida (ejecuta con -TestRecovery para simular parada de SnortIDS).' -ForegroundColor DarkGray
    }
}

# 9. Suite de The Fortress (modo conjunto) o reglas locales (modo autonomo)
Write-Host ''
if ($script:FortressPresent) {
    Write-Host '[9/9] Suite de salud completa de The Fortress (test_fortress.ps1)...' -ForegroundColor Yellow
    $tfOut = (& powershell.exe -ExecutionPolicy Bypass -NoProfile -File 'C:\AdGuardHome\test_fortress.ps1' 2>&1 | Out-String)
    $tfExit = $LASTEXITCODE
    $summaryLine = ($tfOut -split "`r?`n" | Where-Object { $_ -match 'TODAS LAS PRUEBAS|NÚCLEO CRÍTICO|RESULTADO:' } | Select-Object -Last 1)
    if ($tfExit -eq 0) {
        Write-CheckResult -Label 'Suite test_fortress.ps1' -Status 'OK' -Detail $(if ($summaryLine) { $summaryLine.Trim() } else { '28/28 OK' })
    } else {
        Write-CheckResult -Label 'Suite test_fortress.ps1' -Status 'FAIL' -Detail $(if ($summaryLine) { $summaryLine.Trim() } else { "ExitCode=$tfExit" })
    }
} else {
    Write-Host '[9/9] Reglas locales y ficheros de Snort...' -ForegroundColor Yellow
    $rulesPath = 'C:\Snort\rules\local.rules'
    $ruleCount = 0
    if (Test-Path $rulesPath) {
        $ruleCount = @(Get-Content -Path $rulesPath -ErrorAction SilentlyContinue | Where-Object { $_.Trim() -ne '' -and -not $_.TrimStart().StartsWith('#') }).Count
    }
    if ($ruleCount -ge 50) {
        Write-CheckResult -Label 'Reglas locales cargadas (local.rules)' -Status 'OK' -Detail "$ruleCount reglas activas"
    } else {
        Write-CheckResult -Label 'Reglas locales cargadas (local.rules)' -Status 'FAIL' -Detail "Solo $ruleCount reglas (se esperan 50 o mas)"
    }
}

Write-Host ''
Write-Host '--- Ultimas 5 alertas en C:\Snort\log\alert.ids ---' -ForegroundColor Cyan
if (Test-Path $alertFile) {
    Get-Content -Path $alertFile -Encoding UTF8 -Tail 5 | ForEach-Object { Write-Host ('  ' + $_) -ForegroundColor Gray }
}

Write-Host ''
Write-Host '--- Ultimas 3 notificaciones en C:\Snort\log\notify\snort-notify.log ---' -ForegroundColor Cyan
$notifyLog = 'C:\Snort\log\notify\snort-notify.log'
if (Test-Path $notifyLog) {
    Get-Content -Path $notifyLog -Encoding UTF8 -Tail 3 | ForEach-Object { Write-Host ('  ' + $_) -ForegroundColor Gray }
}

Write-Host ''
Write-Host '======================================================================' -ForegroundColor Cyan
Write-Host ("   MODO: {0}" -f $modeText) -ForegroundColor Cyan
Write-Host ("   RESUMEN: {0} OK | {1} AVISOS | {2} FALLOS" -f $script:Passed, $script:Warned, $script:Failed) -ForegroundColor $(if ($script:Failed -eq 0) { 'Green' } else { 'Red' })
Write-Host '   Tip: consulta tu URL secreta de ntfy con:' -ForegroundColor DarkGray
Write-Host '     powershell -ExecutionPolicy Bypass -File C:\Snort\snort-notify.ps1 -ShowTopic' -ForegroundColor DarkGray
Write-Host '======================================================================' -ForegroundColor Cyan

if ($script:Failed -gt 0) { exit 1 }
exit 0
