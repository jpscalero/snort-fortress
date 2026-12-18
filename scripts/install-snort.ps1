#Requires -Version 5.1
<#
.SYNOPSIS
    Instala Snort IDS (Snort Fortress) en Windows 10/11: autonomo o junto a The Fortress.

.DESCRIPTION
    Despliega Snort 2.9.x Win64 en modo pasivo sobre el adaptador de red fisico
    mediante Npcap, con reglas locales, servicio SnortIDS (NSSM), rotacion de
    logs, vigilancia (Snort_Health), avisos ntfy cifrados con DPAPI y el gestor
    de Snort. Funciona de dos formas:

      - Modo autonomo: no necesita AdGuard Home, Tor ni GoodbyeDPI.
        Las notificaciones salen por HTTPS directo si no hay Tor.
      - Modo conjunto con The Fortress: si detecta AdGuard Home (C:\AdGuardHome),
        coexiste con WinDivert (GoodbyeDPI), envia avisos por Tor y respeta el
        watchdog y el manifiesto de integridad. No modifica sus ficheros.

    Seguridad de la cadena de suministro: el script NO descarga ejecutables por
    su cuenta; si falta Snort, Npcap o NSSM, acepta instaladores locales
    (-SnortInstallerPath, -NpcapInstallerPath, -NssmPath) o indica la ruta y la
    pagina oficial.

.PARAMETER SnortDir
    Carpeta de instalacion de Snort 2.9.x Win64 (por defecto C:\Snort).

.PARAMETER SnortInstallerPath
    Instalador oficial local de Snort 2.9.x Win64 (.exe) o paquete .zip.

.PARAMETER NpcapInstallerPath
    Instalador local de Npcap (.exe) si el driver npcap no esta presente.

.PARAMETER NssmPath
    Ruta local a nssm.exe (x64) si no esta en C:\Snort\tools ni en PATH.

.PARAMETER InterfaceAlias
    Adaptador Windows a priorizar (p. ej. Wi-Fi o Ethernet); por defecto se
    autodetecta por la ruta 0.0.0.0/0.

.PARAMETER NtfyBaseUrl
    URL base del servidor ntfy para el topic aleatorio (por defecto https://ntfy.sh).

.PARAMETER DryRun
    Muestra el plan detectado sin aplicar cambios en el sistema.

.PARAMETER Undo
    Ejecuta revert_snort.ps1 para retirar Snort sin tocar AdGuard Home, Tor,
    GoodbyeDPI, WinDivert ni Npcap.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\install-snort.ps1 -DryRun

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\install-snort.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\install-snort.ps1 -SnortInstallerPath D:\descargas\Snort_2_9_20_Installer.x64.exe -NpcapInstallerPath D:\descargas\npcap-installer.exe
#>

[CmdletBinding()]
param(
    [string]$SnortDir = 'C:\Snort',
    [string]$SnortInstallerPath = '',
    [string]$NpcapInstallerPath = '',
    [string]$NssmPath = '',
    [string]$InterfaceAlias = '',
    [string]$NtfyBaseUrl = 'https://ntfy.sh',
    [switch]$DryRun,
    [switch]$Undo
)

$consoleHelper = Join-Path $PSScriptRoot 'console-utf8.ps1'
if (Test-Path $consoleHelper) { . $consoleHelper }

$ErrorActionPreference = 'Stop'
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot '..')
$AdGuardDir = 'C:\AdGuardHome'

function Write-Step { param([string]$Message) Write-Host ('[*] ' + $Message) -ForegroundColor Yellow }
function Write-Ok { param([string]$Message) Write-Host ('  -> ' + $Message) -ForegroundColor Green }
function Write-Warn2 { param([string]$Message) Write-Host ('  -> AVISO: ' + $Message) -ForegroundColor Yellow }

function Get-LanNetworkContext {
    param([string]$PreferredAlias = '')
    $defaultRoute = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object RouteMetric | Select-Object -First 1

    $adapter = $null
    if ($PreferredAlias) {
        $adapter = Get-NetAdapter -Name $PreferredAlias -ErrorAction SilentlyContinue | Select-Object -First 1
    }
    if (-not $adapter -and $defaultRoute) {
        $adapter = Get-NetAdapter -InterfaceIndex $defaultRoute.InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1
    }
    if (-not $adapter) {
        $adapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
            $_.Status -eq 'Up' -and $_.InterfaceDescription -notlike '*Loopback*' -and $_.InterfaceDescription -notlike '*VirtualBox*'
        } | Select-Object -First 1
    }
    if (-not $adapter) {
        throw 'No se detecto un adaptador LAN activo con direccion IPv4.'
    }

    $ipObj = Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254*' -and $_.IPAddress -ne '127.0.0.1' } |
        Select-Object -First 1
    if (-not $ipObj) {
        throw "El adaptador '$($adapter.Name)' no tiene una IPv4 valida."
    }

    $ipAddr = [System.Net.IPAddress]::Parse($ipObj.IPAddress)
    $prefix = [int]$ipObj.PrefixLength
    $maskInt = if ($prefix -eq 0) { [uint32]0 } else { ([uint32]::MaxValue) -shl (32 - $prefix) }
    $ipBytes = $ipAddr.GetAddressBytes()
    [Array]::Reverse($ipBytes)
    $ipInt = [BitConverter]::ToUInt32($ipBytes, 0)
    $netInt = $ipInt -band $maskInt
    $netBytes = [BitConverter]::GetBytes($netInt)
    [Array]::Reverse($netBytes)
    $subnetCidr = (([System.Net.IPAddress]::new($netBytes)).ToString() + '/' + $prefix)

    $gw = if ($defaultRoute -and $defaultRoute.InterfaceIndex -eq $adapter.InterfaceIndex -and $defaultRoute.NextHop) {
        $defaultRoute.NextHop
    } else {
        (($ipObj.IPAddress -split '\.')[0..2] -join '.') + '.1'
    }

    return [pscustomobject]@{
        Alias      = $adapter.Name
        Guid       = $adapter.InterfaceGuid
        NpfDevice  = ('\Device\NPF_' + $adapter.InterfaceGuid)
        LocalIp    = $ipObj.IPAddress
        Prefix     = $prefix
        SubnetCidr = $subnetCidr
        GatewayIp  = $gw
    }
}

function Test-FortressPresent {
    if (-not (Test-Path -LiteralPath $AdGuardDir)) { return $false }
    if (Test-Path -LiteralPath (Join-Path $AdGuardDir 'watchdog.ps1')) { return $true }
    $svc = Get-Service -Name 'AdGuardHome' -ErrorAction SilentlyContinue
    return [bool]$svc
}

if ($Undo) {
    $revertPath = Join-Path $repoRoot 'revert_snort.ps1'
    if (-not (Test-Path $revertPath)) { $revertPath = Join-Path $SnortDir 'revert_snort.ps1' }
    if (-not (Test-Path $revertPath)) {
        throw 'No se encontro revert_snort.ps1 para revertir Snort.'
    }
    if ($DryRun) {
        Write-Host ("DRY-RUN: ejecutaria {0}" -f $revertPath) -ForegroundColor Cyan
        exit 0
    }
    & powershell.exe -ExecutionPolicy Bypass -NoProfile -File $revertPath
    exit $LASTEXITCODE
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error 'Este script requiere privilegios de Administrador (ejecuta INSTALAR_SNORT.cmd o abre PowerShell como administrador).'
    exit 1
}

Write-Step 'Detectando entorno: red, Npcap, Snort y The Fortress...'
$lan = Get-LanNetworkContext -PreferredAlias $InterfaceAlias
$npcapSvc = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
$winDivertDrv = Get-CimInstance Win32_SystemDriver -Filter "Name='WinDivert'" -ErrorAction SilentlyContinue
$snortExe = Join-Path $SnortDir 'bin\snort.exe'
$fortressPresent = Test-FortressPresent
$modeLabel = if ($fortressPresent) { 'Conjunto con The Fortress (AdGuard Home detectado)' } else { 'Autonomo (sin The Fortress)' }

Write-Host ("  Modo             : {0}" -f $modeLabel) -ForegroundColor Cyan
Write-Host ("  Adaptador activo : {0} ({1})" -f $lan.Alias, $lan.NpfDevice) -ForegroundColor Cyan
Write-Host ("  Subred / Local   : {0} (IP {1}, GW {2})" -f $lan.SubnetCidr, $lan.LocalIp, $lan.GatewayIp) -ForegroundColor Cyan
Write-Host ("  Npcap            : {0}" -f $(if ($npcapSvc) { $npcapSvc.Status } else { 'No instalado' })) -ForegroundColor Cyan
Write-Host ("  WinDivert        : {0}" -f $(if ($winDivertDrv) { $winDivertDrv.State } else { 'No detectado (no es necesario en modo autonomo)' })) -ForegroundColor Cyan
Write-Host ("  Snort binario    : {0}" -f $(if (Test-Path $snortExe) { $snortExe } else { 'No instalado' })) -ForegroundColor Cyan

if ($DryRun) {
    Write-Host ''
    Write-Host 'DRY-RUN: plan que se aplicaria sin modificar el sistema:' -ForegroundColor Yellow
    Write-Host "  Modo: $modeLabel"
    Write-Host "  1. Instalar Npcap/Snort solo si faltan y hay instalador local; si faltan, parar con instrucciones"
    Write-Host "  2. Crear $SnortDir\{etc,rules,log,log\archive,log\notify,tools} y respaldar configuracion previa"
    Write-Host "  3. Renderizar config\snort.conf.template -> $SnortDir\etc\snort.conf"
    Write-Host "  4. Copiar config\local.rules -> $SnortDir\rules\local.rules y config\threshold.append -> $SnortDir\etc\threshold.conf"
    Write-Host "  5. Validar con snort.exe -T -c $SnortDir\etc\snort.conf"
    Write-Host "  6. Desplegar snort-notify.ps1, snort-logrotate.ps1, snort-health.ps1, snort-manager.ps1, verify_snort.ps1, lanzadores y VER_SNORT.exe en $SnortDir"
    Write-Host "  7. Configurar servicio SnortIDS (NSSM) y tareas Snort_Notify_Watcher, Snort_LogRotate y Snort_Health"
    Write-Host "  8. Endurecer ACL de $SnortDir, notify.env y log\notify"
    if ($fortressPresent) {
        Write-Host "  9. Guardar respaldo de watchdog/manifiesto en $AdGuardDir\backup-pre-snort (sin tocar sus servicios)"
    }
    Write-Host "  Siguiente paso tras instalar: VER_SNORT.exe, GESTOR_SNORT.cmd o COMPROBAR_SNORT.cmd"
    exit 0
}

# 1. Npcap
if (-not $npcapSvc) {
    if ($NpcapInstallerPath -and (Test-Path -LiteralPath $NpcapInstallerPath)) {
        Write-Step "Instalando Npcap en modo silencioso desde $NpcapInstallerPath..."
        Start-Process -FilePath $NpcapInstallerPath -ArgumentList '/S /loopback_support=yes' -Wait
        $npcapSvc = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
    }
    if (-not $npcapSvc) {
        throw 'Npcap no esta instalado. Descarga Npcap desde https://npcap.com/#download (marca Loopback Support) e instalalo, o pasa -NpcapInstallerPath <ruta.exe>.'
    }
}
Write-Ok "Npcap presente ($($npcapSvc.Status))."

# 2. Snort 2.9.x Win64
if (-not (Test-Path -LiteralPath $snortExe)) {
    if ($SnortInstallerPath -and (Test-Path -LiteralPath $SnortInstallerPath)) {
        if ($SnortInstallerPath -match '\.zip$') {
            Write-Step "Descomprimiendo paquete Snort en $SnortDir..."
            foreach ($sub in @('etc', 'rules', 'log', 'preproc_rules', 'tools')) {
                $d = Join-Path $SnortDir $sub
                if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
            }
            Expand-Archive -Path $SnortInstallerPath -DestinationPath $SnortDir -Force
        } else {
            Write-Step "Ejecutando instalador Snort en $SnortDir..."
            Start-Process -FilePath $SnortInstallerPath -ArgumentList "/S /D=$SnortDir" -Wait
        }
    }
    if (-not (Test-Path -LiteralPath $snortExe)) {
        throw "No se encontro $snortExe. Descarga Snort 2.9.20 Win64 desde https://www.snort.org/downloads e instalalo en $SnortDir, o pasa -SnortInstallerPath <instalador.exe|paquete.zip>."
    }
}
Write-Ok "Snort disponible en $snortExe."

# 3. Estructura de directorios, respaldo de configuracion previa y DLLs WinPcap x86
foreach ($sub in @('etc', 'rules', 'log', 'log\archive', 'log\notify', 'preproc_rules', 'tools')) {
    $d = Join-Path $SnortDir $sub
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = Join-Path $SnortDir ("backup-$stamp")
$confDest = Join-Path $SnortDir 'etc\snort.conf'
$thresholdDest = Join-Path $SnortDir 'etc\threshold.conf'
$rulesDest = Join-Path $SnortDir 'rules\local.rules'
$hadConfig = $false
foreach ($existing in @($confDest, $thresholdDest, $rulesDest)) {
    if (Test-Path -LiteralPath $existing) {
        if (-not $hadConfig) {
            New-Item -ItemType Directory -Path $backup -Force | Out-Null
            $hadConfig = $true
        }
        Copy-Item -Path $existing -Destination (Join-Path $backup (Split-Path $existing -Leaf)) -Force
    }
}
if ($hadConfig) { Write-Ok "Configuracion previa respaldada en $backup." }

$npcapSysDir = "$env:SystemRoot\System32\Npcap"
$snortBinDir = Join-Path $SnortDir 'bin'
if (Test-Path (Join-Path $npcapSysDir 'wpcap.dll')) {
    $bakX86 = Join-Path $snortBinDir 'legacy-x86-winpcap-bak'
    foreach ($dll in @('wpcap.dll', 'Packet.dll', 'WanPacket.dll', 'npptools.dll')) {
        $pDll = Join-Path $snortBinDir $dll
        if (Test-Path $pDll) {
            if (-not (Test-Path $bakX86)) { New-Item -ItemType Directory -Path $bakX86 -Force | Out-Null }
            Move-Item -Path $pDll -Destination (Join-Path $bakX86 $dll) -Force
        }
    }
}

# PATH de maquina idempotente + estado previo para revert_snort.ps1
$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$preInstallDir = Join-Path $SnortDir 'backup-pre-install'
if (-not (Test-Path $preInstallDir)) { New-Item -ItemType Directory -Path $preInstallDir -Force | Out-Null }
$preStatePath = Join-Path $preInstallDir 'preflight-state.json'
if (-not (Test-Path $preStatePath)) {
    $preState = [ordered]@{
        captured_at   = ([DateTime]::UtcNow.ToString('o'))
        machine_path  = $machinePath
        snort_dir     = $SnortDir
        adapter_guid  = $lan.Guid
        adapter_ip    = $lan.LocalIp
        gateway       = $lan.GatewayIp
        fortress      = $fortressPresent
    }
    $preState | ConvertTo-Json -Depth 3 | Set-Content -Path $preStatePath -Encoding UTF8
}
$pathParts = @($machinePath -split ';' | Where-Object { $_ })
$pathChanged = $false
foreach ($need in @($npcapSysDir, $snortBinDir)) {
    if ((Test-Path $need) -and ($pathParts -notcontains $need)) {
        $pathParts += $need
        $pathChanged = $true
    }
    if ((Test-Path $need) -and (($env:PATH -split ';') -notcontains $need)) {
        $env:PATH = "$need;$env:PATH"
    }
}
if ($pathChanged) {
    [Environment]::SetEnvironmentVariable('Path', ($pathParts -join ';'), 'Machine')
}
Write-Ok 'PATH de maquina actualizado (Npcap y Snort\bin).'

# Respaldo de The Fortress si existe (solo para permitir una reversion limpia)
if ($fortressPresent) {
    $backupPreDir = Join-Path $AdGuardDir 'backup-pre-snort'
    if (-not (Test-Path $backupPreDir)) {
        New-Item -ItemType Directory -Path $backupPreDir -Force | Out-Null
        foreach ($pair in @(
            @{ Src = (Join-Path $AdGuardDir 'watchdog.ps1'); Dst = 'watchdog.ps1' },
            @{ Src = (Join-Path $AdGuardDir 'config\baseline\watchdog.ps1'); Dst = 'baseline-watchdog.ps1' },
            @{ Src = (Join-Path $AdGuardDir 'fortress.manifest.json'); Dst = 'fortress.manifest.json' }
        )) {
            if (Test-Path $pair.Src) {
                Copy-Item -Path $pair.Src -Destination (Join-Path $backupPreDir $pair.Dst) -Force
            }
        }
        Write-Ok "Respaldo de The Fortress en $backupPreDir."
    }
}

# 4. snort.conf, local.rules y threshold.conf
Write-Step 'Generando snort.conf, local.rules y threshold.conf adaptados a la red real...'
$confTplPath = Join-Path $repoRoot 'config\snort.conf.template'
$rulesSrcPath = Join-Path $repoRoot 'config\local.rules'
$thresholdSrcPath = Join-Path $repoRoot 'config\threshold.append'
foreach ($srcF in @($confTplPath, $rulesSrcPath, $thresholdSrcPath)) {
    if (-not (Test-Path -LiteralPath $srcF)) { throw "Falta fichero del repositorio: $srcF" }
}
$confText = [System.IO.File]::ReadAllText($confTplPath, [System.Text.Encoding]::UTF8)
$confText = $confText.Replace('__HOME_NET__', $lan.SubnetCidr).Replace('__LOCAL_IP__', $lan.LocalIp).Replace('__GATEWAY_IP__', $lan.GatewayIp).Replace('__SNORT_DIR__', $SnortDir.TrimEnd('\'))
[System.IO.File]::WriteAllText($confDest, $confText, (New-Object System.Text.UTF8Encoding($false)))
Copy-Item -Path $rulesSrcPath -Destination $rulesDest -Force
$thresholdText = "# Snort Fortress - filtros anti-ruido (generado por install-snort.ps1)`r`n" + [System.IO.File]::ReadAllText($thresholdSrcPath, [System.Text.Encoding]::UTF8)
[System.IO.File]::WriteAllText($thresholdDest, $thresholdText, (New-Object System.Text.UTF8Encoding($false)))

# 5. Validacion snort -T (restaura respaldo si falla)
Write-Step 'Validando configuracion con snort -T...'
Push-Location $snortBinDir
try {
    $tOut = (& cmd /c "snort.exe -T -c `"$confDest`" 2>&1" | Out-String)
    $tCode = $LASTEXITCODE
} finally {
    Pop-Location
}
if ($tCode -ne 0) {
    Write-Host $tOut -ForegroundColor Red
    if ($hadConfig) {
        foreach ($existing in @($confDest, $thresholdDest, $rulesDest)) {
            $bk = Join-Path $backup (Split-Path $existing -Leaf)
            if (Test-Path $bk) { Copy-Item -Path $bk -Destination $existing -Force -ErrorAction SilentlyContinue }
        }
        Write-Warn2 "Se restauro la configuracion previa desde $backup."
    }
    throw "snort -T fallo con codigo $tCode."
}
$rulesMatch = [regex]::Match($tOut, '(\d+)\s+Snort rules read')
$rulesLoaded = if ($rulesMatch.Success) { $rulesMatch.Groups[1].Value } else { '?' }
Write-Ok "snort -T correcto: $rulesLoaded reglas cargadas."

# 6. Desplegar scripts, lanzadores y visor en C:\Snort
Write-Step 'Desplegando scripts de operacion, gestor, verificador y visor...'
foreach ($sn in @('snort-notify.ps1', 'snort-logrotate.ps1', 'snort-health.ps1')) {
    $srcSn = Join-Path $PSScriptRoot $sn
    if (Test-Path -LiteralPath $srcSn) { Copy-Item -Path $srcSn -Destination (Join-Path $SnortDir $sn) -Force }
}
foreach ($rootFile in @('verify_snort.ps1', 'snort-manager.ps1', 'revert_snort.ps1', 'GESTOR_SNORT.cmd', 'COMPROBAR_SNORT.cmd', 'DESINSTALAR_SNORT.cmd', 'VER_SNORT.exe')) {
    $srcRoot = Join-Path $repoRoot $rootFile
    if (Test-Path -LiteralPath $srcRoot) { Copy-Item -Path $srcRoot -Destination (Join-Path $SnortDir $rootFile) -Force }
}

$notifyScript = Join-Path $SnortDir 'snort-notify.ps1'
$notifyEnv = Join-Path $SnortDir 'etc\notify.env'
if ((Test-Path $notifyScript) -and (-not (Test-Path $notifyEnv))) {
    & powershell.exe -ExecutionPolicy Bypass -NoProfile -File $notifyScript -EnvFile $notifyEnv -NtfyBaseUrl $NtfyBaseUrl -RotateTopic | Out-Null
    Write-Ok "Canal ntfy aleatorio cifrado con DPAPI generado en $notifyEnv."
}

# 7. NSSM y servicio SnortIDS
$nssmExe = if ($NssmPath -and (Test-Path -LiteralPath $NssmPath)) {
    $NssmPath
} elseif (Test-Path (Join-Path $SnortDir 'tools\nssm.exe')) {
    Join-Path $SnortDir 'tools\nssm.exe'
} elseif (Test-Path (Join-Path $SnortDir 'bin\nssm.exe')) {
    Join-Path $SnortDir 'bin\nssm.exe'
} elseif (Test-Path (Join-Path $AdGuardDir 'tools\nssm.exe')) {
    Join-Path $AdGuardDir 'tools\nssm.exe'
} else {
    $cmdNssm = Get-Command nssm.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmdNssm) { $cmdNssm.Source } else { '' }
}
if (-not $nssmExe) {
    throw "No se encontro nssm.exe. Descarga NSSM x64 desde https://nssm.cc/download, copialo en $SnortDir\tools\nssm.exe o pasa -NssmPath <ruta.exe>."
}
Write-Step "Configurando servicio SnortIDS con NSSM ($nssmExe)..."
$svcArgs = "-c `"$confDest`" -A fast -i $($lan.NpfDevice) -l `"$SnortDir\log`""
if (-not (Get-Service -Name 'SnortIDS' -ErrorAction SilentlyContinue)) {
    & $nssmExe install SnortIDS $snortExe $svcArgs | Out-Null
} else {
    & $nssmExe stop SnortIDS 2>&1 | Out-Null
    & $nssmExe set SnortIDS Application $snortExe | Out-Null
    & $nssmExe set SnortIDS AppParameters $svcArgs | Out-Null
}
& $nssmExe set SnortIDS DisplayName 'Snort IDS (Snort Fortress)' | Out-Null
& $nssmExe set SnortIDS AppDirectory $snortBinDir | Out-Null
& $nssmExe set SnortIDS Start SERVICE_AUTO_START | Out-Null
& $nssmExe set SnortIDS DependOnService npcap | Out-Null
& $nssmExe set SnortIDS AppRestartDelay 5000 | Out-Null
& $nssmExe set SnortIDS AppStdout (Join-Path $SnortDir 'log\snort-service.stdout.log') | Out-Null
& $nssmExe set SnortIDS AppStderr (Join-Path $SnortDir 'log\snort-service.stderr.log') | Out-Null
& $nssmExe set SnortIDS AppRotateFiles 1 | Out-Null
& $nssmExe set SnortIDS AppRotateBytes 5242880 | Out-Null
& $nssmExe set SnortIDS AppEnvironmentExtra ("PATH=$npcapSysDir;$snortBinDir;$env:SystemRoot\system32;$env:SystemRoot;$env:SystemRoot\System32\Wbem") | Out-Null
Start-Service -Name 'SnortIDS'
try { (Get-Service -Name 'SnortIDS').WaitForStatus('Running', [TimeSpan]::FromSeconds(30)) } catch { throw 'SnortIDS no llego a Running tras instalarlo.' }
Write-Ok 'Servicio SnortIDS activo.'

# 8. Tareas programadas
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$localService = ([System.Security.Principal.SecurityIdentifier]'S-1-5-19').Translate([System.Security.Principal.NTAccount]).Value
$systemAccount = ([System.Security.Principal.SecurityIdentifier]'S-1-5-18').Translate([System.Security.Principal.NTAccount]).Value
$notifyArgs = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f $notifyScript
$rotateArgs = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f (Join-Path $SnortDir 'snort-logrotate.ps1')
$healthArgs = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f (Join-Path $SnortDir 'snort-health.ps1')

$notifyAction = New-ScheduledTaskAction -Execute $ps -Argument $notifyArgs -WorkingDirectory $SnortDir
$rotateAction = New-ScheduledTaskAction -Execute $ps -Argument $rotateArgs -WorkingDirectory $SnortDir
$healthAction = New-ScheduledTaskAction -Execute $ps -Argument $healthArgs -WorkingDirectory $SnortDir

$notifyTrigger = New-ScheduledTaskTrigger -AtStartup
$rotateTrigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(2)) -RepetitionInterval (New-TimeSpan -Hours 6) -RepetitionDuration (New-TimeSpan -Days 3650)
$healthTrigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)

$notifyPrincipal = New-ScheduledTaskPrincipal -UserId $localService -LogonType ServiceAccount -RunLevel Limited
$systemPrincipal = New-ScheduledTaskPrincipal -UserId $systemAccount -LogonType ServiceAccount -RunLevel Highest

$notifySettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
$taskSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -RestartCount 2 -RestartInterval (New-TimeSpan -Minutes 5)

Register-ScheduledTask -TaskName 'Snort_Notify_Watcher' -Action $notifyAction -Trigger $notifyTrigger -Principal $notifyPrincipal -Settings $notifySettings -Description 'Watcher de alertas Snort IDS con rate-limit y aviso ntfy (Tor si existe, HTTPS directo si no).' -Force | Out-Null
Register-ScheduledTask -TaskName 'Snort_LogRotate' -Action $rotateAction -Trigger $rotateTrigger -Principal $systemPrincipal -Settings $taskSettings -Description 'Rotacion de alert.ids y limpieza de snort.log.' -Force | Out-Null
Register-ScheduledTask -TaskName 'Snort_Health' -Action $healthAction -Trigger $healthTrigger -Principal $systemPrincipal -Settings $taskSettings -Description 'Vigilancia de SnortIDS, proceso y tareas:' -Force | Out-Null
Write-Ok 'Tareas Snort_Notify_Watcher, Snort_LogRotate y Snort_Health registradas.'

# 9. ACL endurecidas (mismo criterio que The Fortress)
$icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
& $icacls $SnortDir /inheritance:r | Out-Null
& $icacls $SnortDir /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)RX' '*S-1-5-32-545:(OI)(CI)RX' /T /C | Out-Null
$repaired = 0
foreach ($item in @(Get-ChildItem -LiteralPath $SnortDir -Recurse -Force -ErrorAction SilentlyContinue)) {
    try {
        if ((Get-Acl -LiteralPath $item.FullName -ErrorAction Stop).Access.Count -eq 0) {
            & $icacls $item.FullName /reset 2>&1 | Out-Null
            $repaired++
        }
    } catch { $null = $_ }
}
if ($repaired -gt 0) { Write-Warn2 "DACL vacios restaurados con /reset: $repaired" }
if (Test-Path -LiteralPath $notifyEnv) {
    & $icacls $notifyEnv /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-19:R' | Out-Null
}
$notifyDir = Join-Path $SnortDir 'log\notify'
if (Test-Path -LiteralPath $notifyDir) {
    & $icacls $notifyDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & $icacls $notifyDir /grant:r '*S-1-5-19:(OI)(CI)M' '*S-1-5-32-545:(OI)(CI)RX' /T | Out-Null
}
Write-Ok "Permisos de $SnortDir, notify.env y log\notify endurecidos (usuarios: solo lectura)."

# 10. Arrancar las tareas de apoyo
Start-ScheduledTask -TaskName 'Snort_Health' -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName 'Snort_Notify_Watcher' -ErrorAction SilentlyContinue

Write-Host ''
Write-Host '======================================================================' -ForegroundColor Cyan
Write-Host '   INSTALACION DE SNORT IDS COMPLETADA' -ForegroundColor Green
Write-Host '======================================================================' -ForegroundColor Cyan
Write-Host ("  Modo           : {0}" -f $modeLabel)
Write-Host ("  Servicio       : SnortIDS ({0})" -f (Get-Service -Name 'SnortIDS').Status)
Write-Host ("  Reglas         : {0} en {1}" -f $rulesLoaded, $rulesDest)
Write-Host ("  Alertas        : {0}" -f (Join-Path $SnortDir 'log\alert.ids'))
Write-Host ("  Gestor         : {0}" -f (Join-Path $SnortDir 'GESTOR_SNORT.cmd'))
Write-Host ("  Verificador    : {0}" -f (Join-Path $SnortDir 'COMPROBAR_SNORT.cmd'))
Write-Host ("  Visor          : {0}" -f (Join-Path $SnortDir 'VER_SNORT.exe'))
Write-Host ''
Write-Host '  Siguientes pasos:' -ForegroundColor Yellow
Write-Host ("    1. Abre {0} para ver estado, alertas, reglas y sistema con interfaz grafica." -f (Join-Path $SnortDir 'VER_SNORT.exe'))
Write-Host ("       O usa {0} en consola." -f (Join-Path $SnortDir 'GESTOR_SNORT.cmd'))
Write-Host ("    2. Comprueba todo con {0} (opciones -SkipNtfyTest o -Standalone)." -f (Join-Path $SnortDir 'COMPROBAR_SNORT.cmd'))
if ($fortressPresent) {
    Write-Host '    3. The Fortress detectado: Snort ya convive con AdGuard Home, Tor y GoodbyeDPI.'
}
Write-Host '======================================================================' -ForegroundColor Cyan
exit 0
