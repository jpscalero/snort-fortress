#Requires -Version 5.1
<#
.SYNOPSIS
    Compila el visor VER_SNORT.exe (Snort Fortress) con el csc.exe de .NET Framework.

.DESCRIPTION
    Compila viewer\VerSnort.cs en un ejecutable WinForms autonomo (sin dependencias
    externas ni instalacion). Usa el compilador csc.exe incluido en Windows
    (C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe).

.PARAMETER OutputPath
    Ruta del ejecutable de salida. Por defecto: VER_SNORT.exe en la raiz del repo.

.PARAMETER Install
    Copia el ejecutable compilado a C:\Snort\VER_SNORT.exe tras compilar.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\build-viewer.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\build-viewer.ps1 -Install
#>
[CmdletBinding()]
param(
    [string]$OutputPath = '',
    [switch]$Install
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$source = Join-Path $repoRoot 'viewer\VerSnort.cs'
if (-not $OutputPath) { $OutputPath = Join-Path $repoRoot 'VER_SNORT.exe' }

$cscCandidates = @(
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
    (Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
)
$csc = $cscCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $csc) {
    throw 'No se encontro csc.exe de .NET Framework 4.x en este Windows.'
}
if (-not (Test-Path -LiteralPath $source)) {
    throw "No se encontro el codigo fuente: $source"
}

$fxDir = Split-Path -Parent $csc
$refDir = if (Test-Path -LiteralPath (Join-Path $fxDir 'System.Windows.Forms.dll')) { $fxDir } else { Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319' }
$refs = @(
    'System.dll',
    'System.Core.dll',
    'System.Drawing.dll',
    'System.Windows.Forms.dll',
    'System.ServiceProcess.dll'
)

$outDir = Split-Path -Parent $OutputPath
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}

$cscArgs = @(
    '/nologo',
    '/target:winexe',
    '/platform:anycpu',
    '/optimize+',
    '/codepage:65001',
    '/warn:4',
    ('/out:' + $OutputPath)
)
foreach ($r in $refs) {
    $cscArgs += ('/reference:' + (Join-Path $refDir $r))
}
$cscArgs += $source

Write-Host ('[*] Compilando visor con ' + $csc) -ForegroundColor Yellow
& $csc @cscArgs
if ($LASTEXITCODE -ne 0) {
    throw "csc.exe termino con codigo $LASTEXITCODE"
}
if (-not (Test-Path -LiteralPath $OutputPath)) {
    throw "No se genero el ejecutable: $OutputPath"
}
$item = Get-Item -LiteralPath $OutputPath
$hash = (Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host ('[OK] Visor compilado: {0} ({1:N0} bytes)' -f $item.FullName, $item.Length) -ForegroundColor Green
Write-Host ('     SHA-256: ' + $hash) -ForegroundColor DarkGray

if ($Install) {
    $snortDir = if ($env:SNORT_FORTRESS_DIR) { $env:SNORT_FORTRESS_DIR } else { 'C:\Snort' }
    if (-not (Test-Path -LiteralPath $snortDir)) {
        Write-Warning "No existe $snortDir; no se copia el visor. Usa INSTALAR_SNORT.cmd primero."
    } else {
        $dest = Join-Path $snortDir 'VER_SNORT.exe'
        Copy-Item -LiteralPath $OutputPath -Destination $dest -Force
        Write-Host ('[OK] Visor desplegado en ' + $dest) -ForegroundColor Green
    }
}
