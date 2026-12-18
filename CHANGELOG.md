# Historial de cambios

Todos los cambios relevantes de Snort Fortress se documentan aquí. El formato
sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el
versionado [SemVer](https://semver.org/lang/es/).

## [1.1.0] - 2026-12-18

Añade el visor nativo `VER_SNORT.exe` para ver todo el estado de Snort
Fortress con interfaz gráfica, sin consola y sin permisos de administrador.

### Añadido

- `VER_SNORT.exe`: visor WinForms autónomo (solo .NET Framework 4.x, sin
dependencias externas) con cuatro pestañas: **Resumen** (servicio, modo,
reglas, alertas, top SID y última alerta), **Alertas** (buscador, límite
200/500/1500/5000, detalle y exportación CSV), **Reglas y filtros** (dos
rejillas con búsqueda) y **Sistema** (propiedades, servicios, tareas y colas de
logs). Auto-refresco opcional cada 5 s, abrir logs y lanzar `GESTOR_SNORT.cmd`
o `COMPROBAR_SNORT.cmd` con UAC.
- `viewer\VerSnort.cs`: código fuente C# del visor, compilado con el `csc.exe`
incorporado en Windows (`/target:winexe`, C# 5).
- `scripts\build-viewer.ps1`: compila el visor y, con `-Install`, lo copia a
`C:\Snort\VER_SNORT.exe`; admite `SNORT_FORTRESS_DIR`.
- Modos sin interfaz `--dump <archivo>` (informe de comprobación) y
`--smoke <archivo>` (abre la ventana, refresca, cierra y escribe `SMOKE_OK`).
- El instalador despliega `VER_SNORT.exe` en `C:\Snort`.
- El release adjunta `VER_SNORT.exe` como asset directo; `SHA256SUMS` incluye
el ZIP y el EXE, y la CI compila el visor en cada cambio.

## [1.0.0] - 2026-12-18

Primera versión independiente de Snort Fortress, extraída de The Fortress
v2.2.7 y preparada para funcionar por separado o junto a él.

### Añadido

- Repositorio y release propios (antes Snort solo se distribuía dentro de
  The Fortress).
- **Modo autónomo** sin AdGuard Home, Tor ni GoodbyeDPI: Snort funciona como
  IDS completo con Npcap, servicio `SnortIDS`, tareas programadas y ntfy por
  HTTPS directo. El modo se detecta automáticamente y se puede forzar con
  `-Standalone`.
- **Modo conjunto** con The Fortress: ntfy por Tor con respaldo HTTPS directo,
  verificación ampliada (28 checks), respaldo de watchdog/manifiesto en
  `C:\AdGuardHome\backup-pre-snort` y coexistencia con WinDivert y AdGuard.
- `scripts\install-snort.ps1`: instalador idempotente con `-DryRun`, `-Undo`,
  respaldos, render de `snort.conf`, `snort -T` con rollback, servicio NSSM,
  tres tareas programadas (`Snort_Notify_Watcher`, `Snort_LogRotate`,
  `Snort_Health`) y ACLs endurecidas.
- Launchers `INSTALAR_SNORT.cmd`, `COMPROBAR_SNORT.cmd`, `GESTOR_SNORT.cmd` y
  `DESINSTALAR_SNORT.cmd` con elevación UAC.
- `snort-manager.ps1`: gestor de 12 opciones con estado, alertas, reglas,
  configuración, verificación (incluido forzar modo autónomo), control del
  servicio, rotación, ntfy, diagnóstico de red/Npcap (con Fortress opcional),
  informe completo, tareas y ayuda.
- `verify_snort.ps1`: verificación integral en 28 checks (conjunto) o 23
  (autónomo), con detección automática de The Fortress.
- `revert_snort.ps1`: desinstalación limpia que no toca Npcap, AdGuard Home,
  Tor ni GoodbyeDPI; restaura watchdog/manifiesto si había The Fortress.
- 55 reglas locales (SID 1000001–1000112, ASCII) y 41 filtros `event_filter`:
  vigilancia de dominios, escaneos, fuerza bruta, fugas DNS/DoT, WPAD,
  descubrimiento local, accesos remotos, C2/backdoor, User-Agent de
  herramientas y descargas HTTP de `.exe`/`.ps1`/`.bat`.
- `HOME_NET` incluye `224.0.0.0/4` para eliminar el falso positivo de SSDP.
- Documentación completa ES/EN: guía, verificación, notas de versión,
  seguridad, contribución y aviso legal de terceros.
- CI (sintaxis PowerShell, BOM, reglas, tests Node, consistencia de versión,
  `actionlint`, `markdownlint`, `gitleaks`) y workflow de release con
  `SHA256SUMS` y atestación SLSA.

### Notas

- Requiere Npcap con Loopback Support, Snort 2.9.x Win64 y NSSM instalados
  por el usuario; el proyecto no redistribuye binarios.
- Coexiste con cualquier versión de The Fortress: si no existe, funciona solo.
