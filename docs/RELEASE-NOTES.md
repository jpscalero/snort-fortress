# Snort Fortress v1.1.0

Añade el visor nativo `VER_SNORT.exe` para ver todo Snort Fortress con interfaz
gráfica en Windows, sin consola y sin permisos de administrador.

## Descarga y verificación

- `VER_SNORT.exe`: visor autónomo (WinForms, solo .NET Framework 4.x). El
  instalador también lo copia en `C:\Snort\VER_SNORT.exe`.
- `snort-fortress-v1.1.0.zip`: paquete completo (scripts, configuración, reglas,
  documentación, código del visor y `VER_SNORT.exe`). No incluye binarios de
  Snort, Npcap ni NSSM.
- `SHA256SUMS`: hash SHA-256 del ZIP y de `VER_SNORT.exe`.
- Atestación SLSA de procedencia del ZIP:

  ```bash
  gh attestation verify snort-fortress-v1.1.0.zip --repo jpscalero/snort-fortress
  ```

## Novedades: visor `VER_SNORT.exe`

- **Resumen**: tarjetas de servicio, modo (autónomo o conjunto), reglas,
  alertas y top SID, además de la última alerta.
- **Alertas**: buscador, límite 200/500/1500/5000, detalle de la alerta
  seleccionada y exportación CSV.
- **Reglas y filtros**: rejillas con las 55 reglas locales y los 41 filtros
  `event_filter`, con búsqueda.
- **Sistema**: propiedades de `snort.conf`, servicios, tareas programadas y
  colas de logs.
- Barra: Actualizar (F5), Abrir logs, Abrir `alert.ids`, abrir
  `GESTOR_SNORT.cmd` o `COMPROBAR_SNORT.cmd` (UAC) y auto-refresco cada 5 s.
- Solo lectura y sin administrador (lee `C:\Snort`); ruta configurable con
  `SNORT_FORTRESS_DIR`.
- Modos de comprobación: `VER_SNORT.exe --dump informe.txt` y
  `VER_SNORT.exe --smoke salida.txt`.
- Recompilar: `powershell -ExecutionPolicy Bypass -File scripts\build-viewer.ps1`
  (usa el `csc.exe` de Windows; `-Install` copia el EXE a `C:\Snort`).

## Modos de funcionamiento

| | Autónomo (solo Snort) | Conjunto (con The Fortress) |
| --- | --- | --- |
| Cuándo se usa | No existe `C:\AdGuardHome\watchdog.ps1` ni servicio `AdGuardHome` | Existe alguno |
| ntfy | HTTPS directo | Tor SOCKS5 con respaldo HTTPS directo |
| Verificación | 23/23 checks | 28/28 checks |
| Respaldos | `C:\Snort\backup-pre-install` | Además `C:\AdGuardHome\backup-pre-snort` |
| DNS, Tor, GoodbyeDPI | No se tocan | Se respetan; Snort solo observa |

Forzar el modo autónomo: `verify_snort.ps1 -Standalone` o gestor, opción 5,
subopción 5.

## Contenido principal

- Visor `VER_SNORT.exe` con su fuente `viewer\VerSnort.cs` y el script de
  compilación `scripts\build-viewer.ps1`.
- Instalador `scripts\install-snort.ps1` (`-DryRun`, `-Undo`, rutas locales de
  instaladores, respaldo, `snort -T` con rollback, servicio `SnortIDS` con NSSM
  y tareas `Snort_Notify_Watcher`, `Snort_LogRotate` y `Snort_Health`).
- Launchers `INSTALAR_SNORT.cmd`, `COMPROBAR_SNORT.cmd`, `GESTOR_SNORT.cmd` y
  `DESINSTALAR_SNORT.cmd`.
- Gestor `snort-manager.ps1` con 12 opciones.
- Verificador `verify_snort.ps1` (28 checks en modo conjunto, 23 en autónomo).
- Desinstalador `revert_snort.ps1` que no toca Npcap, AdGuard Home, Tor ni
  GoodbyeDPI.
- 55 reglas locales (SID 1000001–1000112) y 41 filtros `event_filter`.
- Documentación ES/EN: guía completa, verificación, seguridad, contribución y
  aviso legal.

## Instalación rápida

Requisitos: Windows 10/11 x64, Npcap con Loopback Support, Snort 2.9.x Win64 y
NSSM x64 (ver README). Después:

1. `INSTALAR_SNORT.cmd` (pide UAC).
2. `COMPROBAR_SNORT.cmd` → debe dar 28/28 (conjunto) o 23/23 (autónomo).
3. `VER_SNORT.exe` para ver todo con interfaz gráfica o `GESTOR_SNORT.cmd` para
   el día a día en consola.

## Notas

- El proyecto no descarga ni redistribuye binarios de terceros: solo scripts,
  reglas, documentación y su propio visor `VER_SNORT.exe`, compilado a partir
  del código fuente incluido. Snort (GPL-2.0), Npcap y NSSM conservan sus
  licencias.
- `VER_SNORT.exe` es de solo lectura: no modifica configuración, servicio ni
  reglas. Las acciones que requieren elevación se delegan en
  `GESTOR_SNORT.cmd` y `COMPROBAR_SNORT.cmd`.
- `HOME_NET` incluye `224.0.0.0/4` para evitar falsos positivos de SSDP.
- Si se repite la verificación en menos de 5 minutos, reinicia antes
  `SnortIDS` (`Restart-Service SnortIDS -Force`): los `event_filter` de
  Snort 2.9.x tienen ventana de 60–300 s.

## Enlaces

- Repositorio: <https://github.com/jpscalero/snort-fortress>
- The Fortress (DNS): <https://github.com/jpscalero/adguardhome-tor-dns-fortress>
- Guía completa: `docs/GUIA-COMPLETA.md`
- Verificación: `docs/VERIFICACION.md`
