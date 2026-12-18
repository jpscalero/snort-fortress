# Snort Fortress v1.0.0

Primera versión independiente de Snort Fortress: Snort IDS 2.9.x Win64 para
Windows 10/11 con instalador, gestor, verificador y desinstalador propios.
Funciona **solo** o **junto a The Fortress**; el modo se detecta
automáticamente.

## Descarga y verificación

- `snort-fortress-v1.0.0.zip`: paquete completo (scripts, configuración, reglas
  y documentación). No incluye binarios de Snort, Npcap ni NSSM.
- `SHA256SUMS`: hash SHA-256 del ZIP.
- Atestación SLSA de procedencia:

  ```bash
  gh attestation verify snort-fortress-v1.0.0.zip --repo jpscalero/snort-fortress
  ```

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
3. `GESTOR_SNORT.cmd` para el día a día.

## Notas

- El proyecto no descarga ni redistribuye binarios: solo scripts, reglas y
  documentación. Snort (GPL-2.0), Npcap y NSSM conservan sus licencias.
- `HOME_NET` incluye `224.0.0.0/4` para evitar falsos positivos de SSDP.
- Si se repite la verificación en menos de 5 minutos, reinicia antes
  `SnortIDS` (`Restart-Service SnortIDS -Force`): los `event_filter` de
  Snort 2.9.x tienen ventana de 60–300 s.
- Snort IDS en este repositorio es el mismo motor y reglas que The Fortress
  v2.2.7; los releases de DNS y de Snort se publican por separado.

## Enlaces

- Repositorio: <https://github.com/jpscalero/snort-fortress>
- The Fortress (DNS): <https://github.com/jpscalero/adguardhome-tor-dns-fortress>
- Guía completa: `docs/GUIA-COMPLETA.md`
- Verificación: `docs/VERIFICACION.md`
