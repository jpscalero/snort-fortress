# Snort Fortress

**Versión actual: 1.0.0**

Snort IDS 2.9.x Win64 para Windows 10/11 con instalador, gestor, verificador y
desinstalador. Funciona **solo** (modo autónomo) o **junto a The Fortress**
(AdGuard Home + Tor DNS + GoodbyeDPI, modo conjunto). El modo se detecta de
forma automática: no hay que elegir ni configurar nada a mano.

Repositorio hermano (solo DNS): [jpscalero/adguardhome-tor-dns-fortress](https://github.com/jpscalero/adguardhome-tor-dns-fortress)

## Modos de funcionamiento

| | Autónomo (solo Snort) | Conjunto (con The Fortress) |
| --- | --- | --- |
| Requisito | Windows + Npcap + Snort + NSSM | Lo mismo + The Fortress instalado |
| Detección | No existe `C:\AdGuardHome\watchdog.ps1` ni servicio `AdGuardHome` | Existe alguno de los dos |
| Notificaciones ntfy | HTTPS directo (`https-direct`) | Preferentemente por Tor SOCKS5; si falla, HTTPS directo |
| Verificación (`verify_snort.ps1`) | 23 checks | 28 checks (añade watchdog, integridad SHA-256, `test_fortress.ps1` y coexistencia) |
| Respaldos | `C:\Snort\backup-pre-install` | Además `C:\AdGuardHome\backup-pre-snort` (watchdog y manifiesto) |
| DNS, Tor, GoodbyeDPI | No se tocan | Se respetan; Snort solo observa tráfico |

El modo se puede forzar a autónomo con `-Standalone` en `verify_snort.ps1` o
desde el gestor (opción 5, subopción 5). El instalador elige el modo según lo
que encuentre en el equipo.

## Contenido

| Archivo | Uso |
| --- | --- |
| `INSTALAR_SNORT.cmd` | Instala o repara Snort IDS (pide UAC y ejecuta `scripts\install-snort.ps1`) |
| `COMPROBAR_SNORT.cmd` | Verificación integral en un clic (`verify_snort.ps1`) |
| `GESTOR_SNORT.cmd` | Gestor con menú de 12 opciones (`snort-manager.ps1`) |
| `DESINSTALAR_SNORT.cmd` | Desinstalación guiada (`revert_snort.ps1`) |
| `scripts\install-snort.ps1` | Instalador con `-DryRun`, `-Undo` y rutas locales opcionales |
| `scripts\snort-notify.ps1` | Watcher de alertas con rate-limit y push ntfy |
| `scripts\snort-logrotate.ps1` | Rotación y compresión de logs |
| `scripts\snort-health.ps1` | Vigilancia del servicio `SnortIDS` y reinicio controlado |
| `config\snort.conf.template` | Plantilla de configuración (`HOME_NET` se rellena al instalar) |
| `config\local.rules` | 55 reglas locales ASCII |
| `config\threshold.append` | 41 filtros `event_filter` anti-ruido |
| `docs\GUIA-COMPLETA.md` | Guía detallada (modos, reglas, gestor, seguridad, problemas) |
| `docs\VERIFICACION.md` | Qué comprueba el verificador y cómo interpretarlo |

## Requisitos

- Windows 10/11 x64 con PowerShell 5.1 y permisos de administrador.
- Npcap instalado **con Loopback Support** (<https://npcap.com/#download>).
- Snort 2.9.x Win64 instalado en `C:\Snort` (<https://www.snort.org/downloads>)
  o instalador/paquete local pasado con `-SnortInstallerPath`.
- NSSM x64 en `C:\Snort\tools\nssm.exe`, en `PATH` o pasado con `-NssmPath`
  (<https://nssm.cc/download>).

El proyecto no descarga ni redistribuye binarios: solo scripts, reglas y
documentación.

## Instalación

1. Instala Npcap (con Loopback) y Snort 2.9.x Win64 si aún no están.
2. Copia NSSM en `C:\Snort\tools\nssm.exe` o ten `nssm.exe` en `PATH`.
3. Opcional: simula la instalación sin cambios.

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\install-snort.ps1 -DryRun
   ```

4. Doble clic en `INSTALAR_SNORT.cmd` (o ejecuta el `.ps1` como
   administrador). El instalador respalda lo anterior, valida con
   `snort.exe -T` y solo entonces activa el servicio.
5. Comprueba con `COMPROBAR_SNORT.cmd` y administra con `GESTOR_SNORT.cmd`.

## Uso diario

`GESTOR_SNORT.cmd` abre un menú con:

1. Estado general y salud del IDS.
2. Alertas recientes y resumen por SID.
3. Reglas locales, filtros y búsqueda por SID.
4. Configuración actual (`snort.conf` y servicio).
5. Verificación integral (`verify_snort.ps1`, con modo autónomo forzado).
6. Servicio `SnortIDS`: iniciar, detener, reiniciar.
7. Rotación de logs y archivos.
8. Notificaciones ntfy: prueba, topic y rotación del topic.
9. Diagnóstico de red, Npcap y sistema (e integridad si hay The Fortress).
10. Informe completo en `C:\Snort\log`.
11. Tareas programadas.
12. Ayuda detallada.

## Reglas y filtros

Las 55 reglas locales (SID propio, ASCII, sin IPs privadas literales) cubren:

- Acceso a dominios monitorizados (Facebook, Instagram, TikTok, Pastebin) por
  DNS y por SNI TLS.
- Ping entre equipos de la LAN y ping externo a la máquina protegida.
- Escaneos Nmap (SYN, FIN, XMAS, NULL, payload) y barridos SYN contra el
  servidor DNS y la LAN.
- Conexiones SSH y RDP a la máquina protegida.
- Posible fuga DNS fuera de AdGuard (UDP y TCP) y DNS-over-TLS (853).
- Descubrimiento local (mDNS, LLMNR, NBT-NS), WPAD y acceso a puertos internos
  de The Fortress.
- Fuerza bruta SSH/RDP, escaneo de puertos, flood ICMP, acceso remoto externo,
  Telnet/FTP/SMB/RDP sin cifrar hacia Internet, SSDP/UPnP hacia Internet,
  puertos de backdoor/C2, ICMP grande, VNC y User-Agent de herramientas
  (curl, wget, PowerShell, python-requests, Go-http-client) y descargas HTTP de
  `.exe`, `.ps1` y `.bat`.

`threshold.append` instala 41 filtros `event_filter` para reducir ruido sin
apagar la detección. En `snort.conf` la variable `HOME_NET` incluye la red
local, `127.0.0.1/32` y `224.0.0.0/4`, lo que evita falsos positivos de SSDP.

## Servicio y tareas

- Servicio Windows `SnortIDS` (NSSM), inicio automático, depende de `npcap`;
  logs en `C:\Snort\log\snort-service.*.log` con rotación de 5 MB.
- `Snort_Notify_Watcher`: watcher de `C:\Snort\log\alert.ids` con cooldown de
  20 s (60 s para descubrimiento).
- `Snort_LogRotate`: rotación diaria de `alert.ids` y limpieza de logs.
- `Snort_Health`: vigilancia periódica; reinicia `SnortIDS` si se para, con
  máximo de 3 reinicios por hora.

## Notificaciones ntfy

El topic se genera aleatorio y se guarda cifrado con DPAPI (ámbito de máquina)
en `C:\Snort\etc\notify.env`, con ACL restringida. Se configura y prueba desde
el gestor (opción 8). Si The Fortress está presente se intenta Tor SOCKS5 y, si
no responde, HTTPS directo; en modo autónomo se usa HTTPS directo.

## Verificación

`COMPROBAR_SNORT.cmd` ejecuta `verify_snort.ps1`. Resultado esperado:

- Modo conjunto: **28/28** checks OK.
- Modo autónomo (`-Standalone` o sin The Fortress): **23/23** checks OK.

Incluye sintaxis, servicio, drivers, tareas, binario, disparo real de reglas,
captura Loopback, ntfy, rotación, salud y reglas locales. Detalle en
[docs/VERIFICACION.md](docs/VERIFICACION.md).

## Desinstalación

`DESINSTALAR_SNORT.cmd` pide confirmación (`SI`) y elimina solo lo propio:
servicio `SnortIDS`, tareas `Snort_*`, reglas de firewall `Snort_*`, claves
`SNORT_*` de `C:\AdGuardHome\config\.env` y la carpeta `C:\Snort`. Si The
Fortress está presente restaura su watchdog y manifiesto desde
`C:\AdGuardHome\backup-pre-snort`. No toca Npcap, AdGuard Home, Tor ni
GoodbyeDPI. Opciones: `-KeepLogs` y `-KeepSnortDir`.

## Seguridad

Consulta [SECURITY.md](SECURITY.md). Cada release publica `SHA256SUMS` y una
atestación SLSA verificable con:

```bash
gh attestation verify snort-fortress-v1.0.0.zip --repo jpscalero/snort-fortress
```

## Documentación

- [Guía completa](docs/GUIA-COMPLETA.md)
- [Verificación](docs/VERIFICACION.md)
- [Notas de la versión](docs/RELEASE-NOTES.md)
- [Historial de cambios](CHANGELOG.md)
- [Contribuir](CONTRIBUTING.md) · [Seguridad](SECURITY.md) · [Aviso legal](NOTICE)

## Licencia

MIT (ver [LICENSE](LICENSE)). Snort, Npcap y NSSM son componentes de terceros
con sus propias licencias; ver [NOTICE](NOTICE).
