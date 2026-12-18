# Guía completa de Snort Fortress

Snort Fortress instala y opera Snort 2.9.x Win64 como IDS (detección de
intrusiones, solo observa, no bloquea) en Windows 10/11. Está diseñado para
funcionar **por separado** o **junto a The Fortress** (AdGuard Home + Tor DNS +
GoodbyeDPI).

## 1. Modos: autónomo y conjunto

El modo se detecta automáticamente en cada script (instalador, gestor,
verificador y desinstalador). No hay que editar nada.

### Cómo se detecta

The Fortress se considera presente si existe `C:\AdGuardHome\watchdog.ps1` o
el servicio `AdGuardHome`. Si no existe ninguno, el modo es autónomo.

| Aspecto | Autónomo (solo Snort) | Conjunto (con The Fortress) |
| --- | --- | --- |
| Dependencias | Npcap, Snort, NSSM | Lo mismo + The Fortress |
| Servicio | `SnortIDS` | `SnortIDS` + servicios de The Fortress intactos |
| Notificaciones ntfy | HTTPS directo | Tor SOCKS5 y, si falla, HTTPS directo |
| Tareas | 3 (`Snort_Notify_Watcher`, `Snort_LogRotate`, `Snort_Health`) | Igual + watchdog/guardián de The Fortress |
| Respaldos | `C:\Snort\backup-pre-install` | Además `C:\AdGuardHome\backup-pre-snort` |
| Verificación | 23/23 | 28/28 |
| DNS/Tor/GoodbyeDPI | No aplica | No se modifican |

### Forzar el modo autónomo

- En la verificación: `powershell -ExecutionPolicy Bypass -File verify_snort.ps1 -Standalone`.
- En el gestor: opción 5, subopción 5.
- El instalador no tiene modo forzado: si detecta The Fortress, configura el
  modo conjunto (que es compatible con todo lo del autónomo). Para instalar
  Snort sin tocar nada de The Fortress en un equipo donde existe, el instalador
  solo guarda copias en `C:\AdGuardHome\backup-pre-snort` y no altera sus
  servicios ni su configuración.

## 2. Requisitos e instalación

### Requisitos

- Windows 10/11 x64 con PowerShell 5.1 y permisos de administrador.
- **Npcap** con Loopback Support: <https://npcap.com/#download>.
- **Snort 2.9.x Win64** en `C:\Snort`: <https://www.snort.org/downloads>, o
  pasado con `-SnortInstallerPath` (`.exe` o `.zip`).
- **NSSM x64** en `C:\Snort\tools\nssm.exe`, en `PATH` o con `-NssmPath`:
  <https://nssm.cc/download>.

Snort Fortress no descarga binarios ni los redistribuye.

### Pasos

1. Instala Npcap (marca Loopback Support) y Snort 2.9.x Win64.
2. Copia `nssm.exe` a `C:\Snort\tools\nssm.exe`.
3. Simulación sin cambios:

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\install-snort.ps1 -DryRun
   ```

4. Instalación real: doble clic en `INSTALAR_SNORT.cmd` o:

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\install-snort.ps1
   ```

5. El instalador hace, en orden: respaldo de la configuración previa, render de
   `snort.conf` con la red local y `HOME_NET` ampliado, copia de reglas y
   `threshold.conf`, validación `snort.exe -T` (con rollback si falla), copia de
   scripts y lanzadores, servicio `SnortIDS` con NSSM, tres tareas programadas,
   ACLs endurecidas y, en modo conjunto, respaldo del watchdog/manifiesto de
   The Fortress. Es idempotente: puede repetirse para reparar.

6. Comprueba con `COMPROBAR_SNORT.cmd`.
7. Para retirarlo: `DESINSTALAR_SNORT.cmd`.

### Opciones del instalador

| Parámetro | Uso |
| --- | --- |
| `-DryRun` | Muestra el plan sin aplicar cambios |
| `-Undo` | Ejecuta `revert_snort.ps1` |
| `-SnortInstallerPath` | Instalador o ZIP local de Snort |
| `-NpcapInstallerPath` | Instalador local de Npcap |
| `-NssmPath` | Ruta local a `nssm.exe` |
| `-InterfaceAlias` | Adaptador a priorizar (por defecto, ruta por defecto) |
| `-NtfyBaseUrl` | Servidor ntfy (por defecto `https://ntfy.sh`) |
| `-SnortDir` | Carpeta de instalación (por defecto `C:\Snort`) |

## 3. Estructura desplegada

```text
C:\Snort\
  bin\snort.exe                  (instalación de Snort)
  etc\snort.conf                 configuración renderizada
  etc\threshold.conf             filtros event_filter
  etc\notify.env                 topic ntfy cifrado con DPAPI (ACL restringida)
  rules\local.rules              55 reglas locales
  log\alert.ids                  alertas de Snort
  log\archive\                   rotaciones comprimidas
  log\notify\                    log del watcher
  log\snort-health.log           log de salud
  log\snort-service.*.log        stdout/stderr del servicio (rotan a 5 MB)
  backup-pre-install\            respaldo previo y preflight-state.json
  tools\nssm.exe                 NSSM
  snort-manager.ps1, verify_snort.ps1, revert_snort.ps1
  VER_SNORT.exe                  visor gráfico (solo lectura, sin admin)
  INSTALAR_SNORT.cmd, COMPROBAR_SNORT.cmd, GESTOR_SNORT.cmd, DESINSTALAR_SNORT.cmd
```

## 4. Reglas y filtros

`config\local.rules` contiene 55 reglas locales (SID 1000001–1000112), ASCII y
sin IPs privadas literales. Grupos:

- **Dominios monitorizados**: Facebook, Instagram, TikTok y Pastebin por DNS y
  por SNI TLS (SID 1000001–1000009).
- **Ping**: entre equipos de la LAN y externo a la máquina (1000010–1000011).
- **Escaneos**: Nmap SYN/FIN/XMAS/NULL/payload contra el DNS y la LAN, y
  barrido SYN (1000020–1000028).
- **Accesos**: SSH (1000030) y RDP (1000040).
- **Fugas DNS**: salida DNS fuera de AdGuard por UDP/TCP (1000050–1000051) y
  DNS-over-TLS en 853 (1000080).
- **Descubrimiento y WPAD**: mDNS, LLMNR, NBT-NS (1000060–1000062), WPAD
  (1000070–1000072) y puertos internos de The Fortress (1000081).
- **Ataques y accesos externos**: fuerza bruta SSH/RDP, escaneo de puertos,
  barrido SYN, flood ICMP, acceso remoto desde fuera de la LAN, Telnet/FTP sin
  cifrar, SMB 445 y RDP 3389 hacia Internet, SSDP/UPnP hacia Internet
  (1000090–1000100).
- **C2, exfiltración y descargas**: puertos de backdoor/C2 (1000101–1000102),
  ICMP grande (1000103), VNC 5900 (1000104), User-Agent curl/wget/PowerShell/
  python-requests/Go-http-client (1000105–1000109) y descargas HTTP de `.exe`,
  `.ps1` y `.bat` (1000110–1000112).

`threshold.append` define 41 filtros `event_filter` que limitan la frecuencia
de alertas ruidosas sin desactivar la regla. `snort.conf` incluye
`224.0.0.0/4` en `HOME_NET` para evitar el falso positivo de SSDP.

## 5. Servicio y tareas programadas

- **`SnortIDS`**: servicio NSSM, inicio automático, depende de `npcap`,
  reinicio automático a los 5 s, logs rotados a 5 MB.
- **`Snort_Notify_Watcher`**: vigila `alert.ids` en tiempo real y envía push
  ntfy con cooldown de 20 s (60 s para SID de descubrimiento 1000060–1000062),
  deduplicación y sanitización.
- **`Snort_LogRotate`**: rotación diaria de `alert.ids` (umbral 10 MB),
  compresión y retención de 14 archivos.
- **`Snort_Health`**: comprobación periódica; reinicia `SnortIDS` si está
  parado o el proceso falta, con máximo de 3 reinicios por hora.

## 6. Gestor (12 opciones)

`GESTOR_SNORT.cmd` (o `powershell -File snort-manager.ps1 -Opcion N`):

1. Estado general y salud del IDS.
2. Alertas recientes y resumen por SID.
3. Reglas locales, filtros y búsqueda por SID.
4. Configuración actual (`snort.conf` y servicio).
5. Verificación integral (`verify_snort.ps1`), con submenú para omitir ntfy,
   omitir Loopback, probar recuperación o forzar modo autónomo.
6. Servicio `SnortIDS`: iniciar, detener, reiniciar.
7. Rotación de logs y archivos.
8. Notificaciones ntfy: push de prueba, ver topic y rotar topic.
9. Diagnóstico de red, Npcap y sistema; en modo conjunto añade integridad
   SHA-256 de AdGuard Home y `test_fortress.ps1`.
10. Informe completo en `C:\Snort\log\informe-snort-FECHA.txt`.
11. Tareas programadas.
12. Ayuda detallada.

## 7. Notificaciones ntfy

- El topic se genera aleatorio y se guarda cifrado con DPAPI (ámbito de
  máquina) en `C:\Snort\etc\notify.env`; nunca en claro ni en git.
- En modo conjunto se intenta primero por Tor SOCKS5 y, si falla, por HTTPS
  directo. En modo autónomo se usa HTTPS directo.
- Para suscribirte, usa la URL que muestra el gestor (opción 8, subopción 2) en
  la app ntfy. No compartas el topic.

## 8. Seguridad y convivencia

- Snort es **pasivo**: no bloquea tráfico, no cambia rutas, DNS ni firewall.
- No toca AdGuard Home, Tor ni GoodbyeDPI, ni en modo conjunto. Solo añade
  respaldos en `C:\AdGuardHome\backup-pre-snort` (watchdog y manifiesto) para
  poder restaurar.
- Comparte Npcap con otras herramientas (WinDivert/GoodbyeDPI, AdGuard Home)
  sin conflicto: Npcap es solo captura.
- ACLs: `C:\Snort`, `etc`, `log\notify` y `notify.env` restringidos a SYSTEM y
  Administradores.
- Revisa [SECURITY.md](../SECURITY.md) y verifica los releases con
  `SHA256SUMS` y `gh attestation verify`.

## 9. Verificación y solución de problemas

Ver [VERIFICACION.md](VERIFICACION.md). Puntos clave:

- **Resultado esperado**: 28/28 en modo conjunto, 23/23 en autónomo.
- **Repetir verificación en menos de 5 minutos**: reinicia `SnortIDS`
  (`Restart-Service SnortIDS -Force`) y espera 4–5 s antes de repetir; los
  `event_filter` tienen ventana de 60–300 s.
- **Loopback**: si falla, reinstala Npcap marcando Loopback Support.
- **`snort -T` falla tras editar**: restaura desde
  `C:\Snort\backup-pre-install` o vuelve a ejecutar `INSTALAR_SNORT.cmd`.
- **Sin alertas nuevas**: comprueba el adaptador en `snort.conf`
  (`ipvar HOME_NET` y `-i`), que el servicio esté en ejecución y que el tráfico
  cruce la interfaz física.
- **Desinstalación**: `DESINSTALAR_SNORT.cmd` elimina servicio, tareas, reglas
  `Snort_*`, claves `SNORT_*` de `C:\AdGuardHome\config\.env` y `C:\Snort`;
  conserva logs con `-KeepLogs` y la carpeta con `-KeepSnortDir`. Restaura
  watchdog/manifiesto de The Fortress si existían.

## 10. Visor gráfico (`VER_SNORT.exe`)

Doble clic en `VER_SNORT.exe` (en `C:\Snort` tras instalar) para ver todo sin
consola y sin permisos de administrador. La ventana se actualiza con F5 y,
opcionalmente, cada 5 s:

- **Resumen**: servicio `SnortIDS`, modo (autónomo o conjunto), reglas activas,
alertas totales y de las últimas 24 h, top SID y última alerta.
- **Alertas**: lista de `alert.ids` con buscador, límite configurable
(200/500/1500/5000), detalle de la seleccionada y exportación a CSV.
- **Reglas y filtros**: rejillas de `local.rules` y `threshold.conf` con
búsqueda.
- **Sistema**: propiedades de `snort.conf` (`HOME_NET`, `LOCAL_IP`,
`GATEWAY_IP`, etc.), estado de servicios y tareas, y colas de los logs.
- Barra: Actualizar, Abrir logs, Abrir `alert.ids`, abrir `GESTOR_SNORT.cmd` y
`COMPROBAR_SNORT.cmd` (pide UAC) y casilla de auto-refresco.
- Solo lectura: nunca modifica configuración, reglas, servicio ni tareas.
- Ruta alternativa con la variable de entorno `SNORT_FORTRESS_DIR` (por
defecto `C:\Snort`).
- Comprobación sin interfaz: `VER_SNORT.exe --dump informe.txt` (informe de
comprobación) y `VER_SNORT.exe --smoke salida.txt` (abre la ventana, refresca,
cierra y escribe `SMOKE_OK`).
- Recompilar tras cambiar `viewer\VerSnort.cs`:
  `powershell -ExecutionPolicy Bypass -File scripts\build-viewer.ps1` (o
  `-Install` para copiar el EXE a `C:\Snort`). Usa el `csc.exe` de .NET
  Framework 4.x incluido en Windows; no necesita Visual Studio.
