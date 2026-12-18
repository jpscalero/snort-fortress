# Verificación de Snort Fortress

`verify_snort.ps1` (o `COMPROBAR_SNORT.cmd`) comprueba de extremo a extremo que
Snort IDS está instalado, funcionando y detectando tráfico real en Windows
10/11. Se ejecuta como administrador.

## Modos y resultado esperado

| Modo | Cuándo | Checks |
| --- | --- | --- |
| Conjunto | Existe `C:\AdGuardHome\watchdog.ps1` o el servicio `AdGuardHome` | **28/28** |
| Autónomo | No existe The Fortress, o se pasa `-Standalone` | **23/23** |

La detección es automática. `-Standalone` fuerza el modo autónomo aunque The
Fortress esté presente y omite sus comprobaciones. En el gestor: opción 5,
subopción 5.

## Qué comprueba (9 bloques)

1. **Servicios y drivers**: `SnortIDS` en ejecución, driver `npcap`, y en modo
   conjunto también `AdGuardHome` (y `GoodbyeDPI`/`tor` si existen).
2. **Tareas programadas**: `Snort_Notify_Watcher` y `Snort_Health` en
   ejecución, `Snort_LogRotate` registrada; en modo conjunto añade
   `AdGuardHome_Fortress_Watchdog` (en ejecución) y
   `AdGuardHome_Fortress_Guard`.
3. **Binario Snort**: `snort.exe -V`, `-W` y validación de la configuración con
   `snort.exe -T -c C:\Snort\etc\snort.conf`.
4. **Disparo real de reglas** sobre la interfaz física: genera tráfico de
   prueba y confirma que se escriben alertas en `C:\Snort\log\alert.ids`.
5. **Captura Loopback** en `\Device\NPF_Loopback` (requiere Npcap con Loopback
   Support).
6. **Notificaciones push**: ejecuta `snort-notify.ps1` (por Tor si hay The
   Fortress y Tor responde; si no, HTTPS directo). Se puede omitir con
   `-SkipNtfyTest`.
7. **Rotación de logs**: comprueba `snort-logrotate.ps1` y los archivos de
   `C:\Snort\log`.
8. **Salud y recuperación**: en modo autónomo valida `Snort_Health`; en modo
   conjunto valida el watchdog de The Fortress, la integridad SHA-256 y la
   recuperación.
9. **Cierre**: en modo conjunto ejecuta `test_fortress.ps1`; en autónomo valida
   reglas locales y ficheros de Snort.

## Parámetros útiles

| Parámetro | Efecto |
| --- | --- |
| `-Standalone` | Fuerza modo autónomo (23 checks) |
| `-SkipNtfyTest` | Omite la prueba real de notificación push |
| `-SkipLoopback` | Omite la captura en Loopback |
| `-TestRecovery` | Prueba de recuperación del servicio |

## Interpretación

- Cada línea muestra `OK`, `AVISO` o `FALLO` con su detalle.
- Código de salida `0` si todo está OK; distinto de `0` si hay fallos.
- En modo conjunto se añaden 5 checks de The Fortress (driver WinDivert,
  watchdog, guardián, integridad SHA-256 y suite `test_fortress.ps1`) a los 23
  base.

## Problemas frecuentes

- **Fallan checks de alertas tras repetir la verificación**: los
  `event_filter` de Snort 2.9.x tienen ventana de 60–300 s. Reinicia
  `SnortIDS` (`Restart-Service SnortIDS -Force`), espera 4–5 s y repite.
- **Falla Loopback**: Npcap se instaló sin Loopback Support. Reinstálalo
  marcando esa opción.
- **Falla `snort.exe -T`**: revisa `C:\Snort\etc\snort.conf` y que
  `C:\Snort\rules\local.rules` sea ASCII. El instalador guarda copia del
  anterior en `C:\Snort\backup-pre-install`.
- **Falla la prueba ntfy**: revisa el topic en el gestor (opción 8) y la
  conectividad. En modo autónomo no hace falta Tor.
- **`test_fortress.ps1` falla en modo conjunto**: es un problema de The
  Fortress; el verificador de Snort lo muestra pero no modifica nada.
