# Politica de seguridad

## Versiones con soporte

| Version | Soporte |
| --- | --- |
| 1.x | Si, correcciones de seguridad y errores graves |
| < 1.0 | No |

## Como informar de una vulnerabilidad

No abras un issue publico para vulnerabilidades. Usa el aviso privado:
<https://github.com/jpscalero/snort-fortress/security/advisories/new>

Incluye: version, version de Windows, pasos para reproducir, impacto y, si
puedes, una propuesta de correccion. Se responde en un plazo razonable y se
te acredita en las notas de la version cuando corresponda.

## Diseno de seguridad

- **Minimo privilegio**: el servicio `SnortIDS` corre como `LocalSystem` solo
  porque Npcap requiere privilegios para capturar; las tareas programadas
  (`Snort_Notify_Watcher`, `Snort_LogRotate`, `Snort_Health`) corren como
  `SYSTEM` con token limitado y solo ejecutan scripts con firma de ruta fija.
- **Sin binarios propios**: el proyecto solo publica scripts y reglas de texto.
  Los releases no incluyen ni descargan binarios: Snort, Npcap y NSSM los
  instala el usuario y el instalador solo usa copias locales.
- **Secretos**: el topic de ntfy se guarda cifrado con DPAPI (ambito de
  maquina) en `C:\Snort\etc\notify.dpapi`; nunca en texto plano ni en git.
  El archivo `notify.env` se crea con ACL restringida a SYSTEM y
  Administradores.
- **ACL**: `C:\Snort\etc` y los scripts desplegados solo son escribibles por
  SYSTEM y Administradores; los usuarios estandar solo leen.
- **Red**: Snort es pasivo (IDS). No bloquea trafico. Las notificaciones usan
  ntfy por HTTPS directo o via Tor si The Fortress esta instalado.
- **Integridad de releases**: cada release publica `SHA256SUMS` y una
  atestacion SLSA (`gh attestation verify <zip> --repo jpscalero/snort-fortress`).
- **Sin telemetria**: el proyecto no envia datos a terceros. Solo ntfy si el
  usuario configura un topic.

## Alcance

Quedan fuera: vulnerabilidades en Snort, Npcap, NSSM, ntfy, Windows o en The
Fortress. Informalas a sus responsables. Los falsos positivos o reglas que
generen ruido se tratan como errores normales (`issues`).
