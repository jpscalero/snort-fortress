# Contribuir

Gracias por querer mejorar Snort Fortress. Este repositorio contiene solo los
scripts, reglas y documentacion del IDS; The Fortress (DNS) vive en
<https://github.com/jpscalero/adguardhome-tor-dns-fortress>.

## Requisitos

- Windows 10/11 con PowerShell 5.1 o superior.
- Node.js 18 o superior para `node --test tests/`.
- Opcional: `PSScriptAnalyzer` y `markdownlint-cli2`.

## Convenciones

1. **Idioma**: documentacion y mensajes de consola en espanol claro; los
   archivos `*.en.md` mantienen la version inglesa.
2. **PowerShell 5.1**: sin operadores solo de PowerShell 7 (`??`, `&&`, `||`).
   Todos los `.ps1` se guardan en UTF-8 **con BOM** y los `.cmd` en CRLF.
3. **Ids de reglas**: SID local entre `1000001` y `1999999`, texto ASCII, sin
   IPs privadas literales (usar variables de `snort.conf`).
4. **Cambios de reglas o filtros**: actualiza `config/local.rules`,
   `config/threshold.append` y anade la entrada en `CHANGELOG.md` y
   `CHANGELOG.en.md`.
5. **Version**: `package.json`, `README.md`, `README.en.md`, `CHANGELOG.md`,
   `CHANGELOG.en.md` y `docs/RELEASE-NOTES*.md` deben coincidir (lo valida el
   CI).
6. **Commits**: mensajes cortos en imperativo (`Anade regla ...`, `Corrige ...`).

## Antes de enviar un pull request

```powershell
node --test tests/
powershell -ExecutionPolicy Bypass -File verify_snort.ps1 -Standalone
```

El CI ejecuta ademas: parseo de todos los `.ps1`, comprobacion de BOM,
validacion de reglas, `actionlint`, `markdownlint-cli2` y `gitleaks`.

## Pruebas en un equipo real

No hace falta que el equipo de desarrollo tenga The Fortress. El modo
autonomo se instala con:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-snort.ps1
```

El instalador detecta si The Fortress existe y elige el modo conjunto; si no,
el autonomo. `-ForceStandalone` fuerza el autonomo.
