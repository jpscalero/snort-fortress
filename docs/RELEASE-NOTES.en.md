# Snort Fortress v1.1.0

Adds the native `VER_SNORT.exe` viewer to see all of Snort Fortress in a
graphical interface on Windows, with no console and no administrator rights.

## Download and verification

- `VER_SNORT.exe`: self-contained viewer (WinForms, only .NET Framework 4.x).
  The installer also copies it to `C:\Snort\VER_SNORT.exe`.
- `snort-fortress-v1.1.0.zip`: full package (scripts, configuration, rules,
  documentation, viewer source and `VER_SNORT.exe`). It does not include Snort,
  Npcap or NSSM binaries.
- `SHA256SUMS`: SHA-256 hash of the ZIP and of `VER_SNORT.exe`.
- SLSA provenance attestation for the ZIP:

  ```bash
  gh attestation verify snort-fortress-v1.1.0.zip --repo jpscalero/snort-fortress
  ```

## New: `VER_SNORT.exe` viewer

- **Summary**: service, mode (standalone or combined), rules, alerts and top
  SID cards, plus the latest alert.
- **Alerts**: search box, limit 200/500/1500/5000, selected alert detail and
  CSV export.
- **Rules and filters**: grids with the 55 local rules and the 41
  `event_filter` filters, with search.
- **System**: `snort.conf` properties, services, scheduled tasks and log tails.
- Toolbar: Refresh (F5), Open logs, Open `alert.ids`, open `GESTOR_SNORT.cmd`
  or `COMPROBAR_SNORT.cmd` (UAC) and 5 s auto-refresh.
- Read-only and no admin rights needed (reads `C:\Snort`); path configurable
  with `SNORT_FORTRESS_DIR`.
- Check modes: `VER_SNORT.exe --dump report.txt` and
  `VER_SNORT.exe --smoke output.txt`.
- Rebuild: `powershell -ExecutionPolicy Bypass -File scripts\build-viewer.ps1`
  (uses the Windows `csc.exe`; `-Install` copies the EXE to `C:\Snort`).

## Operating modes

| | Standalone (Snort only) | Combined (with The Fortress) |
| --- | --- | --- |
| When it is used | No `C:\AdGuardHome\watchdog.ps1` and no `AdGuardHome` service | Either one exists |
| ntfy | Direct HTTPS | Tor SOCKS5 with direct HTTPS fallback |
| Verification | 23/23 checks | 28/28 checks |
| Backups | `C:\Snort\backup-pre-install` | Also `C:\AdGuardHome\backup-pre-snort` |
| DNS, Tor, GoodbyeDPI | Untouched | Respected; Snort only observes |

Force standalone mode: `verify_snort.ps1 -Standalone` or manager, option 5,
sub-option 5.

## Main contents

- `VER_SNORT.exe` viewer with its source `viewer\VerSnort.cs` and build script
  `scripts\build-viewer.ps1`.
- Installer `scripts\install-snort.ps1` (`-DryRun`, `-Undo`, local installer
  paths, backups, `snort -T` with rollback, `SnortIDS` service with NSSM and
  tasks `Snort_Notify_Watcher`, `Snort_LogRotate` and `Snort_Health`).
- Launchers `INSTALAR_SNORT.cmd`, `COMPROBAR_SNORT.cmd`, `GESTOR_SNORT.cmd` and
  `DESINSTALAR_SNORT.cmd`.
- Manager `snort-manager.ps1` with 12 options.
- Verifier `verify_snort.ps1` (28 checks in combined mode, 23 in standalone).
- Uninstaller `revert_snort.ps1` that does not touch Npcap, AdGuard Home, Tor
  or GoodbyeDPI.
- 55 local rules (SID 1000001–1000112) and 41 `event_filter` filters.
- ES/EN documentation: full guide, verification, security, contributing and
  third-party notice.

## Quick install

Requirements: Windows 10/11 x64, Npcap with Loopback Support, Snort 2.9.x Win64
and NSSM x64 (see README). Then:

1. `INSTALAR_SNORT.cmd` (asks for UAC).
2. `COMPROBAR_SNORT.cmd` → must report 28/28 (combined) or 23/23 (standalone).
3. `VER_SNORT.exe` to see everything in a graphical interface, or
   `GESTOR_SNORT.cmd` for day-to-day console use.

## Notes

- The project downloads and redistributes no third-party binaries: only
  scripts, rules, documentation and its own `VER_SNORT.exe` viewer, compiled
  from the included source code. Snort (GPL-2.0), Npcap and NSSM keep their
  licenses.
- `VER_SNORT.exe` is read-only: it does not change configuration, service or
  rules. Actions that need elevation are delegated to `GESTOR_SNORT.cmd` and
  `COMPROBAR_SNORT.cmd`.
- `HOME_NET` includes `224.0.0.0/4` to avoid SSDP false positives.
- If verification is repeated within 5 minutes, restart `SnortIDS` first
  (`Restart-Service SnortIDS -Force`): Snort 2.9.x `event_filter` windows are
  60–300 s.

## Links

- Repository: <https://github.com/jpscalero/snort-fortress>
- The Fortress (DNS): <https://github.com/jpscalero/adguardhome-tor-dns-fortress>
- Full guide: `docs/GUIA-COMPLETA.md`
- Verification: `docs/VERIFICACION.md`
