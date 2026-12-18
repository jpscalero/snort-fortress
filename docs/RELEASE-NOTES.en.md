# Snort Fortress v1.0.0

First standalone version of Snort Fortress: Snort IDS 2.9.x Win64 for
Windows 10/11 with its own installer, manager, verifier and uninstaller. It
works **standalone** or **alongside The Fortress**; the mode is detected
automatically.

## Download and verification

- `snort-fortress-v1.0.0.zip`: full package (scripts, configuration, rules and
  documentation). It does not include Snort, Npcap or NSSM binaries.
- `SHA256SUMS`: SHA-256 hash of the ZIP.
- SLSA provenance attestation:

  ```bash
  gh attestation verify snort-fortress-v1.0.0.zip --repo jpscalero/snort-fortress
  ```

## Operating modes

| | Standalone (Snort only) | Combined (with The Fortress) |
| --- | --- | --- |
| When used | No `C:\AdGuardHome\watchdog.ps1` and no `AdGuardHome` service | Either one exists |
| ntfy | Direct HTTPS | Tor SOCKS5 with direct-HTTPS fallback |
| Verification | 23/23 checks | 28/28 checks |
| Backups | `C:\Snort\backup-pre-install` | Also `C:\AdGuardHome\backup-pre-snort` |
| DNS, Tor, GoodbyeDPI | Untouched | Respected; Snort only observes |

Force standalone mode: `verify_snort.ps1 -Standalone` or manager option 5,
sub-option 5.

## Main contents

- Installer `scripts\install-snort.ps1` (`-DryRun`, `-Undo`, local installer
  paths, backup, `snort -T` with rollback, `SnortIDS` service with NSSM and
  tasks `Snort_Notify_Watcher`, `Snort_LogRotate`, `Snort_Health`).
- Launchers `INSTALAR_SNORT.cmd`, `COMPROBAR_SNORT.cmd`, `GESTOR_SNORT.cmd`
  and `DESINSTALAR_SNORT.cmd`.
- Manager `snort-manager.ps1` with 12 options.
- Verifier `verify_snort.ps1` (28 checks combined, 23 standalone).
- Uninstaller `revert_snort.ps1` that does not touch Npcap, AdGuard Home, Tor
  or GoodbyeDPI.
- 55 local rules (SIDs 1000001–1000112) and 41 `event_filter` filters.
- ES/EN documentation: full guide, verification, security, contributing and
  third-party notice.

## Quick install

Requirements: Windows 10/11 x64, Npcap with Loopback Support, Snort 2.9.x
Win64 and NSSM x64 (see README). Then:

1. `INSTALAR_SNORT.cmd` (asks for UAC).
2. `COMPROBAR_SNORT.cmd` → must report 28/28 (combined) or 23/23 (standalone).
3. `GESTOR_SNORT.cmd` for daily use.

## Notes

- The project downloads and redistributes no binaries: only scripts, rules and
  documentation. Snort (GPL-2.0), Npcap and NSSM keep their own licenses.
- `HOME_NET` includes `224.0.0.0/4` to avoid SSDP false positives.
- If verification is repeated within 5 minutes, restart `SnortIDS` first
  (`Restart-Service SnortIDS -Force`): Snort 2.9.x `event_filter` windows are
  60–300 s.
- Snort IDS here is the same engine and rules as The Fortress v2.2.7; DNS and
  Snort releases are published separately.

## Links

- Repository: <https://github.com/jpscalero/snort-fortress>
- The Fortress (DNS): <https://github.com/jpscalero/adguardhome-tor-dns-fortress>
- Full guide (Spanish): `docs/GUIA-COMPLETA.md`
- Verification (Spanish): `docs/VERIFICACION.md`
