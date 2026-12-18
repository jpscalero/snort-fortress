# Changelog

All notable changes to Snort Fortress are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the versioning
follows [SemVer](https://semver.org/).

## [1.1.0] - 2026-12-18

Adds the native `VER_SNORT.exe` viewer to see the whole Snort Fortress status
in a graphical interface, without a console and without administrator rights.

### Added

- `VER_SNORT.exe`: self-contained WinForms viewer (only .NET Framework 4.x, no
external dependencies) with four tabs: **Summary** (service, mode, rules,
alerts, top SIDs and last alert), **Alerts** (search, limit 200/500/1500/5000,
detail and CSV export), **Rules and filters** (two searchable grids) and
**System** (properties, services, tasks and log tails). Optional 5 s
auto-refresh, open logs and launch `GESTOR_SNORT.cmd` or `COMPROBAR_SNORT.cmd`
with UAC.
- `viewer\VerSnort.cs`: C# source of the viewer, compiled with the `csc.exe`
built into Windows (`/target:winexe`, C# 5).
- `scripts\build-viewer.ps1`: builds the viewer and, with `-Install`, copies it
to `C:\Snort\VER_SNORT.exe`; supports `SNORT_FORTRESS_DIR`.
- Headless modes `--dump <file>` (check report) and `--smoke <file>` (opens the
window, refreshes, closes and writes `SMOKE_OK`).
- The installer deploys `VER_SNORT.exe` to `C:\Snort`.
- The release attaches `VER_SNORT.exe` as a direct asset; `SHA256SUMS` covers
the ZIP and the EXE, and CI builds the viewer on every change.

## [1.0.0] - 2026-12-18

First standalone version of Snort Fortress, extracted from The Fortress
v2.2.7 and prepared to work on its own or alongside it.

### Added

- Dedicated repository and release (Snort used to ship only inside
  The Fortress).
- **Standalone mode** without AdGuard Home, Tor or GoodbyeDPI: Snort runs as a
  full IDS with Npcap, the `SnortIDS` service, scheduled tasks and ntfy over
  direct HTTPS. The mode is detected automatically and can be forced with
  `-Standalone`.
- **Combined mode** with The Fortress: ntfy over Tor with direct-HTTPS
  fallback, extended verification (28 checks), watchdog/manifest backup in
  `C:\AdGuardHome\backup-pre-snort` and coexistence with WinDivert and
  AdGuard.
- `scripts\install-snort.ps1`: idempotent installer with `-DryRun`, `-Undo`,
  backups, `snort.conf` rendering, `snort -T` with rollback, NSSM service,
  three scheduled tasks (`Snort_Notify_Watcher`, `Snort_LogRotate`,
  `Snort_Health`) and hardened ACLs.
- Launchers `INSTALAR_SNORT.cmd`, `COMPROBAR_SNORT.cmd`, `GESTOR_SNORT.cmd`
  and `DESINSTALAR_SNORT.cmd` with UAC elevation.
- `snort-manager.ps1`: 12-option manager with status, alerts, rules, config,
  verification (including forcing standalone mode), service control, rotation,
  ntfy, network/Npcap diagnostics (Fortress optional), full report, tasks and
  help.
- `verify_snort.ps1`: full verification in 28 checks (combined) or 23
  (standalone), with automatic The Fortress detection.
- `revert_snort.ps1`: clean uninstall that does not touch Npcap, AdGuard Home,
  Tor or GoodbyeDPI; restores watchdog/manifest when The Fortress was present.
- 55 local rules (SIDs 1000001–1000112, ASCII) and 41 `event_filter` filters:
  domain monitoring, scans, brute force, DNS/DoT leaks, WPAD, local discovery,
  remote access, C2/backdoor, tool User-Agents and HTTP downloads of
  `.exe`/`.ps1`/`.bat`.
- `HOME_NET` includes `224.0.0.0/4` to remove the SSDP false positive.
- Full ES/EN documentation: guide, verification, release notes, security,
  contributing and third-party notice.
- CI (PowerShell syntax, BOM, rules, Node tests, version consistency,
  `actionlint`, `markdownlint`, `gitleaks`) and release workflow with
  `SHA256SUMS` and SLSA attestation.

### Notes

- Requires Npcap with Loopback Support, Snort 2.9.x Win64 and NSSM installed by
  the user; the project does not redistribute binaries.
- Works with any version of The Fortress: if it is not present, Snort runs on
  its own.
