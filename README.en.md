# Snort Fortress

**Current version: 1.1.0**

Snort IDS 2.9.x Win64 for Windows 10/11 with installer, manager, verifier,
uninstaller and graphical viewer. It works **standalone** or **alongside The Fortress** (AdGuard
Home + Tor DNS + GoodbyeDPI). The mode is detected automatically: nothing has
to be chosen or configured by hand.

Sister repository (DNS only): [jpscalero/adguardhome-tor-dns-fortress](https://github.com/jpscalero/adguardhome-tor-dns-fortress)

## Operating modes

| | Standalone (Snort only) | Combined (with The Fortress) |
| --- | --- | --- |
| Requirement | Windows + Npcap + Snort + NSSM | Same + The Fortress installed |
| Detection | No `C:\AdGuardHome\watchdog.ps1` and no `AdGuardHome` service | Either one exists |
| ntfy notifications | Direct HTTPS (`https-direct`) | Tor SOCKS5 preferred; direct HTTPS fallback |
| Verification (`verify_snort.ps1`) | 23 checks | 28 checks (adds watchdog, SHA-256 integrity, `test_fortress.ps1` and coexistence) |
| Backups | `C:\Snort\backup-pre-install` | Also `C:\AdGuardHome\backup-pre-snort` (watchdog and manifest) |
| DNS, Tor, GoodbyeDPI | Untouched | Respected; Snort only observes traffic |

Standalone mode can be forced with `-Standalone` in `verify_snort.ps1` or from
the manager (option 5, sub-option 5). The installer picks the mode based on
what it finds on the machine.

## Contents

| File | Purpose |
| --- | --- |
| `INSTALAR_SNORT.cmd` | Installs or repairs Snort IDS (elevates UAC and runs `scripts\install-snort.ps1`) |
| `COMPROBAR_SNORT.cmd` | One-click full verification (`verify_snort.ps1`) |
| `GESTOR_SNORT.cmd` | 12-option console manager (`snort-manager.ps1`) |
| `VER_SNORT.exe` | Graphical viewer: status, alerts, rules/filters and system (no admin) |
| `DESINSTALAR_SNORT.cmd` | Guided uninstall (`revert_snort.ps1`) |
| `viewer\VerSnort.cs` | C# source of the viewer (WinForms, C# 5) |
| `scripts\build-viewer.ps1` | Builds `VER_SNORT.exe` with the Windows `csc.exe` (`-Install` copies it to `C:\Snort`) |
| `scripts\install-snort.ps1` | Installer with `-DryRun`, `-Undo` and optional local paths |
| `scripts\snort-notify.ps1` | Alert watcher with rate limiting and ntfy push |
| `scripts\snort-logrotate.ps1` | Log rotation and compression |
| `scripts\snort-health.ps1` | `SnortIDS` service watchdog with controlled restarts |
| `config\snort.conf.template` | Configuration template (`HOME_NET` filled at install time) |
| `config\local.rules` | 55 ASCII local rules |
| `config\threshold.append` | 41 `event_filter` anti-noise filters |
| `docs\GUIA-COMPLETA.md` | Full guide (Spanish) |
| `docs\VERIFICACION.md` | Verification details (Spanish) |

## Requirements

- Windows 10/11 x64 with PowerShell 5.1 and administrator rights.
- Npcap installed **with Loopback Support** (<https://npcap.com/#download>).
- Snort 2.9.x Win64 installed in `C:\Snort` (<https://www.snort.org/downloads>)
  or a local installer passed with `-SnortInstallerPath`.
- NSSM x64 in `C:\Snort\tools\nssm.exe`, in `PATH` or passed with `-NssmPath`
  (<https://nssm.cc/download>).

The project downloads and redistributes no third-party binaries: only scripts,
rules and documentation, plus its own viewer `VER_SNORT.exe` compiled from
`viewer\VerSnort.cs`.

## Installation

1. Install Npcap (with Loopback) and Snort 2.9.x Win64 if not present.
2. Copy NSSM to `C:\Snort\tools\nssm.exe` or have `nssm.exe` in `PATH`.
3. Optional: dry run without changes.

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\install-snort.ps1 -DryRun
   ```

4. Double-click `INSTALAR_SNORT.cmd` (or run the `.ps1` as administrator). The
   installer backs up previous files, validates with `snort.exe -T` and only
   then enables the service.
5. Check with `COMPROBAR_SNORT.cmd` and manage with `GESTOR_SNORT.cmd`.

## Daily use

`GESTOR_SNORT.cmd` shows a menu with:

1. Overall IDS health and status.
2. Recent alerts and per-SID summary.
3. Local rules, filters and SID lookup.
4. Current configuration (`snort.conf` and service).
5. Full verification (`verify_snort.ps1`, with forced standalone mode).
6. `SnortIDS` service: start, stop, restart.
7. Log and file rotation.
8. ntfy notifications: test, topic and topic rotation.
9. Network, Npcap and system diagnostics (plus integrity when The Fortress exists).
10. Full report in `C:\Snort\log`.
11. Scheduled tasks.
12. Detailed help.

## Viewer (`VER_SNORT.exe`)

Double-click `VER_SNORT.exe` (in `C:\Snort` after installing). It is a
read-only WinForms window, with no console and no administrator rights:

- **Summary**: service, mode (standalone/combined), rules, alerts and top SID
cards, with the latest alert.
- **Alerts**: search box, limit 200/500/1500/5000, selected alert detail and
CSV export.
- **Rules and filters**: grids of the 55 local rules and the 41 `event_filter`
filters, with search.
- **System**: `snort.conf` properties, services, scheduled tasks and log tails.
- Toolbar: Refresh (F5), Open logs, Open `alert.ids`, open `GESTOR_SNORT.cmd`
or `COMPROBAR_SNORT.cmd` (UAC) and 5 s auto-refresh.
- The path can be changed with the `SNORT_FORTRESS_DIR` environment variable
(default `C:\Snort`).
- Headless checks: `VER_SNORT.exe --dump report.txt` (full report) and
`VER_SNORT.exe --smoke output.txt` (opens the window, refreshes, closes and
writes `SMOKE_OK`).
- Rebuild: `powershell -ExecutionPolicy Bypass -File scripts\build-viewer.ps1`
(or `-Install` to copy it to `C:\Snort`). It only needs the .NET Framework 4.x
`csc.exe` included in Windows.

## Rules and filters

The 55 local rules (own SID range, ASCII, no literal private IPs) cover:

- Monitored domains (Facebook, Instagram, TikTok, Pastebin) over DNS and TLS SNI.
- LAN ping between hosts and external ping to the protected machine.
- Nmap scans (SYN, FIN, XMAS, NULL, payload) and SYN sweeps against the DNS
  server and the LAN.
- SSH and RDP connections to the protected machine.
- Possible DNS leak outside AdGuard (UDP and TCP) and DNS-over-TLS (853).
- Local discovery (mDNS, LLMNR, NBT-NS), WPAD and access to internal ports of
  The Fortress.
- SSH/RDP brute force, port scanning, ICMP flood, remote access from outside,
  cleartext Telnet/FTP/SMB/RDP to the Internet, SSDP/UPnP to the Internet,
  backdoor/C2 ports, large ICMP, VNC, tool User-Agents (curl, wget, PowerShell,
  python-requests, Go-http-client) and HTTP downloads of `.exe`, `.ps1` and
  `.bat`.

`threshold.append` installs 41 `event_filter` filters to cut noise without
disabling detection. In `snort.conf`, `HOME_NET` includes the local network,
`127.0.0.1/32` and `224.0.0.0/4`, which avoids SSDP false positives.

## Service and tasks

- Windows service `SnortIDS` (NSSM), automatic start, depends on `npcap`;
  logs in `C:\Snort\log\snort-service.*.log` with 5 MB rotation.
- `Snort_Notify_Watcher`: watcher of `C:\Snort\log\alert.ids` with 20 s
  cooldown (60 s for discovery).
- `Snort_LogRotate`: daily rotation of `alert.ids` and log cleanup.
- `Snort_Health`: periodic watchdog; restarts `SnortIDS` if stopped, at most
  3 restarts per hour.

## ntfy notifications

The topic is random and stored encrypted with DPAPI (machine scope) in
`C:\Snort\etc\notify.env`, with a restricted ACL. Configure and test it from
the manager (option 8). With The Fortress present, Tor SOCKS5 is tried first
and direct HTTPS is the fallback; standalone mode uses direct HTTPS.

## Verification

`COMPROBAR_SNORT.cmd` runs `verify_snort.ps1`. Expected result:

- Combined mode: **28/28** checks OK.
- Standalone mode (`-Standalone` or without The Fortress): **23/23** OK.

It covers syntax, service, drivers, tasks, binary, real rule firing, Loopback
capture, ntfy, rotation, health and local rules. See
[docs/VERIFICACION.md](docs/VERIFICACION.md) (Spanish).

## Uninstall

`DESINSTALAR_SNORT.cmd` asks for confirmation (`SI`) and removes only its own
items: `SnortIDS` service, `Snort_*` tasks, `Snort_*` firewall rules,
`SNORT_*` keys from `C:\AdGuardHome\config\.env` and `C:\Snort`. If The
Fortress is present, its watchdog and manifest are restored from
`C:\AdGuardHome\backup-pre-snort`. It does not touch Npcap, AdGuard Home, Tor
or GoodbyeDPI. Options: `-KeepLogs` and `-KeepSnortDir`.

## Security

See [SECURITY.md](SECURITY.md). Every release publishes `SHA256SUMS` and an
SLSA attestation:

```bash
gh attestation verify snort-fortress-v1.1.0.zip --repo jpscalero/snort-fortress
```

## Documentation

- [Full guide (Spanish)](docs/GUIA-COMPLETA.md)
- [Verification (Spanish)](docs/VERIFICACION.md)
- [Release notes](docs/RELEASE-NOTES.en.md)
- [Changelog](CHANGELOG.en.md)
- [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Notice](NOTICE)

## License

MIT (see [LICENSE](LICENSE)). Snort, Npcap and NSSM are third-party components
with their own licenses; see [NOTICE](NOTICE).
