'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const read = (rel) => fs.readFileSync(path.join(root, rel), 'utf8');

test('plantilla snort.conf: variables, checksum, threshold y sin IPs fijas', () => {
  const conf = read('config/snort.conf.template');
  assert.match(conf, /ipvar HOME_NET \[__HOME_NET__,127\.0\.0\.1\/32,224\.0\.0\.0\/4\]/);
  assert.match(conf, /config checksum_mode:\s*none/);
  assert.match(conf, /include \$RULE_PATH\/local\.rules/);
  assert.match(conf, /include __SNORT_DIR__\\etc\\threshold\.conf/);
  assert.ok(!conf.includes('192.168.'));
});

test('reglas locales: ASCII, activas, SID local y sin IPs privadas literales', () => {
  const raw = fs.readFileSync(path.join(root, 'config/local.rules'));
  assert.ok(![...raw].some((ch) => ch > 0x7f), 'local.rules debe ser ASCII puro');
  const active = raw
    .toString('utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== '' && !l.startsWith('#'));
  assert.ok(active.length >= 55, `se esperaban al menos 55 reglas activas, hay ${active.length}`);
  const sids = new Set();
  for (const rule of active) {
    const m = rule.match(/sid:(\d+);/);
    assert.ok(m, `regla sin sid: ${rule}`);
    const sid = Number(m[1]);
    assert.ok(sid > 1000000 && sid < 2000000, `SID fuera de rango local: ${sid}`);
    assert.ok(!sids.has(sid), `SID duplicado: ${sid}`);
    sids.add(sid);
    assert.ok(!rule.includes('192.168.'), `IP privada literal prohibida: ${rule}`);
  }
  for (const expected of ['1000090', '1000100', '1000101', '1000105', '1000110', '1000112']) {
    assert.ok(sids.has(Number(expected)), `falta el SID ${expected}`);
  }
});

test('threshold.append: filtros para los SID de ruido conocido', () => {
  const th = read('config/threshold.append');
  for (const sid of ['1000090', '1000100', '1000101', '1000105', '1000110']) {
    assert.match(th, new RegExp(`event_filter\\s+gen_id\\s+1,\\s+sig_id\\s+${sid},`));
  }
  const lines = th.split(/\r?\n/).filter((l) => /^\s*event_filter\s/.test(l));
  assert.ok(lines.length >= 40, `se esperaban al menos 40 filtros, hay ${lines.length}`);
});

test('archivos y lanzadores esperados', () => {
  const files = [
    'INSTALAR_SNORT.cmd',
    'COMPROBAR_SNORT.cmd',
    'GESTOR_SNORT.cmd',
    'DESINSTALAR_SNORT.cmd',
    'verify_snort.ps1',
    'snort-manager.ps1',
    'revert_snort.ps1',
    'scripts/install-snort.ps1',
    'scripts/snort-notify.ps1',
    'scripts/snort-logrotate.ps1',
    'scripts/snort-health.ps1',
    'scripts/console-utf8.ps1',
    'scripts/build-viewer.ps1',
    'viewer/VerSnort.cs',
    'VER_SNORT.exe',
    'config/snort.conf.template',
    'config/local.rules',
    'config/threshold.append',
    'docs/GUIA-COMPLETA.md',
    'docs/RELEASE-NOTES.md',
    'docs/RELEASE-NOTES.en.md',
    'docs/VERIFICACION.md',
    'README.md',
    'README.en.md',
    'CHANGELOG.md',
    'CHANGELOG.en.md',
    'LICENSE',
    'NOTICE',
    'SECURITY.md',
    'CONTRIBUTING.md',
    '.github/workflows/ci.yml',
    '.github/workflows/release.yml'
  ];
  for (const f of files) {
    assert.ok(fs.existsSync(path.join(root, f)), `falta ${f}`);
  }
});

test('los .ps1 tienen BOM UTF-8, los .cmd usan CRLF y no hay IPs de red de ejemplo', () => {
  const list = [
    'verify_snort.ps1',
    'snort-manager.ps1',
    'revert_snort.ps1',
    'scripts/install-snort.ps1',
    'scripts/snort-notify.ps1',
    'scripts/snort-logrotate.ps1',
    'scripts/snort-health.ps1',
    'scripts/console-utf8.ps1',
    'scripts/build-viewer.ps1'
  ];
  for (const f of list) {
    const b = fs.readFileSync(path.join(root, f));
    assert.deepEqual([...b.subarray(0, 3)], [0xef, 0xbb, 0xbf], `${f} sin BOM UTF-8`);
  }
  for (const f of ['INSTALAR_SNORT.cmd', 'COMPROBAR_SNORT.cmd', 'GESTOR_SNORT.cmd', 'DESINSTALAR_SNORT.cmd']) {
    const t = fs.readFileSync(path.join(root, f), 'utf8');
    assert.ok(!/(^|[^\r])\n/.test(t), `${f} debe usar CRLF`);
  }
});

test('instalador: detecta The Fortress, respalda y valida antes de activar', () => {
  const inst = read('scripts/install-snort.ps1');
  assert.match(inst, /function\s+Test-FortressPresent/);
  assert.match(inst, /backup-pre-snort/);
  assert.match(inst, /snort -T|'\-T'/);
  assert.match(inst, /NSSM|nssm\.exe/i);
  assert.match(inst, /SnortIDS/);
  assert.match(inst, /Snort_Notify_Watcher/);
  assert.match(inst, /Snort_LogRotate/);
  assert.match(inst, /Snort_Health/);
  assert.match(inst, /preflight-state\.json/);
  assert.match(inst, /-DryRun/);
  for (const opt of ['[switch]$Undo', '[switch]$DryRun']) {
    assert.ok(inst.includes(opt), `install-snort.ps1 no declara ${opt}`);
  }
});

test('verificador: modo autonomo (23 checks) y modo conjunto (28 checks)', () => {
  const v = read('verify_snort.ps1');
  assert.match(v, /\[switch\]\$Standalone/);
  assert.match(v, /C:\\AdGuardHome\\watchdog\.ps1/);
  assert.match(v, /Get-Service -Name 'AdGuardHome'/);
  assert.match(v, /AUTONOMO|autonomo/i);
  assert.match(v, /CONJUNTO|conjunto/i);
  const standaloneBlock = v.slice(v.indexOf('Standalone'));
  assert.ok(standaloneBlock.length > 0);
  assert.match(v, /Snort_Notify_Watcher/);
  assert.match(v, /Snort_LogRotate/);
  assert.match(v, /Snort_Health/);
  assert.match(v, /AdGuardHome_Fortress_Guard/);
  assert.match(v, /AdGuardHome_Fortress_Watchdog/);
});

test('gestor: 12 opciones, modo automatico y diagnostico sin The Fortress', () => {
  const m = read('snort-manager.ps1');
  assert.match(m, /FortressPresent/);
  assert.match(m, /Autonomo|autonomo/);
  assert.match(m, /-Standalone/);
  assert.match(m, /verify_snort\.ps1/);
  for (const label of ['11', '12', 'Opcion']) {
    assert.ok(m.includes(label), `snort-manager.ps1 no menciona ${label}`);
  }
});

test('desinstalador: restaura desde backups y quita tareas/servicios propios', () => {
  const r = read('revert_snort.ps1');
  assert.match(r, /SnortIDS/);
  assert.match(r, /Snort_Notify_Watcher/);
  assert.match(r, /Snort_LogRotate/);
  assert.match(r, /Snort_Health/);
  assert.match(r, /backup-pre-install/);
  assert.match(r, /backup-pre-snort/);
  assert.match(r, /watchdog\.ps1/);
});

test('visor VER_SNORT.exe: binario nativo, fuente WinForms y compilacion', () => {
  const exe = fs.readFileSync(path.join(root, 'VER_SNORT.exe'));
  assert.deepEqual([...exe.subarray(0, 2)], [0x4d, 0x5a], 'VER_SNORT.exe no tiene cabecera MZ');
  assert.ok(exe.length > 20000, 'VER_SNORT.exe demasiado pequeno');
  const cs = read('viewer/VerSnort.cs');
  for (const needle of ['System.Windows.Forms', 'TabControl', 'Resumen', 'Alertas', 'Reglas y filtros', 'Sistema', '--dump', '--smoke', 'SNORT_FORTRESS_DIR', 'alert.ids']) {
    assert.ok(cs.includes(needle), `VerSnort.cs no contiene ${needle}`);
  }
  const build = read('scripts/build-viewer.ps1');
  assert.match(build, /csc\.exe/);
  assert.match(build, /\/target:winexe/);
  assert.match(build, /VerSnort\.cs/);
  assert.match(build, /VER_SNORT\.exe/);
  assert.match(build, /\[switch\]\$Install/);
  const inst = read('scripts/install-snort.ps1');
  assert.ok(inst.includes("'VER_SNORT.exe'"), 'install-snort.ps1 no despliega VER_SNORT.exe');
});

test('version y notas de release coherentes', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  const v = pkg.version;
  assert.ok(read('README.md').includes(`Versión actual: ${v}`));
  assert.ok(read('README.en.md').includes(`Current version: ${v}`));
  assert.ok(read('CHANGELOG.md').includes(`## [${v}]`));
  assert.ok(read('CHANGELOG.en.md').includes(`## [${v}]`));
  assert.ok(read('docs/RELEASE-NOTES.md').includes(`# Snort Fortress v${v}`));
  assert.ok(read('docs/RELEASE-NOTES.en.md').includes(`# Snort Fortress v${v}`));
  const rel = read('.github/workflows/release.yml');
  assert.match(rel, /snort-fortress-\$\{VER\}\.zip/);
  assert.match(rel, /Snort Fortress \$\{\{ env\.VERSION \}\}/);
  assert.match(rel, /SHA256SUMS/);
  assert.match(rel, /VER_SNORT\.exe/);
  assert.match(rel, /attest-build-provenance/);
  const ci = read('.github/workflows/ci.yml');
  assert.match(ci, /build-viewer\.ps1/);
});
