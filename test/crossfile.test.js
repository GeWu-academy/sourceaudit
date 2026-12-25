'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { scanPaths, scanCode } = require('../lib/scanner');

const bin = path.resolve(__dirname, '../bin/sourceaudit.js');

test('cross-file taint traces PHP, Node, Python, and Go calls and replaces lowconf warnings', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sourceaudit-cross-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  fs.writeFileSync(path.join(dir, 'cross_helper.php'), "<?php\nfunction run_query_helper($conn, $input) {\n  return mysqli_query($conn, \"SELECT * FROM items WHERE k='\" . $input . \"'\");\n}\n");
  fs.writeFileSync(path.join(dir, 'cross_entry.php'), "<?php\nrequire_once 'cross_helper.php';\n$k = $_GET['k'];\nrun_query_helper($conn, $k);\n");

  fs.writeFileSync(path.join(dir, 'helper.js'), "export function execUserCmd(cmd) {\n  return exec(cmd);\n}\n");
  fs.writeFileSync(path.join(dir, 'entry.js'), "import { execUserCmd } from './helper.js';\nfunction handler(req) {\n  const c = req.query.c;\n  execUserCmd(c);\n}\n");

  fs.writeFileSync(path.join(dir, 'py_sink.py'), "def run_shell_job(payload):\n    import os\n    os.system(payload)\n");
  fs.writeFileSync(path.join(dir, 'py_entry.py'), "from py_sink import run_shell_job\ndef route():\n    x = request.args.get('x')\n    run_shell_job(x)\n");

  fs.writeFileSync(path.join(dir, 'db_wrap.go'), "package main\nfunc runRawSQL(db *sql.DB, q string) {\n  db.Query(\"SELECT * FROM t WHERE a=\" + q)\n}\n");
  fs.writeFileSync(path.join(dir, 'handler.go'), "package main\nfunc api(c *gin.Context, db *sql.DB) {\n  v := c.Query(\"v\")\n  runRawSQL(db, v)\n}\n");

  const report = await scanPaths([dir]);
  const cross = report.findings.filter(f => f.rule === 'sourceaudit-crossfile');
  assert.ok(cross.some(f => f.file === 'cross_helper.php' && f.cat === 'sqli' && f.sev === 'critical' && f.source.file === 'cross_entry.php' && f.callsite.line === 4));
  assert.ok(cross.some(f => f.file === 'helper.js' && f.cat === 'rce' && f.sev === 'critical' && f.source.file === 'entry.js'));
  assert.ok(cross.some(f => f.file === 'py_sink.py' && f.cat === 'rce' && f.sev === 'critical' && f.source.file === 'py_entry.py'));
  assert.ok(cross.some(f => f.file === 'db_wrap.go' && f.cat === 'sqli' && f.sev === 'critical' && f.source.file === 'handler.go'));
  // Replaced low-confidence duplicate on cross_helper.php:3
  assert.ok(!report.findings.some(f => f.file === 'cross_helper.php' && f.line === 3 && f.rule === 'awdpplus-lowconf'));
});

test('cross-file taint propagates across two hops (entry -> mid -> sink)', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sourceaudit-hop-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  fs.writeFileSync(path.join(dir, 'dao.php'), "<?php\nfunction dao_fetch($conn, $sql) {\n  return mysqli_query($conn, $sql);\n}\n");
  fs.writeFileSync(path.join(dir, 'svc.php'), "<?php\nrequire_once 'dao.php';\nfunction svc_fetch($conn, $q) {\n  return dao_fetch($conn, $q);\n}\n");
  fs.writeFileSync(path.join(dir, 'ctrl.php'), "<?php\nrequire_once 'svc.php';\n$id = $_POST['id'];\nsvc_fetch($conn, $id);\n");

  const report = await scanPaths([dir]);
  assert.ok(report.findings.some(f => f.rule === 'sourceaudit-crossfile' && f.file === 'dao.php' && f.source.file === 'ctrl.php' && f.cat === 'sqli' && f.sev === 'critical'));
});

test('incomplete loopback denylist rule flags denylist bypasses but not strict allowlists', () => {
  const denyFn = [
    'function isApplicationHost(url) {',
    '  const host = new URL(hostUrl());',
    "  return url.port === host.port && (url.hostname === host.hostname || ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname));",
    '}'
  ].join('\n');
  const denyHits = scanCode(denyFn, { lang: 'node', lowconf: false }).findings.filter(f => f.rule === 'sourceaudit-guard-audit');
  assert.equal(denyHits.length, 1);
  assert.equal(denyHits[0].cat, 'ssrf');

  const safeHardened = [
    'function isApplicationHost(url) {',
    '  const h = url.hostname.replace(/\\.$/, "");',
    "  if (h === '0.0.0.0' || h.endsWith('.localhost') || /^::ffff:/.test(h)) return true;",
    "  return ['localhost', '127.0.0.1', '[::1]'].includes(h);",
    '}'
  ].join('\n');
  assert.equal(scanCode(safeHardened, { lang: 'node', lowconf: false }).findings.filter(f => f.rule === 'sourceaudit-guard-audit').length, 0);

  const allowList = [
    'function check(url) {',
    "  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);",
    "  if (!(url.protocol === 'https:' || (loopback && url.protocol === 'http:'))) throw new Error('blocked');",
    '}'
  ].join('\n');
  assert.equal(scanCode(allowList, { lang: 'node', lowconf: false }).findings.filter(f => f.rule === 'sourceaudit-guard-audit').length, 0);
});

test('declarative --rules loads external JSON rule packs and validates schema', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sourceaudit-custom-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const sample = path.join(dir, 'app.py');
  fs.writeFileSync(sample, 'dangerous_eval_wrapper(user_input)\n');
  const rulesFile = path.resolve(__dirname, '../docs/custom-rules.example.json');

  const res = spawnSync(process.execPath, [bin, sample, '--rules', rulesFile, '-f', 'json', '--fail-on', 'none'], { encoding: 'utf8' });
  assert.equal(res.status, 0, res.stderr);
  const report = JSON.parse(res.stdout);
  assert.ok(report.findings.some(f => f.rule === 'custom:demo-custom-eval' && f.sev === 'high' && f.cat === 'rce'));

  const badRule = path.join(dir, 'bad.json');
  fs.writeFileSync(badRule, JSON.stringify({ rules: [{ id: 'bad', pattern: '(', sev: 'high', cat: 'rce' }] }));
  const badRes = spawnSync(process.execPath, [bin, sample, '--rules', badRule], { encoding: 'utf8' });
  assert.equal(badRes.status, 2);
});

test('cross-file analysis ignores block comments and avoids non-imported cross-package collisions', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sourceaudit-strict-cross-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  fs.mkdirSync(path.join(dir, 'pkgA'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'pkgB'), { recursive: true });

  // Unrelated TS packages with globally unique function name and NO import edge + JSDoc mention
  fs.writeFileSync(path.join(dir, 'pkgA/worker.ts'), "export function launchWorker(arg) {\n  return spawn(arg);\n}\n");
  fs.writeFileSync(path.join(dir, 'pkgB/resolve.ts'), "/**\n * mentions launchWorker(a) inside docs with process.env\n */\nexport function ok() { return 1; }\n");
  fs.writeFileSync(path.join(dir, 'pkgB/caller.ts'), "const x = process.env.VAL;\nlaunchWorker(x);\n");

  // Unrelated Go packages in different directories must not link
  fs.writeFileSync(path.join(dir, 'pkgA/sql.go'), "package a\nfunc uniqueQuery(db *sql.DB, q string) {\n  db.Query(\"SELECT * FROM t WHERE x=\" + q)\n}\n");
  fs.writeFileSync(path.join(dir, 'pkgB/api.go'), "package b\nfunc api(c *gin.Context, db *sql.DB) {\n  uniqueQuery(db, c.Query(\"q\"))\n}\n");

  // Node helper that destructures its parameter + caller with destructuring and explicit import
  fs.mkdirSync(path.join(dir, 'app'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'app/sink.js'), "export function runObjHelper(opts) {\n  const { cmd } = opts;\n  return exec(cmd);\n}\n");
  fs.writeFileSync(path.join(dir, 'app/entry.js'), "import { runObjHelper } from './sink.js';\nexport function route(req) {\n  const { payload } = req.query;\n  runObjHelper(payload);\n}\n");

  const report = await scanPaths([dir]);
  const cross = report.findings.filter(f => f.rule === 'sourceaudit-crossfile');
  assert.ok(!cross.some(f => f.file === 'pkgA/worker.ts'), 'non-imported TS files must not cross-link');
  assert.ok(!cross.some(f => f.file === 'pkgA/sql.go'), 'cross-directory Go packages must not cross-link');
  assert.ok(cross.some(f => f.file === 'app/sink.js' && f.source.file === 'app/entry.js' && f.source.line === 3 && f.cat === 'rce'));
});

test('incomplete loopback denylist rule covers Python and Go while sparing hardened checks', () => {
  const pyBad = "def check(host):\n    if host in ('localhost', '127.0.0.1', '::1'):\n        raise ValueError('blocked')\n";
  assert.equal(scanCode(pyBad, { lang: 'python', lowconf: false }).findings.filter(f => f.rule === 'sourceaudit-guard-audit').length, 1);

  const pySafe = "import ipaddress\ndef check(host):\n    if ipaddress.ip_address(host).is_loopback:\n        raise ValueError('blocked')\n";
  assert.equal(scanCode(pySafe, { lang: 'python', lowconf: false }).findings.filter(f => f.rule === 'sourceaudit-guard-audit').length, 0);

  const goBad = "package main\nfunc isBlocked(host string) bool {\n  switch host {\n  case \"localhost\", \"127.0.0.1\":\n    return true\n  }\n  return false\n}\n";
  assert.equal(scanCode(goBad, { lang: 'go', lowconf: false }).findings.filter(f => f.rule === 'sourceaudit-guard-audit').length, 1);

  const goSafe = "package main\nfunc isBlocked(host string) bool {\n  ip := net.ParseIP(host)\n  if ip != nil && ip.IsLoopback() { return true }\n  switch host {\n  case \"localhost\", \"127.0.0.1\":\n    return true\n  }\n  return false\n}\n";
  assert.equal(scanCode(goSafe, { lang: 'go', lowconf: false }).findings.filter(f => f.rule === 'sourceaudit-guard-audit').length, 0);
});

test('cross-file symbol binding prevents safe-import/local-shadow FPs and resolves import aliases and common names', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sourceaudit-symbind-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  // 1. High FP regression: only imports safeHelper, calls local safe runShell -> must NOT link to mod.js's dangerous runShell.
  fs.writeFileSync(path.join(dir, 'mod.js'), "export function safeHelper(x) { return String(x); }\nexport function runShell(cmd) { return exec(cmd); }\n");
  fs.writeFileSync(path.join(dir, 'fp_entry.js'), "import { safeHelper } from './mod.js';\nfunction runShell(x) { return x.trim(); }\nexport function api(req) { safeHelper(req.query.a); return runShell(req.query.b); }\n");

  // 2. Alias import FN regression: import { runShell as launch } -> launch(cmd) MUST trace to mod.js#runShell.
  fs.writeFileSync(path.join(dir, 'alias_entry.js'), "import { runShell as launch } from './mod.js';\nexport function api(req) { launch(req.query.cmd); }\n");

  // 2b. CommonJS alias & Python alias & default import
  fs.writeFileSync(path.join(dir, 'cjs_entry.js'), "const { runShell: execAlias } = require('./mod.js');\nfunction api(req) { execAlias(req.body.cmd); }\n");
  fs.writeFileSync(path.join(dir, 'def_sink.js'), "export default function doExec(cmd) { return exec(cmd); }\n");
  fs.writeFileSync(path.join(dir, 'def_entry.js'), "import myExec from './def_sink.js';\nfunction api(req) { myExec(req.query.cmd); }\n");
  fs.writeFileSync(path.join(dir, 'py_mod.py'), "def run_cmd(c):\n    import os\n    os.system(c)\n");
  fs.writeFileSync(path.join(dir, 'py_alias_entry.py'), "from py_mod import run_cmd as launch\ndef route():\n    launch(request.args.get('c'))\n");

  // 3. Common function names (run / handle) MUST be traced when explicitly imported.
  fs.writeFileSync(path.join(dir, 'common_sink.js'), "export function run(cmd) { return exec(cmd); }\nexport function handle(cmd) { return exec(cmd); }\n");
  fs.writeFileSync(path.join(dir, 'common_entry.js'), "import { run, handle } from './common_sink.js';\nexport function ep(req) { run(req.query.a); handle(req.query.b); }\n");

  // 4. PHP unrelated prepare() on subsequent line MUST NOT suppress mysqli_query($db, $q).
  fs.writeFileSync(path.join(dir, 'php_sink.php'), "<?php\nfunction run_sql($db, $q) {\n  $res = mysqli_query($db, $q);\n  $other = $db->prepare('SELECT 1');\n  return $res;\n}\n");
  fs.writeFileSync(path.join(dir, 'php_entry.php'), "<?php\nrequire_once 'php_sink.php';\n$q = $_GET['q'];\nrun_sql($db, $q);\n");
  // PHP local-shadowing regression: local run_sql must shadow php_sink.php
  fs.writeFileSync(path.join(dir, 'php_shadow.php'), "<?php\nfunction run_sql($db, $q) { return strlen($q); }\n$q = $_GET['q'];\nrun_sql($db, $q);\n");
  // PHP actual inline sanitization MUST still suppress
  fs.writeFileSync(path.join(dir, 'php_safe.php'), "<?php\nfunction safe_sql($db, $q) {\n  $n = intval($q);\n  return mysqli_query($db, \"SELECT * FROM t WHERE id=\" . $n);\n}\n");
  fs.writeFileSync(path.join(dir, 'php_safe_entry.php'), "<?php\nrequire_once 'php_safe.php';\n$q = $_GET['q'];\nsafe_sql($db, $q);\n");

  const report = await scanPaths([dir]);
  const cross = report.findings.filter(f => f.rule === 'sourceaudit-crossfile');

  assert.ok(!cross.some(f => f.source.file === 'fp_entry.js'), 'safe-only import must not link local runShell to mod.js');
  assert.ok(cross.some(f => f.file === 'mod.js' && f.source.file === 'alias_entry.js' && f.cat === 'rce'));
  assert.ok(cross.some(f => f.file === 'mod.js' && f.source.file === 'cjs_entry.js' && f.cat === 'rce'));
  assert.ok(cross.some(f => f.file === 'def_sink.js' && f.source.file === 'def_entry.js' && f.cat === 'rce'));
  assert.ok(cross.some(f => f.file === 'py_mod.py' && f.source.file === 'py_alias_entry.py' && f.cat === 'rce'));
  assert.ok(cross.some(f => f.file === 'common_sink.js' && f.line === 1 && f.source.file === 'common_entry.js' && f.cat === 'rce'));
  assert.ok(cross.some(f => f.file === 'common_sink.js' && f.line === 2 && f.source.file === 'common_entry.js' && f.cat === 'rce'));
  assert.ok(cross.some(f => f.file === 'php_sink.php' && f.line === 3 && f.source.file === 'php_entry.php' && f.cat === 'sqli'));
  assert.ok(!cross.some(f => f.source.file === 'php_shadow.php'), 'local PHP function must shadow same-dir helper');
  assert.ok(!cross.some(f => f.file === 'php_safe.php'), 'sanitized variable in PHP helper must stay suppressed');
});
