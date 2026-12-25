'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanCode } = require('../lib/scanner');
const high = (code, lang = 'php') => scanCode(code, { lang, lowconf: false }).findings.filter(f => ['critical', 'high'].includes(f.sev));

test('unconditional constant reassignment kills earlier taint', () => {
  assert.equal(high("<?php\n$x = $_GET['x'];\n$x = 'fixed';\nsystem($x);").length, 0);
});
test('future sources cannot taint earlier calls', () => {
  assert.equal(high("<?php\n$x = 'fixed';\nsystem($x);\n$x = $_GET['x'];").length, 0);
});
test('aliases retain their own assignment histories', () => {
  const results = high("<?php\n$x = $_GET['x'];\n$y = $x;\n$x = 'fixed';\nsystem($y);\nsystem($x);");
  assert.deepEqual(results.map(f => f.line), [5]);
});
test('named function locals do not leak between functions', () => {
  assert.equal(high("<?php\nfunction a() {\n$x = $_GET['x'];\n}\nfunction b() {\n$x = 'fixed';\nsystem($x);\n}").length, 0);
});
test('conditional overwrite does not erase taint after the branch', () => {
  assert.ok(high("<?php\n$x = $_GET['x'];\nif ($flag) { $x = 'fixed'; }\nsystem($x);").length);
});
test('calls inside an overwritten branch use the branch value', () => {
  const results = high("<?php\n$x = $_GET['x'];\nif ($flag) {\n$x = 'fixed';\nsystem($x);\n}\nsystem($x);");
  assert.deepEqual(results.map(f => f.line), [7]);
});
test('statement order on a single line is preserved', () => {
  assert.equal(high("<?php\n$x = $_GET['x']; $x = 'fixed'; system($x);").length, 0);
});
test('JavaScript and Python reassignment and function scope', () => {
  assert.equal(high("let x = req.query.x;\nx = 'fixed';\nexec(x);", 'node').length, 0);
  assert.equal(high("x = request.args.get('x')\nx = 'fixed'\nos.system(x)", 'python').length, 0);
  assert.equal(high("def a():\n    x = request.args.get('x')\ndef b():\n    x = 'fixed'\n    os.system(x)", 'python').length, 0);
});
test('inline source in an assignment call retains a traced finding', () => {
  const results = high("<?php\n$xml = simplexml_load_string($_POST['xml'], 'SimpleXMLElement', LIBXML_NOENT);");
  assert.ok(results.some(f => f.rule === 'awdpplus' && f.source.line === 2));
});
test('loop-carried taint reaches calls in the next iteration', () => {
  assert.ok(high("<?php\n$x = 'fixed';\nwhile ($flag) {\nsystem($x);\n$x = $_GET['x'];\n}").length);
  assert.equal(high("<?php\nwhile ($flag) {\n$x = 'fixed';\nsystem($x);\n$x = $_GET['x'];\n}").length, 0);
});

test('same-file calls propagate tainted arguments into named functions', () => {
  for (const [lang, code] of [
    ['php', "<?php\nfunction run($cmd) { system($cmd); }\n$input = $_GET['cmd'];\nrun($input);"],
    ['node', "function run(cmd) { exec(cmd); }\nconst input = req.query.cmd;\nrun(input);"],
    ['python', "def run(cmd):\n    os.system(cmd)\ninput = request.args.get('cmd')\nrun(input)"]
  ]) {
    const results = high(code, lang);
    assert.ok(results.some(f => f.cat === 'rce' && f.source?.line === (lang === 'python' ? 3 : lang === 'php' ? 3 : 2)), lang);
  }
});

test('safe constants suppress low-confidence sink warnings, including single-line overwrites', () => {
  for (const [lang, code] of [
    ['php', "<?php\n$x = $_GET['x'];\n$x = 'date';\nsystem($x);"],
    ['node', "let x = req.query.x; x = 'date'; exec(x);"],
    ['python', "x = request.args.get('x')\nx = 'date'\nos.system(x)"]
  ]) assert.equal(scanCode(code, { lang, lowconf: true }).findings.filter(f => f.cat === 'rce').length, 0, lang);
  assert.ok(scanCode("let x = req.query.x;\nif (flag) x = 'date';\nexec(x);", { lang: 'node', lowconf: true }).findings.some(f => f.cat === 'rce'));
});

test('dynamic keyed writes distinguish known objects from arrays and null-prototype maps', () => {
  const prefix = 'const key = req.body.key;\n';
  const scan = code => scanCode(prefix + code, { lang: 'node', lowconf: true }).findings.filter(f => f.cat === 'prototype');
  assert.ok(scan('const target = {};\ntarget[key] = 1;').some(f => f.sev === 'high' && f.source?.line === 1));
  assert.equal(scan('const target = [];\ntarget[key] = 1;').length, 0);
  assert.equal(scan('const target = Object.create(null);\ntarget[key] = 1;').length, 0);
  assert.ok(scan('target[key] = 1;').some(f => f.sev === 'low'));
  assert.equal(scanCode(prefix + 'target[key] = 1;', { lang: 'node', lowconf: false }).findings.filter(f => f.cat === 'prototype').length, 0);
});

test('direct source arguments propagate, but constant calls do not create traced findings', () => {
  const code = "<?php\nfunction run($cmd) { system($cmd); }\nrun('date');\nrun($_GET['cmd']);";
  assert.ok(high(code).some(f => f.cat === 'rce' && f.source?.line === 4));
  const safe = "<?php\nfunction run($cmd) { system($cmd); }\nrun('date');";
  assert.equal(high(safe).length, 0);
});

test('method calls and ambiguous definitions do not taint unrelated free functions', () => {
  const code = "<?php\nfunction run($cmd) { system($cmd); }\nclass Thing { static function run($cmd) { } }\n$input = $_GET['cmd'];\nThing::run($input);";
  assert.equal(high(code).filter(f => f.cat === 'rce').length, 0);
  assert.equal(high("<?php\nclass Thing {\nstatic function run($cmd) { system($cmd); }\n}\n$input = $_GET['cmd'];\nrun($input);").filter(f => f.cat === 'rce').length, 0);
});

test('shadowed target declarations do not turn safe maps into high-severity findings', () => {
  const code = 'const key = req.body.key;\nconst target = Object.create(null);\nfunction other() {\n  const target = {};\n}\ntarget[key] = 1;';
  assert.equal(high(code, 'node').filter(f => f.cat === 'prototype').length, 0);
});

test('bracketed PHP namespace can propagate calls into its free functions', () => {
  const code = "<?php\nnamespace App {\nfunction run($cmd) { system($cmd); }\n$input = $_GET['cmd'];\nrun($input);\n}";
  assert.ok(high(code).some(f => f.cat === 'rce' && f.source?.line === 4));
});

test('compact operators still allow free-function calls without matching methods', () => {
  const definition = "<?php\nfunction run($cmd) { system($cmd); }\n$input = $_GET['cmd'];\n";
  for (const expression of ['$flag ? 1 :run($input)', "['key'=>run($input)]", '$flag>run($input)']) {
    assert.ok(high(definition + '$result = ' + expression + ';').some(f => f.cat === 'rce' && f.source?.line === 3), expression);
  }
  assert.equal(high(definition + 'Thing::run($input);').filter(f => f.cat === 'rce').length, 0);
  assert.equal(high(definition + '$thing->run($input);').filter(f => f.cat === 'rce').length, 0);
});

test('PHP namespaces keep call sites and same-named functions separate', () => {
  const globalCall = "<?php\nnamespace App {\nfunction run($cmd) { system($cmd); }\n$input = $_GET['cmd'];\n\\run($input);\n}";
  assert.equal(high(globalCall).filter(f => f.cat === 'rce').length, 0);
  const separate = "<?php\nnamespace A {\nfunction run($cmd) { system($cmd); }\n$a = $_GET['x'];\nrun($a);\n}\nnamespace B {\nfunction run($cmd) { system($cmd); }\n$b = $_GET['y'];\nrun($b);\n}";
  assert.deepEqual(high(separate).filter(f => f.cat === 'rce').map(f => f.source?.line), [4, 9]);
});

test('dollar-prefixed object methods do not taint unrelated free functions', () => {
  const code = 'function run(cmd) { exec(cmd); }\nconst input = req.query.cmd;\nobj.$run(input);';
  assert.equal(high(code, 'node').filter(f => f.cat === 'rce').length, 0);
});

test('Go HTTP context Query and syscall.Exec are not misclassified as SQLi', () => {
  const ginCode = [
    'package main',
    'func handler(c *gin.Context) {',
    '  id := c.Query("id")',
    '  k := c.Query(name)',
    '  c.String(200, id + k)',
    '}',
    'func realSQL(db *sql.DB, id string) {',
    '  db.Query("SELECT * FROM users WHERE id=" + id)',
    '}',
    'func sameNameDB(c *sql.DB, q string) {',
    '  c.Query(q)',
    '}',
    'func mixed(c *gin.Context, db *sql.DB) {',
    '  db.Query(c.Query("q"))',
    '}',
    'func execProc(path string, argv []string) {',
    '  syscall.Exec(path, argv, os.Environ())',
    '}'
  ].join('\n');
  const sqli = scanCode(ginCode, { lang: 'go', lowconf: true }).findings.filter(f => f.cat === 'sqli');
  assert.deepEqual(sqli.map(f => f.line).sort((a, b) => a - b), [8, 11, 14]);
});

test('env var name constants are not flagged as hardcoded secrets', () => {
  const pyCode = [
    'FLASK_SERVER_SECRET_KEY_ENV_VAR = "MLFLOW_FLASK_SERVER_SECRET_KEY"',
    'SECRETS_CACHE_TTL_ENV_VAR = "MLFLOW_SERVER_SECRETS_CACHE_TTL"',
    'REAL_SECRET_KEY = "MY_REAL_STATIC_SECRET"',
    'API_KEY_ENV_VAR = "sk-live-real-secret-value"'
  ].join('\n');
  const secrets = scanCode(pyCode, { lang: 'python', lowconf: false }).findings.filter(f => f.cat === 'secret');
  assert.deepEqual(secrets.map(f => f.line), [3, 4]);
});

test('JS/TS object and array destructuring propagate and clear taint accurately', () => {
  const objCode = [
    'function handle(req) {',
    "  const { cmd, host: h = 'safe', nested: { inner }, ...rest } = req.query;",
    '  exec(cmd);',
    '  exec(h);',
    '  exec(inner);',
    '  exec(rest);',
    '}'
  ].join('\n');
  const objHits = high(objCode, 'node').filter(f => f.cat === 'rce');
  assert.deepEqual(objHits.map(f => f.line), [3, 4, 5, 6]);
  assert.ok(objHits.every(f => f.source?.line === 2));

  const arrCode = [
    'function handle(req) {',
    "  const [first, , third] = [req.query.a, 'x', 'fixed'];",
    '  exec(first);',
    '  exec(third);',
    '}'
  ].join('\n');
  assert.deepEqual(high(arrCode, 'node').filter(f => f.cat === 'rce').map(f => f.line), [3]);

  const bareKill = [
    'let cmd = req.query.cmd;',
    "const { cmd: safeCmd } = { cmd: 'fixed', other: req.query.o };",
    'exec(safeCmd);',
    'exec(cmd);'
  ].join('\n');
  assert.deepEqual(high(bareKill, 'node').filter(f => f.cat === 'rce').map(f => f.line), [4]);

  const safeLiteral = "const { a } = { a: 'fixed' };\nexec(a);";
  assert.equal(scanCode(safeLiteral, { lang: 'node', lowconf: true }).findings.filter(f => f.cat === 'rce').length, 0);
});

test('Python tuple unpacking propagates per position and whole-tuple taint', () => {
  const perPos = [
    "host, port = request.args.get('h'), 80",
    'os.system(host)',
    'os.system(port)'
  ].join('\n');
  assert.deepEqual(high(perPos, 'python').filter(f => f.cat === 'rce').map(f => f.line), [2]);

  const whole = [
    "pair = request.args.get('p')",
    'a, b = pair',
    'os.system(b)'
  ].join('\n');
  assert.deepEqual(high(whole, 'python').filter(f => f.cat === 'rce').map(f => f.line), [3]);
});
