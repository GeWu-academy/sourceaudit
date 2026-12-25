'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanCode, scanPaths } = require('../lib/scanner');
const { loadEngine } = require('../lib/engine');

test('Spring Boot annotated parameters taint Java controller bodies', () => {
  const code = [
    '@RestController',
    'public class UserController {',
    '  public String get(@RequestParam("id") String id) {',
    '    return stmt.executeQuery("SELECT * FROM users WHERE id=" + id);',
    '  }',
    '}'
  ].join('\n');
  const findings = scanCode(code, { lang: 'java', lowconf: false }).findings;
  assert.ok(findings.some(f => f.cat === 'sqli' && f.sev === 'critical' && f.source?.line === 3));
});

test('FastAPI annotated parameters and modern framework sinks are traced', () => {
  const pyCode = [
    'from fastapi import FastAPI, Query',
    'from pathlib import Path',
    'import pandas as pd',
    'import subprocess',
    'def calc(expr: str = Query(...)):',
    '    return pd.eval(expr)',
    'def safe_path(d):',
    '    p = Path(d)',
    '    subprocess.run(str(p))'
  ].join('\n');
  const pyHits = scanCode(pyCode, { lang: 'python', lowconf: false }).findings;
  assert.ok(pyHits.some(f => f.cat === 'rce' && f.sev === 'critical' && f.source?.line === 5));
  assert.ok(!pyHits.some(f => f.line === 9));

  const goCode = [
    'package main',
    'func handler(c *echo.Context) {',
    '  q := c.QueryParam("sql")',
    '  db.Raw(fmt.Sprintf("SELECT * FROM t WHERE x=%s", q))',
    '}'
  ].join('\n');
  const goHits = scanCode(goCode, { lang: 'go', lowconf: false }).findings;
  assert.ok(goHits.some(f => f.cat === 'sqli' && f.sev === 'critical' && f.source?.line === 3));

  const nodeCode = [
    'async function handle(c) {',
    '  const url = c.req.query("url");',
    '  return axios(url);',
    '}'
  ].join('\n');
  const nodeHits = scanCode(nodeCode, { lang: 'node', lowconf: false }).findings;
  assert.ok(nodeHits.some(f => f.cat === 'ssrf' && f.sev === 'high' && f.source?.line === 2));

  const csCode = [
    'public class ItemsController {',
    '  public object Get([FromQuery] string id) {',
    '    return ctx.Items.FromSqlRaw($"SELECT * FROM items WHERE id={id}");',
    '  }',
    '}'
  ].join('\n');
  const csHits = scanCode(csCode, { lang: 'csharp', lowconf: false }).findings;
  assert.ok(csHits.some(f => f.cat === 'sqli' && f.sev === 'critical'));
});

test('extra static patterns detect TLS bypass, postMessage wildcard, and missing origin check', () => {
  const phpTLS = '<?php curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);';
  assert.ok(scanCode(phpTLS, { lang: 'php', lowconf: false }).findings.some(f => f.cat === 'config' && f.sev === 'high'));

  const nodeTLS = 'const agent = new https.Agent({ rejectUnauthorized: false });';
  assert.ok(scanCode(nodeTLS, { lang: 'node', lowconf: false }).findings.some(f => f.cat === 'config' && f.sev === 'high'));

  const pmUnsafe = "window.addEventListener('message', (e) => { eval(e.data); });\nwindow.parent.postMessage(secret, '*');";
  const pmHits = scanCode(pmUnsafe, { lang: 'node', lowconf: false }).findings.filter(f => f.cat === 'xss');
  assert.equal(pmHits.length, 2);

  const pmSafe = "window.addEventListener('message', (e) => { if (e.origin !== 'https://app.example') return; handle(e.data); });";
  assert.equal(scanCode(pmSafe, { lang: 'node', lowconf: false }).findings.filter(f => f.cat === 'xss').length, 0);
});

test('MyBatis mapper XML flags ${} SQLi, ignores comments and #{}, and ignores non-mapper XML', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sourceaudit-mybatis-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const mapper = [
    '<mapper namespace="com.example.UserMapper">',
    '  <!-- <select id="old">SELECT * FROM u WHERE id=${ignored}</select> -->',
    '  <select id="safe" resultType="User">',
    '    SELECT * FROM u WHERE id = #{id}',
    '  </select>',
    '  <select id="vuln" resultType="User">',
    '    SELECT * FROM u WHERE name = ${name}',
    '  </select>',
    '</mapper>'
  ].join('\n');
  fs.writeFileSync(path.join(dir, 'UserMapper.xml'), mapper);
  fs.writeFileSync(path.join(dir, 'pom.xml'), '<project><version>${project.version}</version></project>');

  const report = await scanPaths([dir]);
  assert.equal(report.files, 1);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].cat, 'sqli');
  assert.equal(report.findings[0].sev, 'critical');
  assert.equal(report.findings[0].line, 7);
  assert.equal(report.findings[0].rule, 'sourceaudit-mybatis-xml');
});

test('unsafe upstream sanitizers (serialVersionUID, bare new URL / urlparse) no longer suppress real vulns', () => {
  const engine = loadEngine();
  assert.ok(engine.SANITIZERS.deserialization.every(re => !re.source.includes('serialVersionUID')));
  assert.ok(engine.SANITIZERS.ssrf.every(re => !re.source.includes('urlparse') && !re.source.includes('new\\s+URL')));

  const bareURL = 'const x = new URL(req.query.u);\nfetch(x.toString());';
  assert.ok(scanCode(bareURL, { lang: 'node', lowconf: false }).findings.some(f => f.cat === 'ssrf' && f.sev === 'high'));

  const javaCode = 'class Evil implements Serializable {\n  private static final long serialVersionUID = 1L;\n  void f(HttpServletRequest req) {\n    new ObjectInputStream(req.getInputStream()).readObject();\n  }\n}';
  assert.ok(scanCode(javaCode, { lang: 'java', lowconf: false }).findings.some(f => f.cat === 'deserialization' && f.sev === 'critical'));
});

test('C# TypeNameHandling.None and noisy secret metadata constants are suppressed without hiding real secrets', () => {
  const csSafe = 'var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };\nprivate const string Password = "ui.login.password";\nprivate const string TokenPlaceholder = "[token]";';
  assert.equal(scanCode(csSafe, { lang: 'csharp', lowconf: false }).findings.length, 0);

  const csReal = 'var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };';
  assert.ok(scanCode(csReal, { lang: 'csharp', lowconf: false }).findings.some(f => f.cat === 'deserialization' && f.sev === 'critical'));

  const goNoise = 'const passiveSignalsField = "passive_traffic_signals"\nconst authPassKey = "auth.password_hash"';
  assert.equal(scanCode(goNoise, { lang: 'go', lowconf: false }).findings.filter(f => f.cat === 'secret').length, 0);

  const pyMixed = [
    'OPENAI_API_KEY = "OPENAI_API_KEY"',
    'msg = f"GatewaySecret not found (secret_id=\'{sid}\')"',
    'PPASS = "SYNTH_DEMO_PASS_9f2a8c4e1b7d3065"',
    'DEFAULT_KEK_PASSPHRASE = "example-default-kek-passphrase-for-dev-only"'
  ].join('\n');
  const secrets = scanCode(pyMixed, { lang: 'python', lowconf: false }).findings.filter(f => f.cat === 'secret');
  assert.deepEqual(secrets.map(f => f.line), [3, 4]);
});

test('Python virtualenv directories are skipped by default unless vendor is enabled', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sourceaudit-venv-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const sample = 'x = request.args.get("x")\nos.system(x)\n';
  fs.mkdirSync(path.join(dir, 'backend/.venv/lib/python3.12/site-packages/pkg'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'backend/.venv/lib/python3.12/site-packages/pkg/mod.py'), sample);
  fs.writeFileSync(path.join(dir, 'backend/app.py'), sample);

  const normal = await scanPaths([dir]);
  assert.equal(normal.files, 1);
  assert.equal(normal.findings[0].file, 'backend/app.py');

  const withVendor = await scanPaths([dir], { vendor: true });
  assert.equal(withVendor.files, 2);
});

test('Issue #5: new URL() module resolution, safe argv spawn/execFile, convert/execute collisions, and TS/i18n secrets', () => {
  const urlAndArgv = [
    "import { execFileSync, spawn } from 'node:child_process';",
    "const worker = fileURLToPath(new URL('./worker.cjs', import.meta.url));",
    "execFileSync('git', ['rev-parse', 'HEAD'], { env: process.env });",
    "spawn(process.execPath, [worker, process.argv[2]]);",
    "fetch(new URL('/health', baseUrl));"
  ].join('\n');
  assert.equal(scanCode(urlAndArgv, { lang: 'node', lowconf: false }).findings.length, 0);

  // Real HTTP-tainted searchParams, shell: true, and sh -c MUST still be flagged.
  const realURL = "const target = new URL(input).searchParams.get('url');\nfetch(target);";
  assert.ok(scanCode(realURL, { lang: 'node', lowconf: false }).findings.some(f => f.cat === 'ssrf' && f.sev === 'high'));
  const realShell = "spawn('git', [process.argv[2]], { shell: true });";
  assert.ok(scanCode(realShell, { lang: 'node', lowconf: false }).findings.some(f => f.cat === 'rce' && f.sev === 'critical'));
  const realSh = "execFile('sh', ['-c', 'ping ' + process.argv[2]]);";
  assert.ok(scanCode(realSh, { lang: 'node', lowconf: false }).findings.some(f => f.cat === 'rce' && f.sev === 'critical'));

  // Word/method collisions: convert() and this.execute()/commands.execute()
  const collisions = [
    "function handle(request) {",
    "  const x = convert(request.body.x, 'width');",
    "  this.execute(request.method, request.params);",
    "  this.ctx.remote.commands.execute(request.body.id);",
    "  return x;",
    "}"
  ].join('\n');
  assert.equal(scanCode(collisions, { lang: 'node', lowconf: false }).findings.length, 0);

  // Real DB execute with SQL keyword MUST still be flagged.
  const realSQL = "async function q(req) { return db.execute('SELECT * FROM u WHERE id=' + req.query.id); }";
  assert.ok(scanCode(realSQL, { lang: 'node', lowconf: false }).findings.some(f => f.cat === 'sqli' && f.sev === 'critical'));

  // TS/i18n/SQLite/placeholder secret noise vs mixed line holding a real credential
  const secretNoise = [
    "export type ApiKeyHeader = 'authorization' | 'x-api-key';",
    "const labels = { welcomeApiKey: 'APIキーを追加', apiKeySet: '已配置密钥。', tokenPlaceholder: '{url}?token=xxx' };",
    "const cfg = { secretIdEnvName: 'DOWNLOAD_PROD_COS_SECRET_ID', tokenize: 'unicode61' };",
    "const env = { DEEPSEEK_API_KEY: 'synthetic-benchmark-key' };",
    "const USED_TOKENS = '{{usedTokens}}';",
    "const meta = { secretField: 'App-Secret', token_type: 'Bearer' };",
    "const REAL_MIXED = { DEEPSEEK_API_KEY: 'synthetic-benchmark-key', prod_secret: 'RealProdPass987654321' };"
  ].join('\n');
  const secretHits = scanCode(secretNoise, { lang: 'node', lowconf: false }).findings.filter(f => f.cat === 'secret');
  assert.deepEqual(secretHits.map(f => f.line), [7]);
});

test('PR #8 precision: import.meta.url href, sentinel status tokens, non-window message events, and spawn declarations', () => {
  const code = [
    "import { spawn } from 'node:child_process';",
    "const modHref = new URL('../fixtures/host.mjs', import.meta.url).href;",
    'spawn(process.execPath, [modHref]);',
    "const responses = [{ token: 'PWSH_OK', code: 0 }, { token: 'PWSH_FAIL', code: 7 }];",
    "socket.addEventListener('message', (event) => { handle(event.data); });",
    "worker.addEventListener('message', (event) => { handle(event.data); });",
    'class Term {',
    '  private async spawn(req) { return this.spawn(req.body.id); }',
    '}'
  ].join('\n');
  assert.equal(scanCode(code, { lang: 'node', lowconf: false }).findings.length, 0);

  // Real window message listener without origin check and real non-import.meta.url href stay flagged.
  const realPM = "window.addEventListener('message', (e) => { eval(e.data); });";
  assert.ok(scanCode(realPM, { lang: 'node', lowconf: false }).findings.some(f => f.rule === 'sourceaudit-ext' && f.cat === 'xss'));
  const realHref = "const u = new URL(input).href;\nfetch(u);";
  assert.ok(scanCode(realHref, { lang: 'node', lowconf: false }).findings.some(f => f.cat === 'ssrf' && f.sev === 'high'));
});
