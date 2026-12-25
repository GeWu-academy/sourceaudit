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
