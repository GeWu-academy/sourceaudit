'use strict';

// 外挂声明式 JSON 规则包加载器（零依赖、不执行任意代码）。
// 支持 `--rules <file.json|dir>`（可重复），按语言/正则扫描并输出统一 findings 结构。

const fs = require('node:fs');
const path = require('node:path');

const MAX_RULES = 500;
const MAX_PATTERN_LEN = 256;
const ALLOWED_FLAGS = /^[gim]*$/;

function collectJsonFiles(entry) {
  const full = path.resolve(entry);
  const stat = fs.statSync(full); // nosec: 用户显式通过 --rules 指定的规则路径
  if (stat.isFile()) return [full];
  if (!stat.isDirectory()) throw new Error(`--rules 路径无效：${entry}`);
  return fs.readdirSync(full)
    .filter(name => name.endsWith('.json'))
    .sort()
    .map(name => path.join(full, name));
}

function loadCustomRules(entries, engine) {
  if (!entries || !entries.length) return [];
  const rules = [];
  for (const entry of entries) {
    for (const file of collectJsonFiles(entry)) {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8')); // nosec: 用户显式通过 --rules 指定的本地 JSON 规则文件
      const list = Array.isArray(parsed) ? parsed : parsed?.rules;
      if (!Array.isArray(list)) throw new Error(`规则文件格式错误（需要数组或 { rules: [] }）：${file}`);
      for (const raw of list) {
        if (rules.length >= MAX_RULES) throw new Error(`自定义规则数量超过上限（${MAX_RULES}）`);
        if (!raw || typeof raw !== 'object') throw new Error(`规则项必须为对象：${file}`);
        const { id, pattern, name, cat, sev, fix = '', lang = null, flags = 'g' } = raw;
        if (typeof pattern !== 'string' || !pattern || pattern.length > MAX_PATTERN_LEN) {
          throw new Error(`规则 ${id || '(unnamed)'} pattern 缺失或超过长度上限 ${MAX_PATTERN_LEN}`);
        }
        if (typeof flags !== 'string' || !ALLOWED_FLAGS.test(flags)) {
          throw new Error(`规则 ${id || '(unnamed)'} flags 无效：${flags}`);
        }
        if (!Object.hasOwn(engine.SEV_ORDER, sev)) throw new Error(`规则 ${id || '(unnamed)'} sev 无效：${sev}`);
        if (!Object.hasOwn(engine.CAT_LABEL, cat)) throw new Error(`规则 ${id || '(unnamed)'} cat 无效：${cat}`);
        if (lang !== null && (!Array.isArray(lang) || lang.some(l => !Object.hasOwn(engine.LANG_LABEL, l)))) {
          throw new Error(`规则 ${id || '(unnamed)'} lang 无效：${JSON.stringify(lang)}`);
        }
        const reFlags = flags.includes('g') ? flags : flags + 'g';
        let re;
        try { re = new RegExp(pattern, reFlags); } // nosec: 已校验长度上限与 flags 白名单
        catch (err) { throw new Error(`规则 ${id || '(unnamed)'} 正则无效：${err.message}`); }
        rules.push({
          id: typeof id === 'string' && id ? id : `custom-${rules.length + 1}`,
          name: typeof name === 'string' && name ? name : (id || '自定义规则命中'),
          cat, sev, fix: String(fix), lang, re, sourceFile: file
        });
      }
    }
  }
  return rules;
}

function applyCustomRules(filePath, rawText, lang, rules) {
  if (!rules || !rules.length) return [];
  const srcLines = rawText.split(/\r?\n/);
  const findings = [];
  for (const rule of rules) {
    if (rule.lang && !rule.lang.includes(lang)) continue;
    for (let i = 0; i < srcLines.length; i++) {
      const line = srcLines[i];
      if (!line || /^\s*(?:\/\/|#|\*)/.test(line)) continue;
      rule.re.lastIndex = 0;
      if (!rule.re.test(line)) continue;
      findings.push({
        file: filePath, lang, line: i + 1, cat: rule.cat, sev: rule.sev,
        name: rule.name, fix: rule.fix, sanitized: false, source: null,
        code: line.trim().slice(0, 300),
        rule: `custom:${rule.id}`
      });
    }
  }
  return findings;
}

module.exports = { loadCustomRules, applyCustomRules };
