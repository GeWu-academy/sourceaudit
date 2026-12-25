'use strict';

// 纯 JS 零依赖两阶段跨文件污点摘要分析（支持 PHP / Node.js / Python / Go）：
//   Pass 1: 提取具名函数定义与显式 import/require/include 边，构建「参数索引 → sink」摘要（支持最多 3 轮多跳传递）。
//   Pass 2: 对调用点实参做来源追踪（复用单文件污点结果），打通跨文件漏洞链并替换同位置的低置信提示。

const { buildFlow, extractDestructuredNames, splitDestructuringAssign } = require('./flow');
const { isNonSQLGoCall, extractAnnotatedParams } = require('./rules');

const SUPPORTED_LANGS = new Set(['php', 'node', 'python', 'go']);
const MAX_SUMMARY_ROUNDS = 3;
const MAX_FUNCTION_LINES = 200;
const IGNORE_RE = /lingops\s*:\s*(?:ignore|safe)|\bnosec\b/i;
const SKIP_FUNC_NAMES = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'with', 'return', 'new', 'typeof',
  'main', 'init', 'constructor', 'render', 'get', 'set', 'run', 'handle',
  'execute', 'query', 'fetch', 'send', 'call', 'apply', 'bind', 'toString'
]);

const slash = value => value.replace(/\\/g, '/');
const dirOf = value => {
  const s = slash(value);
  const idx = s.lastIndexOf('/');
  return idx >= 0 ? s.slice(0, idx) : '';
};

// 保留换行符剥离块注释（/* ... */），防止 JSDoc 注释里的英文单词被误识别为函数定义或调用点。
function stripBlockCommentsKeepLines(text, lang) {
  if (lang === 'python' || !text.includes('/*')) return text;
  let out = '';
  let quote = '';
  let inLineComment = false;
  let inRegex = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const next = text[i + 1];
    if (inLineComment) {
      out += c;
      if (c === '\n') inLineComment = false;
      continue;
    }
    if (inRegex) {
      out += c;
      if (c === '\\' && next && next !== '\n') { out += next; i++; }
      else if (c === '/' || c === '\n') inRegex = false;
      continue;
    }
    if (quote) {
      out += c;
      if (c === '\\' && next) { out += next; i++; }
      else if (c === quote) quote = '';
      continue;
    }
    if (c === "'" || c === '"' || (lang === 'node' && c === '`')) {
      quote = c;
      out += c;
      continue;
    }
    if (c === '/' && next === '/') {
      inLineComment = true;
      out += '//';
      i++;
      continue;
    }
    if (lang === 'php' && c === '#') {
      inLineComment = true;
      out += '#';
      continue;
    }
    if (c === '/' && next === '*') {
      const end = text.indexOf('*/', i + 2);
      if (end < 0) {
        out += text.slice(i);
        break;
      }
      out += text.slice(i, end + 2).replace(/[^\n]/g, ' ');
      i = end + 1;
      continue;
    }
    if (lang === 'node' && c === '/') {
      const prevTrim = out.trimEnd();
      const prevCh = prevTrim[prevTrim.length - 1] || '';
      if (!prevCh || '=([,:;!&|?{}\n'.includes(prevCh) || /\b(?:return|throw|case|in|of|typeof)$/.test(prevTrim)) {
        inRegex = true;
      }
    }
    out += c;
  }
  return out;
}

function stripNoise(line, lang) {
  let out = line;
  if (lang === 'python' || lang === 'php') out = out.replace(/#.*$/, '');
  if (lang !== 'python') out = out.replace(/\/\/.*$/, '');
  return out
    .replace(/"(?:[^"\\]|\\.)*"/g, '""')
    .replace(/'(?:[^'\\]|\\.)*'/g, "''");
}

function idsIn(text, lang) {
  const re = lang === 'php' ? /\$[A-Za-z_]\w*/g : /\b[A-Za-z_$][\w$]*\b/g;
  const out = [];
  for (const m of text.matchAll(re)) out.push(m[0]);
  return out;
}

function isKeywordNoise(id) {
  return /^(?:if|else|elif|for|while|do|return|true|false|null|None|undefined|const|let|var|function|def|func|class|new|async|await|try|catch|except|finally|import|from|export|default|require|include|echo|print|this|self|cls|err|error|nil|int|str|string|bool|boolean|void|any|ctx|res|req)$/.test(id);
}

function findBlockEnd(lines, startIdx, lang) {
  const limit = Math.min(lines.length, startIdx + MAX_FUNCTION_LINES);
  if (lang === 'python') {
    const baseIndent = (lines[startIdx].match(/^\s*/) || [''])[0].length;
    for (let i = startIdx + 1; i < limit; i++) {
      const trimmed = lines[i].trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const indent = (lines[i].match(/^\s*/) || [''])[0].length;
      if (indent <= baseIndent) return i - 1;
    }
    return limit - 1;
  }
  let depth = 0, opened = false;
  for (let i = startIdx; i < limit; i++) {
    const clean = stripNoise(lines[i], lang);
    for (let j = 0; j < clean.length; j++) {
      if (clean[j] === '{') { depth++; opened = true; }
      else if (clean[j] === '}' && opened) {
        depth--;
        if (depth === 0) return i;
      }
    }
  }
  return opened ? limit - 1 : startIdx;
}

function parseParamNames(rawParams, lang) {
  if (!rawParams.trim()) return [];
  return rawParams.split(',').map(part => {
    const p = part.trim().replace(/^\.\.\./, '').replace(/=[\s\S]*$/, '').trim();
    if (!p) return null;
    if (lang === 'php') {
      const m = /(\$[A-Za-z_]\w*)/.exec(p);
      return m ? m[1] : null;
    }
    if (lang === 'go') {
      const m = /^([A-Za-z_]\w*)\b/.exec(p);
      return m ? m[1] : null;
    }
    const m = /^([A-Za-z_$][\w$]*)\s*(?::|$)/.exec(p);
    return m ? m[1] : null;
  }).filter(Boolean);
}

function extractFunctions(record, strippedLines = null) {
  const { name: file, text, lang } = record;
  if (!SUPPORTED_LANGS.has(lang)) return [];
  const lines = strippedLines || stripBlockCommentsKeepLines(text, lang).split(/\r?\n/);
  const defs = [];
  let inClass = false, classDepth = 0;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const clean = stripNoise(raw, lang);
    if (lang !== 'python' && /\bclass\s+[A-Za-z_]\w*/.test(clean) && clean.includes('{')) {
      inClass = true;
      classDepth += (clean.match(/\{/g) || []).length - (clean.match(/\}/g) || []).length;
      continue;
    }
    if (inClass && lang !== 'python') {
      classDepth += (clean.match(/\{/g) || []).length - (clean.match(/\}/g) || []).length;
      if (classDepth <= 0) { inClass = false; classDepth = 0; }
      continue;
    }

    let match = null;
    if (lang === 'php') {
      match = /^\s*(?:function)\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/.exec(raw);
    } else if (lang === 'python') {
      match = /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:->[^:]+)?:\s*$/.exec(raw);
    } else if (lang === 'go') {
      // 跳过带接收者的方法 func (s *Svc) Foo(...)，仅收集包级函数 func Foo(...)
      match = /^\s*func\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/.exec(raw);
    } else if (lang === 'node') {
      match = /^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)/.exec(raw)
        || /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*=>\s*\{/.exec(raw);
    }
    if (!match) continue;
    const fnName = match[1];
    if (SKIP_FUNC_NAMES.has(fnName) || fnName.length < 3) continue;
    const params = parseParamNames(match[2], lang);
    if (!params.length) continue;
    const endIdx = findBlockEnd(lines, i, lang);
    if (endIdx <= i) continue;
    defs.push({
      id: `${file}#${fnName}@${i + 1}`,
      file,
      lang,
      name: fnName,
      params,
      startLine: i,
      endLine: endIdx,
      body: lines.slice(i + 1, endIdx + 1)
    });
  }
  return defs;
}

function normalizeRelPath(fromFile, spec) {
  const dir = slash(fromFile).includes('/') ? slash(fromFile).slice(0, slash(fromFile).lastIndexOf('/')) : '';
  const parts = (dir ? dir + '/' + slash(spec) : slash(spec)).split('/');
  const out = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') out.pop();
    else out.push(part);
  }
  return out.join('/');
}

function resolveImportCandidates(fromFile, spec, lang, filesByPath) {
  const base = normalizeRelPath(fromFile, spec);
  const candidates = [base];
  if (lang === 'node') {
    for (const ext of ['.ts', '.tsx', '.js', '.mjs', '.cjs', '/index.ts', '/index.js']) candidates.push(base + ext);
    if (base.endsWith('.js')) candidates.push(base.slice(0, -3) + '.ts');
  } else if (lang === 'python') {
    const py = spec.replace(/^\.+/, '').replace(/\./g, '/');
    const rel = normalizeRelPath(fromFile, py);
    candidates.push(rel + '.py', rel + '/__init__.py', py + '.py', py + '/__init__.py');
  } else if (lang === 'php') {
    if (!base.endsWith('.php')) candidates.push(base + '.php');
  }
  return candidates.find(c => filesByPath.has(c)) || null;
}

function extractImports(record, filesByPath) {
  const { name: file, text, lang } = record;
  const importedFiles = new Set();
  const lines = text.split(/\r?\n/);
  for (const raw of lines) {
    let spec = null;
    if (lang === 'php') {
      const m = /\b(?:require|require_once|include|include_once)\s*\(?\s*['"]([^'"]+\.php)['"]/i.exec(raw);
      if (m) spec = m[1];
    } else if (lang === 'node') {
      const m = /\bfrom\s+['"](\.{1,2}\/[^'"]+)['"]|\brequire\s*\(\s*['"](\.{1,2}\/[^'"]+)['"]\s*\)/.exec(raw);
      if (m) spec = m[1] || m[2];
    } else if (lang === 'python') {
      const m = /^\s*from\s+(\.?[A-Za-z0-9_.]+)\s+import\b/.exec(raw);
      if (m) spec = m[1];
    }
    if (!spec) continue;
    const hit = resolveImportCandidates(file, spec, lang, filesByPath);
    if (hit && hit !== file) importedFiles.add(hit);
  }
  return importedFiles;
}

function isSanitized(engine, cat, region, lineText) {
  const list = engine.SANITIZERS?.[cat];
  if (!list) return false;
  return list.some(re => re.test(region) || re.test(lineText));
}

// 分析函数体内每个形参是否经本地赋值/解构/拼接直达危险函数（不跨函数）。
function directSinkSummaries(def, engine, allSrcLines, allStrippedLines = null) {
  const sinks = engine.SINKS[def.lang] || [];
  if (!sinks.length) return [];
  const bodyLines = allStrippedLines ? allStrippedLines.slice(def.startLine + 1, def.endLine + 1) : def.body;
  const bodyText = bodyLines.join('\n');
  const candidateSinks = sinks.filter(s => {
    s.re.lastIndex = 0;
    return s.re.test(bodyText);
  });
  if (!candidateSinks.length) return [];

  const summaries = [];
  for (let pIdx = 0; pIdx < def.params.length; pIdx++) {
    const param = def.params[pIdx];
    const tainted = new Set([param]);
    const localSeen = new Set();

    for (let bi = 0; bi < bodyLines.length; bi++) {
      const absLine = def.startLine + 1 + bi;
      const rawLine = allSrcLines[absLine] ?? def.body[bi];
      const clean = stripNoise(bodyLines[bi], def.lang);
      const destruct = splitDestructuringAssign(clean, def.lang);
      if (destruct) {
        const names = destruct.kind === 'tuple'
          ? destruct.pattern.split(',').map(s => s.trim()).filter(Boolean)
          : extractDestructuredNames(destruct.pattern);
        const rhsIds = idsIn(destruct.rhs, def.lang);
        if (rhsIds.some(id => tainted.has(id))) {
          for (const name of names) tainted.add(name);
        } else {
          for (const name of names) tainted.delete(name);
        }
      } else {
        const assign = /(?:^|[\s;,])(\$?[A-Za-z_][\w$]*)\s*(?:\.=|\+=|:=|=(?!=|>))\s*([\s\S]*)/.exec(clean);
        if (assign) {
          const [, lhs, rhs] = assign;
          const rhsIds = idsIn(rhs, def.lang);
          if (rhsIds.some(id => tainted.has(id))) tainted.add(lhs);
          else if (!/^(?:\.=|\+=)$/.test(assign[0])) tainted.delete(lhs);
        }
      }

      for (const s of candidateSinks) {
        if (!['rce', 'sqli', 'lfi', 'path', 'deserialization', 'ssrf', 'ssti', 'xxe', 'upload', 'zip', 'nosqli'].includes(s.cat)) continue;
        s.re.lastIndex = 0;
        const m = s.re.exec(s.raw ? rawLine : clean);
        if (!m) continue;
        if (def.lang === 'go' && s.cat === 'sqli' && s.name.startsWith('SQL 执行') && isNonSQLGoCall(allSrcLines, absLine, clean)) continue;
        if (def.lang === 'node' && s.cat === 'sqli' && s.name.startsWith('SQL 执行') && !/\b(?:SELECT|INSERT|UPDATE|DELETE)\b/i.test(rawLine) && /\b(?:this|commands)\s*\.\s*execute\s*\(/.test(clean)) continue;
        const region = bodyLines.slice(bi, Math.min(bodyLines.length, bi + 4)).join('\n');
        const argSlice = region.slice(m.index + m[0].length);
        const argIds = idsIn(argSlice, def.lang);
        if (!argIds.some(id => tainted.has(id))) continue;
        if (isSanitized(engine, s.cat, region, rawLine)) continue;
        if (IGNORE_RE.test(rawLine) || IGNORE_RE.test(allSrcLines[absLine - 1] || '')) continue;
        const key = `${pIdx}|${s.cat}|${absLine + 1}`;
        if (localSeen.has(key)) continue;
        localSeen.add(key);
        summaries.push({
          paramIndex: pIdx,
          cat: s.cat,
          sev: s.sev,
          name: s.name,
          fix: s.fix,
          file: def.file,
          line: absLine + 1,
          code: rawLine.trim().slice(0, 300),
          hop: 1
        });
      }
    }
  }
  return summaries;
}

function buildCallIndex(defs, filesByPath) {
  const byDirLangName = new Map();
  const byFileName = new Map();
  const goPkgByFile = new Map();
  for (const [file, rec] of filesByPath) {
    if (rec.lang === 'go') {
      const m = /^\s*package\s+([A-Za-z_]\w*)/m.exec(rec.text);
      if (m) goPkgByFile.set(file, m[1]);
    }
  }
  for (const def of defs) {
    const dk = `${dirOf(def.file)}|${def.lang}|${def.name}`;
    if (!byDirLangName.has(dk)) byDirLangName.set(dk, []);
    byDirLangName.get(dk).push(def);
    const fk = `${def.file}|${def.name}`;
    if (!byFileName.has(fk)) byFileName.set(fk, def);
  }
  return function resolve(fromFile, lang, fnName, imports) {
    // 1. 优先匹配显式 import/require/include/from-import 边（支持跨目录）。
    for (const imp of imports) {
      const target = byFileName.get(`${imp}|${fnName}`);
      if (target && target.lang === lang && target.file !== fromFile) return target;
    }
    // 2. 无显式导入边时，Node/Python 禁止跨文件猜测；Go/PHP 仅允许同目录（Go 同 package）唯一定义回退。
    if (lang !== 'go' && lang !== 'php') return null;
    const list = (byDirLangName.get(`${dirOf(fromFile)}|${lang}|${fnName}`) || []).filter(def => def.file !== fromFile);
    if (lang === 'go') {
      const fromPkg = goPkgByFile.get(fromFile);
      const samePkg = fromPkg ? list.filter(def => goPkgByFile.get(def.file) === fromPkg) : list;
      return samePkg.length === 1 ? samePkg[0] : null;
    }
    return list.length === 1 ? list[0] : null;
  };
}

function propagateMultiHop(defs, summaryMap, resolve, importsByFile) {
  const defById = new Map(defs.map(d => [d.id, d]));
  for (let round = 1; round < MAX_SUMMARY_ROUNDS; round++) {
    let changed = false;
    for (const def of defs) {
      const imports = importsByFile.get(def.file) || new Set();
      const bodyStr = def.body.join('\n');
      if (!bodyStr.includes('(')) continue;
      for (const m of bodyStr.matchAll(/(?:^|[^\w.$:>])([A-Za-z_$][\w$]*)\s*\(([^()]{0,200})\)/g)) {
        const prefix = bodyStr.slice(Math.max(0, m.index - 2), m.index + (m[0].startsWith(m[1]) ? 0 : 1));
        if (/(?:\.|::|->)$/.test(prefix)) continue;
        const callee = resolve(def.file, def.lang, m[1], imports);
        if (!callee || callee.id === def.id) continue;
        const calleeSummaries = summaryMap.get(callee.id);
        if (!calleeSummaries || !calleeSummaries.length) continue;
        const args = m[2].split(',').map(a => a.trim());
        const existing = summaryMap.get(def.id) || [];
        for (const sum of calleeSummaries) {
          const arg = args[sum.paramIndex];
          if (!arg) continue;
          const pIdx = def.params.findIndex(p => idsIn(arg, def.lang).includes(p));
          if (pIdx < 0) continue;
          const dup = existing.some(e => e.paramIndex === pIdx && e.cat === sum.cat && e.file === sum.file && e.line === sum.line);
          if (dup) continue;
          existing.push({ ...sum, paramIndex: pIdx, hop: sum.hop + 1 });
          summaryMap.set(def.id, existing);
          changed = true;
        }
      }
    }
    if (!changed) break;
  }
  return defById;
}

function analyzeCrossFile(records, engine) {
  if (!records || records.length < 2) return [];
  const filesByPath = new Map();
  const strippedLinesByFile = new Map();
  const defs = [];
  const importsByFile = new Map();
  const summaryMap = new Map();

  for (const rec of records) {
    if (!SUPPORTED_LANGS.has(rec.lang)) continue;
    filesByPath.set(rec.name, rec);
  }
  if (filesByPath.size < 2) return [];

  for (const rec of filesByPath.values()) {
    const srcLines = rec.text.split(/\r?\n/);
    const strippedLines = stripBlockCommentsKeepLines(rec.text, rec.lang).split(/\r?\n/);
    strippedLinesByFile.set(rec.name, strippedLines);
    const fileDefs = extractFunctions(rec, strippedLines);
    for (const def of fileDefs) {
      defs.push(def);
      const sums = directSinkSummaries(def, engine, srcLines, strippedLines);
      if (sums.length) summaryMap.set(def.id, sums);
    }
    importsByFile.set(rec.name, extractImports(rec, filesByPath));
  }
  if (!defs.length || !summaryMap.size) return [];

  const resolve = buildCallIndex(defs, filesByPath);
  propagateMultiHop(defs, summaryMap, resolve, importsByFile);

  const findings = [];
  const seen = new Set();
  const knownCallees = new Set(defs.filter(d => summaryMap.has(d.id)).map(d => d.name));
  const callRe = /(?:^|[^\w.$:>])([A-Za-z_$][\w$]*)\s*\(([^()\n]{0,240})\)/g;

  for (const rec of filesByPath.values()) {
    const sources = engine.SOURCES[rec.lang] || [];
    if (!sources.length) continue;
    const srcLines = rec.text.split(/\r?\n/);
    const strippedLines = strippedLinesByFile.get(rec.name);
    const strippedText = strippedLines.join('\n');
    // 快速剪枝：剥离注释后仍不含任何已知 sink 函数名，直接跳过 buildFlow。
    if (![...knownCallees].some(fn => strippedText.includes(fn + '(') || strippedText.includes(fn + ' ('))) continue;
    if (!sources.some(src => { src.re.lastIndex = 0; return src.re.test(strippedText); })) continue;

    const flow = buildFlow(strippedLines, rec.lang, {
      sources,
      idsOf: (t, lg) => idsIn(t, lg),
      codeOnly: (l, lg) => stripNoise(l, lg),
      isNoise: isKeywordNoise,
      extractParams: extractAnnotatedParams
    });
    const imports = importsByFile.get(rec.name) || new Set();

    for (let ln = 0; ln < strippedLines.length; ln++) {
      const rawLine = srcLines[ln] || '';
      const clean = stripNoise(strippedLines[ln], rec.lang);
      if (/^\s*(?:function|def|func)\b/.test(clean)) continue;
      callRe.lastIndex = 0;
      for (const m of clean.matchAll(callRe)) {
        const fnName = m[1];
        if (!knownCallees.has(fnName)) continue;
        const prefix = clean.slice(0, m.index + (m[0].startsWith(fnName) ? 0 : 1));
        if (/(?:\.|::|->|\$)$/.test(prefix)) continue;
        const callee = resolve(rec.name, rec.lang, fnName, imports);
        if (!callee) continue;
        const summaries = summaryMap.get(callee.id);
        if (!summaries || !summaries.length) continue;

        // 从原始行提取对应实参片段（避免被 stripNoise 擦掉字符串内的直接 source）
        const rawCallMatch = new RegExp(`\\b${fnName}\\s*\\(([^()\\n]{0,240})\\)`).exec(rawLine); // nosec: fnName 为受限函数标识符
        const rawArgs = (rawCallMatch ? rawCallMatch[1] : m[2]).split(',').map(a => a.trim());
        const stateAtCall = flow.at(ln, m.index);

        for (const sum of summaries) {
          const arg = rawArgs[sum.paramIndex];
          if (!arg) continue;
          let origin = null;
          let varName = arg;
          for (const src of sources) {
            src.re.lastIndex = 0;
            if (src.re.test(arg)) {
              origin = { line: ln + 1, label: src.label };
              break;
            }
          }
          if (!origin) {
            const argIds = idsIn(arg, rec.lang);
            const taintedId = argIds.find(id => stateAtCall[id]);
            if (taintedId) {
              origin = stateAtCall[taintedId];
              varName = taintedId;
            }
          }
          if (!origin) continue;
          // 跳过实参本身已被明显净化包裹的调用（如 intval($id)）
          if (isSanitized(engine, sum.cat, arg, '')) continue;
          if (IGNORE_RE.test(rawLine) || IGNORE_RE.test(srcLines[ln - 1] || '')) continue;

          const dedupeKey = `${sum.file}|${sum.line}|${sum.cat}|${rec.name}|${ln + 1}`;
          if (seen.has(dedupeKey)) continue;
          seen.add(dedupeKey);

          const targetRec = filesByPath.get(sum.file);
          findings.push({
            file: sum.file,
            lang: callee.lang,
            line: sum.line,
            cat: sum.cat,
            sev: sum.sev,
            name: `${sum.name}（跨文件污点链）`,
            fix: sum.fix,
            sanitized: false,
            source: {
              file: rec.name,
              line: origin.line,
              label: origin.label,
              varName,
              code: (srcLines[origin.line - 1] || '').trim().slice(0, 300)
            },
            callsite: {
              file: rec.name,
              line: ln + 1,
              code: rawLine.trim().slice(0, 300)
            },
            code: sum.code,
            rule: 'sourceaudit-crossfile',
            ...(targetRec?.location || {})
          });
        }
      }
    }
  }
  return findings;
}

module.exports = { analyzeCrossFile, extractFunctions, extractImports, stripBlockCommentsKeepLines };
