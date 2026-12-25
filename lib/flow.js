'use strict';

// 只处理传播；规则、净化器、漏洞分类仍由上游引擎提供。
const clone = state => Object.assign(Object.create(null), state); // nosec: 仅复制本地分析器的污点映射，目标没有原型

function statements(line) {
  const parts = [];
  let start = 0, quote = '', parens = 0;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = '';
      continue;
    }
    if ('\'"`'.includes(c)) { quote = c; continue; }
    if (c === '(') parens++;
    if (c === ')') parens--;
    if ((c === ';' && parens === 0) || c === '{' || c === '}') {
      parts.push({ start, end: i + 1, text: line.slice(start, i), delimiter: c });
      start = i + 1;
    }
  }
  parts.push({ start, end: line.length + 1, text: line.slice(start), delimiter: '' });
  return parts;
}

function buildFlow(lines, lang, helpers, loopSeeds = new Map(), round = 0, parameterSeeds = new Map()) {
  const { sources, idsOf, codeOnly, isNoise } = helpers;
  const states = [], labels = [], frames = [], calls = [], definitions = [];
  const loopExits = new Map();
  let state = Object.create(null), cleanState = Object.create(null);
  const intersection = (before, after) => Object.fromEntries(Object.keys(before).filter(name => after[name]).map(name => [name, true]));
  const constant = value => /^(?:\d+(?:\.\d+)?|true|false|null|None|\'(?:[^\'\\]|\\.)*\'|"(?:[^"\\]|\\.)*")$/.test(value.trim());
  const currentNamespace = () => [...frames].reverse().find(frame => frame.kind === 'namespace')?.name || '';
  const sourceLabels = text => sources.filter(source => {
    source.re.lastIndex = 0;
    return source.re.test(text);
  }).map(source => source.label);
  function close() {
    const frame = frames.pop();
    if (!frame) return;
    if (frame.kind === 'function') { state = frame.before; cleanState = frame.beforeClean; }
    else if (frame.kind === 'loop') {
      loopExits.set(frame.key, clone(state));
      state = Object.assign(clone(frame.before), state);
      cleanState = intersection(frame.beforeClean, cleanState);
    } else if (frame.kind === 'branch') {
      state = Object.assign(clone(frame.before), state);
      cleanState = intersection(frame.beforeClean, cleanState);
    }
  }
  for (let ln = 0; ln < lines.length; ln++) {
    const line = lines[ln];
    const indent = line.match(/^\s*/)[0].length;
    if (lang === 'python' && line.trim()) {
      while (frames.length && indent <= frames[frames.length - 1].indent) close();
    }
    const snapshots = [];
    // sink 最多回看当前及后续 8 行；快照只保留这些表达式引用的变量，避免全表按行复制。
    const referenced = idsOf(lines.slice(ln, ln + 9).join('\n'), lang);
    labels.push(sourceLabels(line));
    for (const part of statements(line)) {
      const text = part.text.trim();
      const clean = codeOnly(text, lang);
      const functionHeader = /\b(?:function\s*[\w$]*|func\s+(?:\([^)]*\)\s*)?\w+|def\s+\w+)\s*\(/.test(clean)
        || /=>\s*$/.test(clean)
        || (['java', 'csharp'].includes(lang) && /^(?:(?:public|private|protected|static|final|async|override)\s+)*[\w<>\[\],?]+\s+\w+\s*\([^;]*\)\s*(?:throws\s+\w+)?$/.test(clean));
      const branch = /\b(?:if|else|elif|for|while|switch|case|try|catch|except|finally|do|unless)\b/.test(clean);
      if (functionHeader && (part.delimiter === '{' || /:\s*$/.test(clean) || lang === 'ruby')) {
        const header = /\b(?:function|def)\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)/.exec(clean);
        if (header && frames.every(frame => frame.kind === 'namespace') && ['php', 'node', 'python'].includes(lang)) {
          const params = header[2].split(',').map(param => idsOf(param, lang)[0]).filter(Boolean);
          definitions.push({ name: header[1], line: ln, params, namespace: currentNamespace() });
        }
        frames.push({ kind: 'function', before: clone(state), beforeClean: clone(cleanState), indent });
        state = lang === 'php' ? Object.create(null) : clone(state);
        cleanState = lang === 'php' ? Object.create(null) : clone(cleanState);
        const params = /\(([^)]*)\)/.exec(clean)?.[1] || '';
        for (const id of idsOf(params, lang)) { delete state[id]; delete cleanState[id]; }
        for (const [name, origin] of parameterSeeds.get(ln) || []) state[name] = origin;
      } else {
        const opensBlock = part.delimiter === '{' || (lang === 'python' && /:\s*$/.test(clean))
          || (lang === 'ruby' && /^(?:if|unless|while|for)\b/.test(clean));
        const before = branch || opensBlock ? clone(state) : null;
        const beforeClean = branch || opensBlock ? clone(cleanState) : null;
        const assignment = [...clean.matchAll(/(?:^|[\s;,])([$A-Za-z_][$\w]*)(\s*(?:\[[^\]]*\])*)\s*(\+=|\.=|:=|=(?!=|>))\s*([\s\S]*)/g)].find(match => {
          const prefix = clean.slice(0, match.index);
          return (prefix.match(/\(/g) || []).length === (prefix.match(/\)/g) || []).length;
        });
        const rhs = assignment ? text.slice(assignment.index + assignment[0].length - assignment[4].length) : text;
        const hits = sourceLabels(rhs);
        const origin = hits.length ? { line: ln + 1, label: hits[0] }
          : idsOf(rhs, lang).map(id => state[id]).find(Boolean);
        if (assignment) {
          const name = assignment[1];
          if (!assignment[2].trim() && ['=', ':='].includes(assignment[3]) && !origin && constant(rhs)) cleanState[name] = true;
          else delete cleanState[name];
          if (origin) state[name] = origin;
          else if (!assignment[2].trim() && ['=', ':='].includes(assignment[3])) delete state[name];
        } else if (hits.length) {
          for (const id of idsOf(text, lang)) if (!isNoise(id)) state[id] = origin;
        }
        // 无花括号的单行条件赋值也有未执行路径。
        if (branch && assignment && part.delimiter !== '{') {
          state = Object.assign(before, state);
          cleanState = intersection(beforeClean, cleanState);
        }
        if (opensBlock) {
          const loop = /\b(?:for|while|do)\b/.test(clean);
          const key = `${ln}:${part.start}`;
          const namespace = lang === 'php' && /^namespace\s+([\w\\]+)$/.exec(clean);
          frames.push({ kind: namespace ? 'namespace' : loop ? 'loop' : branch ? 'branch' : 'block', name: namespace?.[1], before, beforeClean, indent, key });
          if (loop && loopSeeds.has(key)) state = Object.assign(clone(state), loopSeeds.get(key));
        }
      }
      const snapshot = Object.create(null);
      for (const id of referenced) if (state[id]) snapshot[id] = state[id];
      for (const source of sources) {
        source.re.lastIndex = 0;
        const match = source.re.exec(text);
        if (match) for (const id of idsOf(match[0], lang)) {
          if (!isNoise(id)) snapshot[id] = { line: ln + 1, label: source.label };
        }
      }
      const safe = Object.create(null);
      for (const id of referenced) if (cleanState[id]) safe[id] = true;
      snapshots.push({ start: part.start, end: part.end, state: snapshot, safe });
      if (!frames.some(frame => frame.kind === 'function') && ['php', 'node', 'python'].includes(lang)) {
        calls.push({ line: ln, text, clean, state: snapshot, namespace: currentNamespace() });
      }
      if (part.delimiter === '}' || (lang === 'ruby' && /^end\b/.test(text))) close();
    }
    states.push(snapshots);
  }
  while (frames.length) close();
  let changed = false;
  for (const [key, exit] of loopExits) {
    const seed = clone(loopSeeds.get(key));
    for (const [name, origin] of Object.entries(exit)) {
      if (!seed[name]) { seed[name] = origin; changed = true; }
    }
    loopSeeds.set(key, seed);
  }
  if (changed && round < 7) return buildFlow(lines, lang, helpers, loopSeeds, round + 1, parameterSeeds);
  if (!parameterSeeds.size && definitions.length) {
    const seeds = new Map();
    const unique = new Map();
    for (const definition of definitions) {
      const key = `${definition.namespace}|${definition.name}`;
      if (unique.has(key)) unique.set(key, null);
      else unique.set(key, definition);
    }
    const callRe = /(?:^|[^\w.])([A-Za-z_$][\w$]*)\s*\(([^()]*)\)/g;
    for (const call of calls) {
      for (const match of call.clean.matchAll(callRe)) {
        const prefix = call.clean.slice(0, match.index + (match[0].startsWith(match[1]) ? 0 : 1));
        if (/(?:\.|::|->|\$)$/.test(prefix)) continue;
        const global = /\\$/.test(prefix);
        if (global && /[\w$]\\$/.test(prefix)) continue;
        const key = `${global ? '' : call.namespace}|${match[1]}`;
        const definition = unique.has(key) ? unique.get(key) : global ? null : unique.get(`|${match[1]}`);
        if (!definition) continue;
        const args = match[2].split(',');
        definition.params.forEach((param, index) => {
          const arg = args[index]?.trim();
          if (!arg) return;
          const ids = idsOf(arg, lang);
          const direct = sourceLabels(arg);
          const origin = direct.length ? { line: call.line + 1, label: direct[0] }
            : ids.length === 1 && ids[0] === arg ? call.state[arg] : null;
          if (!origin) return;
          if (!seeds.has(definition.line)) seeds.set(definition.line, new Map());
          seeds.get(definition.line).set(param, origin);
        });
      }
    }
    if (seeds.size) return buildFlow(lines, lang, helpers, loopSeeds, round, seeds);
  }
  return {
    sources: labels,
    at(line, offset) {
      const parts = states[line];
      return (parts.find(part => offset >= part.start && offset < part.end) || parts[parts.length - 1]).state;
    },
    safeArgsAt(line, offset, ids) {
      const parts = states[line];
      const safe = (parts.find(part => offset >= part.start && offset < part.end) || parts[parts.length - 1]).safe;
      return ids.length > 0 && ids.every(id => safe[id]);
    }
  };
}

function applyFlow(body) {
  const start = body.indexOf('    // 第一遍：标记 source 行，建立污点集合');
  const end = body.indexOf('    // 第三遍：sink 匹配', start);
  if (start < 0 || end < 0) throw new Error('引擎传播接口已变化，请更新 lib/flow.js 适配');
  body = body.slice(0, start) + `    var flow = buildFlow(lines, lang, { sources: sources, idsOf: idsOf, codeOnly: codeOnly, isNoise: isNoise });
    var lineSrc = flow.sources;
    var tainted;

` + body.slice(end);
  body = body.replace('      var idsL = idsOf(L, lang);', '      tainted = flow.at(ln2, 0);\n      var idsL = idsOf(L, lang);');
  body = body.replace('        var argTaint = null;', '        tainted = flow.at(ln2, mm.index);\n        var argTaint = null;');
  body = body.replace('if (wantLow) untraced.push({ ln: ln2, S: S });', 'if (wantLow && !flow.safeArgsAt(ln2, mm.index, argIds.filter(function (id) { return !selfSet[id]; }))) untraced.push({ ln: ln2, S: S });');

  body = body.replace('    // 第四遍：静态弱点',
    "    if (lang === 'node') findings.push(...prototypeFindings(path, lines, srcLines, flow, codeOnly, wantLow));\n    // 第四遍：静态弱点");

  // 每一个调用位置都应保留，不能因共享同一来源而丢掉后续调用。
  body = body.replace("var key = S.cat + '|' + S.name + '|' + (useTaint ? useTaint.line : ln2 + 1);", "var key = S.cat + '|' + S.name + '|' + ln2;");
  const lowAnchor = '    if (untraced.length) {';
  if (!body.includes(lowAnchor)) throw new Error('引擎低置信兜底锚点已变化，请更新 lib/flow.js 适配');
  body = body.replace(lowAnchor, "    if (lang === 'go' && untraced.length) untraced = untraced.filter(function (u) { return !(u.S.cat === 'sqli' && u.S.name.indexOf('SQL 执行') === 0 && isNonSQLGoCall(srcLines, u.ln, codeOnly(srcLines[u.ln] || '', 'go'))); });\n" + lowAnchor);
  const retAnchor = '    return findings;\n  }';
  if (!body.includes(retAnchor)) throw new Error('引擎返回锚点已变化，请更新 lib/flow.js 适配');
  body = body.replace(retAnchor, '    return filterFalsePositives(findings, srcLines, lang, codeOnly);\n  }');
  return body;
}

const ENV_VAR_CONST_RE = /^\s*(?:(?:const|let|var|export|public|private|protected|static|final|readonly)\s+)*[A-Za-z_][A-Za-z0-9_]*_ENV(?:_VAR|_NAME|_KEY)?\s*(?::=|=|:)\s*['"][A-Z_][A-Z0-9_]*['"]\s*(?:;|,|#.*|\/\/.*)?$/;
const SQL_KEYWORD_RE = /\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE)\b/i;
const GO_SQL_CALL_RE = /\b([A-Za-z_]\w*)\s*\.\s*(Query|QueryRow|Exec|ExecContext|QueryContext)\s*\(/g;
const GO_HTTP_CTX_RE = /\*\s*(?:gin\.Context|fiber\.Ctx|echo\.Context)\b/;
const GO_FALLBACK_HTTP_RECEIVERS = new Set(['c', 'ctx', 'ginCtx', 'fiberCtx']);

function goReceiverTypeInEnclosingFunc(srcLines, lineIdx, receiver) {
  const escaped = receiver.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const paramRe = new RegExp(`\\b${escaped}\\s+([^,)]+)`);
  for (let i = lineIdx; i >= 0; i--) {
    const trimmed = srcLines[i].trimStart();
    if (!/^func\b/.test(trimmed)) continue;
    let sig = srcLines[i];
    for (let j = i + 1; j < Math.min(srcLines.length, i + 4) && !sig.includes('{'); j++) {
      sig += ' ' + srcLines[j];
    }
    const match = paramRe.exec(sig);
    return match ? match[1].trim() : null;
  }
  return null;
}

function isNonSQLGoCall(srcLines, lineIdx, cleanLine) {
  const rawLine = srcLines[lineIdx] || '';
  const calls = [...cleanLine.matchAll(GO_SQL_CALL_RE)];
  if (!calls.length) return false;
  const hasSQLKeyword = SQL_KEYWORD_RE.test(rawLine);
  return calls.every(match => {
    const [, receiver, method] = match;
    if (receiver === 'syscall' && method === 'Exec') return true;
    if (method !== 'Query' || hasSQLKeyword) return false;
    const paramType = goReceiverTypeInEnclosingFunc(srcLines, lineIdx, receiver);
    if (paramType) return GO_HTTP_CTX_RE.test(paramType);
    return GO_FALLBACK_HTTP_RECEIVERS.has(receiver)
      && new RegExp(`\\b${receiver}\\s*\\.\\s*Query\\s*\\(\\s*["'][^"']*["']\\s*(?:,|\\))`).test(rawLine);
  });
}

function filterFalsePositives(findings, srcLines, lang, codeOnly) {
  if (!findings.length) return findings;
  return findings.filter(f => {
    const lineIdx = f.line - 1;
    const rawLine = srcLines[lineIdx] || '';
    if (f.rule === 'awdpplus-static' && f.cat === 'secret' && f.name === '硬编码凭据/密钥' && ENV_VAR_CONST_RE.test(rawLine)) {
      return false;
    }
    if (lang === 'go' && f.cat === 'sqli' && f.name.startsWith('SQL 执行')) {
      if (isNonSQLGoCall(srcLines, lineIdx, codeOnly(rawLine, 'go'))) return false;
    }
    return true;
  });
}

function prototypeFindings(path, lines, srcLines, flow, codeOnly, wantLow) {
  const findings = [];
  for (let line = 0; line < lines.length; line++) {
    const clean = codeOnly(lines[line], 'node');
    const assignments = clean.matchAll(/(?:^|[;{}\s])([A-Za-z_$][\w$]*)\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*=(?!=)/g);
    for (const match of assignments) {
      const target = match[1], key = match[2];
      const origin = flow.at(line, match.index)[key];
      if (!origin) continue;
      const escaped = target.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const declaration = new RegExp(`(?:^|[;\\n])\\s*(?:const|let|var)\\s+${escaped}\\s*=\\s*(\\{\\s*\\}|\\[\\s*\\]|Object\\.create\\(null\\))`, 'g');
      const previous = lines.slice(0, line).join('\n');
      const declarations = [...previous.matchAll(declaration)];
      let knownType = declarations.length === 1 ? declarations[0][1] : null;
      const declarationEnd = declarations.length === 1 ? declarations[0].index + declarations[0][0].length : 0;
      if (knownType && new RegExp(`\\b${escaped}\\s*=(?!=)`).test(previous.slice(declarationEnd))) knownType = null;
      if (knownType && knownType !== '{}') continue;
      if (!knownType && !wantLow) continue;
      findings.push({
        file: path, lang: 'node', line: line + 1, cat: 'prototype',
        sev: knownType ? 'high' : 'low', name: '用户可控动态对象键（原型污染风险）',
        fix: '拒绝 __proto__ / constructor / prototype 键，或使用无原型对象；确认目标不是数组',
        sanitized: false,
        source: { line: origin.line, label: origin.label, varName: key, code: (srcLines[origin.line - 1] || '').trim() },
        code: (srcLines[line] || '').trim().slice(0, 300),
        rule: knownType ? 'awdpplus' : 'awdpplus-lowconf'
      });
    }
  }
  return findings;
}

module.exports = { buildFlow, applyFlow, prototypeFindings, filterFalsePositives, isNonSQLGoCall };
