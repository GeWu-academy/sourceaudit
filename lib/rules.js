'use strict';

// 扩展规则与降噪策略包：在不修改上游 engine/awdpplus.js（保持 ENGINE.json 指纹一致）的前提下，
// 补充现代 Web 框架污点入口、高价值危险函数、MyBatis XML 扫描与精确降噪/反漏报修复。

const EXTRA_SOURCES = {
  java: [
    { re: /@RequestParam\b/g, label: 'Spring @RequestParam' },
    { re: /@PathVariable\b/g, label: 'Spring @PathVariable' },
    { re: /@RequestBody\b/g, label: 'Spring @RequestBody' },
    { re: /@RequestHeader\b/g, label: 'Spring @RequestHeader' },
    { re: /@CookieValue\b/g, label: 'Spring @CookieValue' },
    { re: /@ModelAttribute\b/g, label: 'Spring @ModelAttribute' }
  ],
  python: [
    // FastAPI 的 Query()/Path()/Body() 等仅在函数参数签名处通过 extractAnnotatedParams 标记，
    // 避免把 pathlib.Path() 等常规构造函数误认成 HTTP 污点入口。
    { re: /\brequest\s*\.\s*(?:query|query_params|path_params|match_info|headers)\b/g, label: 'aiohttp/Starlette request.*' }
  ],
  go: [
    { re: /\bc\s*\.\s*(?:GetHeader|DefaultPostForm|QueryParam|Param|Params|FormValue|ShouldBind\w*|BindJSON|BodyParser)\s*\(/g, label: 'Go Web 框架输入' },
    { re: /\bchi\s*\.\s*URLParam\s*\(/g, label: 'Chi URLParam' }
  ],
  node: [
    { re: /\breq\s*\.\s*(?:headers|cookies)\b/g, label: 'req.headers/cookies' },
    { re: /\bc\s*\.\s*req\s*\.\s*(?:query|param|json|text|header)\s*\(/g, label: 'Hono c.req.*' }
  ],
  csharp: [
    { re: /\[From(?:Query|Body|Route|Header|Form)(?:\([^)]*\))?\]/g, label: 'ASP.NET Core [From*]' }
  ],
  ruby: [
    { re: /\b(?:cookies|headers)\s*\[/g, label: 'cookies/headers[]' }
  ]
};

const EXTRA_SINKS = {
  java: [
    { re: /\bDriverManager\s*\.\s*getConnection\s*\(/g, cat: 'sqli', sev: 'high', name: 'JDBC 连接串可控（反序列化/SSRF 风险）', fix: '禁止将用户输入拼入 JDBC URL，限制协议与连接属性' },
    { re: /\b(?:ClassPath|FileSystem)XmlApplicationContext\s*\(/g, cat: 'rce', sev: 'critical', name: 'Spring XML 上下文加载（RCE）', fix: '禁止加载外部或用户可控的 XML 配置路径/URL' }
  ],
  python: [
    { re: /\b(?:pandas|pd)\s*\.\s*eval\s*\(|\bnumexpr\s*\.\s*evaluate\s*\(/g, cat: 'rce', sev: 'critical', name: '表达式引擎代码执行', fix: '避免对不可信输入调用 pandas.eval / numexpr.evaluate' },
    { re: /\bsession\s*\.\s*(?:put|delete|patch|request)\s*\(|\bClientSession\s*\([^)]*\)\s*\.\s*(?:get|post|put|delete|request)\s*\(/g, cat: 'ssrf', sev: 'high', name: '异步出网请求（SSRF）', fix: '校验协议、域名白名单并禁止解析到内网/元数据 IP' },
    { re: /\byaml\s*\.\s*(?:unsafe_load|full_load)\s*\(/g, cat: 'deserialization', sev: 'critical', name: 'PyYAML 不安全反序列化', fix: '改用 yaml.safe_load' }
  ],
  go: [
    { re: /\.\s*Raw\s*\(\s*(?:fmt\.Sprintf|[^,)"']*\+)/g, cat: 'sqli', sev: 'critical', name: 'GORM Raw 原生 SQL 拼接', fix: '改为 ? 占位符参数绑定' }
  ],
  node: [
    { re: /\bprisma\s*\.\s*\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(|\bsequelize\s*\.\s*literal\s*\(/g, cat: 'sqli', sev: 'critical', name: 'ORM 原生 SQL 拼接', fix: '改用 $queryRaw 模板参数或绑定变量' },
    { re: /(?<![.\w$])(?:axios|got)\s*\(|\bundici\s*\.\s*request\s*\(/g, cat: 'ssrf', sev: 'high', name: '出网请求（SSRF）', fix: '目标地址白名单并拦截内网/元数据 IP' },
    { re: /\bnew\s+vm\s*\.\s*Script\s*\(/g, cat: 'rce', sev: 'critical', name: 'Node vm.Script 动态执行', fix: '禁止将不可信输入交给 vm 模块执行（可沙箱逃逸）' },
    { re: /\bunzipper\s*\.\s*Extract\s*\(|\btar\s*\.\s*extract\s*\(/g, cat: 'zip', sev: 'high', name: '压缩包解压（Zip/Tar Slip）', fix: '解压前校验目标路径位于允许目录内，拒绝 .. 与绝对路径' }
  ],
  php: [
    { re: /\byaml_parse(?:_file)?\s*\(/gi, cat: 'deserialization', sev: 'critical', name: 'PHP YAML 反序列化', fix: '避免对外部输入调用 yaml_parse，或禁用回调类构造' },
    { re: /\bDB\s*::\s*(?:raw|select|statement|unprepared)\s*\(/g, cat: 'sqli', sev: 'critical', name: 'Laravel DB 原生 SQL 执行', fix: '使用绑定参数（DB::select("...?", [$id])）' }
  ],
  csharp: [
    { re: /\.\s*(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync)\s*\(/g, cat: 'sqli', sev: 'critical', name: 'EF Core 原生 SQL 执行', fix: '改用 FromSqlInterpolated / 参数化占位符' },
    { re: /\bRazor\s*\.\s*Parse\s*\(|\bEngine\s*\.\s*Razor\s*\.\s*RunCompile\s*\(/g, cat: 'ssti', sev: 'critical', name: 'Razor 模板注入（SSTI）', fix: '禁止编译用户提供的 Razor 模板' },
    { re: /\bAssembly\s*\.\s*(?:Load|LoadFrom|LoadFile)\s*\(/g, cat: 'rce', sev: 'critical', name: '动态程序集加载（RCE）', fix: '禁止加载不可信字节流或路径的程序集' }
  ]
};

const EXTRA_PATTERNS = [
  { re: /CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b|CURLOPT_SSL_VERIFYHOST\s*,\s*0\b/gi, lang: ['php'], cat: 'config', sev: 'high', name: 'cURL 关闭 TLS 证书校验', fix: '启用 CURLOPT_SSL_VERIFYPEER=true 与 CURLOPT_SSL_VERIFYHOST=2' },
  { re: /\brejectUnauthorized\s*:\s*false\b/g, lang: ['node'], cat: 'config', sev: 'high', name: '关闭 TLS 证书校验', fix: '启用 TLS 证书校验（设回 true 并配置正确 CA）' },
  { re: /\bpostMessage\s*\([^)]*,\s*['"]\*['"]\s*\)/g, lang: ['node'], cat: 'xss', sev: 'medium', name: 'postMessage 使用通配目标源 *', fix: '指定明确的目标 origin，避免敏感消息泄露' },
  { re: /\bprisma\s*\.\s*\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/g, lang: ['node'], cat: 'sqli', sev: 'critical', name: 'Prisma *RawUnsafe 原生 SQL 调用', fix: '改用参数化的 $queryRaw / $executeRaw' },
  { re: /\byaml\s*\.\s*unsafe_load\s*\(/g, lang: ['python'], cat: 'deserialization', sev: 'critical', name: 'PyYAML unsafe_load（反序列化 RCE）', fix: '改用 yaml.safe_load' },
  { re: /\.\s*(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync)\s*\(\s*\$"/g, lang: ['csharp'], cat: 'sqli', sev: 'critical', name: 'EF Core 原生 SQL 字符串插值', fix: '改用 FromSqlInterpolated / ExecuteSqlInterpolated' }
];

// 移除上游中已被验证会导致真实漏洞漏报的误静音净化规则：
// 1. serialVersionUID 仅是序列化版本号字段，不能阻止反序列化 gadget RCE；
// 2. 单独调用 urlparse / new URL() 仅解析 URL，不校验内网/元数据 IP，不能防御 SSRF。
const UNSAFE_SANITIZER_PATTERNS = {
  deserialization: [re => re.source.includes('serialVersionUID')],
  ssrf: [re => re.source.includes('urlparse'), re => re.source.includes('new\\s+URL')]
};

const EXTRA_SANITIZERS = {
  ssrf: [/\b(?:ALLOW|ALLOWED|WHITELIST)[A-Z0-9_]*\s*\.\s*(?:has|includes)\s*\(/i]
};

function patchSanitizers(engine) {
  if (!engine || !engine.SANITIZERS) return;
  for (const [cat, badList] of Object.entries(UNSAFE_SANITIZER_PATTERNS)) {
    if (!Array.isArray(engine.SANITIZERS[cat])) continue;
    engine.SANITIZERS[cat] = engine.SANITIZERS[cat].filter(re => !badList.some(isBad => isBad(re)));
  }
  for (const [cat, extras] of Object.entries(EXTRA_SANITIZERS)) {
    engine.SANITIZERS[cat] = engine.SANITIZERS[cat] || [];
    for (const extra of extras) {
      if (!engine.SANITIZERS[cat].some(re => re.source === extra.source)) engine.SANITIZERS[cat].push(extra);
    }
  }
}

function patchUpstreamRules(engine) {
  if (!engine) return;
  // 修复上游 node 污点源：new URL(...) 匹配过于宽泛，会把 new URL('./worker.cjs', import.meta.url)
  // 等本地模块路径解析误判为外部输入；收紧为实际读取查询串/片段/非 import.meta.url 的 href 属性。
  if (Array.isArray(engine.SOURCES?.node)) {
    for (const src of engine.SOURCES.node) {
      if (src.label === 'new URL().searchParams' && src.re?.source === '\\bnew\\s+URL\\s*\\(') {
        src.re = /\bnew\s+URL\s*\((?![^)]*\bimport\.meta\.url\b)[^)]*\)\s*\.\s*(?:searchParams|search|hash|href)\b/g;
      }
    }
  }
}

function mergeExtraRules(engine) {
  patchSanitizers(engine);
  patchUpstreamRules(engine);
  const added = { sources: 0, sinks: 0, patterns: 0 };
  for (const [lang, list] of Object.entries(EXTRA_SOURCES)) {
    engine.SOURCES[lang] = engine.SOURCES[lang] || [];
    for (const rule of list) {
      if (engine.SOURCES[lang].some(r => r.label === rule.label && r.re.source === rule.re.source)) continue;
      engine.SOURCES[lang].push({ re: new RegExp(rule.re.source, rule.re.flags), label: rule.label }); // nosec: 复制内置规则表正则
      added.sources++;
    }
  }
  for (const [lang, list] of Object.entries(EXTRA_SINKS)) {
    engine.SINKS[lang] = engine.SINKS[lang] || [];
    for (const rule of list) {
      if (engine.SINKS[lang].some(r => r.name === rule.name && r.re.source === rule.re.source)) continue;
      engine.SINKS[lang].push({ ...rule, re: new RegExp(rule.re.source, rule.re.flags) }); // nosec: 复制内置规则表正则
      added.sinks++;
    }
  }
  for (const rule of EXTRA_PATTERNS) {
    if (engine.PATTERNS.some(r => r.name === rule.name && r.re.source === rule.re.source)) continue;
    engine.PATTERNS.push({ ...rule, re: new RegExp(rule.re.source, rule.re.flags) }); // nosec: 复制内置规则表正则
    added.patterns++;
  }
  engine.__extraRules = added;
}

// ------------------------------------------------------------------ 框架注解参数污点种子

const SPRING_PARAM_RE = /@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute)\b(?:\s*\([^)]*\))?(?:\s+@\w+(?:\([^)]*\))?)*\s+[\w<>\[\]?.,\s]+?\b([A-Za-z_]\w*)\b(?=\s*(?:,|\)|$))/g;
const ASPNET_PARAM_RE = /\[From(?:Query|Body|Route|Header|Form)(?:\([^)]*\))?\]\s+[\w<>\[\]?.,\s]+?\b([A-Za-z_]\w*)\b(?=\s*(?:=|,|\)|$))/g;
const FASTAPI_PARAM_RE = /\b([A-Za-z_]\w*)\s*(?::[^=,)]+)?=\s*(?:Query|Path|Body|Header|Cookie|Form)\s*\(/g;

function extractAnnotatedParams(rawHeader, lang) {
  const out = [];
  if (lang === 'java') {
    for (const m of rawHeader.matchAll(SPRING_PARAM_RE)) out.push({ name: m[1], label: 'Spring 请求参数注解' });
  } else if (lang === 'csharp') {
    for (const m of rawHeader.matchAll(ASPNET_PARAM_RE)) out.push({ name: m[1], label: 'ASP.NET Core [From*]' });
  } else if (lang === 'python') {
    for (const m of rawHeader.matchAll(FASTAPI_PARAM_RE)) out.push({ name: m[1], label: 'FastAPI 参数注入' });
  }
  return out;
}

// ------------------------------------------------------------------ 结构化扩展扫描（JS postMessage + 不完整回环黑名单）

const LOOPBACK_ARRAY_RE = /\[\s*['"]localhost['"]\s*,\s*['"]127\.0\.0\.1['"]\s*(?:,\s*['"]\[?::1\]?['"]\s*)?\]\s*\.\s*(?:includes|indexOf)\s*\(/;
const LOOPBACK_DENY_CTX_RE = /\b(?:isApplicationHost|isBlocked|isDenied|isForbidden|excluded|reject|throw\s+new\s+Error)\b|url\.hostname\s*===\s*(?:host|application)\.hostname\s*\|\|/i;
const NON_WINDOW_MESSAGE_TARGET_RE = /\b(?:socket|ws|websocket|worker|eventSource|sse|conn|stream|transport|client|child|proc)\s*\.\s*addEventListener\s*\(\s*['"]message['"]/i;
const PY_LOOPBACK_DENY_RE = /\bin\s*[\[\(\{]\s*['"]localhost['"]\s*,\s*['"]127\.0\.0\.1['"]\s*(?:,\s*['"]\[?::1\]?['"]\s*)?[\]\)\}]/;
const PY_LOOPBACK_CTX_RE = /\b(?:blocked|denied|forbidden|reject|raise\s+|is_local|is_loopback|disallow)\b/i;
const GO_LOOPBACK_CASE_RE = /\bcase\s+["']localhost["']\s*,\s*["']127\.0\.0\.1["']/;
const GUARD_HARDENED_RE = /0\.0\.0\.0|::ffff:|(?:endsWith|HasSuffix)\s*\(\s*['"]\.localhost['"]|127\\\.|\bipaddress\b|\bIsLoopback\b/i;

function extraStructuralFindings(filePath, lines, srcLines, lang) {
  const out = [];
  if (lang !== 'node' && lang !== 'python' && lang !== 'go') return out;
  for (let i = 0; i < lines.length; i++) {
    const rawLine = srcLines[i] || '';
    if (lang === 'node' && /\baddEventListener\s*\(\s*['"]message['"]/.test(lines[i]) && !NON_WINDOW_MESSAGE_TARGET_RE.test(lines[i])) {
      const windowText = srcLines.slice(i, Math.min(srcLines.length, i + 16)).join('\n');
      if (!/\.\s*origin\b/.test(windowText) && /\.\s*data\b/.test(windowText)) {
        out.push({
          file: filePath, lang: 'node', line: i + 1, cat: 'xss', sev: 'medium',
          name: 'postMessage 监听未校验来源 origin',
          fix: '在处理 event.data 前严格校验 event.origin 是否在可信源白名单内',
          sanitized: false, source: null,
          code: rawLine.trim().slice(0, 300),
          rule: 'sourceaudit-ext'
        });
      }
    }
    if (lang === 'node' && LOOPBACK_ARRAY_RE.test(rawLine) && /host(?:name)?/i.test(rawLine)) {
      const ctxWindow = srcLines.slice(Math.max(0, i - 4), Math.min(srcLines.length, i + 4)).join('\n');
      const isHttpLoopbackAllowlist = /\bloopback\s*&&\s*[\w.]*protocol\s*===?\s*['"]http:['"]|\bprotocol\s*===?\s*['"]https:['"]\s*\|\|\s*\(?\s*loopback\b/i.test(ctxWindow);
      const isDeny = !isHttpLoopbackAllowlist && LOOPBACK_DENY_CTX_RE.test(ctxWindow);
      if (isDeny && !GUARD_HARDENED_RE.test(ctxWindow)) {
        out.push({
          file: filePath, lang: 'node', line: i + 1, cat: 'ssrf', sev: 'medium',
          name: '回环/本地地址黑名单不完整（可绕过）',
          fix: '去掉尾点后拦截 localhost / *.localhost、完整 127.0.0.0/8、未指定 IPv4/IPv6 地址、[::1] 及 IPv4-mapped 回环地址；必要时配合 DNS 解析结果校验',
          sanitized: false, source: null,
          code: rawLine.trim().slice(0, 300),
          rule: 'sourceaudit-guard-audit'
        });
      }
    }
    if (lang === 'python' && PY_LOOPBACK_DENY_RE.test(rawLine) && /host(?:name)?/i.test(rawLine)) {
      const ctxWindow = srcLines.slice(Math.max(0, i - 4), Math.min(srcLines.length, i + 4)).join('\n');
      if (PY_LOOPBACK_CTX_RE.test(ctxWindow) && !GUARD_HARDENED_RE.test(ctxWindow)) {
        out.push({
          file: filePath, lang: 'python', line: i + 1, cat: 'ssrf', sev: 'medium',
          name: '回环/本地地址黑名单不完整（可绕过）',
          fix: '使用 ipaddress 解析并校验 is_loopback / is_private / is_unspecified，同时去掉尾点并拒绝 *.localhost',
          sanitized: false, source: null,
          code: rawLine.trim().slice(0, 300),
          rule: 'sourceaudit-guard-audit'
        });
      }
    }
    if (lang === 'go' && GO_LOOPBACK_CASE_RE.test(rawLine)) {
      const ctxWindow = srcLines.slice(Math.max(0, i - 4), Math.min(srcLines.length, i + 6)).join('\n');
      if (/host(?:name)?/i.test(ctxWindow) && !GUARD_HARDENED_RE.test(ctxWindow)) {
        out.push({
          file: filePath, lang: 'go', line: i + 1, cat: 'ssrf', sev: 'medium',
          name: '回环/本地地址黑名单不完整（可绕过）',
          fix: '使用 net.ParseIP 配合 IsLoopback / IsPrivate / IsUnspecified 校验，同时去掉尾点并拦截 *.localhost',
          sanitized: false, source: null,
          code: rawLine.trim().slice(0, 300),
          rule: 'sourceaudit-guard-audit'
        });
      }
    }
  }
  return out;
}

// ------------------------------------------------------------------ MyBatis Mapper XML 专项扫描

function stripXmlCommentsKeepLines(text) {
  return text.replace(/<!--[\s\S]*?-->/g, comment => comment.replace(/[^\n]/g, ' '));
}

function isMyBatisMapperXML(text) {
  return /<mapper\b[^>]*\bnamespace\s*=/.test(text) && /<(?:select|insert|update|delete)\b/i.test(text);
}

function analyzeMyBatisXML(filePath, rawText) {
  if (!isMyBatisMapperXML(rawText)) return null;
  const cleaned = stripXmlCommentsKeepLines(rawText);
  const srcLines = rawText.split(/\r?\n/);
  const findings = [];
  const blockRe = /<(select|insert|update|delete)\b[\s\S]*?<\/\1>/gi;
  for (const block of cleaned.matchAll(blockRe)) {
    const startOffset = block.index;
    for (const interp of block[0].matchAll(/\$\{\s*([^}\n]+?)\s*\}/g)) {
      const absOffset = startOffset + interp.index;
      const lineNo = cleaned.slice(0, absOffset).split('\n').length;
      findings.push({
        file: filePath, lang: 'java', line: lineNo, cat: 'sqli', sev: 'critical',
        name: 'MyBatis XML ${} 拼接（SQL 注入）',
        fix: `将 \${${interp[1].trim()}} 改为 #{${interp[1].trim()}} 预编译占位符；动态表名/排序字段需做严格白名单映射`,
        sanitized: false, source: null,
        code: (srcLines[lineNo - 1] || '').trim().slice(0, 300),
        rule: 'sourceaudit-mybatis-xml'
      });
    }
  }
  return findings;
}

// ------------------------------------------------------------------ 精细降噪过滤

const ENV_VAR_CONST_RE = /^\s*(?:(?:const|let|var|export|public|private|protected|static|final|readonly)\s+)*[A-Za-z_][A-Za-z0-9_]*_ENV(?:_VAR|_NAME|_KEY)?\s*(?::=|=|:)\s*['"][A-Z_][A-Z0-9_]*['"]\s*(?:;|,|#.*|\/\/.*)?$/;
const SQL_KEYWORD_RE = /\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE)\b/i;
const GO_SQL_CALL_RE = /\b([A-Za-z_]\w*)\s*\.\s*(Query|QueryRow|Exec|ExecContext|QueryContext)\s*\(/g;
const GO_HTTP_CTX_RE = /\*\s*(?:gin\.Context|fiber\.Ctx|echo\.Context)\b/;
const GO_FALLBACK_HTTP_RECEIVERS = new Set(['c', 'ctx', 'ginCtx', 'fiberCtx']);
const NON_PASSWORD_WORD_RE = /\b(?:passive|passage|passed|passes|passing|passion|bypass|compass|overpass|surpass|trespass)[A-Za-z0-9_]*\s*(?::=|=|:)/i;
const METADATA_SECRET_LHS_RE = /(?:_KEY|Key|_FIELD|Field|_HEADER|Header|_FILE_PATH|_PATH|Path|_SCOPE|Scope|_PREFIX|Prefix|_TTL|_MAX_SIZE|_TOKEN_CODE|_PLACEHOLDER|Placeholder|EnvName|_REF|_STRATEGY|_TYPE|_LABEL|_SUBMIT|_TITLE|_DESCRIPTION|_FAILED|_REPLACED|_SET|_UNSET|_METER|_USAGE)$|^(?:[A-Za-z0-9_.]*(?:Token|Pass|Password|SecretKey))(?:Field|Code|Placeholder|Header|Key)?$/i;
const METADATA_VALUE_RE = /^(?:[a-z][a-zA-Z0-9_.-]{2,}|X-[A-Za-z0-9-]+|x-[a-z0-9-]+|\/[A-Za-z0-9_./-]+|\[[a-z_]+\]|<[a-z_]+>)$/;
const IDENT_ASSIGN_RE = /^\s*(?:(?:const|let|var|export|public|private|protected|static|final|readonly|internal|string|String|str)\s+)*([A-Za-z_][A-Za-z0-9_.]*)\s*(?::=|=|:)\s*(f)?(['"])([^'"]*)\3/;
const PY_FSTRING_MSG_RE = /^\s*f(?:"[^"]*\{[^}]+\}[^"]*"|'[^']*\{[^}]+\}[^']*')/;
const TS_TYPE_DECL_RE = /^\s*(?:export\s+)?type\s+[A-Za-z_]\w*\s*=/;
const NON_ASCII_PROSE_RE = /[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\u0400-\u04ffäöüÄÖÜß。？！：]/;
const SECRET_PAIR_RE = /([A-Za-z_][A-Za-z0-9_.]*(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key)[A-Za-z0-9_]*|(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key)[A-Za-z0-9_]*)\s*(?::=|=|:)\s*(?!=)\s*(['"])([^'"]{1,300})\2/gi;
const PLACEHOLDER_VAL_RE = /^(?:(?:synthetic|snapshot|catalog|dummy|mock|fixture|test|example)[-_][a-z0-9_-]*(?:key|token|secret|pass|placeholder)|\{\{[^}]+\}\}|\{[a-z_]+\}.*|[\[<][A-Za-z0-9_ -]+[\]>]|https?:\/\/<ip>:<port>\/?|Continue|INTEGER NOT NULL|unicode61|application\/[a-z0-9.+-]+|[a-z0-9-]+:[a-z0-9-]+|[a-z0-9_/-]+\.md|__[A-Z0-9_]+__)$/i;
const SAFE_NODE_EXEC_CALL_RE = /\b(?:execFile|execFileSync|spawn|spawnSync)\s*\(\s*(?:process\.execPath|['"](?!sh['"]|bash['"]|zsh['"]|dash['"]|cmd(?:\.exe)?['"]|powershell(?:\.exe)?['"]|pwsh['"])[^'"]+['"])/; // nosec: 仅规则过滤正则
const NODE_SHELL_EXEC_RE = /\b(?:shell\s*:\s*true|exec(?:Sync)?\s*\(|popen\b|['"](?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)['"]\s*,\s*\[[^\]]*['"]-[a-z]*c\b)/i; // nosec: 仅规则过滤正则
const NODE_NON_SQL_EXEC_RE = /\b(?:this|commands)\s*\.\s*execute\s*\(/;
const NODE_CLI_BIN_CALL_RE = /\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|popen)\s*\(/; // nosec: 仅规则过滤正则
const NODE_SPAWN_DECL_OR_THIS_RE = /^\s*(?:(?:export|public|private|protected|static|async|override|abstract)\s+)+spawn\s*\(|^\s*(?:export\s+)?(?:async\s+)?function\s+spawn\s*\(|\bthis\s*\.\s*spawn\s*\(/; // nosec: 仅规则过滤正则
const STATUS_SENTINEL_TOKEN_RE = /^[A-Z][A-Z_]*_(?:OK|FAIL|ERR|ERROR|DONE|EOF|END|START|PASS|SKIP)$/;

function goReceiverTypeInEnclosingFunc(srcLines, lineIdx, receiver) {
  const escaped = receiver.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const paramRe = new RegExp(`\\b${escaped}\\s+([^,)]+)`); // nosec: receiver 已按标识符匹配并转义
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
      && new RegExp(`\\b${receiver}\\s*\\.\\s*Query\\s*\\(\\s*["'][^"']*["']\\s*(?:,|\\))`).test(rawLine); // nosec: receiver 为受限 Go 标识符
  });
}

function isSingleSecretPairFalsePositive(lhs, val) {
  const leaf = lhs.split('.').pop();
  if (/(?:_ENV(?:_VAR|_NAME|_KEY)?|EnvName|_REF|_STRATEGY|_TYPE)$/i.test(leaf) && /^[A-Z_][A-Z0-9_]*$/.test(val)) return true;
  if (/^(?:tokenize|CHECKS_PASS_STRATEGY)$/i.test(leaf)) return true;
  if (/^token$/i.test(leaf) && val.length <= 20 && STATUS_SENTINEL_TOKEN_RE.test(val)) return true;
  if (leaf === val && /^[A-Z_][A-Z0-9_]*$/.test(val)) return true;
  if (NON_ASCII_PROSE_RE.test(val) || PLACEHOLDER_VAL_RE.test(val)) return true;
  if (/(?:Placeholder|Label|Submit|Title|Description|Failed|Replaced|Set|Unset|Strategy|Field|Meter|Usage|Type|Ref|EnvName|Header|ApiKey)$/i.test(leaf)) {
    if (/^(?:toast[A-Z]\w*|[a-z]+(?:[A-Z][a-z]+)+|legacyApiKey|authorization|x-api-key|Bearer|App-Secret|merge_when_checks_pass|dsh-[a-z0-9:-]+)$/.test(val)) return true;
    if (/^[A-Z_][A-Z0-9_]{4,}$/.test(val) && /(?:EnvName|_REF|_STRATEGY|_TOKEN)$/.test(leaf)) return true;
    if (/(?:Placeholder|Label|Submit|Title|Description|Failed|Replaced|Set|Unset|Meter|Usage)$/i.test(leaf) && !/[A-Za-z0-9+/=]{24,}/.test(val)) return true;
  }
  if (/^token_type$/i.test(leaf) && /^(?:Bearer|Basic|MAC|DPoP)$/i.test(val)) return true;
  if (/^(?:input_tokens|output_tokens|cache_read_tokens|cache_write_tokens|reasoning_tokens|cache_read_input_tokens|cache_creation_input_tokens)$/i.test(leaf)) return true;
  if (/^(?:inputTokens|outputTokens|cacheReadInputTokens|cacheCreationInputTokens)$/.test(val)) return true;
  if (/^(?:passive|passage|passed|passes|passing|passion|bypass|compass|overpass|surpass|trespass)/i.test(leaf)) return true;
  if (METADATA_SECRET_LHS_RE.test(leaf) && METADATA_VALUE_RE.test(val) && !/\d{4,}|^[A-Za-z0-9+/=]{24,}$/.test(val)) {
    if (val.includes('.') || val.includes('/') || val.includes('-') || /_(?:tokens?|hash|version|key|scope|secret|pass|password|code|path|id|item|details)$/i.test(val) || /^(?:skills|skill_versions|access_token)$/i.test(val) || /^(?:ui|auth|mlflow|gen_ai|vault)\./i.test(val) || /^X-/i.test(val)) {
      return true;
    }
    if (/^[a-z]+(?:_[a-z]+)+$/.test(val) && /(?:_FIELD|_KEY|_HEADER|_SCOPE|_PREFIX|_TTL|_MAX_SIZE|_TOKEN_CODE|_PLACEHOLDER)$/i.test(leaf)) {
      return true;
    }
  }
  return false;
}

function isSecretPatternFalsePositive(rawLine, lang) {
  if (ENV_VAR_CONST_RE.test(rawLine)) return true;
  if (lang === 'node' && TS_TYPE_DECL_RE.test(rawLine)) return true;
  if (NON_PASSWORD_WORD_RE.test(rawLine) && !/(?:pass(?:word|wd)|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token)\s*(?::=|=|:)/i.test(rawLine)) {
    return true;
  }
  if (lang === 'python' && PY_FSTRING_MSG_RE.test(rawLine)) return true;
  const assign = IDENT_ASSIGN_RE.exec(rawLine);
  if (assign) {
    const [, lhs, isFString, , val] = assign;
    if (lang === 'python' && isFString && /\{[^}]+\}/.test(val)) return true;
    if (/^[A-Za-z_]\w*Key\.[A-Z0-9_]+\s*:\s*['"][a-z]+(?:_[a-z]+)+['"]/.test(rawLine.trim())) return true;
    if (isSingleSecretPairFalsePositive(lhs, val)) return true;
  }
  const pairs = [...rawLine.matchAll(SECRET_PAIR_RE)];
  if (pairs.length > 0 && pairs.every(m => isSingleSecretPairFalsePositive(m[1], m[3]))) {
    return true;
  }
  return false;
}

function isSafeNodeArgvCall(f, rawLine, srcLines) {
  if (f.source?.label !== 'process.argv/env') return false;
  if (NODE_SHELL_EXEC_RE.test(rawLine)) return false;
  const windowText = srcLines.slice(f.line - 1, Math.min(srcLines.length, f.line + 4)).join('\n');
  if (/\bshell\s*:\s*true\b/.test(windowText)) return false;
  return SAFE_NODE_EXEC_CALL_RE.test(rawLine);
}

function filterFalsePositives(findings, srcLines, lang, codeOnly) {
  if (!findings.length) return findings;
  return findings.filter(f => {
    const lineIdx = f.line - 1;
    const rawLine = srcLines[lineIdx] || '';
    if (f.rule === 'awdpplus-static' && f.cat === 'secret' && f.name === '硬编码凭据/密钥' && isSecretPatternFalsePositive(rawLine, lang)) {
      return false;
    }
    if (lang === 'csharp' && f.cat === 'deserialization' && f.name.includes('TypeNameHandling') && /\bTypeNameHandling\s*=\s*TypeNameHandling\.None\b/.test(rawLine)) {
      return false;
    }
    if (lang === 'go' && f.cat === 'sqli' && f.name.startsWith('SQL 执行')) {
      if (isNonSQLGoCall(srcLines, lineIdx, codeOnly(rawLine, 'go'))) return false;
    }
    if (lang === 'node') {
      if (f.cat === 'rce' && f.name === '命令执行') {
        const clean = codeOnly(rawLine, 'node');
        if (NODE_SPAWN_DECL_OR_THIS_RE.test(clean) && !/\b(?:child_process|childProcess|execSync|execFileSync|spawnSync|exec)\b/.test(clean)) return false; // nosec: 仅规则过滤正则
        if (isSafeNodeArgvCall(f, rawLine, srcLines)) return false;
      }
      if (f.cat === 'rce' && f.name === '外部命令 / 解析器调用') {
        const clean = codeOnly(rawLine, 'node');
        if (!NODE_CLI_BIN_CALL_RE.test(clean) && !/\b(?:xmllint|xmlstarlet|xsltproc|ffmpeg)\b/.test(rawLine)) return false; // nosec: 仅规则过滤正则
        if (/\bconvert\s*\(/.test(clean) && !NODE_CLI_BIN_CALL_RE.test(clean)) return false;
        if (f.source?.label === 'process.argv/env' && !NODE_SHELL_EXEC_RE.test(rawLine) && SAFE_NODE_EXEC_CALL_RE.test(rawLine)) return false;
      }
      if (f.cat === 'sqli' && f.name.startsWith('SQL 执行') && !SQL_KEYWORD_RE.test(rawLine) && NODE_NON_SQL_EXEC_RE.test(codeOnly(rawLine, 'node'))) {
        return false;
      }
    }
    return true;
  });
}

module.exports = {
  EXTRA_SOURCES,
  EXTRA_SINKS,
  EXTRA_PATTERNS,
  mergeExtraRules,
  patchSanitizers,
  extractAnnotatedParams,
  extraStructuralFindings,
  isMyBatisMapperXML,
  analyzeMyBatisXML,
  filterFalsePositives,
  isNonSQLGoCall,
  isSafeNodeArgvCall
};
