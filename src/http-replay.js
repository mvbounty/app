import fs from 'node:fs';
import path from 'node:path';
import { ScopeError, createEgressGuard } from './scope.js';

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const CREDENTIAL_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'x-access-token',
  'x-session-token',
  'x-api-token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-amz-security-token',
]);
const ORIGIN_BOUND_HEADER_NAMES = new Set(['authorization', 'cookie', 'proxy-authorization']);

// Curl flags that consume the following argument (or an attached value for
// short options) but that this lightweight parser does not otherwise handle.
// Knowing these prevents their values (e.g. the "10" in `--max-time 10`) from
// being mistaken for the positional URL.
const CURL_OPTIONS_WITH_VALUE = new Set([
  '-m', '--max-time',
  '--connect-timeout',
  '-o', '--output',
  '--output-dir',
  '-w', '--write-out',
  '--retry',
  '--retry-delay',
  '--retry-max-time',
  '--limit-rate',
  '-x', '--proxy',
  '--preproxy',
  '--proxy-user',
  '-U',
  '--proxy-header',
  '--socks4', '--socks4a', '--socks5', '--socks5-hostname',
  '--resolve',
  '--connect-to',
  '-T', '--upload-file',
  '--cacert',
  '--capath',
  '--cert',
  '-E',
  '--key',
  '--pass',
  '--cert-type',
  '--key-type',
  '--ciphers',
  '--tls-max',
  '-c', '--cookie-jar',
  '-D', '--dump-header',
  '--trace', '--trace-ascii',
  '--stderr',
  '--interface',
  '-r', '--range',
  '--max-filesize',
  '--max-redirs',
  '--proto', '--proto-redir',
  '--dns-servers',
  '--doh-url',
  '-F', '--form', '--form-string',
  '--json',
  '--oauth2-bearer',
  '--pinnedpubkey',
  '--pubkey',
  '--request-target',
  '--unix-socket',
  '--local-port',
  '--keepalive-time',
  '--expect100-timeout',
  '--speed-limit', '-y',
  '--speed-time', '-Y',
  '--time-cond', '-z',
  '--config', '-K',
  '--netrc-file',
  '--noproxy',
  '--mail-from', '--mail-rcpt',
  '-C', '--continue-at',
  '-Q', '--quote',
  '--crlfile',
  '--engine',
  '--etag-save', '--etag-compare',
  '--hsts',
  '--alt-svc',
]);

// Short curl options that consume a value (attached as the rest of the
// cluster such as `-XPOST`, or as the next argument). Other short options can
// be freely clustered (`-sSL`, `-sk`, ...).
const SHORT_OPTIONS_WITH_VALUE = new Set([
  ...[...CURL_OPTIONS_WITH_VALUE]
    .filter((flag) => /^-[A-Za-z]$/.test(flag))
    .map((flag) => flag.slice(1)),
  'X', 'H', 'd', 'u', 'b', 'A', 'e',
]);

// Headers whose values should be masked when rendering evidence markdown.
const SENSITIVE_EVIDENCE_HEADER_NAMES = new Set([...CREDENTIAL_HEADER_NAMES, 'set-cookie']);

/**
 * Return a copy of `headers` with credential header values masked for evidence
 * output. Authorization-style headers keep their scheme prefix
 * (`Bearer [REDACTED]`); other sensitive headers become `[REDACTED]`.
 */
export function redactEvidenceHeaders(headers) {
  const out = {};
  if (!headers || typeof headers !== 'object') return out;
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (!SENSITIVE_EVIDENCE_HEADER_NAMES.has(lower)) {
      out[key] = value;
      continue;
    }
    const text = value === undefined || value === null ? '' : String(value);
    if (lower === 'authorization' || lower === 'proxy-authorization') {
      const scheme = text.match(/^([A-Za-z][A-Za-z0-9_-]*)\s+\S/);
      out[key] = scheme ? `${scheme[1]} [REDACTED]` : '[REDACTED]';
    } else {
      out[key] = '[REDACTED]';
    }
  }
  return out;
}

function readCurlDataFile(file) {
  if (!file) return null;
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    return null;
  }
}

// URL-encode like curl's --data-urlencode (curl_easy_escape): everything
// outside RFC 3986 unreserved characters is percent-encoded (space -> %20).
function encodeFormComponent(value) {
  return encodeURIComponent(String(value)).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function resolveDataUrlencode(raw) {
  // @file: read and URL-encode the file contents.
  if (raw.startsWith('@')) {
    const content = readCurlDataFile(raw.slice(1));
    return content === null ? raw : encodeFormComponent(content);
  }
  // name=value (or =value): encode only the value; "=value" has no name.
  const eq = raw.indexOf('=');
  if (eq !== -1) {
    const name = raw.slice(0, eq);
    const encoded = encodeFormComponent(raw.slice(eq + 1));
    return eq === 0 ? encoded : `${name}=${encoded}`;
  }
  // name@file: read file, URL-encode contents, prefix "name=".
  const at = raw.indexOf('@');
  if (at > 0) {
    const content = readCurlDataFile(raw.slice(at + 1));
    return content === null ? raw : `${raw.slice(0, at)}=${encodeFormComponent(content)}`;
  }
  return encodeFormComponent(raw);
}

function resolveCurlDataPart(flag, raw) {
  if (flag === '--data-raw') return raw;
  if (flag === '--data-urlencode') return resolveDataUrlencode(raw);
  // -d/--data/--data-ascii/--data-binary treat a leading @ as a filename.
  // If the file cannot be read, keep the literal value.
  if (raw.startsWith('@')) {
    const content = readCurlDataFile(raw.slice(1));
    return content === null ? raw : content;
  }
  return raw;
}

function decodeAnsiCEscape(input, index) {
  const next = input[index + 1];
  if (next === undefined) return { value: '\\', lastIndex: index };
  switch (next) {
    case 'n': return { value: '\n', lastIndex: index + 1 };
    case 't': return { value: '\t', lastIndex: index + 1 };
    case 'r': return { value: '\r', lastIndex: index + 1 };
    case 'a': return { value: '\x07', lastIndex: index + 1 };
    case 'b': return { value: '\b', lastIndex: index + 1 };
    case 'f': return { value: '\f', lastIndex: index + 1 };
    case 'v': return { value: '\v', lastIndex: index + 1 };
    case 'e':
    case 'E': return { value: '\x1b', lastIndex: index + 1 };
    case '\\': return { value: '\\', lastIndex: index + 1 };
    case "'": return { value: "'", lastIndex: index + 1 };
    case '"': return { value: '"', lastIndex: index + 1 };
    case '?': return { value: '?', lastIndex: index + 1 };
    case 'x':
    case 'u':
    case 'U': {
      const max = next === 'x' ? 2 : next === 'u' ? 4 : 8;
      let end = index + 2;
      while (end < input.length && end - (index + 2) < max && /[0-9a-fA-F]/.test(input[end])) end += 1;
      const digits = input.slice(index + 2, end);
      if (!digits) return { value: `\\${next}`, lastIndex: index + 1 };
      const codePoint = parseInt(digits, 16);
      if (!Number.isFinite(codePoint) || codePoint > 0x10ffff) {
        return { value: `\\${next}${digits}`, lastIndex: end - 1 };
      }
      return { value: String.fromCodePoint(codePoint), lastIndex: end - 1 };
    }
    default: {
      if (/[0-7]/.test(next)) {
        let end = index + 1;
        while (end < input.length && end - (index + 1) < 3 && /[0-7]/.test(input[end])) end += 1;
        const octal = input.slice(index + 1, end);
        return { value: String.fromCharCode(parseInt(octal, 8) & 0xff), lastIndex: end - 1 };
      }
      return { value: `\\${next}`, lastIndex: index + 1 };
    }
  }
}

function hasCredentialHeaders(headers) {
  return Object.keys(headers ?? {}).some((key) => CREDENTIAL_HEADER_NAMES.has(String(key).toLowerCase()));
}

function isLoopbackHostname(hostname) {
  const host = String(hostname ?? '').toLowerCase().replace(/^\[|\]$/g, '');
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

function assertSecureCredentials(url, headers, allowInsecureCredentials) {
  if (url.protocol !== 'http:') return;
  if (!hasCredentialHeaders(headers)) return;
  if (allowInsecureCredentials || isLoopbackHostname(url.hostname)) return;
  const err = new Error(
    `refusing to send credentials over plaintext HTTP to ${url.host}; use HTTPS or set allowInsecureCredentials: true`,
  );
  err.code = 'REPLAY_INSECURE_CREDENTIALS';
  throw err;
}

function stripOriginBoundCredentials(headers) {
  for (const key of Object.keys(headers)) {
    if (ORIGIN_BOUND_HEADER_NAMES.has(String(key).toLowerCase())) delete headers[key];
  }
}

function setHeader(headers, name, value, { overwrite = false } = {}) {
  const key = Object.keys(headers).find((k) => k.toLowerCase() === String(name).toLowerCase());
  if (key && overwrite) {
    headers[key] = String(value);
  } else if (key) {
    const sep = String(name).toLowerCase() === 'cookie' ? '; ' : ', ';
    headers[key] = `${headers[key]}${sep}${value}`;
  } else {
    headers[name] = String(value);
  }
}

function tokenizeShell(input) {
  const tokens = [];
  let current = '';
  let inToken = false;
  let quote = null;
  const push = () => {
    if (inToken) {
      tokens.push(current);
      current = '';
      inToken = false;
    }
  };
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      else current += ch;
      continue;
    }
    if (quote === 'ansi') {
      if (ch === "'") {
        quote = null;
        continue;
      }
      if (ch === '\\' && i + 1 < input.length) {
        const { value, lastIndex } = decodeAnsiCEscape(input, i);
        current += value;
        i = lastIndex;
        continue;
      }
      current += ch;
      continue;
    }
    if (quote === '"') {
      if (ch === '"') {
        quote = null;
        continue;
      }
      if (ch === '\\' && i + 1 < input.length) {
        const next = input[i + 1];
        if (next === '"' || next === '\\' || next === '$' || next === '`' || next === '\n') {
          if (next !== '\n') current += next;
          i += 1;
          continue;
        }
      }
      current += ch;
      continue;
    }
    if (ch === '$' && input[i + 1] === "'") {
      // Bash ANSI-C quoting: $'...'
      quote = 'ansi';
      inToken = true;
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      continue;
    }
    if (ch === '\\' && i + 1 < input.length) {
      const next = input[i + 1];
      if (next === '\n') {
        i += 1;
        continue;
      }
      if (next === '\r' && input[i + 2] === '\n') {
        i += 2;
        continue;
      }
      current += next;
      inToken = true;
      i += 1;
      continue;
    }
    if (/\s/.test(ch)) {
      push();
      continue;
    }
    current += ch;
    inToken = true;
  }
  if (quote) throw new Error('unterminated quote in curl command');
  push();
  return tokens;
}

/**
 * Parse a single curl command into a replayable request.
 *
 * @param {string} command
 * @returns {{ method: string, url: string, headers: Record<string, string>, body: string|null }}
 */
export function parseCurl(command) {
  const source = typeof command === 'string' ? command : String(command ?? '');
  const tokens = tokenizeShell(source.replace(/\\\r?\n/g, ' '));
  if (tokens.length === 0) throw new Error('curl command is empty');
  if (/^(?:.*\/)?curl(?:\.exe)?$/i.test(tokens[0])) tokens.shift();

  let method = null;
  let url = null;
  let positionalUrl = null;
  const headers = {};
  const dataParts = [];
  let get = false;
  let head = false;
  let uploadBody = null;
  let i = 0;

  const takeValue = (flag, inline) => {
    if (inline !== undefined) return inline;
    if (i + 1 >= tokens.length) throw new Error(`curl ${flag} requires a value`);
    i += 1;
    return tokens[i];
  };
  const hasHeader = (name) => Object.keys(headers).some((key) => key.toLowerCase() === name.toLowerCase());

  const applyOption = (flag, inline) => {
    switch (flag) {
      case '-X':
      case '--request':
        method = takeValue(flag, inline).toUpperCase();
        break;
      case '-H':
      case '--header': {
        const raw = takeValue(flag, inline);
        const idx = raw.indexOf(':');
        if (idx === -1) {
          const name = raw.trim();
          if (name) setHeader(headers, name, '');
        } else {
          const name = raw.slice(0, idx).trim();
          const value = raw.slice(idx + 1).trim();
          if (name) setHeader(headers, name, value);
        }
        break;
      }
      case '-d':
      case '--data':
      case '--data-raw':
      case '--data-binary':
      case '--data-ascii':
      case '--data-urlencode':
        dataParts.push(resolveCurlDataPart(flag, takeValue(flag, inline)));
        break;
      case '-F':
      case '--form':
      case '--form-string':
        // Simplification: multipart fields are kept as literal `name=value`
        // parts joined with `&` and sent urlencoded (no multipart boundary).
        dataParts.push(takeValue(flag, inline));
        break;
      case '--json':
        dataParts.push(resolveCurlDataPart('--data-binary', takeValue(flag, inline)));
        if (!hasHeader('Content-Type')) setHeader(headers, 'Content-Type', 'application/json');
        if (!hasHeader('Accept')) setHeader(headers, 'Accept', 'application/json');
        break;
      case '-T':
      case '--upload-file': {
        const raw = takeValue(flag, inline);
        const content = readCurlDataFile(raw);
        uploadBody = content === null ? raw : content;
        break;
      }
      case '--oauth2-bearer':
        setHeader(headers, 'Authorization', `Bearer ${takeValue(flag, inline)}`, { overwrite: true });
        break;
      case '-u':
      case '--user': {
        const raw = takeValue(flag, inline);
        const encoded = Buffer.from(raw, 'utf8').toString('base64');
        setHeader(headers, 'Authorization', `Basic ${encoded}`, { overwrite: true });
        break;
      }
      case '--url':
        url = takeValue(flag, inline);
        break;
      case '-b':
      case '--cookie':
        setHeader(headers, 'Cookie', takeValue(flag, inline));
        break;
      case '-G':
      case '--get':
        get = true;
        break;
      case '-I':
      case '--head':
        head = true;
        break;
      case '-A':
      case '--user-agent':
        setHeader(headers, 'User-Agent', takeValue(flag, inline), { overwrite: true });
        break;
      case '-e':
      case '--referer':
        setHeader(headers, 'Referer', takeValue(flag, inline), { overwrite: true });
        break;
      case '--compressed':
      case '-k':
      case '--insecure':
      case '-s':
      case '--silent':
      case '-S':
      case '--show-error':
      case '-L':
      case '--location':
      case '-i':
      case '--include':
      case '-v':
      case '--verbose':
      case '--globoff':
      case '--http1.1':
      case '--http2':
        break;
      default:
        if (CURL_OPTIONS_WITH_VALUE.has(flag)) {
          takeValue(flag, inline);
        }
        break;
    }
  };

  while (i < tokens.length) {
    const token = tokens[i];
    if (token.startsWith('--') && token.length > 2) {
      let flag = token;
      let inline;
      if (token.includes('=')) {
        const eq = token.indexOf('=');
        flag = token.slice(0, eq);
        inline = token.slice(eq + 1);
      }
      applyOption(flag, inline);
    } else if (token.startsWith('-') && token.length > 1) {
      // Parse short option clusters one letter at a time (curl style):
      // value-less flags such as -s/-L/-k are handled individually, while
      // value-taking options consume the remainder of the cluster (`-XPOST`,
      // `-Hfoo: bar`) or the next argument.
      let pos = 1;
      while (pos < token.length) {
        const letter = token[pos];
        const flag = `-${letter}`;
        if (SHORT_OPTIONS_WITH_VALUE.has(letter)) {
          const rest = token.slice(pos + 1);
          applyOption(flag, rest.length > 0 ? rest : undefined);
          break;
        }
        applyOption(flag, undefined);
        pos += 1;
      }
    } else if (token !== '-' && positionalUrl === null) {
      positionalUrl = token;
    }
    i += 1;
  }

  if (url === null) url = positionalUrl;
  if (!url) throw new Error('curl command is missing a URL');

  const rawUrl = url.trim();
  const hasScheme = /^[a-z][a-z0-9+.-]*:/i.test(rawUrl);
  let parsed;
  try {
    parsed = new URL(hasScheme ? rawUrl : `https://${rawUrl}`);
  } catch {
    throw new Error(`invalid URL in curl command: ${rawUrl}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`unsupported URL scheme in curl command: ${parsed.protocol} (expected http or https)`);
  }

  let finalUrl = hasScheme ? rawUrl : `https://${rawUrl}`;
  let body = null;
  if (dataParts.length > 0) {
    const data = dataParts.join('&');
    if (get) {
      if (data) {
        const sep = finalUrl.includes('?') ? (finalUrl.endsWith('?') || finalUrl.endsWith('&') ? '' : '&') : '?';
        finalUrl = `${finalUrl}${sep}${data}`;
      }
    } else {
      body = data;
      const hasContentType = Object.keys(headers).some((key) => key.toLowerCase() === 'content-type');
      if (!hasContentType) {
        // curl defaults form data requests to application/x-www-form-urlencoded.
        setHeader(headers, 'Content-Type', 'application/x-www-form-urlencoded');
      }
    }
  } else if (uploadBody !== null) {
    body = uploadBody;
  }

  const finalMethod = method ?? (head ? 'HEAD' : uploadBody !== null ? 'PUT' : body !== null ? 'POST' : 'GET');
  return { method: finalMethod, url: finalUrl, headers, body };
}

function headersFromList(list, { lowercase = false, dropPseudoHeaders = false } = {}) {
  const headers = {};
  if (Array.isArray(list)) {
    for (const entry of list) {
      if (!entry || entry.name === undefined || entry.name === null) continue;
      const name = lowercase ? String(entry.name).toLowerCase() : String(entry.name);
      if (dropPseudoHeaders && name.startsWith(':')) continue;
      const value = entry.value === undefined || entry.value === null ? '' : String(entry.value);
      setHeader(headers, name, value);
    }
  } else if (list && typeof list === 'object') {
    for (const [name, value] of Object.entries(list)) {
      if (value === undefined || value === null) continue;
      if (dropPseudoHeaders && name.startsWith(':')) continue;
      const keyName = lowercase ? name.toLowerCase() : name;
      const v = Array.isArray(value) ? value.map(String).join(', ') : String(value);
      setHeader(headers, keyName, v);
    }
  }
  return headers;
}

function toStatus(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

/**
 * Parse a HAR object (or JSON string) into replayable request records.
 *
 * @param {object|string} har
 * @returns {Array<{ method: string, url: string, headers: object, body: string|null, status: number|null, responseHeaders: object, responseBody: string|null, startedAt: string|null }>}
 */
export function parseHar(har) {
  let parsed = har;
  if (typeof parsed === 'string') {
    try {
      parsed = JSON.parse(parsed);
    } catch (err) {
      throw new Error(`invalid HAR JSON: ${err.message}`);
    }
  }
  const entries = parsed?.log?.entries;
  if (!Array.isArray(entries)) return [];

  const requests = [];
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') continue;
    const request = entry.request && typeof entry.request === 'object' ? entry.request : {};
    const rawUrl = typeof request.url === 'string' ? request.url.trim() : '';
    if (!rawUrl) continue;

    let body = null;
    if (request.postData && typeof request.postData === 'object') {
      if (request.postData.text !== undefined && request.postData.text !== null) {
        body = String(request.postData.text);
      } else if (Array.isArray(request.postData.params)) {
        body = request.postData.params
          .filter((p) => p && p.name !== undefined && p.name !== null)
          .map((p) => `${p.name}=${p.value ?? ''}`)
          .join('&') || null;
      }
    }

    const response = entry.response && typeof entry.response === 'object' ? entry.response : {};
    const content = response.content && typeof response.content === 'object' ? response.content : null;
    let responseBody = null;
    if (content && content.text !== undefined && content.text !== null) {
      const text = String(content.text);
      responseBody = content.encoding === 'base64' ? Buffer.from(text, 'base64').toString('utf8') : text;
    }

    requests.push({
      method: request.method ? String(request.method).toUpperCase() : 'GET',
      url: rawUrl,
      headers: headersFromList(request.headers, { dropPseudoHeaders: true }),
      body,
      status: toStatus(response.status),
      responseHeaders: headersFromList(response.headers, { lowercase: true, dropPseudoHeaders: true }),
      responseBody,
      startedAt: typeof entry.startedDateTime === 'string' ? entry.startedDateTime : null,
    });
  }
  return requests;
}

function normalizeRequestObject(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('request entry must be an object with a url');
  }
  const url = typeof input.url === 'string' ? input.url.trim() : '';
  if (!url) throw new Error('request entry is missing a url');
  const method = input.method ? String(input.method).toUpperCase() : 'GET';
  const headers = headersFromList(input.headers);
  let body = null;
  if (input.body !== undefined && input.body !== null) {
    body = typeof input.body === 'string' ? input.body : JSON.stringify(input.body);
  } else if (input.data !== undefined && input.data !== null) {
    body = typeof input.data === 'string' ? input.data : JSON.stringify(input.data);
  }
  return { method, url, headers, body };
}

function parseCurlFile(content) {
  const lines = String(content ?? '').split(/\r?\n/);
  const blocks = [];
  let current = [];
  let continuing = false;

  const flush = () => {
    const text = current.join('\n').trim();
    if (text) blocks.push(text);
    current = [];
    continuing = false;
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (!continuing && trimmed.startsWith('#')) continue;
    if (!continuing && trimmed === '') {
      flush();
      continue;
    }
    if (!continuing && /^curl(?:\s|$)/i.test(trimmed)) {
      flush();
      current.push(line);
    } else if (current.length === 0) {
      if (trimmed) current.push(line);
    } else {
      current.push(line);
    }
    continuing = /\\\s*$/.test(line);
  }
  flush();

  return blocks.map((block) => parseCurl(block));
}

/**
 * Load requests from a .har, .curl/.sh/.txt, or .json file.
 *
 * @param {string} file
 * @returns {Array<object>}
 */
export function loadRequests(file) {
  const filename = String(file ?? '');
  if (!filename) throw new Error('request file path is required');
  let content;
  try {
    content = fs.readFileSync(filename, 'utf8');
  } catch (err) {
    throw new Error(`failed to read request file ${filename}: ${err.message}`);
  }

  const ext = path.extname(filename).toLowerCase();
  if (ext === '.har') {
    let parsed;
    try {
      parsed = JSON.parse(content);
    } catch (err) {
      throw new Error(`invalid JSON in HAR file ${filename}: ${err.message}`);
    }
    if (!parsed || !parsed.log || !Array.isArray(parsed.log.entries)) {
      throw new Error(`invalid HAR file ${filename}: missing log.entries`);
    }
    return parseHar(parsed);
  }
  if (ext === '.curl' || ext === '.sh' || ext === '.txt') {
    return parseCurlFile(content);
  }
  if (ext === '.json') {
    let parsed;
    try {
      parsed = JSON.parse(content);
    } catch (err) {
      throw new Error(`invalid JSON in request file ${filename}: ${err.message}`);
    }
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && Array.isArray(parsed.log?.entries)) {
      return parseHar(parsed);
    }
    if (Array.isArray(parsed)) return parsed.map(normalizeRequestObject);
    if (parsed && typeof parsed === 'object' && Array.isArray(parsed.requests)) {
      return parsed.requests.map(normalizeRequestObject);
    }
    if (parsed && typeof parsed === 'object') return [normalizeRequestObject(parsed)];
    throw new Error(`invalid request file ${filename}: expected a request object, array of requests, or { requests: [...] }`);
  }
  throw new Error(`unsupported request file type: ${ext || '(none)'} (expected .har, .curl, .sh, .txt, or .json)`);
}

function requestHeadersObject(headers) {
  const out = {};
  if (!headers) return out;
  if (Array.isArray(headers)) {
    for (const entry of headers) {
      if (Array.isArray(entry) && entry.length >= 2) {
        setHeader(out, String(entry[0]), String(entry[1]));
      } else if (entry && typeof entry === 'object' && entry.name !== undefined) {
        setHeader(out, String(entry.name), String(entry.value ?? ''));
      }
    }
    return out;
  }
  if (typeof headers.get === 'function' && typeof headers.forEach === 'function') {
    headers.forEach((value, key) => {
      setHeader(out, String(key), String(value));
    });
    return out;
  }
  if (typeof headers === 'object') {
    for (const [key, value] of Object.entries(headers)) {
      if (value === undefined || value === null) continue;
      setHeader(out, key, Array.isArray(value) ? value.map(String).join(', ') : String(value));
    }
  }
  return out;
}

function headersToObject(headers) {
  const out = {};
  if (!headers) return out;
  if (Array.isArray(headers)) {
    for (const entry of headers) {
      if (Array.isArray(entry) && entry.length >= 2) {
        out[String(entry[0]).toLowerCase()] = String(entry[1] ?? '');
      } else if (entry && typeof entry === 'object' && entry.name !== undefined) {
        const key = String(entry.name).toLowerCase();
        out[key] = out[key] === undefined ? String(entry.value ?? '') : `${out[key]}, ${entry.value ?? ''}`;
      }
    }
    return out;
  }
  if (typeof headers.forEach === 'function' && typeof headers.get === 'function') {
    headers.forEach((value, key) => {
      out[String(key).toLowerCase()] = String(value);
    });
    return out;
  }
  if (typeof headers === 'object') {
    for (const [key, value] of Object.entries(headers)) {
      if (value === undefined || value === null) continue;
      out[String(key).toLowerCase()] = Array.isArray(value) ? value.map(String).join(', ') : String(value);
    }
  }
  return out;
}

async function readResponseBody(res, maxBodyBytes) {
  let buffer;
  try {
    if (typeof res?.arrayBuffer === 'function') {
      buffer = Buffer.from(await res.arrayBuffer());
    } else if (typeof res?.text === 'function') {
      buffer = Buffer.from(await res.text(), 'utf8');
    } else if (typeof res?.body === 'string') {
      buffer = Buffer.from(res.body, 'utf8');
    } else if (Buffer.isBuffer(res?.body)) {
      buffer = res.body;
    } else {
      buffer = Buffer.alloc(0);
    }
  } catch (err) {
    const wrapped = new Error(`network error reading response body: ${err?.message ?? err}`);
    wrapped.code = 'REPLAY_NETWORK_ERROR';
    wrapped.cause = err;
    throw wrapped;
  }
  const limit = Number.isFinite(Number(maxBodyBytes)) ? Math.max(0, Math.floor(Number(maxBodyBytes))) : 100000;
  const truncated = buffer.length > limit;
  let end = truncated ? limit : buffer.length;
  if (truncated) {
    // Back off to a UTF-8 character boundary so we do not emit a partial rune.
    while (end > 0 && (buffer[end] & 0xc0) === 0x80) end -= 1;
  }
  const body = buffer.subarray(0, end).toString('utf8');
  return { body, bodyBytes: buffer.length, truncated };
}

function stripBodyHeaders(headers) {
  for (const key of Object.keys(headers)) {
    const lower = key.toLowerCase();
    if (lower === 'content-length' || lower === 'content-type') delete headers[key];
  }
}

/**
 * Replay a request with optional program-scope enforcement on every redirect hop.
 *
 * @param {{ method: string, url: string, headers?: object, body?: string|null }} request
 * @param {{ program?: object, fetchImpl?: Function, timeoutMs?: number, maxBodyBytes?: number, maxRedirects?: number, followRedirects?: boolean, allowInsecureCredentials?: boolean }} [options]
 */
export async function replayRequest(request, options = {}) {
  const {
    program,
    fetchImpl = fetch,
    timeoutMs = 15000,
    maxBodyBytes = 100000,
    maxRedirects = 5,
    followRedirects = true,
    allowInsecureCredentials = false,
  } = options;

  if (!request || typeof request !== 'object') throw new Error('invalid request: expected an object');
  if (!request.url || typeof request.url !== 'string') throw new Error('invalid request: url is required');
  if (!request.method || typeof request.method !== 'string') throw new Error('invalid request: method is required');

  let currentUrl;
  try {
    currentUrl = new URL(request.url);
  } catch {
    throw new Error(`invalid request URL: ${request.url}`);
  }
  if (currentUrl.protocol !== 'http:' && currentUrl.protocol !== 'https:') {
    throw new Error(`unsupported URL scheme: ${currentUrl.protocol}`);
  }

  const guard = program ? createEgressGuard(program) : null;
  const initialMethod = request.method.toUpperCase();
  const initialHeaders = requestHeadersObject(request.headers);
  let method = initialMethod;
  let headers = { ...initialHeaders };
  let body = request.body === undefined || request.body === null ? null : request.body;
  if (body !== null && typeof body !== 'string' && !Buffer.isBuffer(body) && !(body instanceof Uint8Array)) {
    body = JSON.stringify(body);
  }
  const initialBody =
    body === null
      ? null
      : typeof body === 'string'
        ? body
        : Buffer.from(body).toString('utf8');

  const started = Date.now();
  const redirectedFrom = [];
  const signal = AbortSignal.timeout(timeoutMs);
  let redirects = 0;

  while (true) {
    const hopUrl = currentUrl.href;
    if (guard) guard.assert(hopUrl);
    assertSecureCredentials(currentUrl, headers, allowInsecureCredentials);

    let res;
    try {
      const fetchOptions = {
        method,
        headers: { ...headers },
        redirect: 'manual',
        signal,
      };
      if (body !== null && method !== 'GET' && method !== 'HEAD') {
        fetchOptions.body = body;
      }
      res = await fetchImpl(hopUrl, fetchOptions);
    } catch (err) {
      const cause = err;
      const isTimeout =
        cause?.name === 'TimeoutError' ||
        cause?.name === 'AbortError' ||
        /timeout|timed out|aborted/i.test(String(cause?.message ?? ''));
      const message = isTimeout
        ? `request timed out after ${timeoutMs}ms: ${method} ${hopUrl}`
        : `network error during replay (${method} ${hopUrl}): ${cause?.message ?? cause}`;
      const wrapped = new Error(message);
      wrapped.code = 'REPLAY_NETWORK_ERROR';
      wrapped.cause = cause;
      wrapped.url = hopUrl;
      throw wrapped;
    }

    const status = Number(res?.status ?? 0);
    const statusText = String(res?.statusText ?? '');
    const responseHeaders = headersToObject(res?.headers);
    const location = responseHeaders.location ?? null;
    const isRedirect = REDIRECT_STATUSES.has(status) && location !== null && location !== '';

    if (followRedirects && isRedirect) {
      if (redirects >= maxRedirects) {
        const err = new Error(`too many redirects (max ${maxRedirects}): ${hopUrl}`);
        err.code = 'REPLAY_TOO_MANY_REDIRECTS';
        throw err;
      }
      let nextUrl;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        throw new Error(`invalid redirect location: ${location} (from ${hopUrl})`);
      }
      if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
        throw new Error(`unsupported redirect URL scheme: ${nextUrl.protocol}`);
      }
      // A redirect that preserves the method/body (307/308) still transmits
      // the request body over plaintext when downgrading to HTTP, even after
      // origin-bound credential headers are stripped.
      const retainsBody = status !== 301 && status !== 302 && status !== 303;
      if (
        !allowInsecureCredentials &&
        currentUrl.protocol === 'https:' &&
        nextUrl.protocol === 'http:' &&
        retainsBody &&
        method !== 'GET' &&
        method !== 'HEAD' &&
        body !== null &&
        !isLoopbackHostname(nextUrl.hostname)
      ) {
        const err = new Error(
          `refusing to forward request body over plaintext HTTP to ${nextUrl.host}; use HTTPS or set allowInsecureCredentials: true`,
        );
        err.code = 'REPLAY_INSECURE_CREDENTIALS';
        throw err;
      }
      // Origin-bound credentials are not forwarded across origins, so strip
      // them before validating the next hop: otherwise an https→http
      // redirect to another origin would be rejected even though the next
      // hop would not receive those credentials.
      if (nextUrl.origin !== currentUrl.origin) {
        stripOriginBoundCredentials(headers);
      }
      assertSecureCredentials(nextUrl, headers, allowInsecureCredentials);
      if (guard) {
        try {
          guard.assert(nextUrl.href);
        } catch (err) {
          if (err instanceof ScopeError) {
            throw new ScopeError(`redirect location out of scope: ${nextUrl.href} (${err.reason ?? 'not_in_scope'})`, {
              host: err.host,
              reason: err.reason,
              matchedIn: err.matchedIn,
              matchedOut: err.matchedOut,
              location: nextUrl.href,
            });
          }
          throw err;
        }
      }
      try {
        await res?.body?.cancel?.();
      } catch {
        // Ignore cancellation failures on redirect responses.
      }
      redirectedFrom.push(hopUrl);
      if (status === 301 || status === 302 || status === 303) {
        method = 'GET';
        body = null;
        stripBodyHeaders(headers);
      }
      currentUrl = nextUrl;
      redirects += 1;
      continue;
    }

    const { body: responseBody, bodyBytes, truncated } = await readResponseBody(res, maxBodyBytes);
    return {
      request: { method: initialMethod, url: request.url, headers: { ...initialHeaders }, body: initialBody },
      response: {
        status,
        statusText,
        headers: responseHeaders,
        body: responseBody,
        bodyBytes,
        truncated,
      },
      redirectedFrom,
      durationMs: Date.now() - started,
      finalUrl: currentUrl.href,
      ok: status >= 200 && status < 300,
    };
  }
}

/**
 * Render a replay result as a markdown evidence block.
 */
export function formatEvidence(result) {
  const req = result?.request ?? {};
  const res = result?.response ?? {};
  const lines = [];

  lines.push('# HTTP Evidence', '');
  lines.push('## Request', '');
  lines.push('```http');
  lines.push(`${req.method ?? 'GET'} ${req.url ?? ''} HTTP/1.1`);
  for (const [key, value] of Object.entries(redactEvidenceHeaders(req.headers ?? {}))) {
    lines.push(`${key}: ${value}`);
  }
  lines.push('');
  lines.push(req.body === undefined || req.body === null ? '' : String(req.body));
  lines.push('```', '');

  lines.push('## Response', '');
  lines.push(`- Status: ${res.status ?? ''}${res.statusText ? ` ${res.statusText}` : ''}`);
  lines.push(`- Final URL: ${result?.finalUrl ?? req.url ?? ''}`);
  lines.push(`- Duration: ${result?.durationMs ?? 0} ms`);
  if (Array.isArray(result?.redirectedFrom) && result.redirectedFrom.length > 0) {
    lines.push(`- Redirected from: ${result.redirectedFrom.join(' -> ')}`);
  }
  lines.push('', '```http');
  lines.push(`HTTP/1.1 ${res.status ?? ''}${res.statusText ? ` ${res.statusText}` : ''}`);
  for (const [key, value] of Object.entries(redactEvidenceHeaders(res.headers ?? {}))) {
    lines.push(`${key}: ${value}`);
  }
  lines.push('');
  lines.push(res.body === undefined || res.body === null ? '' : String(res.body));
  lines.push('```');
  if (res.truncated) {
    lines.push('', `> Response body truncated at ${String(res.body ?? '').length} characters (${res.bodyBytes ?? 0} bytes received).`);
  }

  return `${lines.join('\n')}\n`;
}

/**
 * Write formatEvidence(result) to a markdown file, creating parent directories.
 */
export function saveEvidence(file, result) {
  if (!file) throw new Error('evidence file path is required');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, formatEvidence(result));
  return file;
}
