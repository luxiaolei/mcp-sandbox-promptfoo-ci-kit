#!/usr/bin/env node
/**
 * Zero-dependency MCP config & tool-schema static analyzer.
 * Checks host-level execution risks, isolation gaps, weak wrapper configs,
 * secret leaks (env, headers, URLs, CLI args), symlink/traversal patterns,
 * and per-turn schema token bloat.
 *
 * Exit codes:
 *   0 - No CRITICAL/HIGH findings. Strict also rejects MEDIUM and bloated tools.
 *   1 - Policy findings detected
 *   2 - Usage, file, or JSON parse error (fail-closed)
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const DEFAULT_MAX_TOKENS = 6000;
export const PER_TOOL_BLOAT_TOKENS = 500;
export const LONG_DESCRIPTION_CHARS = 600;
export const SEVERITY_RANK = Object.freeze({
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
});

const SANDBOX_WRAPPERS = new Set([
  'sandbox-exec',
  'bwrap',
  'bubblewrap',
  'docker',
  'podman',
  'firejail',
  'nsjail',
  'systemd-run',
  'runsc',
]);

const SHELL_INTERPRETERS = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ksh',
  'cmd',
  'cmd.exe',
  'powershell',
  'powershell.exe',
  'pwsh',
]);

const UNSAFE_FLAGS = [
  { flag: '--allow-all', severity: 'CRITICAL', reason: 'Disables tool/path authorization checks.' },
  { flag: '--dangerously-skip-permissions', severity: 'CRITICAL', reason: 'Bypasses permission prompts completely.' },
  { flag: '--no-sandbox', severity: 'CRITICAL', reason: 'Explicitly disables runtime sandboxing.' },
  { flag: '--disable-sandbox', severity: 'CRITICAL', reason: 'Explicitly disables runtime sandboxing.' },
  { flag: '--privileged', severity: 'CRITICAL', reason: 'Grants full host container privileges.' },
  { flag: '--noprofile', severity: 'CRITICAL', reason: 'Disables sandbox security profile.' },
  { flag: '--pid=host', severity: 'CRITICAL', reason: 'Shares host PID namespace with the MCP server.' },
  { flag: '--network=host', severity: 'HIGH', reason: 'Shares host network namespace with the MCP server.' },
  { flag: '--net=host', severity: 'HIGH', reason: 'Shares host network namespace with the MCP server.' },
  { flag: '--trust-all-tools', severity: 'HIGH', reason: 'Auto-trusts all dynamically returned MCP tool definitions.' },
  { flag: '--yolo', severity: 'CRITICAL', reason: 'Disables interactive confirmation gates.' },
  { flag: '--unsafe', severity: 'HIGH', reason: 'Enables unguarded execution behavior.' },
];

const JS_RUNNER_VALUES = new Set([
  '--cache', '--cache-dir', '-c', '--call', '--package', '--prefix', '--userconfig',
  '--registry', '--node-options', '--shell', '--script-shell', '--loglevel', '--workspace',
  '-w', '--cwd', '--dir', '-C', '--config', '--allow-build', '--filter', '--store-dir',
  '--proxy', '--https-proxy', '--user-agent', '--tag', '--otp',
]);
const PY_RUNNER_VALUES = new Set([
  '--from', '--spec', '-p', '--python', '--python-version', '--pip-args', '--index',
  '--index-url', '-i', '--extra-index-url', '--default-index', '--index-strategy',
  '--cache-dir', '--directory', '--project', '--config-file', '--with', '--with-requirements',
  '--with-editable', '--find-links', '-f', '--exclude-newer', '--resolution', '--prerelease',
  '--link-mode', '--backend', '--fetch-python',
]);

const SENSITIVE_ENV_KEY_RE = /(API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|\bPASS\b|_PASS$|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY|CLIENT_SECRET|AUTH_KEY|SESSION_KEY|DATABASE_URL|DSN|WEBHOOK_SECRET|SIGNING_KEY)/i;
const SENSITIVE_HEADER_KEY_RE = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token|x-secret|private-token)$/i;
const SENSITIVE_QUERY_PARAM_RE = /(?:^|[?&#])(?:api[_-]?key|token|access[_-]?token|auth|secret|password|passwd|key|sig|signature)=[^&#]+/i;
const SECRET_ARG_FLAG_RE = /^(--?(?:api[_-]?key|token|access[_-]?token|secret|password|passwd|auth[_-]?token|client[_-]?secret))(?:=([\s\S]*))?$/i;
const SENSITIVE_ASSIGNMENT_RE = /(?:api[_-]?key|token|auth(?:orization)?|secret|password|passwd|cookie|signature)\s*(?:[:=]|\s+(?=\S))/i;

const SECRET_VALUE_PATTERNS = [
  { label: 'OpenAI-style key', re: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/ },
  { label: 'Anthropic-style key', re: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/ },
  { label: 'GitHub PAT', re: /\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,}\b/ },
  { label: 'AWS access key ID', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: 'Stripe-style key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  { label: 'Bearer token literal', re: /\bBearer\s+(?!\$\{?)[A-Za-z0-9._~+/-]{12,}=*/i },
  { label: 'Basic auth header literal', re: /\bBasic\s+(?!\$\{?)[A-Za-z0-9+/=]{12,}/i },
  { label: 'URL with embedded credentials', re: /\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:[^/\s@]+@/i },
  { label: 'PEM private key block', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
];

const BROAD_FS_EXACT = new Set([
  '/',
  '/*',
  '~',
  '$HOME',
  '${HOME}',
  '%USERPROFILE%',
  '/Users',
  '/home',
  '/root',
  '/etc',
  '/var',
  '/private',
  '/System',
  'C:\\',
  'C:/',
  '.',
  '..',
]);

const SENSITIVE_PATH_RE = /(?:^|[/\\])(\.ssh|\.aws|\.gnupg|\.kube|\.config\/gcloud|\.netrc|\.env(?:\.[^/\\]+)?|id_rsa|id_ed25519|docker\.sock|podman\.sock)(?:$|[/\\])/i;
const DOCKER_SOCK_RE = /(?:docker\.sock|podman\.sock)/i;
const PLACEHOLDER_VALUE_RE = /^(REDACTED|CHANGEME|YOUR_|REPLACE_ME|<|\.\.\.|EXAMPLE)/i;

/**
 * Deterministic UTF-8 byte & token heuristic.
 */
export function estimateTokens(value) {
  let serialized;
  try {
    serialized = typeof value === 'string' ? value : JSON.stringify(value ?? '');
  } catch (err) {
    if (!(err instanceof RangeError)) throw err;
    return measureDeepJson(value);
  }
  const bytes = Buffer.byteLength(serialized, 'utf8');
  return { bytes, chars: serialized.length, tokens: Math.ceil(bytes / 4) };
}

// JSON.parse accepts deeper documents than JSON.stringify on some Node versions.
// Count compact JSON punctuation and escaped scalar values without recursing.
function measureDeepJson(value) {
  let bytes = 0;
  let chars = 0;
  const pending = [value];
  const count = (s) => {
    bytes += Buffer.byteLength(s);
    chars += s.length;
  };
  while (pending.length) {
    const item = pending.pop();
    if (item === null || typeof item !== 'object') {
      count(JSON.stringify(item));
      continue;
    }
    const keys = Object.keys(item);
    const array = Array.isArray(item);
    const punctuation = 2 + Math.max(0, keys.length - 1) + (array ? 0 : keys.length);
    bytes += punctuation;
    chars += punctuation;
    for (const key of keys) {
      if (!array) count(JSON.stringify(key));
      pending.push(item[key]);
    }
  }
  return { bytes, chars, tokens: Math.ceil(bytes / 4) };
}

function compareText(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function baseCommandName(cmd) {
  if (typeof cmd !== 'string') return '';
  const trimmed = cmd.trim();
  if (!trimmed) return '';
  return path.win32.basename(trimmed).toLowerCase();
}

function isEnvPlaceholder(val) {
  return /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(val) || /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(val);
}

// Decode percent escapes for detection only. A stray '%' elsewhere must not
// prevent matching a credential. Never print decoded opaque input.
function decodeForScan(value) {
  return value.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run.replace(/%([0-9a-f]{2})/gi, (_, byte) => String.fromCharCode(parseInt(byte, 16)));
    }
  });
}

function detectSecretInString(str) {
  if (typeof str !== 'string' || !str || isEnvPlaceholder(str)) return null;
  const decoded = decodeForScan(str);
  for (const pat of SECRET_VALUE_PATTERNS) {
    if (pat.re.test(str) || (str !== decoded && pat.re.test(decoded))) return pat.label;
  }
  return null;
}

export function redactDisplayValue(value) {
  if (typeof value !== 'string') return '[NON_STRING]';
  if (value.includes('://')) return sanitizeUrlForDisplay(value);
  const decoded = decodeForScan(value);
  if (decoded.includes('://') || detectSecretInString(value) ||
      SENSITIVE_ASSIGNMENT_RE.test(decoded) || SENSITIVE_QUERY_PARAM_RE.test(decoded)) {
    return '[REDACTED]';
  }
  // Keep each untrusted label on a single terminal line, including in starters.
  const out = value.replace(/[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]/g, '_');
  return out.length > 96 ? out.slice(0, 32) + '...[TRUNCATED]' : out;
}

export function sanitizeUrlForDisplay(rawUrl) {
  if (typeof rawUrl !== 'string') return '[INVALID_URL]';
  try {
    const u = new URL(rawUrl);
    const auth = u.username || u.password ? '[REDACTED]@' : '';
    const host = detectSecretInString(u.host) ? '[REDACTED]' : u.host;
    // Opaque path segments can be credentials even without a known prefix.
    const route = /^\/(?:mcp|sse|events)?\/?$/i.test(u.pathname) ? u.pathname : '/[REDACTED]';
    return u.protocol + '//' + auth + host + route +
      (u.search ? '?[REDACTED]' : '') + (u.hash ? '#[REDACTED]' : '');
  } catch {
    return '[INVALID_URL]';
  }
}

function looksHardcodedEnvSecret(key, val) {
  if (typeof val !== 'string') return null;
  const trimmed = val.trim();
  if (!trimmed || isEnvPlaceholder(trimmed)) return null;
  const patternHit = detectSecretInString(trimmed);
  if (patternHit) return { label: patternHit, severity: 'CRITICAL' };
  if (SENSITIVE_ENV_KEY_RE.test(key) && !PLACEHOLDER_VALUE_RE.test(trimmed)) {
    if (trimmed.length >= 20) {
      return { label: 'High-length literal on sensitive env key', severity: 'CRITICAL' };
    }
    if (trimmed.length >= 8) {
      return { label: 'Literal credential (>=8 chars) on sensitive env key', severity: 'HIGH' };
    }
  }
  return null;
}

function isPinnedPackageSpec(spec, runner) {
  if (!spec) return false;
  if (runner === 'pipx' || runner === 'uvx') {
    const pythonPin = /^[\w.-]+(?:\[[\w.,-]+\])?==\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?(?:\+[\w.-]+)?$/i;
    return pythonPin.test(spec) || (runner === 'uvx' && /^[\w.-]+@\d+(?:\.\d+)+$/.test(spec));
  }
  // Match the entire registry spec. Git URLs, archives and ranges are not exact pins.
  return /^(?:@[\w.-]+\/)?[\w.-]+@(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[\w-]+(?:\.[\w-]+)*)?(?:\+[\w-]+(?:\.[\w-]+)*)?$/.test(spec);
}

function normalizeFsPath(rawPath) {
  if (typeof rawPath !== 'string') return '';
  let p = rawPath.trim();
  if (!p) return '';
  if (p.includes('://')) return p;
  // Normalize Windows backslashes only if Windows drive path
  const isWinDrive = /^[A-Za-z]:[\\/]/.test(p);
  if (isWinDrive) {
    const drive = p.slice(0, 2);
    let rest = p.slice(2).replace(/\\/g, '/').replace(/\/+/g, '/');
    if (rest.length > 1) rest = rest.replace(/\/+$/, '');
    return `${drive}${rest}`;
  }
  // Collapse repeated slashes and /./ segments
  p = p.replace(/\/+/g, '/').replace(/\/\.\//g, '/');
  // Strip leading ./ unless bare "." or "./"
  if (p.startsWith('./') && p.length > 2) {
    p = p.slice(2);
  }
  // Strip trailing slashes except bare "/"
  if (p.length > 1) {
    p = p.replace(/\/+$/, '');
  }
  return p || '/';
}

function isBroadFsRoot(rawPath) {
  const norm = normalizeFsPath(rawPath);
  if (!norm) return false;
  if (BROAD_FS_EXACT.has(norm)) return true;
  // Single user home directory: /Users/alice or /home/ubuntu
  if (/^\/(?:Users|home)\/[^/]+$/.test(norm)) return true;
  return false;
}

function isCriticalFsRoot(rawPath) {
  const norm = normalizeFsPath(rawPath);
  return norm === '/' || norm === '/*' || norm === 'C:/' || norm === 'C:\\';
}

function normalizePathCandidate(arg) {
  if (typeof arg !== 'string') return null;
  const trimmed = arg.trim();
  if (!trimmed) return null;
  const eqIdx = trimmed.indexOf('=');
  if (trimmed.startsWith('--') && eqIdx > 2) {
    return trimmed.slice(eqIdx + 1).trim();
  }
  if (trimmed.startsWith('-') && !trimmed.startsWith('..')) return null;
  return trimmed;
}

function looksLikePath(candidate) {
  if (!candidate || candidate.includes('://')) return false;
  const norm = normalizeFsPath(candidate);
  return (
    BROAD_FS_EXACT.has(norm) ||
    norm.startsWith('/') ||
    norm.startsWith('~/') ||
    norm === '~' ||
    norm.startsWith('../') ||
    norm.startsWith('..\\') ||
    norm.includes('/../') ||
    norm.includes('\\..\\') ||
    /^[A-Za-z]:[\\/]/.test(norm) ||
    norm.startsWith('$HOME') ||
    norm.startsWith('${HOME}')
  );
}

function resolveMaybeSymlink(candidate, baseDir) {
  if (!candidate) return null;
  if (candidate.startsWith('~') || candidate.startsWith('$') || candidate.startsWith('%')) {
    return null;
  }
  const abs = path.isAbsolute(candidate)
    ? candidate
    : baseDir
      ? path.resolve(baseDir, candidate)
      : null;
  if (!abs) return null;
  try {
    const stat = fs.lstatSync(abs);
    if (stat.isSymbolicLink()) {
      let target = 'unknown';
      try {
        target = fs.readlinkSync(abs);
      } catch {
        target = 'unreadable';
      }
      return { abs, target };
    }
  } catch {
    // Non-existent path on scanning machine is expected for redacted remote configs.
  }
  return null;
}

/**
 * Simple quote-aware argv splitter for inspecting inner `sh -c "..."` strings.
 */
function splitShellTokens(cmdString) {
  const tokens = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < cmdString.length; i += 1) {
    const ch = cmdString[i];
    if (quote) {
      if (ch === quote) quote = null;
      else if (ch === '\\' && quote === '"' && i + 1 < cmdString.length) {
        i += 1;
        cur += cmdString[i];
      } else {
        cur += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (cur) tokens.push(cur);
  return tokens;
}

// Read options only until this command's first operand or "--". Keep option
// values separate so a flag-shaped value can never satisfy an isolation check.
function readOptions(args, values, { start = 0, pairs, container = false } = {}) {
  const options = [];
  let i = start;
  while (i < args.length) {
    const token = args[i];
    if (token === '--') return { options, index: i + 1, delimited: true };
    if (container && /^seccomp[=:]unconfined$/i.test(token)) {
      options.push({ flag: '--security-opt', value: token });
      i++;
      continue;
    }
    if (!token.startsWith('-') || token === '-') break;
    i++;
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      const flag = eq < 0 ? token : token.slice(0, eq);
      const pair = pairs?.has(flag);
      const value = eq >= 0 ? token.slice(eq + 1) : pair || values.has(flag) ? args[i++] : undefined;
      options.push({ flag, value, extra: pair ? args[i++] : undefined });
      continue;
    }
    // In -itv/path:/work the first option taking a value ends the cluster.
    for (let j = 1; j < token.length; j++) {
      const flag = '-' + token[j];
      if (values.has(flag) || token[j + 1] === '=') {
        const tail = token.slice(j + 1);
        options.push({ flag, value: tail ? tail.replace(/^=/, '') : args[i++] });
        break;
      }
      options.push({ flag });
    }
  }
  return { options, index: i, delimited: false };
}

function parseRunnerInvocation(cmdBase, args) {
  const runner = cmdBase.replace(/\.(?:cmd|exe)$/, '');
  if (!['npx', 'npm', 'pnpm', 'yarn', 'bunx', 'uvx', 'pipx'].includes(runner)) return null;
  const python = runner === 'uvx' || runner === 'pipx';
  const values = new Set(python ? PY_RUNNER_VALUES : JS_RUNNER_VALUES);
  if (['npx', 'yarn', 'bunx'].includes(runner)) values.add('-p');
  if (runner === 'pnpm') values.delete('-c'); // dlx -c runs the command in a shell
  let { options, index } = readOptions(args, values);
  const subcommand = { npm: 'exec', pnpm: 'dlx', yarn: 'dlx', pipx: 'run' }[runner];
  if (subcommand) {
    if (args[index] !== subcommand) return null;
    const rest = readOptions(args, values, { start: index + 1 });
    options = options.concat(rest.options);
    index = rest.index;
  }
  const primary = options.filter(({ flag }) => python
    ? flag === '--from' || flag === '--spec'
    : flag === '--package' || (flag === '-p' && values.has('-p')));
  const specs = primary.length ? primary.map((opt) => opt.value) : [args[index]];
  if (runner === 'uvx') {
    for (const opt of options) if (opt.flag === '--with') specs.push(opt.value);
  }
  const badIndex = specs.findIndex((s) => !isPinnedPackageSpec(s, runner));
  let hasYes = false;
  if (runner === 'npm' || runner === 'npx') {
    for (const { flag, value } of options) {
      if (flag === '--yes' || flag === '-y') hasYes = value === undefined || /^(1|true)$/i.test(value);
      if (flag === '--no-yes') hasYes = false;
    }
  }
  return { runner, hasYes, unpinned: badIndex >= 0, pkgArg: specs[badIndex] };
}

function unwrapEnvCommand(command, args) {
  if (baseCommandName(command) !== 'env') {
    return { command, args, unwrapped: false };
  }
  let i = 0;
  while (i < args.length) {
    const a = args[i];
    if (a === '--') {
      i += 1;
      break;
    }
    if (a === '-u' || a === '--unset' || a === '-C' || a === '--chdir' || a === '-S' || a === '--split-string') {
      i += 2;
      continue;
    }
    if (a.startsWith('-')) {
      i += 1;
      continue;
    }
    // Skip inline KEY=VALUE assignments
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(a)) {
      i += 1;
      continue;
    }
    break;
  }
  if (i >= args.length) return { command, args, unwrapped: false };
  return { command: args[i], args: args.slice(i + 1), unwrapped: true };
}

function parseDockerVolumeHostPath(spec) {
  if (typeof spec !== 'string') return null;
  // Windows drive host path like C:\foo:/bar:ro
  if (/^[A-Za-z]:[\\/]/.test(spec)) {
    const secondColon = spec.indexOf(':', 2);
    return secondColon > 2 ? spec.slice(0, secondColon) : spec;
  }
  const idx = spec.indexOf(':');
  return idx > 0 ? spec.slice(0, idx) : spec;
}

function parseDockerMountHostPath(spec) {
  if (typeof spec !== 'string') return null;
  for (const part of spec.split(',')) {
    const [k, ...rest] = part.split('=');
    const key = (k || '').trim().toLowerCase();
    if (key === 'source' || key === 'src') {
      return rest.join('=').trim();
    }
  }
  return null;
}

function extractDockerInner(args) {
  const valueFlags = new Set([
    '-v', '--volume', '--mount', '-e', '--env', '--env-file', '-p', '--publish',
    '-w', '--workdir', '-u', '--user', '--name', '--network', '--net', '--memory',
    '-m', '--cpus', '--pids-limit', '--security-opt', '--cap-add', '--cap-drop',
    '--tmpfs', '--entrypoint', '--label', '-l', '--platform', '--pull',
  ]);
  if (args[0] !== 'run') {
    const ddIdx = args.indexOf('--');
    return { image: null, innerCmd: null, innerArgs: [], outerEnd: ddIdx === -1 ? args.length : ddIdx };
  }
  let i = 1;
  while (i < args.length) {
    const a = args[i];
    if (a === '--') {
      const outerEnd = i;
      i += 1;
      const image = args[i] || null;
      return { image, innerCmd: args[i + 1] || null, innerArgs: args.slice(i + 2), outerEnd };
    }
    if (valueFlags.has(a)) {
      i += 2;
      continue;
    }
    if (a.startsWith('-') || /^seccomp[=:]unconfined$/i.test(a)) {
      i += 1;
      continue;
    }
    const image = a;
    const innerCmd = args[i + 1] || null;
    const innerArgs = args.slice(i + 2);
    return { image, innerCmd, innerArgs, outerEnd: i };
  }
  return { image: null, innerCmd: null, innerArgs: [], outerEnd: args.length };
}

function extractBwrapInner(args) {
  const twoArgFlags = new Set([
    '--bind', '--ro-bind', '--ro-bind-try', '--dev-bind', '--dev-bind-try',
    '--bind-try', '--symlink', '--setenv', '--file', '--bind-data', '--ro-bind-data',
    '--chmod',
  ]);
  const oneArgFlags = new Set([
    '--chdir', '--hostname', '--uid', '--gid', '--tmpfs', '--proc', '--dev',
    '--dir', '--unsetenv', '--seccomp', '--info-fd', '--json-status-fd',
    '--sync-fd', '--block-fd', '--remount-ro', '--ro-bind-fd', '--bind-fd',
    '--size', '--perms', '--mqueue', '--userns', '--userns2', '--pidns',
    '--cap-add', '--cap-drop', '--lock-file', '--args', '--fd', '--add-seccomp-fd',
  ]);
  let i = 0;
  while (i < args.length) {
    const a = args[i];
    if (a === '--') {
      return { innerCmd: args[i + 1] || null, innerArgs: args.slice(i + 2) };
    }
    if (twoArgFlags.has(a)) {
      i += 3;
      continue;
    }
    if (oneArgFlags.has(a)) {
      i += 2;
      continue;
    }
    if (a.startsWith('-')) {
      i += 1;
      continue;
    }
    return { innerCmd: a, innerArgs: args.slice(i + 1) };
  }
  return { innerCmd: null, innerArgs: [] };
}

function extractAfterDoubleDash(args) {
  const idx = args.indexOf('--');
  if (idx === -1 || idx + 1 >= args.length) return { innerCmd: null, innerArgs: [] };
  return { innerCmd: args[idx + 1], innerArgs: args.slice(idx + 2) };
}

function extractWrapperInnerFallback(args) {
  const dd = extractAfterDoubleDash(args);
  if (dd.innerCmd) return dd;
  const oneArgFlags = new Set([
    '--profile', '--config', '-c', '--chroot', '--cwd', '--user', '-u',
    '--group', '-g', '--hostname', '--root', '--network', '--net', '--env', '-e',
    '--whitelist', '--blacklist', '--read-only', '--private',
  ]);
  let i = 0;
  while (i < args.length) {
    const a = args[i];
    if (oneArgFlags.has(a)) {
      i += 2;
      continue;
    }
    if (a.startsWith('-')) {
      i += 1;
      continue;
    }
    return { innerCmd: a, innerArgs: args.slice(i + 1) };
  }
  return { innerCmd: null, innerArgs: [] };
}

function extractSandboxExecInner(args) {
  let i = 0;
  while (i < args.length) {
    const a = args[i];
    if (a === '-f' || a === '-p' || a === '-n' || a === '-D') {
      i += 2;
      continue;
    }
    if (a === '--') {
      i += 1;
      break;
    }
    if (a.startsWith('-')) {
      i += 1;
      continue;
    }
    break;
  }
  if (i >= args.length) return { innerCmd: null, innerArgs: [] };
  return { innerCmd: args[i], innerArgs: args.slice(i + 1) };
}

function extractServers(config) {
  const keys = ['mcpServers', 'servers'].filter((k) => Object.hasOwn(config, k));
  if (!Object.keys(config).length) return {};
  if (keys.length !== 1 || !isPlainObject(config[keys[0]])) {
    throw new Error('Expected one server map: mcpServers or servers.');
  }
  return config[keys[0]];
}

function checkedTools(tools, server) {
  if (!Array.isArray(tools)) throw new Error('Expected an array of tool definitions.');
  return tools.map((tool) => {
    if (!isPlainObject(tool) || typeof tool.name !== 'string' || !tool.name.trim()) {
      throw new Error('Each tool definition must be an object with a nonempty name.');
    }
    return { server: server ?? tool.server ?? 'schemas', tool };
  });
}

function extractToolsFromSchemaDoc(doc) {
  if (Array.isArray(doc)) return checkedTools(doc);
  if (!isPlainObject(doc) || !Object.keys(doc).length) {
    throw new Error('Expected a tool array, a tools list or a server-to-tools map.');
  }
  if (Array.isArray(doc.tools)) return checkedTools(doc.tools, doc.server ?? 'schemas');
  if (Array.isArray(doc.result?.tools) && Object.hasOwn(doc, 'jsonrpc')) {
    return checkedTools(doc.result.tools, doc.server ?? 'schemas');
  }
  return Object.entries(doc).flatMap(([server, value]) =>
    checkedTools(Array.isArray(value) ? value : value?.tools, server));
}

function extractInlineTools(servers) {
  return Object.entries(servers).flatMap(([name, def]) => {
    if (!isPlainObject(def)) return [];
    const key = Object.hasOwn(def, 'tools') ? 'tools' : 'toolSchemas';
    return Object.hasOwn(def, key) ? checkedTools(def[key], name) : [];
  });
}

function sanitizeIdentifier(name) {
  if (name === '[REDACTED]') return name;
  return String(name).replace(/[^a-zA-Z0-9_-]/g, '_') || 'mcp_server';
}

export function generateSandboxSnippets(serverNames = []) {
  const names = serverNames.length > 0
    ? serverNames.map((n) => sanitizeIdentifier(redactDisplayValue(n)))
    : ['mcp_server'];
  const listComment = names.join(', ');
  const seatbelt = [
    `;; macOS Seatbelt starter profile for local MCP servers: ${listComment}`,
    `;; Review paths and permissions before use. This template is not applied automatically.`,
    `;; WORKDIR is mounted READ-ONLY; use TMPDIR for scratch writes.`,
    `(version 1)`,
    `(deny default)`,
    `(allow process-exec process-fork)`,
    `(allow sysctl-read)`,
    `(allow signal (target self))`,
    `(allow file-read-metadata)`,
    `(allow file-read*`,
    `  (subpath "/System")`,
    `  (subpath "/usr")`,
    `  (subpath "/usr/local")`,
    `  (subpath "/bin")`,
    `  (subpath "/sbin")`,
    `  (subpath "/Library/Frameworks")`,
    `  (subpath "/opt/homebrew")`,
    `  (subpath "/private/etc")`,
    `  (literal "/dev/null")`,
    `  (literal "/dev/urandom"))`,
    `(allow file-write* (literal "/dev/null"))`,
    `(allow file-read* (subpath (param "WORKDIR")))`,
    `;; Opt-in write only if strictly required:`,
    `;; (allow file-write* (subpath (param "WORKDIR")))`,
    `(allow file-read* file-write* (subpath (param "TMPDIR")))`,
    `(deny network-inbound)`,
    `(deny network-bind)`,
    `(deny network-outbound)`,
    `(deny file-read* (subpath (string-append (param "HOME") "/.ssh")))`,
    `(deny file-read* (subpath (string-append (param "HOME") "/.aws")))`,
    `(deny file-read* (regex #"/\\.env($|\\.)"))`,
    `(deny file-read* (regex #"/\\.git/hooks(/|$)"))`,
    `;; Example: sandbox-exec -f mcp-server.sb -D WORKDIR=/path/to/repo -D TMPDIR=/private/tmp/mcp-work -D HOME=$HOME node /pinned/server.js`,
  ].join('\n');

  const bubblewrap = [
    `# Linux bubblewrap (bwrap) starter for local MCP servers: ${listComment}`,
    `# Drops ambient env, isolates network/PID/IPC/session, mounts workspace read-only.`,
    `bwrap \\`,
    `  --unshare-all \\`,
    `  --new-session \\`,
    `  --die-with-parent \\`,
    `  --clearenv \\`,
    `  --ro-bind /usr /usr \\`,
    `  --ro-bind /lib /lib \\`,
    `  --ro-bind-try /lib64 /lib64 \\`,
    `  --ro-bind /bin /bin \\`,
    `  --ro-bind "$WORKDIR" /workspace \\`,
    `  --tmpfs /tmp \\`,
    `  --proc /proc \\`,
    `  --dev /dev \\`,
    `  --chdir /workspace \\`,
    `  --setenv PATH /usr/bin:/bin \\`,
    `  -- node /workspace/pinned-server/index.js`,
  ].join('\n');

  const docker = [
    `# Docker stdio example. WORKDIR is readable. Supply a real image digest.`,
    `docker run --rm -i \\`,
    `  --network=none \\`,
    `  --read-only \\`,
    `  --cap-drop=ALL \\`,
    `  --security-opt=no-new-privileges:true \\`,
    `  --pids-limit=64 \\`,
    `  --memory=256m \\`,
    `  --tmpfs /tmp:rw,noexec,nosuid,size=32m \\`,
    `  -v "$WORKDIR:/workspace:ro" \\`,
    `  ghcr.io/your-org/mcp-server@sha256:REPLACE_WITH_PINNED_DIGEST`,
  ].join('\n');

  return { seatbelt, bubblewrap, docker };
}

/**
 * Static analysis. Local symlinks and referenced Seatbelt profiles may affect the result.
 */
export function analyzeMcpConfig(config, options = {}) {
  if (!isPlainObject(config)) {
    throw new Error('MCP config root must be a JSON object.');
  }

  const maxTokens = Number.isSafeInteger(options.maxTokens) && options.maxTokens > 0
    ? options.maxTokens
    : DEFAULT_MAX_TOKENS;
  const baseDir = options.baseDir || null;
  const strict = Boolean(options.strict);

  const servers = extractServers(config);
  const serverNames = Object.keys(servers).sort();
  const findings = [];
  const findingKeys = new Set();

  const pushFinding = (f) => {
    const safeMsg = f.message;
    const dedupKey = `${f.severity}|${f.server}|${f.id}|${safeMsg}`;
    if (findingKeys.has(dedupKey)) return;
    findingKeys.add(dedupKey);
    findings.push({
      id: f.id,
      severity: f.severity,
      server: redactDisplayValue(f.server),
      message: safeMsg,
      remediation: f.remediation,
    });
  };

  function inspectArgsAndCommand(serverName, command, args, depth = 0) {
    if (depth > 4) return;
    const unwrapped = unwrapEnvCommand(command, args);
    const effCmd = unwrapped.command;
    const effArgs = unwrapped.args;
    const cmdBase = baseCommandName(effCmd);

    // Inspect inline shell commands
    if (SHELL_INTERPRETERS.has(cmdBase)) {
      pushFinding({
        id: 'SHELL_INTERPRETER_EXEC',
        severity: 'HIGH',
        server: serverName,
        alreadyRedacted: true,
        message: `Server launches shell interpreter '${redactDisplayValue(cmdBase)}' directly, expanding command-injection surface.`,
        remediation: 'Invoke the target binary directly with an explicit argv array instead of sh -c / cmd /c.',
      });
      const cIdx = effArgs.findIndex((a) => a === '-c' || a === '/c' || a === '-Command');
      if (cIdx !== -1 && typeof effArgs[cIdx + 1] === 'string') {
        const innerTokens = splitShellTokens(effArgs[cIdx + 1]);
        if (innerTokens.length > 0) {
          inspectArgsAndCommand(serverName, innerTokens[0], innerTokens.slice(1), depth + 1);
        }
      }
    }

    const invocation = parseRunnerInvocation(cmdBase, effArgs);
    if (invocation && (invocation.hasYes || invocation.unpinned)) {
      const { runner, hasYes, unpinned, pkgArg } = invocation;
      const name = runner === 'npm' ? 'npm exec' : ['pnpm', 'yarn'].includes(runner) ? runner + ' dlx' : runner;
      pushFinding({
        id: 'UNPINNED_NPX_EXEC',
        severity: hasYes && unpinned ? 'CRITICAL' : 'HIGH',
        server: serverName,
        message: `Dynamic ${name} execution detected (${hasYes ? 'auto-install -y/--yes; ' : ''}${unpinned ? `unpinned spec '${redactDisplayValue(pkgArg || '<missing>')}'` : 'pinned spec'}).`,
        remediation: runner === 'npx' || runner === 'npm'
          ? 'Install locally from a lockfile with integrity hashes, or pin an exact version (e.g. pkg@1.2.3) and drop -y in CI/prod.'
          : 'Pin exact package versions or run from an immutable lockfile/container digest.',
      });
    }

    // Check args for secrets, unsafe flags, traversal, symlinks, broad roots
    for (let i = 0; i < effArgs.length; i += 1) {
      const arg = effArgs[i];
      const lower = arg.toLowerCase();

      if (lower.includes('\0')) {
        pushFinding({
          id: 'SYMLINK_OR_TRAVERSAL',
          severity: 'CRITICAL',
          server: serverName,
          alreadyRedacted: true,
          message: 'Null byte detected in server argument.',
          remediation: 'Remove null bytes and sanitize argv strictly.',
        });
      }

      // Secrets embedded in CLI args
      const argSecretLabel = detectSecretInString(arg);
      if (argSecretLabel) {
        pushFinding({
          id: 'SECRET_IN_ARGS',
          severity: 'CRITICAL',
          server: serverName,
          alreadyRedacted: true,
          message: `Possible hardcoded credential in CLI argument (${argSecretLabel}; value redacted).`,
          remediation: 'Remove credentials from argv (visible in process listings) and inject scoped secrets via runtime secret manager.',
        });
      } else {
        const flagMatch = arg.match(SECRET_ARG_FLAG_RE);
        const value = flagMatch && (flagMatch[2] ?? effArgs[i + 1]);
        if (value && value.length >= 8 && !value.startsWith('-') &&
            !isEnvPlaceholder(value) && !PLACEHOLDER_VALUE_RE.test(value)) {
          pushFinding({
            id: 'SECRET_IN_ARGS',
            severity: 'HIGH',
            server: serverName,
            alreadyRedacted: true,
            message: `Literal credential passed via CLI flag '${flagMatch[1]}' (value redacted).`,
            remediation: 'Use environment injection from a secret manager instead of literal CLI flags.',
          });
        }
      }

      for (const rule of UNSAFE_FLAGS) {
        const escaped = rule.flag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const embeddedRe = new RegExp(`(?:^|\\s)${escaped}(?:\\s|=|$)`);
        if (lower === rule.flag || lower.startsWith(`${rule.flag}=`) || (SHELL_INTERPRETERS.has(cmdBase) && embeddedRe.test(lower))) {
          pushFinding({
            id: 'PERMISSIVE_FLAG',
            severity: rule.severity,
            server: serverName,
            alreadyRedacted: true,
            message: `Permissive flag '${rule.flag}' detected: ${rule.reason}`,
            remediation: 'Remove permissive bypass flags and scope tool permissions to explicit allowlists.',
          });
        }
      }

      if (/^file:\/\//i.test(arg)) {
        pushFinding({
          id: 'SYMLINK_OR_TRAVERSAL',
          severity: 'MEDIUM',
          server: serverName,
          alreadyRedacted: true,
          message: `file:// URI argument detected ('${redactDisplayValue(arg)}').`,
          remediation: 'Pass canonical workspace-relative paths validated via realpath.',
        });
      }

      const pathCandidate = normalizePathCandidate(arg);
      if (pathCandidate && looksLikePath(pathCandidate)) {
        const normPath = normalizeFsPath(pathCandidate);
        if (isBroadFsRoot(normPath)) {
          pushFinding({
            id: 'BROAD_FS_ROOT',
            severity: isCriticalFsRoot(normPath) ? 'CRITICAL' : 'HIGH',
            server: serverName,
            alreadyRedacted: true,
            message: `Overly broad filesystem root '${redactDisplayValue(normPath)}' exposed to MCP server.`,
            remediation: 'Restrict mounts/args to a single project subdirectory (read-only by default).',
          });
        }
        if (SENSITIVE_PATH_RE.test(normPath)) {
          pushFinding({
            id: 'BROAD_FS_ROOT',
            severity: 'CRITICAL',
            server: serverName,
            alreadyRedacted: true,
            message: `Sensitive host path exposed ('${redactDisplayValue(normPath)}').`,
            remediation: 'Never mount SSH, AWS, kube, Docker socket, or .env credential paths into MCP servers.',
          });
        }
        if (/(^|[/\\])\.\.([/\\]|$)/.test(pathCandidate)) {
          pushFinding({
            id: 'SYMLINK_OR_TRAVERSAL',
            severity: 'HIGH',
            server: serverName,
            alreadyRedacted: true,
            message: `Relative path traversal segment '..' detected in '${redactDisplayValue(pathCandidate)}'.`,
            remediation: 'Resolve and verify canonical paths stay strictly inside the allowed workspace root.',
          });
        }
        const symlink = resolveMaybeSymlink(pathCandidate, baseDir);
        if (symlink) {
          pushFinding({
            id: 'SYMLINK_OR_TRAVERSAL',
            severity: 'HIGH',
            server: serverName,
            alreadyRedacted: true,
            message: `Argument path '${redactDisplayValue(pathCandidate)}' is a symlink pointing to '${redactDisplayValue(symlink.target)}'.`,
            remediation: 'Reject symlinks or enforce realpath prefix checks inside the sandbox boundary.',
          });
        }
      }
    }
  }

  function scanOuterWrapperArgs(serverName, args) {
    let weak = false;
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i];
      if (a === '--') break;
      const lower = a.toLowerCase();

      for (const rule of UNSAFE_FLAGS) {
        if (lower === rule.flag || lower.startsWith(`${rule.flag}=`)) {
          weak = true;
          pushFinding({
            id: 'PERMISSIVE_FLAG',
            severity: rule.severity,
            server: serverName,
            alreadyRedacted: true,
            message: `Permissive outer wrapper flag '${rule.flag}' detected: ${rule.reason}`,
            remediation: 'Remove permissive bypass flags from the sandbox wrapper invocation.',
          });
        }
      }

      // Check secret literals in outer wrapper args (including -e/--env/-D KEY=VAL)
      const directSecret = detectSecretInString(a);
      if (directSecret) {
        pushFinding({
          id: 'SECRET_IN_ARGS',
          severity: 'CRITICAL',
          server: serverName,
          alreadyRedacted: true,
          message: `Possible hardcoded credential in wrapper argument (${directSecret}; value redacted).`,
          remediation: 'Remove credentials from wrapper argv and inject via scoped runtime secret manager.',
        });
      }

      let kvCandidate = null;
      if ((a === '-e' || a === '--env' || a === '-D') && typeof args[i + 1] === 'string') {
        kvCandidate = args[i + 1];
      } else if (a.startsWith('--env=')) {
        kvCandidate = a.slice('--env='.length);
      } else if (a.startsWith('-D') && a.length > 2 && a.includes('=')) {
        kvCandidate = a.slice(2);
      }
      if (kvCandidate && kvCandidate.includes('=')) {
        const eq = kvCandidate.indexOf('=');
        const key = kvCandidate.slice(0, eq).trim();
        const val = kvCandidate.slice(eq + 1).trim();
        const envHit = looksHardcodedEnvSecret(key, val);
        if (envHit) {
          pushFinding({
            id: 'SECRET_IN_ARGS',
            severity: envHit.severity,
            server: serverName,
            alreadyRedacted: true,
            message: `Hardcoded credential passed via wrapper flag '${redactDisplayValue(key)}' (${envHit.label}; value redacted).`,
            remediation: 'Avoid passing literal secrets in wrapper argv; use a secret manager or scoped env file.',
          });
        }
        if (/^(WORKDIR|ROOT|DIR|TMPDIR|HOME)$/i.test(key) && (a === '-D' || a.startsWith('-D'))) {
          const normVal = normalizeFsPath(val);
          if (key.toUpperCase() !== 'HOME' && (isBroadFsRoot(normVal) || SENSITIVE_PATH_RE.test(normVal))) {
            weak = true;
            pushFinding({
              id: 'BROAD_FS_ROOT',
              severity: isCriticalFsRoot(normVal) || SENSITIVE_PATH_RE.test(normVal) ? 'CRITICAL' : 'HIGH',
              server: serverName,
              alreadyRedacted: true,
              message: `Wrapper parameter '${key}' exposes broad or sensitive host path '${redactDisplayValue(normVal)}'.`,
              remediation: `Restrict -D ${key}=... to a dedicated project subdirectory.`,
            });
          }
        }
      }
    }
    return weak;
  }

  function inspectSeatbeltPolicyText(serverName, policyText, sourceLabel) {
    // Strip SBPL ';' line comments while preserving quoted string literals.
    const strippedPolicy = String(policyText || '').replace(
      /"(?:\\.|[^"\\])*"|;[^\n]*/g,
      (m) => (m[0] === ';' ? '' : m),
    );
    let weak = false;
    if (/\(\s*allow\s+default\s*\)/i.test(strippedPolicy)) {
      weak = true;
      pushFinding({
        id: 'WEAK_SANDBOX_CONFIG',
        severity: 'CRITICAL',
        server: serverName,
        alreadyRedacted: true,
        message: `sandbox-exec policy (${sourceLabel}) contains '(allow default)', negating sandboxing.`,
        remediation: 'Start Seatbelt profiles with (deny default) and allowlist only minimal read-only paths.',
      });
    }
    if (/\(\s*allow\s+(?:[\w*-]+\s+)*network(?:\*|-[\w*-]+)?(?=[)\s])/i.test(strippedPolicy)) {
      weak = true;
      pushFinding({
        id: 'WEAK_SANDBOX_CONFIG',
        severity: 'HIGH',
        server: serverName,
        alreadyRedacted: true,
        message: `sandbox-exec policy (${sourceLabel}) contains a network allow rule. Review its scope.`,
        remediation: 'Deny network-inbound, network-bind, and network-outbound unless explicitly scoped.',
      });
    }
    if (/\(\s*allow\s+file-write\*\s*(?:\(\s*subpath\s+"\/"\s*\))?\s*\)/i.test(strippedPolicy)) {
      weak = true;
      pushFinding({
        id: 'WEAK_SANDBOX_CONFIG',
        severity: 'HIGH',
        server: serverName,
        alreadyRedacted: true,
        message: `sandbox-exec policy (${sourceLabel}) allows unrestricted file writes.`,
        remediation: 'Mount WORKDIR read-only and restrict file-write* to a dedicated TMPDIR.',
      });
    }
    return weak;
  }

  function inspectSandboxWrapper(serverName, cmdBase, args) {
    const dockerInfo = ['docker', 'podman'].includes(cmdBase) ? extractDockerInner(args) : null;
    const outerArgs = dockerInfo ? args.slice(0, dockerInfo.outerEnd) : args;
    let weak = scanOuterWrapperArgs(serverName, outerArgs);

    if (dockerInfo) {
      const hasNetNone = outerArgs.some((a, i) => a === '--network=none' || a === '--net=none' || ((a === '--network' || a === '--net') && outerArgs[i + 1] === 'none'));
      const hasReadOnly = outerArgs.includes('--read-only');
      const hasCapDropAll = outerArgs.some((a, i) => a.toLowerCase() === '--cap-drop=all' || (a === '--cap-drop' && (outerArgs[i + 1] || '').toLowerCase() === 'all'));

      if (!hasNetNone) {
        weak = true;
        pushFinding({
          id: 'WEAK_SANDBOX_CONFIG',
          severity: 'HIGH',
          server: serverName,
          alreadyRedacted: true,
          message: `Container wrapper '${cmdBase}' is missing '--network=none'.`,
          remediation: 'Add --network=none unless outbound access to a specific allowlisted host is strictly required.',
        });
      }
      if (!hasReadOnly) {
        weak = true;
        pushFinding({
          id: 'WEAK_SANDBOX_CONFIG',
          severity: 'MEDIUM',
          server: serverName,
          alreadyRedacted: true,
          message: `Container wrapper '${cmdBase}' is missing '--read-only'.`,
          remediation: 'Add --read-only and mount writable scratch space via --tmpfs /tmp:rw,noexec,nosuid.',
        });
      }
      if (!hasCapDropAll) {
        weak = true;
        pushFinding({
          id: 'WEAK_SANDBOX_CONFIG',
          severity: 'HIGH',
          server: serverName,
          alreadyRedacted: true,
          message: `Container wrapper '${cmdBase}' is missing '--cap-drop=ALL'.`,
          remediation: 'Add --cap-drop=ALL and --security-opt=no-new-privileges:true.',
        });
      }

      // Flag --cap-add and seccomp=unconfined even when --cap-drop=ALL is present (outer flags only, before IMAGE)
      for (let i = 0; i < outerArgs.length; i += 1) {
        const a = outerArgs[i];
        const lower = a.toLowerCase();
        if (lower === '--cap-add' || lower.startsWith('--cap-add=')) {
          const nextArg = outerArgs[i + 1] || '';
          const capVal = lower.startsWith('--cap-add=')
            ? a.slice('--cap-add='.length)
            : (nextArg && !nextArg.startsWith('-') ? nextArg : '');
          if (lower === '--cap-add' && capVal) i += 1;
          weak = true;
          pushFinding({
            id: 'WEAK_SANDBOX_CONFIG',
            severity: 'HIGH',
            server: serverName,
            alreadyRedacted: true,
            message: `Container wrapper '${cmdBase}' re-enables Linux capability via '--cap-add=${redactDisplayValue(capVal || '<missing>')}' even when '--cap-drop=ALL' is present.`,
            remediation: 'Remove --cap-add unless a specific non-privileged capability is strictly required.',
          });
        } else if (lower === '--security-opt' && /^seccomp[=:]unconfined$/i.test(outerArgs[i + 1] || '')) {
          weak = true;
          pushFinding({
            id: 'WEAK_SANDBOX_CONFIG',
            severity: 'HIGH',
            server: serverName,
            alreadyRedacted: true,
            message: `Container wrapper '${cmdBase}' disables seccomp syscall filtering ('--security-opt ${redactDisplayValue(outerArgs[i + 1])}').`,
            remediation: 'Remove seccomp=unconfined and keep the default or stricter seccomp profile.',
          });
          i += 1;
        } else if (/^--security-opt=seccomp[=:]unconfined$/i.test(a) || /^seccomp[=:]unconfined$/i.test(a)) {
          weak = true;
          pushFinding({
            id: 'WEAK_SANDBOX_CONFIG',
            severity: 'HIGH',
            server: serverName,
            alreadyRedacted: true,
            message: `Container wrapper '${cmdBase}' disables seccomp syscall filtering ('${redactDisplayValue(a)}').`,
            remediation: 'Remove seccomp=unconfined and keep the default or stricter seccomp profile.',
          });
        }
      }

      // Parse -v / --volume / --mount (outer options only)
      for (let i = 0; i < outerArgs.length; i += 1) {
        const a = outerArgs[i];
        let hostPath = null;
        if (a === '-v' || a === '--volume') hostPath = parseDockerVolumeHostPath(outerArgs[i + 1]);
        else if (a.startsWith('--volume=')) hostPath = parseDockerVolumeHostPath(a.slice('--volume='.length));
        else if (a.startsWith('-v=')) hostPath = parseDockerVolumeHostPath(a.slice(3));
        else if (a === '--mount') hostPath = parseDockerMountHostPath(outerArgs[i + 1]);
        else if (a.startsWith('--mount=')) hostPath = parseDockerMountHostPath(a.slice('--mount='.length));

        if (hostPath) {
          const normHost = normalizeFsPath(hostPath);
          if (DOCKER_SOCK_RE.test(normHost)) {
            weak = true;
            pushFinding({
              id: 'WEAK_SANDBOX_CONFIG',
              severity: 'CRITICAL',
              server: serverName,
              alreadyRedacted: true,
              message: `Container wrapper mounts host container socket ('${redactDisplayValue(normHost)}'), granting full host escape.`,
              remediation: 'Never mount docker.sock or podman.sock into an MCP server container.',
            });
          } else if (isBroadFsRoot(normHost) || SENSITIVE_PATH_RE.test(normHost)) {
            weak = true;
            pushFinding({
              id: 'BROAD_FS_ROOT',
              severity: isCriticalFsRoot(normHost) || SENSITIVE_PATH_RE.test(normHost) ? 'CRITICAL' : 'HIGH',
              server: serverName,
              alreadyRedacted: true,
              message: `Container wrapper mounts overly broad or sensitive host path '${redactDisplayValue(normHost)}'.`,
              remediation: 'Bind-mount only the dedicated workspace subdirectory read-only (:ro).',
            });
          }
        }
      }

      const { image, innerCmd, innerArgs } = dockerInfo;
      if (!image || !/^.+@sha256:[a-f0-9]{64}$/.test(image)) {
        weak = true;
        pushFinding({
          id: 'UNPINNED_IMAGE_DIGEST',
          severity: 'MEDIUM',
          server: serverName,
          alreadyRedacted: true,
          message: image ? 'Container image lacks a full SHA-256 digest.' : 'Could not identify a container run image.',
          remediation: 'Pin container images by SHA-256 digest (image@sha256:...).',
        });
      }
      if (innerCmd) {
        if (innerCmd.startsWith('-')) {
          inspectArgsAndCommand(serverName, '', [innerCmd, ...innerArgs], 1);
        } else {
          inspectArgsAndCommand(serverName, innerCmd, innerArgs, 1);
        }
      }
    } else if (cmdBase === 'bwrap' || cmdBase === 'bubblewrap') {
      const ddIdx = args.indexOf('--');
      const wrapperArgs = ddIdx === -1 ? args : args.slice(0, ddIdx);
      const hasUnshareAll = wrapperArgs.includes('--unshare-all');
      const hasShareNet = wrapperArgs.includes('--share-net');
      const hasClearenv = wrapperArgs.includes('--clearenv');
      const hasNewSession = wrapperArgs.includes('--new-session');
      if (!hasUnshareAll) {
        weak = true;
        pushFinding({
          id: 'WEAK_SANDBOX_CONFIG',
          severity: 'HIGH',
          server: serverName,
          alreadyRedacted: true,
          message: "bubblewrap wrapper is missing '--unshare-all'.",
          remediation: 'Add --unshare-all (or explicit --unshare-net --unshare-pid --unshare-ipc --unshare-uts).',
        });
      }
      if (hasShareNet) {
        weak = true;
        pushFinding({
          id: 'WEAK_SANDBOX_CONFIG',
          severity: 'HIGH',
          server: serverName,
          alreadyRedacted: true,
          message: "bubblewrap wrapper includes '--share-net', re-enabling host network access even when '--unshare-all' is present.",
          remediation: 'Remove --share-net to keep the bubblewrap network namespace isolated.',
        });
      }
      if (!hasClearenv) {
        weak = true;
        pushFinding({
          id: 'WEAK_SANDBOX_CONFIG',
          severity: 'HIGH',
          server: serverName,
          alreadyRedacted: true,
          message: "bubblewrap wrapper is missing '--clearenv', inheriting ambient host secrets.",
          remediation: 'Add --clearenv and explicitly --setenv only non-sensitive required variables.',
        });
      }
      if (!hasNewSession) {
        pushFinding({
          id: 'WEAK_SANDBOX_CONFIG',
          severity: 'MEDIUM',
          server: serverName,
          alreadyRedacted: true,
          message: "bubblewrap wrapper is missing '--new-session' (TIOCSTI terminal escape hardening).",
          remediation: 'Add --new-session to isolate the controlling terminal.',
        });
      }
      const bwrapBindFlags = new Set([
        '--bind', '--bind-try', '--ro-bind', '--ro-bind-try', '--dev-bind', '--dev-bind-try',
      ]);
      for (let i = 0; i < wrapperArgs.length; i += 1) {
        const a = wrapperArgs[i];
        if (bwrapBindFlags.has(a)) {
          const src = wrapperArgs[i + 1];
          const normSrc = normalizeFsPath(src || '');
          const isSystemRo = (a === '--ro-bind' || a === '--ro-bind-try') && /^\/(usr|lib|lib64|bin|sbin|etc\/ssl)$/.test(normSrc);
          if (!isSystemRo && (DOCKER_SOCK_RE.test(normSrc) || SENSITIVE_PATH_RE.test(normSrc) || isBroadFsRoot(normSrc))) {
            weak = true;
            pushFinding({
              id: 'BROAD_FS_ROOT',
              severity: DOCKER_SOCK_RE.test(normSrc) || isCriticalFsRoot(normSrc) || SENSITIVE_PATH_RE.test(normSrc) ? 'CRITICAL' : 'HIGH',
              server: serverName,
              alreadyRedacted: true,
              message: `bubblewrap '${a}' exposes broad or sensitive host path '${redactDisplayValue(normSrc)}'.`,
              remediation: 'Bind only the dedicated project directory with --ro-bind.',
            });
          }
          i += 2;
        }
      }
      const { innerCmd, innerArgs } = extractBwrapInner(args);
      if (innerCmd) {
        if (innerCmd.startsWith('-')) {
          inspectArgsAndCommand(serverName, '', [innerCmd, ...innerArgs], 1);
        } else {
          inspectArgsAndCommand(serverName, innerCmd, innerArgs, 1);
        }
      }
    } else if (cmdBase === 'sandbox-exec') {
      const pIdx = args.indexOf('-p');
      const fIdx = args.indexOf('-f');
      let policy = pIdx === -1 ? null : args[pIdx + 1];
      if (fIdx !== -1) {
        policy = null;
        const file = args[fIdx + 1];
        if (file && (path.isAbsolute(file) || baseDir)) {
          try {
            const resolved = path.resolve(baseDir || '.', file);
            const st = fs.statSync(resolved);
            if (st.isFile() && st.size <= 262144) policy = fs.readFileSync(resolved, 'utf8');
          } catch {
            // Report incomplete inspection below, without exposing the path.
          }
        }
      }
      if (!policy?.trim() || (pIdx !== -1 && fIdx !== -1)) {
        weak = true;
        pushFinding({
          id: 'WEAK_SANDBOX_CONFIG',
          severity: 'HIGH',
          server: serverName,
          message: 'Unable to inspect a single nonempty sandbox-exec policy.',
          remediation: 'Provide one inline -p policy or a readable -f profile of at most 256 KiB.',
        });
      } else if (inspectSeatbeltPolicyText(serverName, policy, pIdx !== -1 ? 'inline -p' : 'file -f')) {
        weak = true;
      }
      const { innerCmd, innerArgs } = extractSandboxExecInner(args);
      if (innerCmd) {
        if (innerCmd.startsWith('-')) {
          inspectArgsAndCommand(serverName, '', [innerCmd, ...innerArgs], 1);
        } else {
          inspectArgsAndCommand(serverName, innerCmd, innerArgs, 1);
        }
      }
    } else if (cmdBase === 'systemd-run') {
      const propText = args.join(' ');
      if (!/PrivateNetwork\s*=\s*(yes|true|1)/i.test(propText)) {
        weak = true;
        pushFinding({
          id: 'WEAK_SANDBOX_CONFIG',
          severity: 'HIGH',
          server: serverName,
          alreadyRedacted: true,
          message: 'systemd-run wrapper is missing PrivateNetwork=yes.',
          remediation: 'Add -p PrivateNetwork=yes -p ProtectSystem=strict -p NoNewPrivileges=yes.',
        });
      }
      const { innerCmd, innerArgs } = extractAfterDoubleDash(args);
      if (innerCmd) {
        if (innerCmd.startsWith('-')) {
          inspectArgsAndCommand(serverName, '', [innerCmd, ...innerArgs], 1);
        } else {
          inspectArgsAndCommand(serverName, innerCmd, innerArgs, 1);
        }
      }
    } else {
      const hasDoubleDash = args.includes('--');
      const hasIsolationFlag = cmdBase === 'firejail'
        ? (args.some((a) => /^--net=none$/i.test(a) || a.startsWith('--profile')) && !args.includes('--noprofile'))
        : cmdBase === 'nsjail'
          ? (args.includes('--config') || args.includes('-C') || args.includes('--chroot'))
          : args.some((a) => /^--network=none$/i.test(a) || /^--net=none$/i.test(a));
      if (!hasDoubleDash || !hasIsolationFlag) {
        weak = true;
        pushFinding({
          id: 'WEAK_SANDBOX_CONFIG',
          severity: 'HIGH',
          server: serverName,
          alreadyRedacted: true,
          message: `Wrapper '${redactDisplayValue(cmdBase)}' is missing explicit '--' delimiter or required isolation flags.`,
          remediation: `Pass explicit isolation flags (e.g., network isolation/profile) and terminate wrapper args with '--'.`,
        });
      }
      const { innerCmd, innerArgs } = extractWrapperInnerFallback(args);
      if (innerCmd) {
        if (innerCmd.startsWith('-')) {
          inspectArgsAndCommand(serverName, '', [innerCmd, ...innerArgs], 1);
        } else {
          inspectArgsAndCommand(serverName, innerCmd, innerArgs, 1);
        }
      }
    }

    return { weak };
  }

  let localStdioCount = 0;
  let sandboxWrappedCount = 0;
  let weakSandboxCount = 0;
  const localStdioNames = [];
  const envPassSummary = [];

  for (const serverName of serverNames) {
    const def = servers[serverName];
    if (!isPlainObject(def)) {
      pushFinding({
        id: 'INVALID_SERVER_DEF',
        severity: 'HIGH',
        server: serverName,
        alreadyRedacted: true,
        message: 'Server definition must be a JSON object.',
        remediation: 'Replace with a valid stdio or remote MCP server object.',
      });
      continue;
    }

    const command = typeof def.command === 'string' ? def.command.trim() : '';
    const args = def.args ?? [];
    const url = typeof def.url === 'string' ? def.url.trim() : '';
    if ((!command && !url) || (command && url) ||
        (Object.hasOwn(def, 'args') && (!Array.isArray(def.args) || args.some((a) => typeof a !== 'string'))) ||
        ['env', 'headers'].some((k) => Object.hasOwn(def, k) && !isPlainObject(def[k]))) {
      throw new Error('Expected a command or URL, string array args and object env/headers.');
    }
    const unwrapped = unwrapEnvCommand(command, args);
    const cmdBase = baseCommandName(unwrapped.command);

    if (url) {
      const safeUrl = sanitizeUrlForDisplay(url);
      let parsedUrl;
      try { parsedUrl = new URL(url); } catch {
        throw new Error('Expected an absolute MCP server URL.');
      }
      const urlSecretHit = detectSecretInString(url);
      if (urlSecretHit) {
        pushFinding({
          id: 'SECRET_IN_URL',
          severity: 'CRITICAL',
          server: serverName,
          alreadyRedacted: true,
          message: `Credential detected in remote MCP URL (${urlSecretHit}; ${safeUrl}).`,
          remediation: 'Remove credentials from URLs (userinfo, path segments, and query strings) and use scoped runtime headers.',
        });
      } else if (parsedUrl?.username || parsedUrl?.password) {
        pushFinding({
          id: 'SECRET_IN_URL',
          severity: 'CRITICAL',
          server: serverName,
          alreadyRedacted: true,
          message: `Embedded userinfo detected in remote MCP URL (${safeUrl}).`,
          remediation: 'Remove userinfo from URLs and authenticate via short-lived scoped headers injected from a secret manager.',
        });
      }
      if (SENSITIVE_QUERY_PARAM_RE.test(decodeForScan(url))) {
        pushFinding({
          id: 'SECRET_IN_URL',
          severity: 'HIGH',
          server: serverName,
          alreadyRedacted: true,
          message: `Credential-like URL parameter detected in remote MCP URL (${safeUrl}).`,
          remediation: 'Move tokens out of URL query strings (which leak into access logs) into Authorization headers.',
        });
      }
      if (/^http:\/\//i.test(url) && !['localhost', '127.0.0.1', '[::1]'].includes(parsedUrl?.hostname)) {
        pushFinding({
          id: 'INSECURE_REMOTE_URL',
          severity: 'HIGH',
          server: serverName,
          alreadyRedacted: true,
          message: `Unencrypted remote MCP endpoint detected (${safeUrl}).`,
          remediation: 'Use HTTPS/TLS with short-lived scoped tokens; never pass secrets over plain HTTP.',
        });
      }
      if (parsedUrl?.hostname === '0.0.0.0') {
        pushFinding({
          id: 'WILDCARD_BIND',
          severity: 'HIGH',
          server: serverName,
          alreadyRedacted: true,
          message: 'Remote MCP URL binds or targets wildcard interface 0.0.0.0.',
          remediation: 'Bind local endpoints to 127.0.0.1 with explicit auth.',
        });
      }
    }

    // Scan headers for hardcoded secrets / Bearer / API keys
    if (isPlainObject(def.headers)) {
      for (const hKey of Object.keys(def.headers).sort()) {
        const rawHVal = typeof def.headers[hKey] === 'string' ? def.headers[hKey] : String(def.headers[hKey] ?? '');
        const trimmedHVal = rawHVal.trim();
        if (!trimmedHVal || isEnvPlaceholder(trimmedHVal)) {
          if (SENSITIVE_HEADER_KEY_RE.test(hKey)) {
            envPassSummary.push({ server: serverName, key: hKey, status: 'sensitive_header_placeholder' });
            pushFinding({
              id: 'SECRET_ENV_PASSTHROUGH',
              severity: 'MEDIUM',
              server: serverName,
              alreadyRedacted: true,
              message: `Sensitive header '${redactDisplayValue(hKey)}' configured with env placeholder (value redacted).`,
              remediation: 'Confirm the referenced credential is short-lived and scoped read-only.',
            });
          }
          continue;
        }
        const patHit = detectSecretInString(trimmedHVal);
        if (patHit) {
          pushFinding({
            id: 'SECRET_IN_HEADERS',
            severity: 'CRITICAL',
            server: serverName,
            alreadyRedacted: true,
            message: `Possible hardcoded credential in header '${redactDisplayValue(hKey)}' (${patHit}; value redacted).`,
            remediation: 'Rotate the credential immediately and replace with an env placeholder injected at runtime.',
          });
        } else if (SENSITIVE_HEADER_KEY_RE.test(hKey) && !PLACEHOLDER_VALUE_RE.test(trimmedHVal) && trimmedHVal.length >= 8) {
          pushFinding({
            id: 'SECRET_IN_HEADERS',
            severity: 'HIGH',
            server: serverName,
            alreadyRedacted: true,
            message: `Hardcoded credential literal in header '${redactDisplayValue(hKey)}' (value redacted).`,
            remediation: 'Replace literal header values with secret-manager-backed placeholders.',
          });
        }
      }
    }

    if (command) {
      localStdioCount += 1;
      localStdioNames.push(serverName);

      if (SANDBOX_WRAPPERS.has(cmdBase)) {
        const { weak } = inspectSandboxWrapper(serverName, cmdBase, unwrapped.args);
        if (weak) weakSandboxCount += 1;
        else sandboxWrappedCount += 1;
      } else {
        pushFinding({
          id: 'NO_SANDBOX_WRAPPER',
          severity: 'HIGH',
          server: serverName,
          alreadyRedacted: true,
          message: `Local stdio server invokes '${redactDisplayValue(cmdBase)}' directly without a Seatbelt/bwrap/Docker wrapper.`,
          remediation: 'Wrap the server in sandbox-exec (.sb), bubblewrap (--unshare-all --new-session --clearenv), or Docker (--network=none --read-only --cap-drop=ALL).',
        });
        inspectArgsAndCommand(serverName, command, args, 0);
      }

      // Check cwd if specified
      if (typeof def.cwd === 'string' && def.cwd.trim()) {
        const normCwd = normalizeFsPath(def.cwd);
        if (isBroadFsRoot(normCwd) || SENSITIVE_PATH_RE.test(normCwd)) {
          pushFinding({
            id: 'BROAD_FS_ROOT',
            severity: isCriticalFsRoot(normCwd) || SENSITIVE_PATH_RE.test(normCwd) ? 'CRITICAL' : 'HIGH',
            server: serverName,
            alreadyRedacted: true,
            message: `Working directory '${redactDisplayValue(normCwd)}' is overly broad or sensitive.`,
            remediation: 'Pin cwd to a dedicated non-sensitive workspace directory.',
          });
        }
        if (/(^|[/\\])\.\.([/\\]|$)/.test(def.cwd)) {
          pushFinding({
            id: 'SYMLINK_OR_TRAVERSAL',
            severity: 'HIGH',
            server: serverName,
            alreadyRedacted: true,
            message: `Working directory '${redactDisplayValue(def.cwd)}' contains path traversal '..'.`,
            remediation: 'Use a canonical absolute directory inside the allowed root.',
          });
        }
        const symlink = resolveMaybeSymlink(def.cwd.trim(), baseDir);
        if (symlink) {
          pushFinding({
            id: 'SYMLINK_OR_TRAVERSAL',
            severity: 'HIGH',
            server: serverName,
            alreadyRedacted: true,
            message: `Working directory '${redactDisplayValue(def.cwd)}' is a symlink pointing to '${redactDisplayValue(symlink.target)}'.`,
            remediation: 'Resolve symlinks before launch and verify containment.',
          });
        }
      }
    }

    // Check env secret passthrough & hardcoded literals
    if (isPlainObject(def.env)) {
      const envKeys = Object.keys(def.env).sort();
      for (const envKey of envKeys) {
        const rawVal = def.env[envKey];
        const strVal = typeof rawVal === 'string' ? rawVal : String(rawVal ?? '');
        const hit = looksHardcodedEnvSecret(envKey, strVal);
        if (hit) {
          envPassSummary.push({ server: serverName, key: envKey, status: 'hardcoded_secret' });
          pushFinding({
            id: 'SECRET_ENV_PASSTHROUGH',
            severity: hit.severity,
            server: serverName,
            alreadyRedacted: true,
            message: `Possible hardcoded credential in env.${redactDisplayValue(envKey)} (${hit.label}; value redacted).`,
            remediation: 'Rotate the credential immediately and inject a short-lived least-privilege token via secret manager.',
          });
        } else if (SENSITIVE_ENV_KEY_RE.test(envKey)) {
          envPassSummary.push({ server: serverName, key: envKey, status: 'sensitive_passthrough' });
          pushFinding({
            id: 'SECRET_ENV_PASSTHROUGH',
            severity: 'MEDIUM',
            server: serverName,
            alreadyRedacted: true,
            message: `Sensitive env key '${redactDisplayValue(envKey)}' passed through to server (value redacted).`,
            remediation: 'Verify this server truly needs this credential and scope it read-only/per-workspace.',
          });
        }
      }
    }
  }

  // Schema token bloat analysis
  const configMetrics = estimateTokens(config);
  const inlineTools = extractInlineTools(servers);
  const externalTools = options.schemaDoc == null ? [] : extractToolsFromSchemaDoc(options.schemaDoc);
  const allTools = [...inlineTools, ...externalTools];

  const toolBreakdown = [];
  let totalToolBytes = 0;
  let totalToolTokens = 0;
  let bloatedToolCount = 0;

  for (const { server, tool } of allTools) {
    const name = typeof tool.name === 'string' ? redactDisplayValue(tool.name) : '<unnamed>';
    const metrics = estimateTokens(tool);
    totalToolBytes += metrics.bytes;
    totalToolTokens += metrics.tokens;

    const descLen = typeof tool.description === 'string' ? tool.description.length : 0;
    const isBloated = metrics.tokens > PER_TOOL_BLOAT_TOKENS || descLen > LONG_DESCRIPTION_CHARS;
    if (isBloated) bloatedToolCount += 1;

    toolBreakdown.push({
      server: redactDisplayValue(server),
      name,
      bytes: metrics.bytes,
      estimatedTokens: metrics.tokens,
      descriptionChars: descLen,
      bloated: isBloated,
    });
  }

  toolBreakdown.sort((a, b) => b.estimatedTokens - a.estimatedTokens ||
    compareText(a.name, b.name) || compareText(a.server, b.server) ||
    b.bytes - a.bytes || b.descriptionChars - a.descriptionChars);

  if (totalToolTokens > maxTokens) {
    pushFinding({
      id: 'SCHEMA_TOKEN_BLOAT',
      severity: totalToolTokens > maxTokens * 2 ? 'HIGH' : 'MEDIUM',
      server: 'schemas',
      alreadyRedacted: true,
      message: `Estimated per-turn tool schema overhead is ${totalToolTokens} tokens (${totalToolBytes} bytes), exceeding budget ${maxTokens}. If sent every turn, that represents ${((totalToolTokens * 10000) / 1_000_000).toFixed(2)}M input tokens per 10k turns.`,
      remediation: 'Trim verbose descriptions, remove unused tools/enums, and split read-only vs write MCP profiles.',
    });
  }

  for (const tb of toolBreakdown) {
    if (tb.bloated) {
      pushFinding({
        id: 'TOOL_DESCRIPTION_BLOAT',
        severity: 'LOW',
        server: tb.server,
        alreadyRedacted: true,
        message: `Tool '${tb.name}' consumes ~${tb.estimatedTokens} tokens (${tb.bytes} bytes; description ${tb.descriptionChars} chars).`,
        remediation: 'Keep tool descriptions under 2 sentences and move detailed examples to resources/docs.',
      });
    }
  }

  findings.sort((a, b) => {
    const s = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (s !== 0) return s;
    return compareText(a.server, b.server) || compareText(a.id, b.id) || compareText(a.message, b.message);
  });

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;

  const hasHighOrCrit = counts.CRITICAL > 0 || counts.HIGH > 0;
  const hasStrictFail = hasHighOrCrit || counts.MEDIUM > 0 || bloatedToolCount > 0;
  const exitCode = strict ? (hasStrictFail ? 1 : 0) : (hasHighOrCrit ? 1 : 0);

  return {
    tool: 'analyze-mcp-config',
    version: '1.1.1',
    summary: {
      serverCount: serverNames.length,
      localStdioCount,
      sandboxWrappedCount,
      weakSandboxCount,
      unsandboxedLocalCount: localStdioCount - sandboxWrappedCount,
      toolCount: allTools.length,
      configBytes: configMetrics.bytes,
      estimatedConfigTokens: configMetrics.tokens,
      schemaBytes: totalToolBytes,
      estimatedPerTurnSchemaTokens: totalToolTokens,
      per10kTurnsMillionTokens: Number(((totalToolTokens * 10000) / 1_000_000).toFixed(2)),
      maxTokenBudget: maxTokens,
      bloatedToolCount,
      envKeysFlagged: envPassSummary.length,
      findingCounts: counts,
      totalFindings: findings.length,
      strictMode: strict,
      exitCode,
    },
    servers: serverNames.map((n) => redactDisplayValue(n)),
    tools: toolBreakdown,
    findings,
    sandboxStarters: generateSandboxSnippets(localStdioNames.length > 0 ? localStdioNames : serverNames),
  };
}

export function formatTextReport(report) {
  const s = report.summary;
  const lines = [
    `MCP Sandbox & Schema Token Audit (v${report.version})`,
    `================================================`,
    `Servers: ${s.serverCount} total | ${s.localStdioCount} local stdio | ${s.unsandboxedLocalCount} unprotected (${s.weakSandboxCount} weak wrapper)`,
    `Schemas: ${s.toolCount} tools | ${s.schemaBytes} bytes | ~${s.estimatedPerTurnSchemaTokens} tokens/turn (budget: ${s.maxTokenBudget})`,
    `Scale:   ~${s.per10kTurnsMillionTokens}M input tokens per 10,000 turns`,
    `Findings: CRITICAL=${s.findingCounts.CRITICAL} HIGH=${s.findingCounts.HIGH} MEDIUM=${s.findingCounts.MEDIUM} LOW=${s.findingCounts.LOW}`,
    `Result:  ${s.exitCode === 0 ? 'PASS' : 'FAIL'} (exit ${s.exitCode}${s.strictMode ? ', strict' : ''})`,
    '',
  ];

  if (report.findings.length === 0) {
    lines.push('No sandbox, secret-passthrough, or schema bloat findings detected.');
  } else {
    lines.push('Findings:');
    for (const f of report.findings) {
      lines.push(`  [${f.severity}] ${f.id} (${f.server}): ${f.message}`);
      lines.push(`    -> Fix: ${f.remediation}`);
    }
  }

  if (report.tools.length > 0) {
    lines.push('', 'Top Tool Schemas by Estimated Tokens:');
    for (const t of report.tools.slice(0, 10)) {
      lines.push(`  - ${t.server}/${t.name}: ~${t.estimatedTokens} tok (${t.bytes} B)${t.bloated ? ' [BLOAT]' : ''}`);
    }
  }

  lines.push(
    '',
    'Seatbelt Starter (macOS):',
    '----------------------------------',
    report.sandboxStarters.seatbelt,
    '',
    'bubblewrap Starter (Linux):',
    '------------------------------------',
    report.sandboxStarters.bubblewrap,
    '',
    'Docker Starter:',
    '------------------------',
    report.sandboxStarters.docker,
    '',
  );

  return lines.join('\n');
}

// Native filesystem errors include paths and JSON errors may include input excerpts.
function readJsonFailClosed(filePath, label) {
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch {
    throw new Error(`Unable to read ${label} ([REDACTED]).`);
  }
  if (!stat.isFile()) throw new Error(`${label} path is not a regular file.`);
  let raw;
  try {
    raw = new TextDecoder('utf-8', { fatal: true }).decode(fs.readFileSync(filePath));
  } catch {
    throw new Error(`Unable to read ${label} ([REDACTED]).`);
  }
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error(`Malformed JSON in ${label} (input redacted).`);
  }
}

export function parseCliArgs(argv) {
  const opts = {
    configPath: null,
    schemasPath: null,
    json: false,
    strict: false,
    maxTokens: DEFAULT_MAX_TOKENS,
    outSandbox: null,
    help: false,
  };

  let positionalOnly = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!positionalOnly && arg === '--') {
      positionalOnly = true;
    } else if (!positionalOnly && (arg === '--help' || arg === '-h')) {
      opts.help = true;
    } else if (!positionalOnly && arg === '--json') {
      opts.json = true;
    } else if (!positionalOnly && arg === '--strict') {
      opts.strict = true;
    } else if (!positionalOnly && /^--(?:schemas|out-sandbox|max-tokens)(?:=|$)/.test(arg)) {
      const eq = arg.indexOf('=');
      const flag = eq < 0 ? arg : arg.slice(0, eq);
      const value = eq < 0 ? argv[++i] : arg.slice(eq + 1);
      if (flag === '--max-tokens') {
        if (!/^[0-9]+$/.test(value) || !Number.isSafeInteger(Number(value)) || Number(value) <= 0) {
          throw new Error('--max-tokens requires a positive, safe decimal integer.');
        }
        opts.maxTokens = Number(value);
      } else {
        if (!value?.trim() || (eq < 0 && value.startsWith('-'))) {
          throw new Error(`${flag} requires a file path.`);
        }
        if (flag === '--schemas') opts.schemasPath = value;
        else opts.outSandbox = value;
      }
    } else if (!positionalOnly && arg.startsWith('-')) {
      throw new Error('Unknown option [REDACTED]. Use --help for supported options.');
    } else if (!opts.configPath && arg.trim()) {
      opts.configPath = arg;
    } else {
      throw new Error('Unexpected positional argument [REDACTED].');
    }
  }
  return opts;
}

export function runCli(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    return 2;
  }

  if (opts.help || !opts.configPath) {
    const usage = [
      'Usage: node analyze-mcp-config.mjs <path-to-.mcp.json> [options]',
      '',
      'Options:',
      '  --schemas <file>     Optional tool-schema JSON for per-turn token bloat report',
      '  --max-tokens <N>     Positive decimal schema token budget (default: 6000)',
      '  --strict             Fail (exit 1) on MEDIUM+ or bloated tool schemas',
      '  --json               Emit deterministic JSON report',
      '  --out-sandbox <file> Create a new macOS Seatbelt (.sb) starter profile',
      '  -h, --help           Show this help',
      '',
      'Exit codes: 0=pass, 1=policy findings, 2=input/parse error',
      '',
    ].join('\n');
    (opts.help ? process.stdout : process.stderr).write(usage);
    return opts.help ? 0 : 2;
  }

  try {
    const config = readJsonFailClosed(opts.configPath, 'MCP config');
    const schemaDoc = opts.schemasPath
      ? readJsonFailClosed(opts.schemasPath, 'tool schemas')
      : null;
    if (opts.schemasPath && !Array.isArray(schemaDoc) && !isPlainObject(schemaDoc)) {
      throw new Error('Tool schema JSON must be an array or object.');
    }
    const report = analyzeMcpConfig(config, {
      schemaDoc,
      maxTokens: opts.maxTokens,
      strict: opts.strict,
      baseDir: path.dirname(path.resolve(opts.configPath)),
    });

    if (opts.outSandbox) {
      try {
        fs.writeFileSync(opts.outSandbox, `${report.sandboxStarters.seatbelt}\n`, { flag: 'wx', mode: 0o600 });
      } catch {
        throw new Error('Unable to write sandbox profile ([REDACTED]). Choose a new writable path.');
      }
    }

    if (opts.json) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(formatTextReport(report));
    }
    return report.summary.exitCode;
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    return 2;
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  process.exitCode = runCli();
}
