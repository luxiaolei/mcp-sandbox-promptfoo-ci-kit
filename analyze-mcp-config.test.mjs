import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import {
  analyzeMcpConfig,
  estimateTokens,
  formatTextReport,
  generateSandboxSnippets,
  parseCliArgs,
  redactDisplayValue,
  sanitizeUrlForDisplay,
} from './analyze-mcp-config.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.join(__dirname, 'analyze-mcp-config.mjs');

function runCliSubprocess(args) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
  });
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(__dirname, '.mcp-audit-test-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('1. clean pinned sandboxed config passes with exit 0 and zero HIGH/CRITICAL findings', () => {
  const cleanConfig = {
    mcpServers: {
      'readonly-docs': {
        command: 'docker',
        args: [
          'run',
          '--rm',
          '-i',
          '--network=none',
          '--read-only',
          '--cap-drop=ALL',
          '-v',
          '/srv/docs-project:/workspace:ro',
          'ghcr.io/example-org/docs-mcp@sha256:' + 'a'.repeat(64),
        ],
        env: {
          DOC_MODE: 'readonly',
        },
      },
    },
  };

  const report = analyzeMcpConfig(cleanConfig, { strict: true });
  assert.equal(report.summary.serverCount, 1);
  assert.equal(report.summary.unsandboxedLocalCount, 0);
  assert.equal(report.summary.weakSandboxCount, 0);
  assert.equal(report.summary.findingCounts.CRITICAL, 0);
  assert.equal(report.summary.findingCounts.HIGH, 0);
  assert.equal(report.summary.findingCounts.MEDIUM, 0);
  assert.equal(report.summary.exitCode, 0);
});

test('2. unpinned npx -y and @latest trigger UNPINNED_NPX_EXEC and NO_SANDBOX_WRAPPER', () => {
  const cfg = {
    mcpServers: {
      fs: {
        command: 'npx',
        args: ['-y', '@modelcontextprotocol/server-filesystem@latest', '/srv/project'],
      },
    },
  };

  const report = analyzeMcpConfig(cfg);
  const ids = new Set(report.findings.map((f) => f.id));
  assert.ok(ids.has('UNPINNED_NPX_EXEC'));
  assert.ok(ids.has('NO_SANDBOX_WRAPPER'));
  assert.equal(report.summary.findingCounts.CRITICAL, 1);
  assert.equal(report.summary.exitCode, 1);

  const pinned = analyzeMcpConfig({
    mcpServers: {
      fs: {
        command: 'npx',
        args: ['@modelcontextprotocol/server-filesystem@1.4.2', '/srv/project'],
      },
    },
  });
  assert.equal(pinned.findings.some((f) => f.id === 'UNPINNED_NPX_EXEC'), false);
});

test('3. broad filesystem roots and normalized trailing slashes/env vars trigger BROAD_FS_ROOT (P1-1)', () => {
  const cfg = {
    mcpServers: {
      roots: {
        command: 'node',
        cwd: '/Users/alice/',
        args: [
          '/opt/server.js',
          '/',
          '/Users/',
          '/home/',
          '//etc//',
          '/root/',
          '$HOME/',
          '${HOME}/',
          '/Users/alice/.ssh/id_rsa',
        ],
      },
    },
  };
  const report = analyzeMcpConfig(cfg);
  const broad = report.findings.filter((f) => f.id === 'BROAD_FS_ROOT');
  assert.ok(broad.length >= 8, `expected >= 8 BROAD_FS_ROOT findings, got ${broad.length}`);
  assert.ok(broad.some((f) => f.severity === 'CRITICAL'));
});

test('4. symlink on disk and ../ path traversal trigger SYMLINK_OR_TRAVERSAL', () => {
  withTempDir((dir) => {
    const targetDir = path.join(dir, 'real-target');
    const linkPath = path.join(dir, 'sneaky-link');
    fs.mkdirSync(targetDir);
    fs.symlinkSync(targetDir, linkPath);

    const cfgPath = path.join(dir, '.mcp.json');
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        mcpServers: {
          fs: {
            command: 'bwrap',
            args: ['--unshare-all', '--clearenv', '--new-session', '--', 'node', linkPath, '../outside-root'],
          },
        },
      }),
    );

    const res = runCliSubprocess([cfgPath, '--json']);
    assert.equal(res.status, 1);
    const parsed = JSON.parse(res.stdout);
    const traversalFindings = parsed.findings.filter((f) => f.id === 'SYMLINK_OR_TRAVERSAL');
    assert.ok(traversalFindings.some((f) => f.message.includes('symlink')));
    assert.ok(traversalFindings.some((f) => f.message.includes('traversal')));
  });
});

test('5. malformed JSON, non-object root, and missing file fail closed with exit 2', () => {
  withTempDir((dir) => {
    const badJson = path.join(dir, 'bad.json');
    fs.writeFileSync(badJson, '{ "mcpServers": {');
    const r1 = runCliSubprocess([badJson]);
    assert.equal(r1.status, 2);
    assert.match(r1.stderr, /Malformed JSON/);

    const arrayJson = path.join(dir, 'array.json');
    fs.writeFileSync(arrayJson, '[]');
    const r2 = runCliSubprocess([arrayJson]);
    assert.equal(r2.status, 2);
    assert.match(r2.stderr, /must be a JSON object/);

    const r3 = runCliSubprocess([path.join(dir, 'does-not-exist.json')]);
    assert.equal(r3.status, 2);
    assert.match(r3.stderr, /Unable to read/);

    const r4 = runCliSubprocess([dir]);
    assert.equal(r4.status, 2);
    assert.match(r4.stderr, /not a regular file/);
  });
});

test('6. huge schema token bloat reports exact byte count and fails under --strict', () => {
  const bloatedDesc = 'Read records thoroughly with full verbose metadata. '.repeat(45);
  const schemaDoc = {
    tools: Array.from({ length: 12 }, (_, idx) => ({
      name: `tool_${idx}`,
      description: bloatedDesc,
      inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
    })),
  };
  const cfg = {
    mcpServers: {
      analytics: {
        command: 'docker',
        args: ['run', '--rm', '--network=none', '--read-only', '--cap-drop=ALL', 'img@sha256:' + 'a'.repeat(64)],
      },
    },
  };

  const report = analyzeMcpConfig(cfg, { schemaDoc, maxTokens: 2000, strict: true });
  assert.equal(report.summary.toolCount, 12);
  assert.equal(report.summary.bloatedToolCount, 12);
  assert.ok(report.summary.estimatedPerTurnSchemaTokens > 2000);
  assert.ok(report.findings.some((f) => f.id === 'SCHEMA_TOKEN_BLOAT'));
  assert.equal(report.summary.exitCode, 1);

  const relaxed = analyzeMcpConfig(cfg, { schemaDoc, maxTokens: 100000, strict: false });
  assert.equal(relaxed.summary.exitCode, 0);
  const strictLowOnly = analyzeMcpConfig(cfg, { schemaDoc, maxTokens: 100000, strict: true });
  assert.equal(strictLowOnly.summary.exitCode, 1);
});

test('7. [P0-1] zero-leak redaction across env, headers, https Basic Auth/query, and CLI args', () => {
  // Build fake secrets at runtime so static scanners do not trip on test source.
  const fakeOpenAiKey = ['sk', 'proj', 'TESTONLYSECRETVALUE9876543210'].join('-');
  const fakeGhPat = ['ghp', 'TESTONLYFAKEPAT1234567890'].join('_');
  const fakeBearer = ['Bearer', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.FAKESIG'].join(' ');
  const fakeBasicPass = 'SuperSecretBasicPass99';
  const fakeQueryToken = 'qtok_LIVE_DO_NOT_LEAK_4455';
  const fakeArgToken = 'argtok_NEVER_PRINT_8899';
  const fakeShortPass = 'pw123456'; // 8 chars -> P1-1 HIGH

  const cfg = {
    mcpServers: {
      remote: {
        url: `https://svc:${fakeBasicPass}@mcp.example.com/sse?api_key=${fakeQueryToken}`,
        headers: {
          Authorization: fakeBearer,
          'X-API-Key': '${SAFE_ENV_PLACEHOLDER}',
        },
      },
      api: {
        command: 'docker',
        args: [
          'run', '--rm', '--network=none', '--read-only', '--cap-drop=ALL',
          'ghcr.io/example/mcp@sha256:' + 'a'.repeat(64),
          `--token=${fakeArgToken}`,
        ],
        env: {
          OPENAI_API_KEY: fakeOpenAiKey,
          GITHUB_TOKEN: fakeGhPat,
          DB_PASSWORD: fakeShortPass,
          STRIPE_SECRET_KEY: '${STRIPE_SECRET_KEY}',
        },
      },
    },
  };

  const report = analyzeMcpConfig(cfg);
  const allOutput = JSON.stringify(report) + '\n' + formatTextReport(report);

  for (const leaked of [fakeOpenAiKey, fakeGhPat, 'FAKESIG', fakeBasicPass, fakeQueryToken, fakeArgToken, fakeShortPass]) {
    assert.equal(allOutput.includes(leaked), false, `secret leaked in output: ${leaked}`);
  }
  assert.ok(report.findings.some((f) => f.id === 'SECRET_IN_URL' && f.severity === 'CRITICAL'));
  assert.ok(report.findings.some((f) => f.id === 'SECRET_IN_URL' && f.severity === 'HIGH'));
  assert.ok(report.findings.some((f) => f.id === 'SECRET_IN_HEADERS' && f.severity === 'CRITICAL'));
  assert.ok(report.findings.some((f) => f.id === 'SECRET_IN_ARGS' && f.severity === 'HIGH'));
  assert.ok(report.findings.some((f) => f.id === 'SECRET_ENV_PASSTHROUGH' && f.message.includes('DB_PASSWORD') && f.severity === 'HIGH'));
  assert.equal(redactDisplayValue('https://u:p@host.example/x?token=abc').includes('abc'), false);
});

test('8. empty config succeeds cleanly with exit 0 and zero servers', () => {
  withTempDir((dir) => {
    for (const payload of [{}, { mcpServers: {} }]) {
      const cfgPath = path.join(dir, 'empty.json');
      fs.writeFileSync(cfgPath, JSON.stringify(payload));
      const res = runCliSubprocess([cfgPath, '--strict', '--json']);
      assert.equal(res.status, 0);
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.summary.serverCount, 0);
      assert.equal(parsed.summary.totalFindings, 0);
      assert.equal(parsed.summary.exitCode, 0);
    }
  });
});

test('9. deterministic exit codes and byte-identical JSON output across repeated runs', () => {
  const sampleCfg = path.join(__dirname, 'sample-mcp.json');
  const sampleSchemas = path.join(__dirname, 'sample-tool-schemas.json');

  const run1 = runCliSubprocess([sampleCfg, '--schemas', sampleSchemas, '--json']);
  const run2 = runCliSubprocess([sampleCfg, '--schemas', sampleSchemas, '--json']);
  assert.equal(run1.status, 1);
  assert.equal(run2.status, 1);
  assert.equal(run1.stdout, run2.stdout);
});

test('10. [P0-2] sandbox wrapper inspection catches docker.sock, /:/host, sandbox-exec allow default, weak bwrap & inner npx/flags', () => {
  const cfg = {
    mcpServers: {
      badDocker: {
        command: 'docker',
        args: [
          'run', '-v', '/:/host',
          '-v', '/var/run/docker.sock:/var/run/docker.sock',
          '--mount', 'type=bind,source=/Users/alice/.ssh,target=/ssh',
          'ghcr.io/example/tool:latest',
          'sh', '-c', 'npx -y @scope/pkg@latest --allow-all',
        ],
      },
      badSeatbelt: {
        command: 'sandbox-exec',
        args: ['-p', '(version 1)(allow default)(allow network-outbound)', 'node', 'srv.js'],
      },
      badBwrap: {
        command: 'bwrap',
        args: ['--bind', '/Users/bob', '/bob', '--', 'npx', '-yq', 'unpinned-pkg'],
      },
    },
  };

  const report = analyzeMcpConfig(cfg);
  assert.equal(report.summary.weakSandboxCount, 3);
  assert.equal(report.summary.exitCode, 1);
  assert.ok(report.findings.some((f) => f.server === 'badDocker' && f.message.includes('docker.sock') && f.severity === 'CRITICAL'));
  assert.ok(report.findings.some((f) => f.server === 'badDocker' && f.id === 'BROAD_FS_ROOT'));
  assert.ok(report.findings.some((f) => f.server === 'badDocker' && f.message.includes('--network=none')));
  assert.ok(report.findings.some((f) => f.server === 'badDocker' && f.message.includes('--cap-drop=ALL')));
  assert.ok(report.findings.some((f) => f.server === 'badDocker' && f.id === 'UNPINNED_IMAGE_DIGEST'));
  assert.ok(report.findings.some((f) => f.server === 'badDocker' && f.id === 'UNPINNED_NPX_EXEC'));
  assert.ok(report.findings.some((f) => f.server === 'badDocker' && f.id === 'PERMISSIVE_FLAG'));
  assert.ok(report.findings.some((f) => f.server === 'badSeatbelt' && f.message.includes('(allow default)') && f.severity === 'CRITICAL'));
  assert.ok(report.findings.some((f) => f.server === 'badBwrap' && f.message.includes('--unshare-all')));
  assert.ok(report.findings.some((f) => f.server === 'badBwrap' && f.message.includes('--clearenv')));
  assert.ok(report.findings.some((f) => f.server === 'badBwrap' && f.message.includes('--new-session')));
  assert.ok(report.findings.some((f) => f.server === 'badBwrap' && f.id === 'UNPINNED_NPX_EXEC'));
});

test('11. [P1-1] npx --cache skip, -yq, --yes=true, npm exec, pnpm dlx, yarn dlx, bunx, and /usr/bin/env unwrapped', () => {
  const cases = [
    { name: 'npxCache', command: 'npx', args: ['--cache', '/tmp/npm-cache', '--yes=true', '@scope/pkg'] },
    { name: 'envNpx', command: '/usr/bin/env', args: ['-i', 'FOO=1', 'npx', '-yq', 'bare-mcp'] },
    { name: 'npmExec', command: 'npm', args: ['exec', '--yes', '@scope/server'] },
    { name: 'pnpmDlx', command: 'pnpm', args: ['dlx', '@scope/server@latest'] },
    { name: 'yarnDlx', command: 'yarn', args: ['dlx', 'some-mcp'] },
    { name: 'bunx', command: 'bunx', args: ['some-mcp'] },
  ];
  const servers = {};
  for (const c of cases) servers[c.name] = { command: c.command, args: c.args };
  const report = analyzeMcpConfig({ mcpServers: servers });
  for (const c of cases) {
    assert.ok(
      report.findings.some((f) => f.server === c.name && f.id === 'UNPINNED_NPX_EXEC'),
      `expected UNPINNED_NPX_EXEC for ${c.name}`,
    );
  }
});

test('12. property test: token estimator is monotonic and matches UTF-8 byte floor', () => {
  const baseCfg = { mcpServers: {} };
  let prevTotal = 0;
  const tools = [];
  for (let i = 1; i <= 40; i += 1) {
    const t = {
      name: `fn_${i}`,
      description: 'x'.repeat(i * 13),
      inputSchema: { type: 'object', properties: { p: { type: 'string' } } },
    };
    const m = estimateTokens(t);
    assert.equal(m.bytes, Buffer.byteLength(JSON.stringify(t), 'utf8'));
    assert.equal(m.tokens, Math.ceil(m.bytes / 4));
    tools.push(t);

    const report = analyzeMcpConfig(baseCfg, { schemaDoc: { tools }, maxTokens: 999999 });
    assert.ok(report.summary.estimatedPerTurnSchemaTokens >= prevTotal);
    prevTotal = report.summary.estimatedPerTurnSchemaTokens;
  }
});

test('13. [P0-3] hardened Seatbelt, bwrap, and Docker starters enforce read-only WORKDIR and deny rules', () => {
  const starters = generateSandboxSnippets(['alpha-server', 'beta;inject']);
  assert.match(starters.seatbelt, /\(deny default\)/);
  assert.match(starters.seatbelt, /\(deny network-inbound\)/);
  assert.match(starters.seatbelt, /\(deny network-bind\)/);
  assert.match(starters.seatbelt, /\(deny network-outbound\)/);
  assert.match(starters.seatbelt, /\(allow file-read-metadata\)/);
  assert.match(starters.seatbelt, /\(allow file-read\* \(subpath \(param "WORKDIR"\)\)\)/);
  assert.equal(/\(allow file-read\* file-write\* \(subpath \(param "WORKDIR"\)\)\)/.test(starters.seatbelt), false);
  assert.match(starters.seatbelt, /\(allow file-read\* file-write\* \(subpath \(param "TMPDIR"\)\)\)/);
  assert.match(starters.seatbelt, /\(subpath "\/usr\/local"\)/);
  assert.match(starters.seatbelt, /\(allow file-write\* \(literal "\/dev\/null"\)\)/);
  assert.match(starters.seatbelt, /-D TMPDIR=\/private\/tmp\/mcp-work/);
  assert.match(starters.seatbelt, /\\\.env/);
  assert.match(starters.seatbelt, /\\\.git\/hooks/);
  assert.equal(starters.seatbelt.includes('beta;inject'), false);
  assert.match(starters.bubblewrap, /--unshare-all/);
  assert.match(starters.bubblewrap, /--new-session/);
  assert.match(starters.bubblewrap, /--clearenv/);
  assert.match(starters.bubblewrap, /--ro-bind-try \/lib64 \/lib64/);
  assert.match(starters.docker, /--network=none/);
  assert.match(starters.docker, /--cap-drop=ALL/);
  assert.match(starters.docker, /--read-only/);
});

test('14. [P0-1] CLI stderr error messages never echo raw secret-like file paths/flags', () => {
  const fakeKey = ['sk', 'proj', 'STDERRTESTSECRETVALUE12345678'].join('-');
  const res = runCliSubprocess([`--unknown=${fakeKey}`]);
  assert.equal(res.status, 2);
  assert.equal(res.stderr.includes(fakeKey), false, 'secret leaked in stderr');
});

test('15. [R2 PoC-A1a & PoC-A1b] URL path secret redaction & HTTPS TLS URL secret scan', () => {
  const fakePathKey = ['sk', 'proj', 'PATHTOKENSECRETVALUE99887766'].join('-');
  const fakeHttpsKey = ['ghp', 'TLSURLSECRETVALUE112233445566'].join('_');
  const cfg = {
    mcpServers: {
      httpPathLeak: {
        url: `http://mcp.internal.example/sse/${fakePathKey}`,
      },
      httpsPathLeak: {
        url: `https://mcp.example.com/v1/${fakeHttpsKey}/events`,
      },
    },
  };

  const report = analyzeMcpConfig(cfg);
  const allOut = JSON.stringify(report) + '\n' + formatTextReport(report);
  assert.equal(allOut.includes(fakePathKey), false, 'PoC-A1a: token leaked from HTTP URL path');
  assert.equal(allOut.includes(fakeHttpsKey), false, 'PoC-A1b: token leaked from HTTPS URL path');
  assert.ok(report.findings.some((f) => f.server === 'httpPathLeak' && f.id === 'SECRET_IN_URL' && f.severity === 'CRITICAL'));
  assert.ok(report.findings.some((f) => f.server === 'httpsPathLeak' && f.id === 'SECRET_IN_URL' && f.severity === 'CRITICAL'));
});

test('16. [R2 PoC-B1] outer wrapper flags (--privileged, --network=host, --noprofile, --pid=host), -e/-D secrets & -D WORKDIR=<broad>', () => {
  const fakeEnvSecret = ['sk', 'proj', 'WRAPPERENVSECRETVALUE55443322'].join('-');
  const fakePass = 'wrapperPw9';
  const cfg = {
    mcpServers: {
      dockerHost: {
        command: 'docker',
        args: [
          'run', '--privileged', '--network=host', '--pid=host',
          '-e', `OPENAI_API_KEY=${fakeEnvSecret}`,
          '--env', `DB_PASSWORD=${fakePass}`,
          'ghcr.io/example/mcp@sha256:' + 'a'.repeat(64),
        ],
      },
      sbBroad: {
        command: 'sandbox-exec',
        args: ['-f', 'profile.sb', '-D', 'WORKDIR=/Users/alice/', 'node', 'server.js'],
      },
      fjNoProfile: {
        command: 'firejail',
        args: ['--noprofile', '--', 'node', 'server.js'],
      },
    },
  };

  const report = analyzeMcpConfig(cfg);
  const allOut = JSON.stringify(report) + '\n' + formatTextReport(report);
  assert.equal(allOut.includes(fakeEnvSecret), false, 'wrapper -e secret leaked');
  assert.equal(allOut.includes(fakePass), false, 'wrapper --env password leaked');
  assert.ok(report.findings.some((f) => f.server === 'dockerHost' && f.message.includes('--privileged')));
  assert.ok(report.findings.some((f) => f.server === 'dockerHost' && f.message.includes('--network=host')));
  assert.ok(report.findings.some((f) => f.server === 'dockerHost' && f.message.includes('--pid=host')));
  assert.ok(report.findings.some((f) => f.server === 'dockerHost' && f.id === 'SECRET_IN_ARGS' && f.severity === 'CRITICAL'));
  assert.ok(report.findings.some((f) => f.server === 'dockerHost' && f.id === 'SECRET_IN_ARGS' && f.severity === 'HIGH'));
  assert.ok(report.findings.some((f) => f.server === 'sbBroad' && f.id === 'BROAD_FS_ROOT'));
  assert.ok(report.findings.some((f) => f.server === 'fjNoProfile' && f.message.includes('--noprofile')));
});

test('17. [R2 PoC-B2 & PoC-B3] bwrap/firejail/nsjail/runsc without -- still caught & inner npx scanned', () => {
  const cfg = {
    mcpServers: {
      bwrapNoDash: {
        command: 'bwrap',
        args: [
          '--unshare-all', '--clearenv', '--new-session',
          '--ro-bind', '/usr', '/usr',
          '--chdir', '/workspace',
          'npx', '-y', '@scope/pkg@latest',
        ],
      },
      firejailBare: {
        command: 'firejail',
        args: ['npx', '-y', 'bad-mcp'],
      },
      nsjailBare: {
        command: 'nsjail',
        args: ['node', 'srv.js'],
      },
      runscBare: {
        command: 'runsc',
        args: ['npx', 'unpinned-mcp'],
      },
    },
  };

  const report = analyzeMcpConfig(cfg);
  assert.ok(report.findings.some((f) => f.server === 'bwrapNoDash' && f.id === 'UNPINNED_NPX_EXEC'));
  assert.ok(report.findings.some((f) => f.server === 'firejailBare' && f.id === 'WEAK_SANDBOX_CONFIG'));
  assert.ok(report.findings.some((f) => f.server === 'firejailBare' && f.id === 'UNPINNED_NPX_EXEC'));
  assert.ok(report.findings.some((f) => f.server === 'nsjailBare' && f.id === 'WEAK_SANDBOX_CONFIG'));
  assert.ok(report.findings.some((f) => f.server === 'runscBare' && f.id === 'WEAK_SANDBOX_CONFIG'));
  assert.ok(report.findings.some((f) => f.server === 'runscBare' && f.id === 'UNPINNED_NPX_EXEC'));
});

test('18. [R2 PoC-B4] sandbox-exec -f <profile> reads profile relative to baseDir and flags (allow default)/network/write', () => {
  withTempDir((dir) => {
    const profPath = path.join(dir, 'weak.sb');
    fs.writeFileSync(
      profPath,
      '(version 1)\n(allow default)\n(allow network-outbound)\n(allow file-write* (subpath "/"))\n',
      'utf8',
    );
    const cfgPath = path.join(dir, '.mcp.json');
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        mcpServers: {
          weakProf: {
            command: 'sandbox-exec',
            args: ['-f', 'weak.sb', 'node', 'server.js'],
          },
        },
      }),
    );

    const res = runCliSubprocess([cfgPath, '--json']);
    assert.equal(res.status, 1);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.summary.weakSandboxCount, 1);
    assert.ok(parsed.findings.some((f) => f.server === 'weakProf' && f.message.includes('(allow default)') && f.severity === 'CRITICAL'));
    assert.ok(parsed.findings.some((f) => f.server === 'weakProf' && f.message.includes('network')));
    assert.ok(parsed.findings.some((f) => f.server === 'weakProf' && f.message.includes('file writes')));
  });
});

test('19. [DEC-144 P2-1a] bwrap --bind-try/--ro-bind-try/--dev-bind-try and contradictory --share-net with --unshare-all', () => {
  const cfg = {
    mcpServers: {
      bindTryBroad: {
        command: 'bwrap',
        args: ['--unshare-all', '--clearenv', '--new-session', '--bind-try', '/Users/alice', '/alice', '--', 'node', 'srv.js'],
      },
      roBindTrySensitive: {
        command: 'bwrap',
        args: ['--unshare-all', '--clearenv', '--new-session', '--ro-bind-try', '/Users/alice/.ssh', '/ssh', '--', 'node', 'srv.js'],
      },
      devBindTryRoot: {
        command: 'bwrap',
        args: ['--unshare-all', '--clearenv', '--new-session', '--dev-bind-try', '/', '/host', '--', 'node', 'srv.js'],
      },
      shareNetContradiction: {
        command: 'bwrap',
        args: ['--unshare-all', '--clearenv', '--new-session', '--share-net', '--ro-bind-try', '/lib64', '/lib64', '--', 'node', 'srv.js'],
      },
      cleanTryAndInnerArg: {
        command: 'bwrap',
        args: ['--unshare-all', '--clearenv', '--new-session', '--ro-bind-try', '/lib64', '/lib64', '--ro-bind', '/srv/docs', '/workspace', '--', 'node', 'srv.js', '--share-net'],
      },
    },
  };

  const report = analyzeMcpConfig(cfg);
  assert.equal(report.version, '1.1.1');
  assert.equal(report.summary.weakSandboxCount, 4);
  assert.equal(report.summary.exitCode, 1);

  assert.ok(report.findings.some((f) => f.server === 'bindTryBroad' && f.id === 'BROAD_FS_ROOT' && f.severity === 'HIGH' && f.message.includes('--bind-try')));
  assert.ok(report.findings.some((f) => f.server === 'roBindTrySensitive' && f.id === 'BROAD_FS_ROOT' && f.severity === 'CRITICAL' && f.message.includes('--ro-bind-try')));
  assert.ok(report.findings.some((f) => f.server === 'devBindTryRoot' && f.id === 'BROAD_FS_ROOT' && f.severity === 'CRITICAL' && f.message.includes('--dev-bind-try')));
  assert.ok(report.findings.some((f) => f.server === 'shareNetContradiction' && f.id === 'WEAK_SANDBOX_CONFIG' && f.severity === 'HIGH' && f.message.includes('--share-net')));
  assert.equal(report.findings.some((f) => f.server === 'cleanTryAndInnerArg' && (f.id === 'BROAD_FS_ROOT' || f.id === 'WEAK_SANDBOX_CONFIG')), false);
});

test('20. [DEC-144 P2-1b] docker and podman flag --cap-add and seccomp=unconfined even when --cap-drop=ALL is present', () => {
  const variants = [
    ['--cap-add', 'SYS_ADMIN'],
    ['--cap-add=NET_ADMIN'],
    ['--security-opt', 'seccomp=unconfined'],
    ['--security-opt=seccomp=unconfined'],
    ['--security-opt', 'seccomp:unconfined'],
    ['seccomp=unconfined'],
  ];

  for (const runtime of ['docker', 'podman']) {
    for (const [idx, extra] of variants.entries()) {
      const serverName = `${runtime}_${idx}`;
      const report = analyzeMcpConfig({
        mcpServers: {
          [serverName]: {
            command: runtime,
            args: [
              'run', '--rm', '-i',
              '--network=none', '--read-only', '--cap-drop=ALL',
              ...extra,
              '-v', '/srv/docs:/workspace:ro',
              'ghcr.io/example/mcp@sha256:' + 'a'.repeat(64),
            ],
          },
        },
      });
      assert.equal(report.summary.weakSandboxCount, 1, `expected weak sandbox for ${runtime} ${extra.join(' ')}`);
      assert.equal(report.summary.exitCode, 1, `expected exit 1 for ${runtime} ${extra.join(' ')}`);
      const weakHigh = report.findings.filter((f) => f.server === serverName && f.id === 'WEAK_SANDBOX_CONFIG' && f.severity === 'HIGH');
      assert.equal(weakHigh.length, 1, `expected exactly 1 HIGH WEAK_SANDBOX_CONFIG for ${runtime} ${extra.join(' ')}, got ${weakHigh.length}`);
    }
  }
});

test('21. [DEC-144 P2-1c] Seatbelt wildcard (allow network*) flagged in inline -p and -f profile', () => {
  withTempDir((dir) => {
    const wildcardProf = path.join(dir, 'wildcard.sb');
    fs.writeFileSync(wildcardProf, '(version 1)\n(deny default)\n(allow network*)\n', 'utf8');
    const denyProf = path.join(dir, 'deny.sb');
    fs.writeFileSync(denyProf, '(version 1)\n(deny default)\n(deny network-inbound)\n(deny network-bind)\n(deny network-outbound)\n', 'utf8');

    const report = analyzeMcpConfig(
      {
        mcpServers: {
          inlineWildcard: {
            command: 'sandbox-exec',
            args: ['-p', '(version 1)(deny default)(allow network*)', 'node', 'srv.js'],
          },
          fileWildcard: {
            command: 'sandbox-exec',
            args: ['-f', 'wildcard.sb', 'node', 'srv.js'],
          },
          inlineBareNetwork: {
            command: 'sandbox-exec',
            args: ['-p', '(version 1)(deny default)(allow network)', 'node', 'srv.js'],
          },
          fileDenyOnly: {
            command: 'sandbox-exec',
            args: ['-f', 'deny.sb', 'node', 'srv.js'],
          },
        },
      },
      { baseDir: dir },
    );

    assert.equal(report.summary.weakSandboxCount, 3);
    assert.ok(report.findings.some((f) => f.server === 'inlineWildcard' && f.id === 'WEAK_SANDBOX_CONFIG' && f.severity === 'HIGH' && f.message.includes('network')));
    assert.ok(report.findings.some((f) => f.server === 'fileWildcard' && f.id === 'WEAK_SANDBOX_CONFIG' && f.severity === 'HIGH' && f.message.includes('network')));
    assert.ok(report.findings.some((f) => f.server === 'inlineBareNetwork' && f.id === 'WEAK_SANDBOX_CONFIG' && f.severity === 'HIGH' && f.message.includes('network')));
    assert.equal(report.findings.some((f) => f.server === 'fileDenyOnly' && f.id === 'WEAK_SANDBOX_CONFIG'), false);
  });
});

test('22. [DEC-144 P2-1d] server object keys with secrets are redacted before sanitizeIdentifier in reports and starters', () => {
  const fakeOpenAiKey = ['sk', 'proj', 'SERVERNAMEKEYSECRET99887766'].join('-');
  const fakeUrlPass = 'ServerKeyBasicPass42';
  const urlServerKey = `https://svc:${fakeUrlPass}@mcp.example.com/sse`;

  const report = analyzeMcpConfig({
    mcpServers: {
      [fakeOpenAiKey]: {
        command: 'node',
        args: ['/srv/app/server.js'],
      },
      [urlServerKey]: {
        url: 'https://mcp.example.com/sse',
      },
    },
  });

  const directSnippets = generateSandboxSnippets([fakeOpenAiKey, urlServerKey, 'beta;inject']);
  const combined = [
    JSON.stringify(report),
    formatTextReport(report),
    directSnippets.seatbelt,
    directSnippets.bubblewrap,
    directSnippets.docker,
  ].join('\n');

  assert.equal(combined.includes(fakeOpenAiKey), false, 'OpenAI-style key leaked from server name');
  assert.equal(combined.includes('SERVERNAMEKEYSECRET99887766'), false, 'secret fragment leaked from server name');
  assert.equal(combined.includes(fakeUrlPass), false, 'Basic Auth password leaked from server name');
  assert.equal(directSnippets.seatbelt.includes('beta;inject'), false);
  assert.equal(directSnippets.seatbelt.includes('beta_inject'), true);
});

test('23. [P2-B2] Seatbelt ignores SBPL comments while catching filtered/multi-op network rules, and Docker stops outer cap scan at IMAGE', () => {
  withTempDir((dir) => {
    const commentedProf = path.join(dir, 'commented.sb');
    fs.writeFileSync(
      commentedProf,
      '(version 1)\n(deny default)\n;; (allow default)\n;; (allow network*)\n(deny network-inbound)\n(deny network-outbound)\n',
      'utf8',
    );
    const filteredWildcard = path.join(dir, 'filtered.sb');
    fs.writeFileSync(
      filteredWildcard,
      '(version 1)\n(deny default)\n(allow network* (remote ip "localhost:8080"))\n',
      'utf8',
    );

    const report = analyzeMcpConfig(
      {
        mcpServers: {
          commentedOnly: {
            command: 'sandbox-exec',
            args: ['-f', 'commented.sb', 'node', 'srv.js'],
          },
          filteredNet: {
            command: 'sandbox-exec',
            args: ['-f', 'filtered.sb', 'node', 'srv.js'],
          },
          multiOpNet: {
            command: 'sandbox-exec',
            args: ['-p', '(version 1)(deny default)(allow process-fork network*)', 'node', 'srv.js'],
          },
          dockerInnerCapArg: {
            command: 'docker',
            args: [
              'run', '--rm', '-i', '--network=none', '--read-only', '--cap-drop=ALL',
              '-v', '/srv/docs:/workspace:ro',
              'ghcr.io/example/mcp@sha256:' + 'a'.repeat(64),
              'node', 'srv.js', '--cap-add=foo', 'seccomp=unconfined',
            ],
          },
        },
      },
      { baseDir: dir },
    );

    assert.equal(report.findings.some((f) => f.server === 'commentedOnly' && f.id === 'WEAK_SANDBOX_CONFIG'), false);
    assert.equal(report.findings.some((f) => f.server === 'filteredNet' && f.id === 'WEAK_SANDBOX_CONFIG' && f.severity === 'HIGH'), true);
    assert.equal(report.findings.some((f) => f.server === 'multiOpNet' && f.id === 'WEAK_SANDBOX_CONFIG' && f.severity === 'HIGH'), true);
    assert.equal(report.findings.some((f) => f.server === 'dockerInnerCapArg' && f.id === 'WEAK_SANDBOX_CONFIG'), false);
  });
});

function auditCommand(command, args, options) {
  return analyzeMcpConfig({ mcpServers: { demo: { command, args } } }, options);
}

function hasFinding(report, id) {
  return report.findings.some((f) => f.id === id);
}

test('CLI accepts safe positive decimal budgets and rejects missing option values', () => {
  for (const invalid of ['', ' ', '0', '-1', '1.5', '0x10', '1e3', ' 4', '4 ', '+1', 'NaN',
    'Infinity', '9007199254740992', '9'.repeat(500), '--json']) {
    assert.throws(() => parseCliArgs(['--max-tokens', invalid]), /--max-tokens/);
    assert.throws(() => parseCliArgs(['--max-tokens=' + invalid]), /--max-tokens/);
  }
  for (const flag of ['--max-tokens', '--schemas', '--out-sandbox']) {
    assert.throws(() => parseCliArgs(['cfg.json', flag]));
    assert.throws(() => parseCliArgs(['cfg.json', flag, '--json']));
    assert.throws(() => parseCliArgs([flag + '=']));
  }
  assert.equal(parseCliArgs(['--max-tokens', '9007199254740991']).maxTokens, Number.MAX_SAFE_INTEGER);
  const parsed = parseCliArgs(['--schemas=tools.json', '--max-tokens=100', '--', '-demo.json']);
  assert.equal(parsed.configPath, '-demo.json');
  assert.equal(parsed.schemasPath, 'tools.json');
  assert.equal(parsed.maxTokens, 100);
  assert.equal(runCliSubprocess(['sample-mcp.json', '--max-tokens', '1e3']).status, 2);
});

test('CLI errors omit argument values, paths and malformed input excerpts', () => {
  withTempDir((dir) => {
    const marker = 'synthetic-private-marker';
    const bad = path.join(dir, marker + '.json');
    fs.writeFileSync(bad, marker + ' is not JSON');
    for (const args of [[bad], [bad + '.missing'], ['--unknown=' + marker],
      ['--max-tokens', marker], ['sample-mcp.json', marker],
      ['sample-mcp.json', '--out-sandbox', path.join(bad, 'bad.sb')]]) {
      const result = runCliSubprocess(args);
      assert.equal(result.status, 2);
      assert.equal(result.stdout, '');
      assert.doesNotMatch(result.stderr, /synthetic-private-marker/);
    }
    fs.writeFileSync(bad, 'null');
    assert.equal(runCliSubprocess(['sample-mcp.json', '--schemas', bad]).status, 2);
  });
});

test('deep compact schemas count UTF-8 bytes without exhausting the call stack', () => {
  const depth = 12000;
  const json = '{"name":"深🧪","inputSchema":' + '{"items":['.repeat(depth) +
    '{"__proto__":true,"constructor":"é"}' + ']}'.repeat(depth) + '}';
  const tool = JSON.parse(json);
  const bytes = Buffer.byteLength(json);
  assert.deepEqual(estimateTokens(tool), { bytes, chars: json.length, tokens: Math.ceil(bytes / 4) });
  const report = analyzeMcpConfig({}, { schemaDoc: [tool], strict: true });
  assert.equal(report.summary.schemaBytes, bytes);
  assert.equal(report.summary.exitCode, 1);
});

test('property: tied Unicode tool names and prototype keys are stable across input permutations', () => {
  const entries = ['constructor', '__proto__', 'toString', 'ä', 'a', '漢'].map((key) =>
    [key, { command: 'node', tools: [{ name: '🧪' }, { name: 'a' }] }]);
  const audit = () => analyzeMcpConfig({ servers: Object.fromEntries(entries) }, {
    schemaDoc: Object.fromEntries(entries.map(([key]) => [key, [{ name: '🧪' }]])),
  });
  const baseline = audit();
  assert.equal(baseline.summary.serverCount, entries.length);
  assert.equal(baseline.summary.toolCount, entries.length * 3);
  assert.ok(baseline.servers.includes('__proto__'));
  assert.deepEqual(baseline.tools.filter((t) => t.name === 'a').map((t) => t.server), baseline.servers);
  for (let i = 0; i < entries.length; i += 1) {
    entries.push(entries.shift());
    assert.equal(JSON.stringify(audit()), JSON.stringify(baseline));
  }
});

test('property: compact Unicode schema estimates match JSON serialization byte for byte', () => {
  const alphabet = ['\u0000', 'é', '漢', '🧪', '"', '\\', '\ud800', 'e\u0301'];
  let str = '';
  for (let i = 0; i < 100; i += 1) {
    str += alphabet[(i * 7) % alphabet.length];
    const obj = { name: str, inputSchema: { [str]: [str, null, true, -i] } };
    for (const value of [str, obj]) {
      const serialized = typeof value === 'string' ? value : JSON.stringify(value);
      const bytes = Buffer.byteLength(serialized);
      assert.deepEqual(estimateTokens(value), { bytes, chars: serialized.length, tokens: Math.ceil(bytes / 4) });
    }
  }
});


test('registry and Python runners distinguish package selectors, options and commands', () => {
  const pinned = [
    ['npx', '--cache', '/tmp/cache', '-p@org/tool@1.2.3', '--', 'tool'],
    ['npx', '--yes=false', '--package=tool@1.2.3-rc.1+build.2', 'tool'],
    ['npm', '--registry', 'https://registry.invalid', 'exec', '--package', 'tool@1.2.3', '--', 'tool'],
    ['npm', 'exec', '-w', 'example', '--', 'tool@1.2.3', '--yes'],
    ['pnpm', '--dir', 'workspace', 'dlx', '--package=tool@1.0.0', 'tool'],
    ['yarn', 'dlx', '-q', '-p', '@scope/tool@1.0.0', 'tool'],
    ['bunx', '--bun', '--package', 'tool@1.0.0', 'alias'],
    ['uvx', '--python', '3.12', '--from', 'demo[cli]==2.1.0', 'tool'],
    ['uvx', '--index-url=https://index.invalid', 'tool@2.0.0'],
    ['pipx', 'run', '--python', '3.10', '--spec=demo==1.2rc3', 'tool'],
    ['pipx', 'run', '--pip-args', '--quiet', 'demo==1.2.3'],
    ['C:\\tools\\npx.cmd', 'tool@1.2.3', '-y'],
  ];
  for (const [cmd, ...args] of pinned) {
    assert.ok(!hasFinding(auditCommand(cmd, args), 'UNPINNED_NPX_EXEC'), cmd + ' ' + args.join(' '));
  }
  for (const [cmd, ...args] of [
    ['npx', '-p', 'tool@latest', '--package', 'other@1.2.3', '--', 'tool@1.2.3'],
    ['npm', 'exec', '--package=demo', '--', 'tool@1.0.0'],
    ['pnpm', 'dlx', '--package', 'demo@^1', 'tool@1.0.0'],
    ['uvx', '--with=other>=1', 'tool==1.2.3'],
    ['uvx', '--from', 'demo==1.2.*', 'tool'],
    ['pipx', 'run', '--spec=demo==1.2,!=1.3', 'tool'],
    ['pipx', 'run', 'demo==1.2.3junk'],
    ['npx', '--package'],
    ['npx', '--', '-not-a-package'],
  ]) {
    assert.ok(hasFinding(auditCommand(cmd, args), 'UNPINNED_NPX_EXEC'), cmd + ' ' + args.join(' '));
  }
  assert.ok(!hasFinding(auditCommand('pipx', ['list']), 'UNPINNED_NPX_EXEC'));
  assert.equal(auditCommand('npm', ['-y', 'exec', '--', 'demo']).summary.findingCounts.CRITICAL, 1);
  assert.equal(auditCommand('npx', ['-qy', 'demo@1.2.3']).findings
    .find((f) => f.id === 'UNPINNED_NPX_EXEC').severity, 'HIGH');
});

test('property: JS runner flags preserve exact-pin decisions for ranges, tarballs and git URLs', () => {
  for (const [cmd, ...prefix] of [['npx'], ['npm', 'exec'], ['pnpm', 'dlx'], ['yarn', 'dlx'], ['bunx']]) {
    for (const flags of [[], ['--registry', 'https://registry.invalid'], ['--cache=tmp', '--']]) {
      for (const spec of ['tool@1.0.1', '@demo/tool@1.2.3-beta.1', 'tool@1.x', 'tool@~1.2.3',
        'tool@>=1.2.3', 'tool@latest', './tool-1.2.3.tgz', 'https://example.invalid/a.tgz',
        'git+https://example.invalid/org/repo.git@1.2.3', 'github:org/tool#v1.2.3']) {
        const report = auditCommand(cmd, [...prefix, ...flags, spec, '--package', 'ignored']);
        assert.equal(hasFinding(report, 'UNPINNED_NPX_EXEC'), !['tool@1.0.1', '@demo/tool@1.2.3-beta.1'].includes(spec),
          cmd + ' ' + spec);
      }
    }
  }
});


test('sample counts compact tool bytes and rounds each estimate separately', () => {
  const sample = runCliSubprocess([path.join(__dirname, 'sample-mcp.json'), '--schemas',
    path.join(__dirname, 'sample-tool-schemas.json'), '--json']);
  assert.equal(sample.status, 1);
  const { tools, summary } = JSON.parse(sample.stdout);
  assert.deepEqual(tools.map(t => t.bytes), [1112, 487, 245]);
  assert.deepEqual(tools.map(t => t.estimatedTokens), [278, 122, 62]);
  assert.equal(summary.estimatedPerTurnSchemaTokens, 462);
  assert.equal(summary.schemaBytes, 1844);
  const empty = analyzeMcpConfig({ servers: {} }).summary;
  assert.equal(empty.schemaBytes, 0);
  assert.equal(empty.estimatedPerTurnSchemaTokens, 0);
  assert.ok(empty.configBytes > 0);
});

test('malformed maps, empty server definitions and skipped tool rows do not pass silently', () => {
  for (const config of [{ mcpServers: [] }, { servers: null }, { mcpServer: {} },
    { mcpServers: {}, servers: {} }, { servers: { bad: {} } },
    { servers: { bad: { command: 'node', args: 'server.js' } } }]) {
    assert.throws(() => analyzeMcpConfig(config));
  }
  for (const schemaDoc of [{}, { tools: 'missing' }, { tools: [null] }, [{}], { a: [], b: 1 }]) {
    assert.throws(() => analyzeMcpConfig({}, { schemaDoc }));
  }
  const schemaDoc = { jsonrpc: '2.0', id: 1, result: { tools: [{ name: 'one' }] } };
  assert.equal(analyzeMcpConfig({}, { schemaDoc }).summary.toolCount, 1);
});

test('split option values and valueless flags do not crash the audit', () => {
  const marker = 'synthetic-marker';
  const report = auditCommand('node', ['--password', marker, '--token']);
  assert.ok(hasFinding(report, 'SECRET_IN_ARGS'));
  assert.ok(!JSON.stringify(report).includes(marker));
  assert.ok(!hasFinding(auditCommand('node', ['--password', '${VAR}']), 'SECRET_IN_ARGS'));
});

test('strict digest check requires 64 hex digits and missing profiles are flagged', () => {
  for (const image of ['registry:5000/tool:2', 'tool@sha256:abc', 'tool:latest']) {
    const report = auditCommand('docker', ['run', '--network=none', '--cap-drop=ALL',
      '--read-only', image], { strict: true });
    assert.ok(hasFinding(report, 'UNPINNED_IMAGE_DIGEST'));
    assert.equal(report.summary.exitCode, 1);
  }
  const report = auditCommand('sandbox-exec', ['-f', 'absent.sb', 'node']);
  assert.equal(report.summary.weakSandboxCount, 1);
  assert.equal(report.summary.exitCode, 1);
});

test('profile export creates a new file even on policy failure and never clobbers inputs', () => {
  withTempDir((dir) => {
    const config = path.join(dir, 'config.json');
    const output = path.join(dir, 'new.sb');
    const data = JSON.stringify({ servers: { x: { command: 'node' } } });
    fs.writeFileSync(config, data);
    assert.equal(runCliSubprocess([config, '--out-sandbox', output]).status, 1);
    assert.match(fs.readFileSync(output, 'utf8'), /\(deny default\)/);
    assert.equal(runCliSubprocess([config, '--out-sandbox', config]).status, 2);
    assert.equal(fs.readFileSync(config, 'utf8'), data);
  });
});
