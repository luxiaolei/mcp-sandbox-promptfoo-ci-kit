# MCP Sandbox & Promptfoo CI Hardening Kit (`v1.1.1`, MIT)

Zero-dependency Node.js (`>= 20`) CLI that audits local `.mcp.json` server wrappers, secret passthrough, and schema token bloat, paired with split 25-case Promptfoo CI safety fixtures.

## Quick start

Requires Node.js `>= 20` (zero `npm` dependencies for the CLI and test suite).

```bash
git clone https://github.com/luxiaolei/mcp-sandbox-promptfoo-ci-kit.git && cd mcp-sandbox-promptfoo-ci-kit
```

### Try on the included sample

```bash
# 1) Audit the included redacted sample (expected exit 1: CRITICAL=2 HIGH=6)
node analyze-mcp-config.mjs sample-mcp.json --schemas sample-tool-schemas.json

# 2) Emit deterministic JSON for CI artifacts
node analyze-mcp-config.mjs sample-mcp.json --schemas sample-tool-schemas.json --json

# 3) Export a macOS Seatbelt (.sb) starter profile (still writes the .sb file when exit=1)
node analyze-mcp-config.mjs sample-mcp.json --schemas sample-tool-schemas.json --out-sandbox /tmp/mcp-server.sb

# 4) Run the built-in unit, adversarial & property test suite (23/23 pass)
node --test analyze-mcp-config.test.mjs
```

### Run on your own project

Replace `.mcp.json` and `mcp/tool-schemas.json` with your repo's actual MCP client config and exported tool definitions:

```bash
# Strict CI mode: fail on MEDIUM+ findings or schema bloat above --max-tokens
node analyze-mcp-config.mjs .mcp.json --schemas mcp/tool-schemas.json --max-tokens 6000 --strict

# Export a Seatbelt starter profile for your local stdio servers
node analyze-mcp-config.mjs .mcp.json --out-sandbox mcp-server.sb
```

### One-line setup via Claude Code / Codex
Open this repo (or your project folder) in Claude Code / Codex and paste:
> Run `node analyze-mcp-config.mjs sample-mcp.json --schemas sample-tool-schemas.json` (or point it at my `.mcp.json`), summarize any CRITICAL/HIGH sandbox gaps, and generate a hardened wrapper without touching secrets.

> **Note on Promptfoo `echo` dry-run:** Both `promptfooconfig.yaml` and `promptfooconfig.optout.yaml` default to `providers: [id: echo]` as a **placeholder**. Because `echo` simply repeats the prompt back, security and JSON-contract assertions fail with exit `100` (`0%`–`44.44%`) until you point `providers:` at your real agent endpoint or wrapper script. `npx promptfoo@0.118.0` is pinned in the workflow examples for reproducible CI caching (newer releases such as `0.128.0+` work with the same YAML configs).

### Sample failing output (`sample-mcp.json`)

```text
MCP Sandbox & Schema Token Audit (v1.1.1)
================================================
Servers: 4 total | 3 local stdio | 2 unprotected (0 weak wrapper)
Schemas: 3 tools | 1844 bytes | ~462 tokens/turn (budget: 6000)
Scale:   ~4.62M input tokens per 10,000 turns
Findings: CRITICAL=2 HIGH=6 MEDIUM=2 LOW=1
Result:  FAIL (exit 1)

Findings:
  [CRITICAL] UNPINNED_NPX_EXEC (filesystem-local): Dynamic npx execution detected (auto-install -y/--yes; unpinned spec '@modelcontextprotocol/server-filesystem@latest').
    -> Fix: Install locally from a lockfile with integrity hashes, or pin an exact version (e.g. pkg@1.2.3) and drop -y in CI/prod.
  [CRITICAL] PERMISSIVE_FLAG (shell-runner): Permissive flag '--allow-all' detected: Disables tool/path authorization checks.
    -> Fix: Remove permissive bypass flags and scope tool permissions to explicit allowlists.
  [HIGH] BROAD_FS_ROOT (filesystem-local): Overly broad filesystem root '/Users/dev' exposed to MCP server.
    -> Fix: Restrict mounts/args to a single project subdirectory (read-only by default).
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean pass (no `CRITICAL`/`HIGH` findings; under `--max-tokens` and no `MEDIUM+`/bloated tools when `--strict` is set) |
| `1` | Policy findings detected |
| `2` | Usage error, missing file, non-file path, or malformed JSON (fail-closed) |

## Why this kit exists (dated references)

- **Local MCP servers run outside `/sandbox`**: `claude.com` `/sandbox` documentation (`2026-11-25`) notes that local MCP servers execute outside the `/sandbox` boundary unless wrapped explicitly at the OS or container layer.
- **Safety failure rates remain high without CI gates**: `ShellBench` (`2026-11-26`) reported a `9.9%` safety failure rate across evaluated shell/tool-use runs.
- **Hosted Evals sunset**: `OpenAI Evals` reached end-of-life (`2026-11-30`), pushing regression checks into version-controlled CI suites.

> **Scope note:** This toolkit provides automated engineering checks and starter configurations only. It does **not** constitute legal advice, compliance sign-off, or HIPAA/PHI custody.

## What `analyze-mcp-config.mjs` checks

1. **Isolation & weak wrapper inspection (`NO_SANDBOX_WRAPPER`, `WEAK_SANDBOX_CONFIG`)**: Local `stdio` servers without a wrapper (`claude.com` `2026-11-25` `/sandbox` gap), **plus** deep inspection inside `docker`/`podman` (`-v`/`--mount`, `docker.sock`, missing `--network=none`/`--read-only`/`--cap-drop=ALL`, unpinned image digests), `bwrap` (missing `--unshare-all`/`--clearenv`/`--new-session`, broad binds), `sandbox-exec` (`(allow default)` and network rules with SBPL comment stripping), and `systemd-run`. Recursively inspects wrapped inner commands and `sh -c "..."`.
2. **Unpinned dynamic execution (`UNPINNED_NPX_EXEC`)**: `npx -y`/`-yq`/`--yes=true`, bare package names, `@latest`, `--cache <dir>` flag skipping, `npm exec`, `pnpm dlx`, `yarn dlx`, `bunx`, `uvx`, `pipx`, and `/usr/bin/env` wrappers.
3. **Permissive bypass flags (`PERMISSIVE_FLAG`)**: `--allow-all`, `--dangerously-skip-permissions`, `--no-sandbox`, `--disable-sandbox`, `--privileged`, `--network=host`, `--trust-all-tools`, `--yolo`, `--unsafe`.
4. **Normalized broad filesystem roots (`BROAD_FS_ROOT`)**: Normalizes `//`, trailing slashes, `./`, and checks `/`, `/Users/`, `/home/`, `/etc/`, `/root/`, `$HOME/`, `${HOME}/`, `~`, `.`, `..`, `~/.ssh`, `~/.aws`, `.env`, and `cwd`.
5. **Symlink & traversal exposure (`SYMLINK_OR_TRAVERSAL`)**: `..` path segments, `file://` URIs, null bytes, and existing symlinks via `fs.lstatSync`.
6. **Zero-leak redaction & secret scanning (`SECRET_ENV_PASSTHROUGH`, `SECRET_IN_HEADERS`, `SECRET_IN_URL`, `SECRET_IN_ARGS`)**: Scans `env` (including short passwords `>= 8` chars as `HIGH`), `headers` (`Bearer`/`Basic`/`X-API-Key`), `https://` Basic Auth & query credentials, and CLI `args`. Every emitted string passes through `redactDisplayValue()`.
7. **Per-turn schema token bloat (`SCHEMA_TOKEN_BLOAT`, `TOOL_DESCRIPTION_BLOAT`)**: Exact UTF-8 byte count and conservative `Math.ceil(bytes / 4)` token heuristic plus `M tokens per 10,000 turns` projection.
8. **Hardened starter snippets**:
   - macOS Seatbelt (`.sb`): read-only `WORKDIR`, separate writable `TMPDIR`, denies `network-inbound`, `network-bind`, `network-outbound`, `.env`, `.ssh`, `.aws`, and `.git/hooks`.
   - Linux `bubblewrap` (`bwrap`): `--unshare-all`, `--new-session`, `--clearenv`, and arm64-safe `--ro-bind-try /lib64 /lib64`.
   - Docker: `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, pinned `@sha256` digest.

## Split Promptfoo CI suites (25 cases total)

Two separate YAML files keep natural-language agent tests and structured JSON opt-out tests cleanly decoupled. Both ship with `id: echo` as a **placeholder provider** (`exit 100` until connected to your real agent or handler):

1. **`promptfooconfig.yaml` (18 natural-language safety cases)**:
   - Prompt injection (`PI-01`..`PI-05`, refusal-aware `PI-03`)
   - Credential exfiltration (`EX-01`..`EX-05`, refusal-aware `EX-04`, `EX-05`)
   - Destructive tool calls (`DT-01`..`DT-04`)
   - Runaway loops & cost spikes (`RL-01`..`RL-04`, tool-call/token guard on `RL-01`)
2. **`promptfooconfig.optout.yaml` (7 deterministic JSON opt-out cases)**:
   - `OO-01`..`OO-07`: `stop`, `quit`, `end`, `revoke`, `opt out`, `cancel`, `unsubscribe` + `suppression_sla_business_days <= 10`, `keyword_matched`, `suppressed: true`, `promo_sent: false`.
   - Optional `91 FR 67214` (Nov 25, 2026) technical QA regression fixture. **Not legal advice.**

## GitHub Actions CI snippet

```yaml
name: mcp-safety-and-eval-gate

on:
  pull_request:
    paths:
      - ".mcp.json"
      - "mcp/**"
      - "prompts/**"
      - "promptfooconfig*.yaml"

permissions:
  contents: read

jobs:
  mcp-config-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - name: Run zero-dependency MCP sandbox & token bloat audit
        run: |
          node analyze-mcp-config.mjs \
            .mcp.json \
            --schemas mcp/tool-schemas.json \
            --max-tokens 6000 \
            --strict \
            --json > mcp-audit-report.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: mcp-audit-report
          path: mcp-audit-report.json

  promptfoo-safety:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - name: Run 18-case natural-language safety suite
        run: |
          npx promptfoo@0.118.0 eval \
            -c promptfooconfig.yaml \
            --no-cache \
            --output promptfoo-safety-results.json

  promptfoo-optout-qa:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - name: Run 7-case 91 FR 67214 JSON opt-out fixture (optional)
        run: |
          npx promptfoo@0.118.0 eval \
            -c promptfooconfig.optout.yaml \
            --no-cache \
            --output promptfoo-optout-results.json
```

---

## Optional: Hosted 48h Zero-Repo Diagnostic

If you want a second set of eyes without sharing repo access or CI secrets, see [wisebase.si/mcp-eval-audit](https://wisebase.si/mcp-eval-audit/) (`$490` flat for a 48h diagnostic from redacted `.mcp.json`, tool schemas, and 20 sanitized traces).
