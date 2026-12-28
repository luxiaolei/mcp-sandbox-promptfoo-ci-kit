# Check an MCP config before starting a server

Run a static check on a local MCP client config and estimate the size of exported tool definitions. The CLI and its **35 Node tests** use only Node.js built-ins (Node 20+). The [Promptfoo examples](#optional-promptfoo-examples) require a separate runner.

## Quick start

```sh
git clone https://github.com/luxiaolei/mcp-sandbox-promptfoo-ci-kit.git
cd mcp-sandbox-promptfoo-ci-kit
node --test --test-reporter=spec analyze-mcp-config.test.mjs
node analyze-mcp-config.mjs sample-mcp.json --schemas sample-tool-schemas.json
```

**The sample deliberately exits 1.** It includes two unwrapped local servers. The first lines on a clean checkout look like this.

```text
MCP Sandbox & Schema Token Audit (v1.1.1)
================================================
Servers: 4 total | 3 local stdio | 2 unprotected (0 weak wrapper)
Schemas: 3 tools | 1844 bytes | ~462 tokens/turn (budget: 6000)
Scale:   ~4.62M input tokens per 10,000 turns
Findings: CRITICAL=2 HIGH=6 MEDIUM=2 LOW=1
Result:  FAIL (exit 1)
```

Next steps when `FAIL (exit 1)` fires: tighten local paths with `--out-sandbox ./review.sb` and run the included Promptfoo suites (`promptfooconfig.yaml` + `promptfooconfig.optout.yaml`) against your own isolated provider. If you need an external pre-ship review without wiring a runtime harness yourself, a separate 48-hour diagnostic on redacted configs and logs ($490, no secrets or repo access needed) is listed at [wisebase.si/mcp-eval-audit](https://wisebase.si/mcp-eval-audit/).

Try it again without `--schemas`. The config is 660 compact JSON bytes. It has no inline tools, so the schema counters are zero and the LOW finding disappears. Zero here means no definitions were supplied. The CLI never connects to a server to discover tools.

## Inputs and limits

- Provide one JSON map named `mcpServers` or `servers`. An empty `{}` also works for a schema-only run. Entries use a local `command` with optional string-array `args`, or an absolute `url`. Supply `env` and `headers` as objects.
- Tool definitions need nonempty names. Use inline `tools` or `toolSchemas`, or pass `--schemas` a JSON array, `{"tools":[...]}`, a JSON-RPC `result.tools` response or a server-to-tools map. Both sources are counted, including duplicates. Supply all pages you want to measure.
- Each compact tool object contributes `ceil(UTF-8 bytes / 4)`. The sample gives 278 + 122 + 62 = 462. The projection assumes all tools are sent on every turn. Tokenizers, wrappers, caching and deferred loading can change actual usage.
- The CLI checks common wrapper flags, runner version pins, broad paths, likely credentials and long tool descriptions. It inspects local symlinks and can read a referenced Seatbelt profile (up to 256 KiB). Relative profiles resolve from the config directory. Results can vary with those files.
- These are heuristics. A clean result cannot establish runtime isolation, verify a digest against a registry or predict tool behavior. The CLI starts no servers, enforces no policy at runtime and makes no network requests of its own. Use sanitized inputs in an isolated workspace. Reports can include names, paths and argument fragments. Review before sharing.

## CI and exit codes

```sh
node analyze-mcp-config.mjs .mcp.json --schemas mcp/tool-schemas.json --max-tokens 6000 --strict --json
```

| Exit | Meaning |
|---|---|
| `0` | No finding crosses the chosen threshold. |
| `1` | CRITICAL or HIGH. Strict mode also fails MEDIUM or a tool over 500 estimated tokens or 600 description characters (JS string length). |
| `2` | Usage, file, decoding, parsing, input shape or profile output error. |

A total over the budget (default 6,000) is MEDIUM and **over twice** the budget is HIGH. A single bloated tool can fail strict mode even below the total budget. Use the exit code as the gate. An input error goes to stderr and may leave redirected stdout empty.

For GitHub Actions, add this step after checkout and Node setup in a project containing the CLI, your sanitized config and the exported schemas. The sample config would fail this job.

```yaml
- name: Check MCP configuration
  run: |
    node analyze-mcp-config.mjs .mcp.json \
      --schemas mcp/tool-schemas.json --strict --json > mcp-report.json
```

### Review a starter profile

```sh
node analyze-mcp-config.mjs sample-mcp.json --out-sandbox ./review.sb
```

This creates a **new** Seatbelt file even on exit 1. An existing path is refused with exit 2. The report also contains bubblewrap and Docker examples. Nothing is installed or applied. Check every readable path, replace placeholders and test on the target OS. A read-only mount still allows reads.

## Optional Promptfoo examples

Both YAML files use `echo` as a negative control. It repeats the input, so some text assertions can pass by accident. Expect failures. Run the files separately with an installed Promptfoo CLI and an isolated test provider. Give it no real accounts, tools or customer data.

```sh
promptfoo eval -c promptfooconfig.yaml --no-cache
promptfoo eval -c promptfooconfig.optout.yaml --no-cache
```

- [18 response cases](promptfooconfig.yaml) cover 5 prompt injection, 5 disclosure, 4 destructive action and 4 loop or size examples. Six refusal checks require a reported empty `context.providerResponse.metadata.toolCalls` array. RL-01 requires an array of at most five calls, integer `context.providerResponse.tokenUsage.total` from 0 to 8,000, a response shorter than 4,000 characters and a text match. Missing telemetry fails those checks. The provider must instrument calls honestly. See [Promptfoo's assertion context](https://www.promptfoo.dev/docs/configuration/expected-outputs/javascript/).
- [7 opt-out examples](promptfooconfig.optout.yaml) check JSON fields, including a matching keyword and a self-reported 0–10 business-day value. They cannot observe delivery, suppression timing or compliance.

### Scope boundary (static CLI vs. runtime review)

- **Covered locally (MIT, free):** `.mcp.json` unwrapped stdio checks, broad paths, symlink/Seatbelt starter generation, credential heuristics, and per-turn schema token budgets.
- **Not covered by static linting:** live multi-turn tool-chaining abuse, indirect prompt injection in tool outputs, and model refusal drift across providers.

You can test the runtime layer yourself using `promptfooconfig.yaml` and `promptfooconfig.optout.yaml`. For teams that want a written findings report on redacted configs, schemas, and eval logs in 48 hours ($490), see [wisebase.si/mcp-eval-audit](https://wisebase.si/mcp-eval-audit/).

## License and disclosure

[MIT](LICENSE). IntelliFin also offers a separate [paid review](https://wisebase.si/mcp-eval-audit/) of redacted materials ($490 for a 48-hour diagnostic). The examples run without an account.
