# agent-rulebook

**One versioned rulebook that compiles into deterministic Claude Code `PreToolUse` hooks, `AGENTS.md`, Cursor rules, Copilot instructions, CI diff guards, and MCP prompt-injection taint boundaries.**

- **Zero runtime dependencies** (Node.js 20+ built-ins only)
- **Deterministic & hash-stamped** (RFC 8785 canonical `sha256:` rules hash stamped into the generated Markdown, Cursor, and hook files)
- **Same rules for humans, contractors, and AI coding agents**
- **MIT licensed**

---

## Why this exists

Markdown instructions (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`) are helpful context, but LLMs can still ignore prose under pressure or edit `.github/workflows/ci.yml` to make a failing check pass. Meanwhile, teams using **Claude Code**, **Cursor**, and **GitHub Copilot** in the same repository end up maintaining four drifting rule files by hand.

`agent-rulebook` fixes both problems from one `agent-rulebook.json`:

1. **Deterministic Claude Code `PreToolUse` hook** (`.claude/hooks/agent-rulebook.mjs`) — zero network, runs locally before `Edit`, `Write`, `MultiEdit`, `NotebookEdit`, and `Bash` calls, intercepting edits to CI/CD configs, agent configs, protected paths, and dangerous shell commands.
2. **Synchronized multi-agent configs** — generates `AGENTS.md`, `.claude/settings.json`, `.claude/hooks/agent-rulebook.mjs`, `.cursor/rules/agent-rulebook.mdc`, and `.github/copilot-instructions.md`. The same rulebook always produces the same bytes. Every file except `.claude/settings.json` (plain JSON, no comments) carries the canonical `rulesHash`; `sync --check` compares all five.
3. **CI drift & diff enforcement** — `agent-rulebook sync --check` catches manual edits to generated guardrails, and `agent-rulebook check-diff` flags PRs touching protected CI or rulebook paths.
4. **MCP prompt-injection taint guard (`aspian-rulebook/taint`)** — per-session 128-bit random boundary tokens, recursive breakout stripping, secret redaction, and stateful session+key taint tracking so opening a new session never clears taint until a human clears it.

---

## 30-second quickstart

```bash
# 1. Initialize a rulebook and generate Claude Code hooks + AGENTS.md + Cursor + Copilot files
npx aspian-rulebook init --preset default

# 2. Smoke-test the generated Claude Code PreToolUse hook locally
npx aspian-rulebook verify-hook

# 3. Verify zero drift in CI
npx aspian-rulebook sync --check

# 4. Assess changed paths in a branch or PR
npx aspian-rulebook check-diff --base origin/main --head HEAD
```

Available presets: `default`, `strict`, `fintech`, `nextjs`. Add `--deny` to emit `permissionDecision: "deny"` instead of `"ask"` in the Claude Code hook. The choice is not saved in `agent-rulebook.json`, so pass `--deny` to every later `sync` and `sync --check` too. The GitHub Action below has no `--deny` input yet: set `check-sync: 'false'` there and run `sync --check --deny` as its own step.

> **Package name:** on npm this project is `aspian-rulebook`. It also installs an `agent-rulebook` command, which is the name used in the CLI help and generated file headers. Without a local install, use `npx aspian-rulebook`: the npm package called `agent-rulebook` is an unrelated project.

---

## Built-in protections (always on)

Even with an empty `rules: []` array, `agent-rulebook` protects the files that control tests, code review, deploys, and AI guardrails (case-insensitive, cross-platform):

- **GitHub Actions** (`.github/workflows/**`, `.github/actions/**`, `**/action.yml`, `**/action.yaml`)
- **GitHub review & dependency bots** (`CODEOWNERS`, `.github/CODEOWNERS`, `docs/CODEOWNERS`, `.github/dependabot.yml`)
- **GitLab CI, Bitbucket Pipelines, CircleCI, Azure Pipelines, Jenkins, Buildkite, AWS CodeBuild**
- **Vercel & Netlify deploy configs** (`**/vercel.json`, `**/vercel.ts`, `**/netlify.toml`)
- **AI agent guardrails & MCP configs** (`AGENTS.md`, `CLAUDE.md`, `.claude/settings.json`, `.claude/hooks/**`, `.cursor/rules/**`, `.cursorrules`, `.github/copilot-instructions.md`, `.mcp.json`, `agent-rulebook.json`)

---

## GitHub Action (PR drift + protected-path gate)

Add `.github/workflows/agent-rulebook.yml`:

```yaml
name: Agent Rulebook
on:
  pull_request:

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: Aspian-Alliance/agent-rulebook@v0.1.0
        with:
          check-sync: 'true'
          check-diff: 'true'
          fail-on-protected: 'true'
```

---

## Programmatic API

### Rulebook compilation & diff risk assessment

```js
import {
  assessDiff,
  compileRulebook,
  decideStandardChange,
  generateAgentFiles,
  rulesHashOf,
} from 'aspian-rulebook';

const book = {
  schema: 'agent-rulebook/1',
  name: 'acme-pay',
  version: 1,
  provenance: { source: 'HUMAN', author: 'olatunbell' },
  rules: [
    {
      id: 'payments-code',
      kind: 'protected_paths',
      mode: 'EVALUATE',
      paths: ['src/payments/**', '**/*.sql'],
      reason: 'Payment and migration code requires human review.',
    },
  ],
};

// Strict evaluate-first governance: new rules start in EVALUATE before promoting to BLOCK
const compiled = compileRulebook(book, null, {
  version: 1,
  mode: 'EVALUATE',
  definitionHash: rulesHashOf(book),
  evaluateFirst: true,
});

const diff = assessDiff(['.github/workflows/ci.yml', 'src/payments/refund.ts'], compiled.approval.protectedPaths);
// diff.riskFloor === 'PROD_CHANGE', diff.policyMayApprove === false

const files = generateAgentFiles(compiled);
```

### MCP Taint & Prompt-Injection Guard (`aspian-rulebook/taint`)

```js
import { TaintGuard, wrapMcpToolHandler } from 'aspian-rulebook/taint';

const guard = new TaintGuard();
guard.createSession('sess-1', 'agent-key-1');

const readLogs = wrapMcpToolHandler(
  guard,
  { name: 'read_logs', riskClass: 'READ', returnsUntrusted: true },
  async () => fetchLatestLogs(),
);

const deployProd = wrapMcpToolHandler(
  guard,
  { name: 'deploy_prod', riskClass: 'PROD_CHANGE', egressCapable: true },
  async (args) => triggerDeploy(args),
);

// 1. Reading logs redacts secrets, wraps content in a per-session 128-bit boundary token,
//    and taints BOTH the session and the agent key.
const safeLogs = await readLogs({}, { sessionId: 'sess-1' });

// 2. Subsequent production or egress-capable tool calls throw TaintViolationError
//    even if the agent opens a fresh session with the same key — until a human approves or clears taint.
await deployProd({ image: 'app@sha256:...' }, { sessionId: 'sess-1' }); // throws TAINTED_ACTION_BLOCKED
```

---

## Honest scope & limitations

- **Local hooks are defense in depth, not a server-side security boundary.** A user or compromised environment with write access to the local machine can bypass local hooks. Pair local hooks with CI checks (like the included GitHub Action), branch protection, and—for regulated production deployments—server-side change approval bound to immutable artifact hashes (the problem [Aspian Cloud](https://cloud.aspianalliance.com) is being built to solve).
- **Taint state lives in memory.** `TaintGuard` tracks sessions and agent keys inside one process. A restart, or a second `TaintGuard` instance, starts untainted, and the caller is trusted to set `humanApproved` honestly.
- **Bash inspection is heuristic.** The generated `PreToolUse` hook catches explicit shell commands and redirects targeting protected paths, plus any custom `blocked_commands` regex rules, but cannot statically parse arbitrary obfuscated shell scripts. Always enforce protected paths on the git diff in CI.

---

## Contributing

Contributions are welcome and encouraged! Some of the highest-impact areas for first-time PRs:
- Adding built-in protected path rules for more CI/IaC tools (Terraform, Pulumi, Helm, Fly.io, Railway, Render, Dockerfiles, Renovate, Biome, etc.)
- Adding output targets for more coding agents (Codex CLI, Windsurf, Cline, Aider, Roo Code, Gemini CLI)
- Adding starter presets (`python-django`, `rails`, `rust-cargo`, `go-service`, `hipaa`, `soc2`)

See [CONTRIBUTING.md](./CONTRIBUTING.md) and our [`good first issue`](https://github.com/Aspian-Alliance/agent-rulebook/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) list.

---

## License

MIT © [Aspian Alliance Ltd](https://aspianalliance.com) / Olanrewaju Bello.
