# Contributing to `agent-rulebook`

Thank you for helping make AI coding agents safer and easier to govern!

## Principles
1. **Zero runtime dependencies.** Core modules (`src/*.js` and `bin/*.mjs`) use Node.js 20+ built-ins only.
2. **Deterministic output.** Same rulebook JSON must produce byte-identical generated files on macOS, Linux, and Windows.
3. **Fail closed.** Invalid globs, malformed paths (`..`, NUL bytes), oversized diffs, or broken rules must throw explicitly rather than silently skipping checks.
4. **Tests for every change.** Run `npm test` (uses native `node --test`, zero install needed).

## Quick development loop

```bash
git clone https://github.com/Aspian-Alliance/agent-rulebook.git
cd agent-rulebook
npm test
```

## High-impact contribution ideas
- **New CI / IaC / deploy tool rules** in `src/pipeline-files.js` + matching test cases in `test/pipeline-files.test.js`.
- **New coding-agent output targets** in `src/agent-files.js` (e.g., Windsurf, Cline, Aider, Codex CLI, Roo Code) + deterministic byte-equality tests in `test/rulebook.test.js`.
- **New starter presets** in `src/presets.js` (e.g., `django`, `rails`, `terraform`, `soc2`, `iso27001`).
- **New secret redaction patterns** in `src/taint.js` (with synthetic-only test tokens—never real credentials!).
- **MCP SDK adapter examples** showing `TaintGuard` with real `@modelcontextprotocol/sdk` servers.

## Pull Request Checklist
- [ ] All tests pass (`npm test`) on Node 20+.
- [ ] Updated `types/index.d.ts` or `types/taint.d.ts` if any public API changed.
- [ ] Updated `README.md` if CLI flags, presets, or built-in rules changed.
- [ ] Synthetic test data only (never real keys, customer paths, or production secrets).
