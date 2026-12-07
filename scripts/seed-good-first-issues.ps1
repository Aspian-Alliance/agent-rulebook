<#
.SYNOPSIS
  Seeds 25 genuine, well-scoped `good first issue` tickets on GitHub to invite
  real community contributions across CI tools, coding agent targets, presets, and taint patterns.
.EXAMPLE
  .\scripts\seed-good-first-issues.ps1 -Repo "Aspian-Alliance/agent-rulebook"
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$Repo
)

$ErrorActionPreference = 'Continue'

# Ensure labels exist
gh label create 'good first issue' --repo $Repo --color '7057ff' --description 'Good for newcomers' --force *> $null
gh label create 'help wanted' --repo $Repo --color '008672' --description 'Extra attention is needed' --force *> $null

$issues = @(
  @{ title = 'Add built-in protection rule for Renovate config (renovate.json / .renovaterc*)'; body = 'Add a built-in rule in `src/pipeline-files.js` covering `renovate.json`, `renovate.json5`, `.renovaterc`, `.renovaterc.json`, and `.github/renovate.json`, plus positive and negative test cases in `test/pipeline-files.test.js`.' },
  @{ title = 'Add built-in protection rule for Fly.io deploy config (fly.toml)'; body = 'Protect `**/fly.toml` in `src/pipeline-files.js` so AI agents cannot silently alter Fly.io runtime deploy specs without review. Include unit tests in `test/pipeline-files.test.js`.' },
  @{ title = 'Add built-in protection rule for Railway config (railway.json / railway.toml)'; body = 'Protect `**/railway.json` and `**/railway.toml` in `src/pipeline-files.js` with tests in `test/pipeline-files.test.js`.' },
  @{ title = 'Add built-in protection rule for Render Blueprints (render.yaml)'; body = 'Protect `**/render.yaml` and `**/render.yml` in `src/pipeline-files.js` with tests in `test/pipeline-files.test.js`.' },
  @{ title = 'Add built-in protection rule for Cloudflare Workers (wrangler.toml / wrangler.jsonc)'; body = 'Protect `**/wrangler.toml`, `**/wrangler.json`, and `**/wrangler.jsonc` in `src/pipeline-files.js` with tests.' },
  @{ title = 'Add built-in protection rule for Terraform / OpenTofu configs (*.tf / .terraform.lock.hcl)'; body = 'Add an optional preset or built-in IaC rule for Terraform/OpenTofu files and lockfiles, with clear tests verifying glob normalization.' },
  @{ title = 'Add built-in protection rule for Dockerfiles and Docker Compose files'; body = 'Protect `**/dockerfile`, `**/dockerfile.*`, `**/docker-compose*.yml`, and `**/compose*.yml` in a dedicated IaC/container rule with tests.' },
  @{ title = 'Add built-in protection rule for Kubernetes Helm charts (Chart.yaml / values*.yaml)'; body = 'Add a `helm` preset / rule covering Helm chart templates and values files with tests.' },
  @{ title = 'Add built-in protection rule for Husky / Lefthook git hooks (.husky/**, lefthook.yml)'; body = 'Prevent AI agents from silently disabling pre-commit/pre-push git hooks by protecting `.husky/**` and `lefthook.yml` / `.lefthook.yml` in `src/pipeline-files.js`.' },
  @{ title = 'Add built-in protection rule for GitHub branch & repo governance files (.github/rulesets/**, SECURITY.md)'; body = 'Protect `.github/security.md`, `security.md`, and `.github/rulesets/**` with unit tests.' },
  @{ title = 'Add coding agent target: Windsurf (.windsurfrules / .windsurf/rules/)'; body = 'Extend `generateAgentFiles()` in `src/agent-files.js` (opt-in or default target flag) to emit deterministic, hash-stamped Windsurf rules with tests in `test/rulebook.test.js`.' },
  @{ title = 'Add coding agent target: Cline (.clinerules)'; body = 'Add a deterministic `.clinerules` output target to `src/agent-files.js` embedding `rulesHash`, with unit tests.' },
  @{ title = 'Add coding agent target: Aider (.aider.conf.yml / CONVENTIONS.md)'; body = 'Add an optional Aider conventions target to `src/agent-files.js` with deterministic tests.' },
  @{ title = 'Add coding agent target: Gemini CLI / Antigravity (GEMINI.md)'; body = 'Support emitting a hash-stamped `GEMINI.md` instruction file from `generateAgentFiles()` with tests.' },
  @{ title = 'Add coding agent target: Roo Code (.roorules)'; body = 'Support emitting hash-stamped `.roorules` from `generateAgentFiles()` with tests.' },
  @{ title = 'Add starter preset: python-django (migrations, settings/prod, auth)'; body = 'Add a `python-django` preset to `src/presets.js` protecting `**/migrations/**`, `**/settings/production.py`, and destructive `manage.py flush` commands.' },
  @{ title = 'Add starter preset: rails (db/schema.rb, db/migrate, config/credentials)'; body = 'Add a `rails` preset to `src/presets.js` protecting migrations, schema files, and encrypted credentials config.' },
  @{ title = 'Add starter preset: rust-cargo (Cargo.lock, build.rs, unsafe code review)'; body = 'Add a `rust` preset to `src/presets.js` protecting `Cargo.toml`, `Cargo.lock`, and `build.rs` scripts.' },
  @{ title = 'Add starter preset: soc2 (audit, IAM, encryption, CI/CD)'; body = 'Add a `soc2` compliance starter preset to `src/presets.js` with clear audit-friendly `reason` strings.' },
  @{ title = 'Add secret redaction pattern for Stripe restricted keys, Twilio SIDs, and SendGrid keys'; body = 'Extend `PATTERNS` in `src/taint.js` to redact Twilio, SendGrid (`SG.*`), and npm tokens (`npm_*`) with synthetic-only unit tests in `test/taint.test.js`.' },
  @{ title = 'Add secret redaction pattern for PyPI (pypi-*) and Docker Hub tokens'; body = 'Extend `PATTERNS` in `src/taint.js` to catch `pypi-*` and `dckr_pat_*` tokens with synthetic unit tests.' },
  @{ title = 'Support --targets flag on init and sync CLI commands'; body = 'Allow users to choose a subset of generated agent files via `agent-rulebook sync --targets claude,agents-md` (defaulting to all targets) with CLI tests.' },
  @{ title = 'Support reading changed paths from stdin in check-diff --stdin'; body = 'Allow piping `git diff --name-only | npx agent-rulebook check-diff --stdin` for non-git VCS or custom CI environments, with tests in `test/cli.test.js`.' },
  @{ title = 'Add SARIF output format (check-diff --format sarif) for GitHub Code Scanning'; body = 'Emit SARIF 2.1.0 JSON from `agent-rulebook check-diff` so protected-path findings appear natively in GitHub Security / PR annotations.' },
  @{ title = 'Add runnable example: @modelcontextprotocol/sdk server protected by TaintGuard'; body = 'Create an `examples/mcp-server/` directory showing a minimal Streamable HTTP / stdio MCP server wrapped with `wrapMcpToolHandler` and a README walkthrough.' }
)

$existing = @()
$existingJson = gh issue list --repo $Repo --state all --limit 200 --json title 2>$null
if ($LASTEXITCODE -eq 0 -and $existingJson) {
  $existing = ($existingJson | ConvertFrom-Json) | ForEach-Object { $_.title }
}

$created = 0
foreach ($issue in $issues) {
  if ($existing -contains $issue.title) {
    Write-Host "Skipping existing issue: $($issue.title)"
    continue
  }
  Write-Host "Creating issue: $($issue.title)"
  gh issue create --repo $Repo --title $issue.title --body $issue.body --label 'good first issue' --label 'help wanted' | Out-Null
  $created++
}
Write-Host "Seeded $created new issue(s) on $Repo ($($issues.Count) total in catalog)."
