# codex-ship-gate

A deterministic, tree-hash-bound pre-ship verification state machine and Agent Skill for AI coding workflows.

It pairs a zero-dependency Node.js runner (`scripts/ship-gate.mjs`) with an Agent Skill (`SKILL.md`) and strict OpenAI JSON Schemas (`schemas/`) so coding agents cannot report **"done"** on stale checks, skipped linters, unverified hotfixes, or endless patch loops.

---

## Why This Exists (and How It Differs From Prose Checklists)

OpenAI's official [`openai/codex-plugin-cc`](https://github.com/openai/codex-plugin-cc) already provides adversarial Codex review and a Claude Code review gate, and several community `ship-gate` prompts exist. **This project does not claim to invent adversarial AI code review.**

It solves three specific failure modes that prose-only review skills repeatedly miss under deadline pressure:

1. **Last-minute edits silently bypassing existing checks**  
   Agents routinely run tests, make a "quick 1-line fix", and report success using stale results. `codex-ship-gate` binds every gate receipt to a deterministic **working-tree hash** (`HEAD` + staged index + dirty/untracked files + dirty submodules + `assume-unchanged` paths) and a **contract hash** of `.ship-gate.json`. Changes to the audited working tree or effective verification contract invalidate prior `PASS` receipts.
2. **Prose review loops that never converge**  
   Unstructured review reports let agents cherry-pick easy fixes, silently drop inconvenient `P1`s, patch without regression tests, and loop indefinitely. `codex-ship-gate` enforces:
   - Structured JSON outputs via `codex exec --output-schema` (validated at runtime with `additionalProperties: false`);
   - A mandatory **adjudication ledger** covering 100% of Round 1 `P0`/`P1` findings (`FIXED` requires a `repro_test`; `REJECTED` requires concrete counter-evidence and is printed verbatim in the final `seal` report);
   - A **scope-locked Round 2** fed only Round 1 findings, the adjudication ledger, and the exact R1 -> R2 fix diff;
   - A **latched exit `42` (`REDESIGN_REQUIRED`) circuit breaker** — if blocking findings survive Round 2, further R1/R2 retries are blocked until an explicit `reset` after architectural redesign.
3. **Heavy gates getting skipped on small changes**  
   Two risk tiers keep verification proportional to risk without ever dropping static checks or tree-hash sealing:
   - **`quick`** (seconds): Static checks + protected-path isolation + real-runtime smoke + `seal --tier quick`.
   - **`full`** (minutes): Adds structured adversarial `codex exec` review (hard-capped at 2 rounds) + `seal --tier full`.

---

## Architecture

| Layer | Responsibility | Enforced By |
| --- | --- | --- |
| **Layer 1 · Static** | `protectedPaths` isolation (working tree + `base..HEAD`), typecheck, unit tests, build | Deterministic shell exit codes |
| **Layer 2 · Smoke** | Zero-mock real entry-point verification (browser root URL, built CLI binary, or live endpoint) | Deterministic shell exit codes |
| **Layer 3 · Audit** | Effective production diff budget (warn `>400`, fail-fast split/override `>800` prod lines), implicit hardcoding, cross-module bugs, privacy/security leaks, vacuous tests (`full` tier only) | Diff classifier + `codex exec --ephemeral -s read-only --output-schema` |
| **Layer 4 · Seal** | Verifies all required receipts are `PASS` on the exact current `tree_hash`, `contract_hash`, and `base` commit | `ship-gate seal` (exit `0` / `1` / `42`) |

State, receipts, and R1 -> R2 diff snapshots live **outside** the repository in `~/.cache/codex-ship-gate/<workspace-id>/` (mode `0700` / `0600`, sensitive filenames like `.env*` and `*.key` redacted from diff prompts).

---

## Requirements

- **Node.js >= 20** (zero npm dependencies — standard library only)
- **Git** (non-Git directories are supported with reduced diff scoping)
- **[OpenAI Codex CLI](https://github.com/openai/codex)** (`codex exec`) — required only for `--tier full` (`audit`); `quick` tier works standalone with no LLM CLI.

---

## Installation

### As an Agent Skill (Codex / Claude Code / Antigravity)

Clone the repository and symlink it into your agent skills directory:

```bash
git clone https://github.com/Sttrevens/codex-ship-gate.git ~/src/codex-ship-gate

# Codex / shared agent skills
ln -s ~/src/codex-ship-gate ~/.codex/skills/codex-ship-gate
ln -s ~/src/codex-ship-gate ~/.agents/skills/codex-ship-gate
```

### As a Local CLI

```bash
git clone https://github.com/Sttrevens/codex-ship-gate.git
cd codex-ship-gate
npm link   # installs `codex-ship-gate` globally, or invoke `node scripts/ship-gate.mjs` directly
```

---

## Quickstart

### `quick` Tier (Hotfixes & Localized Edits)

```bash
node scripts/ship-gate.mjs static --cwd /path/to/repo
node scripts/ship-gate.mjs smoke  --cwd /path/to/repo
node scripts/ship-gate.mjs seal   --cwd /path/to/repo --tier quick
```

### `full` Tier (Features, Refactors & Security/Schema Changes)

```bash
# 1. Fail fast on deterministic checks before spending LLM tokens
#    For committed branch diffs, pass the same `--base <ref>` to static, audit, and seal
node scripts/ship-gate.mjs static --cwd /path/to/repo             # [--base main]
node scripts/ship-gate.mjs smoke  --cwd /path/to/repo

# 2. Round 1 adversarial audit (checks effective prod diff budget before invoking Codex)
node scripts/ship-gate.mjs audit  --cwd /path/to/repo --round 1   # [--base main] [--allow-large-diff "<reason>"]

# If Round 1 exits 0 (CLEAN), jump straight to `seal --tier full`.
# Otherwise adjudicate every P0/P1 finding:
node scripts/ship-gate.mjs adjudicate --cwd /path/to/repo --repo <name> --init
# Edit the generated adjudication.json (FIXED + repro_test, REJECTED + evidence, or NEEDS_REDESIGN)
node scripts/ship-gate.mjs adjudicate --cwd /path/to/repo --repo <name> --file <path>

# 3. Re-verify static + smoke on the fixed tree, then run scope-locked Round 2
node scripts/ship-gate.mjs static --cwd /path/to/repo             # [--base main]
node scripts/ship-gate.mjs smoke  --cwd /path/to/repo
node scripts/ship-gate.mjs audit  --cwd /path/to/repo --round 2 --repo <name>

# 4. Seal final untouched tree
node scripts/ship-gate.mjs seal   --cwd /path/to/repo --tier full # [--base main]
```

---

## Project Contract (`.ship-gate.json`)

Place an optional `.ship-gate.json` at the repo root (supports single-repo and multi-repo workspaces). Without it, the runner auto-detects `package.json`, `tsconfig.json`, `pyproject.toml`, `Cargo.toml`, and `go.mod`.

```json
{
  "schema": "codex-ship-gate-v2",
  "maxCodexRounds": 2,
  "codexTimeoutMs": 3600000,
  "codexIdleWarningMs": 600000,
  "diffBudget": {
    "warnProdLines": 400,
    "maxProdLines": 800,
    "excludePatterns": []
  },
  "repos": [
    {
      "name": "app",
      "cwd": ".",
      "staticChecks": [
        { "name": "typecheck", "cmd": "npm run typecheck" },
        { "name": "tests", "cmd": "npm test" },
        { "name": "build", "cmd": "npm run build" }
      ],
      "protectedPaths": ["legacy/frozen-module"],
      "domainInvariants": [
        "Drive behavior from declared schema/capabilities rather than hardcoded case branches."
      ]
    }
  ],
  "smokeChecks": [
    { "name": "runtime-smoke", "cwd": ".", "cmd": "npm run verify:e2e" }
  ]
}
```

Both audit rounds apply these per-invocation settings, in positive integer milliseconds.

| Setting | Default | Effect |
| --- | --- | --- |
| `codexIdleWarningMs` | 600000 (10 minutes) | Prints one live warning per quiet period. A new command, tool milestone or model message can start a new period. Telemetry and heartbeat lines leave the clock running. |
| `codexTimeoutMs` | 3600000 (60 minutes) | Stops the review when its total time expires, including periods of visible activity. A timed-out attempt exits unsuccessfully and preserves the previous audit result. |
| `diffBudget.warnProdLines` | 400 | Effective production lines (excluding tests, docs, lockfiles, binaries, generated/minified/sensitive files, and pure renames) above which Round 1 warns about review recall and Round 2 churn risk. Warning-only (excluded from contract hash). |
| `diffBudget.maxProdLines` | 800 | Effective production lines above which Round 1 fails fast with `DIFF_TOO_LARGE` before invoking Codex, prompting commit slicing (`--base <ref>`) or an explicit `--allow-large-diff "<reason>"` surfaced verbatim in `seal`. Contract-bound. |
| `diffBudget.excludePatterns` | `[]` | Additional repo-relative glob patterns excluded from the effective production line count (e.g., generated schemas or data manifests). Contract-bound. |

The native Codex transcript remains visible, including its model and reasoning-effort header. An idle warning describes what the runner can observe while Codex may still be working. On timeout the monitor terminates the owned process group (the child process tree on Windows) and closes its capture pipes. A process that independently detaches into another session may outlive its launcher.

The effective total deadline remains part of the contract hash. On upgrade, repositories that used the former 15-minute default will need fresh receipts under the new default. An explicit existing deadline keeps its value and contract identity. Changing only the idle warning interval preserves the contract hash. If the configuration file is tracked, editing it can still change the working-tree hash.

For pure library or documentation repos with no runtime entry point (and no configured `smokeChecks`), pass:

```bash
node scripts/ship-gate.mjs smoke --cwd . --skip-smoke-reason "Pure schema package with no runtime entry point."
```

The skip reason is printed verbatim in the final `seal` report. Skipping or overriding configured `smokeChecks` is refused.

---

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | `PASS` / `SHIP_GATE_PASS` |
| `1` | `FAIL` / `STALE_RECEIPT` / `STALE_CONTRACT` / missing gate / invalid audit output |
| `2` | CLI usage error |
| `42` | `REDESIGN_REQUIRED` — latched circuit breaker tripped (`--round > 2`, `NEEDS_REDESIGN`, or blocking findings survived Round 2) |

---

## Threat Model & Non-Goals

- **What this guards against**: LLM completion bias, accidental skipped checks on last-minute edits, stale test results, silent omission of review findings, scope creep during re-audits, and infinite patch loops on broken abstractions.
- **What this does NOT guard against**: A hostile OS user with the same UID manually editing local JSON receipts in `~/.cache/codex-ship-gate/`, or mathematically proving semantic completeness of arbitrary user-supplied shell scripts. Use CI and protected Git branches for adversarial access control.

---

## Development & Self-Verification

This repository dogfoods itself via its own [`.ship-gate.json`](./.ship-gate.json):

```bash
node scripts/ship-gate.mjs static --cwd .
node scripts/ship-gate.mjs smoke  --cwd .
node scripts/ship-gate.mjs seal   --cwd . --tier quick
```

## License

[MIT](./LICENSE)
