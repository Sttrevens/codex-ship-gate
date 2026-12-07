---
name: codex-ship-gate
description: Deterministic, tree-hash-bound pre-ship verification protocol and CLI runner combining static checks + protected-path isolation, vacuity-proof real-runtime smoke, effective production diff-budgeting (noise/test/doc-excluded ~200–400 LOC sweet spot with fail-fast >800 LOC split-or-override), structured-JSON adversarial `codex exec` audit (capped at 2 rounds with scope-locked Round 2 and latched exit-42 redesign circuit breaker), and stale-proof final sealing. Use before declaring any feature, refactor, or bug fix ready to ship, when slicing a large change into reviewable commits, or when asked to run a ship-gate verification across any repository.
---

# Codex Ship Gate — Deterministic Verification State Machine

Never report a task "ready" or "ship-gate PASS" from memory, partial checks, or stale test output. Each PASS receipt binds to the **working-tree hash (`tree_hash`) and effective verification contract**. A change to either requires fresh verification.

```bash
# Point RUNNER to this skill's bundled script (or `codex-ship-gate` if installed globally)
RUNNER=~/.agents/skills/codex-ship-gate/scripts/ship-gate.mjs
```

## 1. Scope Small Slices & Pick the Right Tier (Never Skip Gate 1 + Seal)

### Why Diff Size Matters (Even for AI Auditors)
Both human and LLM reviewers lose defect recall when a diff crosses a few hundred lines of production logic, and oversized multi-concern diffs amplify ship-gate churn: Round 1 surfaces scattered cross-module findings, fixing them swells the R1->R2 delta, and any single regression trips the latched exit-`42` circuit breaker. Aim to slice work into **one cohesive invariant (~200–400 effective production lines)** per audited commit or batch before running `audit --round 1`.

`audit --round 1` automatically measures **effective production lines** (excluding tests, docs, lockfiles, binaries, generated/minified files, sensitive files, and unchanged lines in git-detected renames `-M` so thorough tests and moves are never penalized):
- **`<= 400` prod lines** (`warnProdLines`): sweet spot; proceeds cleanly and injects a compact scope summary into Round 1 so the auditor budgets attention on the largest logic changes.
- **`401–800` prod lines**: logs `[WARN] LARGE_DIFF` and proceeds; consider splitting unrelated subsystems into sequential commits audited with `--base <ref>`.
- **`> 800` prod lines** (`maxProdLines`): fails fast with `[BLOCKED] DIFF_TOO_LARGE` *before* spending Codex tokens. Prefer splitting into smaller cohesive commits (`--base <ref>`). Only if the change is genuinely indivisible (e.g., a single cohesive new module that cannot compile in pieces), pass `--allow-large-diff "<concrete reason>"` — recorded verbatim in the final `seal` report.

### Risk Tiers

- **`quick`** (small hotfix, copy/style tweak, single-file localized change):
  - Enforces **Layer 1 (Static + `protectedPaths`)** -> **Layer 2 (Real-Runtime Smoke)** -> **Layer 4 (`seal --tier quick`)**.
  - Keeps verification to seconds so small edits never bypass checks.
- **`full`** (feature, cross-module/cross-repo refactor, protocol/schema change, security/privacy boundary, or explicit user audit request):
  - Enforces **Layer 1** -> **Layer 2** -> **Layer 3 (Diff Budget + Structured `codex exec` Audit, max 2 rounds)** -> **Layer 4 (`seal --tier full`)**.

Config is loaded from `.ship-gate.json` (walking up to the git root) or auto-detected (`package.json`, `tsconfig.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`). State and receipts are stored privately outside the repo (`~/.cache/codex-ship-gate/<workspace-id>/`, mode `0700`).

## 2. Exact Command Flow

### `quick` Tier
```bash
node "$RUNNER" static --cwd <repo-root>
node "$RUNNER" smoke  --cwd <repo-root>
node "$RUNNER" seal   --cwd <repo-root> --tier quick
```

### `full` Tier
```bash
# 1. Fail-fast deterministic checks before spending LLM tokens
#    (for committed branch diffs, pass the SAME `--base <ref>` to static, audit, and seal)
node "$RUNNER" static --cwd <repo-root>                   # [--base <ref>]
node "$RUNNER" smoke  --cwd <repo-root>

# 2. Round 1 adversarial audit (structured JSON via codex exec --output-schema)
#    Checks effective prod diff budget first; pass --allow-large-diff "<reason>" only if genuinely indivisible
node "$RUNNER" audit  --cwd <repo-root> --round 1         # [--base <ref>] [--allow-large-diff "<reason>"]
```

- **If Round 1 exits `0` (`CLEAN`, 0 P0 / 0 P1)**: jump directly to `seal --tier full [--base <ref>]`.
- **If Round 1 reports `P0` / `P1` (`NEEDS_ADJUDICATION`)**:
  1. Generate the mandatory adjudication template:
     ```bash
     node "$RUNNER" adjudicate --cwd <repo-root> --repo <repo-name> --init
     ```
  2. For **every** `P0` and `P1` finding, choose one disposition:
     - **`FIXED`**: First add a minimal failing reproduction test (or concrete runtime check) proving the defect exists, fix the root cause, confirm the test passes, and record `fix_summary` + `repro_test`.
     - **`REJECTED`**: Provide concrete code/runtime counter-evidence in `evidence`. Every rejected item is automatically surfaced verbatim in the final `seal` report for user visibility.
     - **`NEEDS_REDESIGN`**: Use when patching cannot cleanly close a structural flaw; immediately trips exit `42`.
  3. Validate and record the adjudication ledger (rejects missing IDs or placeholder text):
     ```bash
     node "$RUNNER" adjudicate --cwd <repo-root> --repo <repo-name> --file <adjudication.json>
     ```
  4. Re-verify deterministic gates on the post-fix tree, then run **scope-locked Round 2**:
     ```bash
     node "$RUNNER" static --cwd <repo-root>               # [--base <ref>]
     node "$RUNNER" smoke  --cwd <repo-root>
     node "$RUNNER" audit  --cwd <repo-root> --round 2 --repo <repo-name>
     ```
  5. Seal the final untouched working tree:
     ```bash
     node "$RUNNER" seal   --cwd <repo-root> --tier full   # [--base <ref>]
     ```

## 3. Hard Invariants (Enforced by Runner)

1. **Vacuity-Proof Smoke (Layer 2)**: Smoke commands MUST exercise the **exact entry point a real user touches** (root URL, built CLI binary, or live endpoint — zero mocks), assert **positive presence** of the primary expected outcome (never pass on empty lists or skipped branches), assert **zero hidden errors** (`console.error`, `pageerror`, unexpected HTTP `>= 400`), and tear down all spawned servers/browsers in `try/finally`. Pure library/doc repos with no runtime entry may pass `--skip-smoke-reason "<concrete reason>"` only when no `smokeChecks` are configured (surfaced verbatim in `seal`).
2. **Effective Diff Budget & Scope-Locked Round 2**: Round 1 measures effective production lines (tests, docs, lockfiles, generated/binary/sensitive files, and pure renames excluded), warns above `warnProdLines` (default `400`), and blocks above `maxProdLines` (default `800`) unless explicitly overridden via `--allow-large-diff "<concrete reason>"` (surfaced verbatim in `seal`). Round 2 receives ONLY Round 1 findings, the adjudication ledger, and the exact R1->R2 fix diff (warning if the fix diff itself exceeds `warnProdLines`). Its JSON schema (`schemas/audit-r2.schema.json`) restricts output strictly to `reopened_ids`, `disputed_rejections`, and `new_regressions` from the fix diff.
3. **Latched Exit `42` Circuit Breaker (`REDESIGN_REQUIRED`)**:
   - Triggered automatically if `--round > 2`, if any finding is marked `NEEDS_REDESIGN`, or if Round 2 reports any reopened `FIXED` item, disputed `REJECTED` P0/P1, or new P0/P1 regression in the fix diff.
   - Once triggered, the circuit breaker is **latched** — re-running Round 1, Round 2, or `adjudicate` will continue exiting `42`. **STOP patching.** Present the surviving structural flaws and propose a targeted redesign to the user; run `reset` only after the user approves a redesign.
4. **Stale-Proof Tree-Hash & Contract Seal**: Every receipt binds to the current working-tree hash (including dirty submodules and `assume-unchanged` files), effective `.ship-gate.json` contract hash, and `--base` commit when specified. Only report `SHIP_GATE_PASS` after `seal` exits `0` on the final untouched working tree. (Note: local receipts guard against stale/skipped verification, not against a hostile OS user editing `~/.cache`.)

## 4. Optional `.ship-gate.json` Project Contract

Keep global methodology here; place repo-specific commands, protected boundaries, and domain invariants (such as anti-hardcoding rules) in `.ship-gate.json`:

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

Both audit rounds retain the native Codex transcript. After `codexIdleWarningMs` (default 10 minutes) with no observable review milestone, the runner warns once and continues. Treat this message as an observation of the output stream. A tool or model activity can begin another quiet period. At `codexTimeoutMs` (default 60 minutes from reviewer launch), stop and report the incomplete attempt. Retrying requires a fresh reviewer result. Both options accept positive integer milliseconds. The effective total deadline, `diffBudget.maxProdLines`, and `diffBudget.excludePatterns` are contract-bound; `codexIdleWarningMs` and `diffBudget.warnProdLines` are warning-only and excluded from the contract hash. Editing a tracked configuration file can still change the working-tree hash.
