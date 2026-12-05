---
name: codex-ship-gate
description: Deterministic, tree-hash-bound pre-ship verification protocol and CLI runner combining static checks + protected-path isolation, vacuity-proof real-runtime smoke, structured-JSON adversarial `codex exec` audit (capped at 2 rounds with scope-locked Round 2 and latched exit-42 redesign circuit breaker), and stale-proof final sealing. Use before declaring any feature, refactor, or bug fix ready to ship, or when asked to run a ship-gate verification across any repository.
---

# Codex Ship Gate — Deterministic Verification State Machine

Never report a task "ready" or "ship-gate PASS" from memory, partial checks, or stale test output. Each PASS receipt binds to the **working-tree hash (`tree_hash`) and effective verification contract**. A change to either requires fresh verification.

```bash
# Point RUNNER to this skill's bundled script (or `codex-ship-gate` if installed globally)
RUNNER=~/.agents/skills/codex-ship-gate/scripts/ship-gate.mjs
```

## 1. Pick the Right Tier (Never Skip Gate 1 + Seal)

- **`quick`** (small hotfix, copy/style tweak, single-file localized change):
  - Enforces **Layer 1 (Static + `protectedPaths`)** -> **Layer 2 (Real-Runtime Smoke)** -> **Layer 4 (`seal --tier quick`)**.
  - Keeps verification to seconds so small edits never bypass checks.
- **`full`** (feature, cross-module/cross-repo refactor, protocol/schema change, security/privacy boundary, or explicit user audit request):
  - Enforces **Layer 1** -> **Layer 2** -> **Layer 3 (Structured `codex exec` Audit, max 2 rounds)** -> **Layer 4 (`seal --tier full`)**.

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
node "$RUNNER" audit  --cwd <repo-root> --round 1         # [--base <ref>]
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
2. **Scope-Locked Round 2**: Round 2 receives ONLY Round 1 findings, the adjudication ledger, and the exact R1->R2 fix diff. Its JSON schema (`schemas/audit-r2.schema.json`) restricts output strictly to `reopened_ids`, `disputed_rejections`, and `new_regressions` from the fix diff.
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

Both audit rounds retain the native Codex transcript. After `codexIdleWarningMs` (default 10 minutes) with no observable review milestone, the runner warns once and continues. Treat this message as an observation of the output stream. A tool or model activity can begin another quiet period. At `codexTimeoutMs` (default 60 minutes from reviewer launch), stop and report the incomplete attempt. Retrying requires a fresh reviewer result. Both options accept positive integer milliseconds. The effective total deadline is contract-bound. The warning interval is excluded from the contract hash. Editing a tracked configuration file can still change the working-tree hash.
