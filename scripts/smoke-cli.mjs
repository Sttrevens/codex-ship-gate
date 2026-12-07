#!/usr/bin/env node
/**
 * Vacuity-proof end-to-end CLI smoke test for `scripts/ship-gate.mjs`.
 * Spawns the actual executable against an isolated temporary git repository,
 * verifies positive PASS sealing, 1-byte edit STALE_RECEIPT rejection,
 * re-verification recovery, and exit-42 round-cap enforcement, with strict cleanup.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(__dirname, "ship-gate.mjs");

function run(cmd, args, cwd) {
  return spawnSync(cmd, args, { cwd, encoding: "utf8" });
}

const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "ship-gate-cli-smoke-repo-"));
const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "ship-gate-cli-smoke-state-"));

try {
  // 1. Initialize a real git repo with a small JS module + .ship-gate.json
  assert.equal(run("git", ["init", "-q"], repoDir).status, 0);
  assert.equal(run("git", ["config", "user.email", "smoke@example.com"], repoDir).status, 0);
  assert.equal(run("git", ["config", "user.name", "Smoke"], repoDir).status, 0);

  fs.writeFileSync(path.join(repoDir, "package.json"), JSON.stringify({ name: "smoke-target", type: "module" }));
  fs.writeFileSync(path.join(repoDir, "index.js"), "export const answer = 42;\n");
  fs.writeFileSync(
    path.join(repoDir, ".ship-gate.json"),
    JSON.stringify(
      {
        schema: "codex-ship-gate-v2",
        maxCodexRounds: 2,
        repos: [
          {
            name: "smoke-target",
            cwd: ".",
            staticChecks: [{ name: "syntax", cmd: "node --check index.js" }],
            protectedPaths: [],
            domainInvariants: [],
          },
        ],
        smokeChecks: [
          {
            name: "runtime-import",
            cwd: ".",
            cmd: "node -e \"import('./index.js').then(m => { if (m.answer !== 42) process.exit(1); })\"",
          },
        ],
      },
      null,
      2
    )
  );
  assert.equal(run("git", ["add", "-A"], repoDir).status, 0);
  assert.equal(run("git", ["commit", "-q", "-m", "init"], repoDir).status, 0);

  const cliArgs = (sub) => [CLI, ...sub, "--cwd", repoDir, "--state-dir", stateDir];

  // 2. Run static -> smoke -> quick seal => must PASS with VERDICT: SHIP_GATE_PASS
  assert.equal(run("node", cliArgs(["static"]), repoDir).status, 0);
  assert.equal(run("node", cliArgs(["smoke"]), repoDir).status, 0);
  const seal1 = run("node", cliArgs(["seal", "--tier", "quick"]), repoDir);
  assert.equal(seal1.status, 0, `expected initial seal PASS, got:\n${seal1.stdout}\n${seal1.stderr}`);
  assert.match(seal1.stdout, /VERDICT: SHIP_GATE_PASS/);

  // 3. Edit 1 byte -> seal MUST immediately reject with STALE_RECEIPT
  fs.writeFileSync(path.join(repoDir, "index.js"), "export const answer = 42; // edit\n");
  const sealStale = run("node", cliArgs(["seal", "--tier", "quick"]), repoDir);
  assert.equal(sealStale.status, 1, "expected stale seal failure after 1-byte edit");
  assert.match(sealStale.stderr, /STALE_RECEIPT/);

  // 4. Re-verify on updated tree -> seal PASS again
  assert.equal(run("node", cliArgs(["static"]), repoDir).status, 0);
  assert.equal(run("node", cliArgs(["smoke"]), repoDir).status, 0);
  const seal2 = run("node", cliArgs(["seal", "--tier", "quick"]), repoDir);
  assert.equal(seal2.status, 0);
  assert.match(seal2.stdout, /VERDICT: SHIP_GATE_PASS/);

  // 5. Round 3 MUST unconditionally trip exit 42 circuit breaker
  const r3 = run("node", cliArgs(["audit", "--round", "3"]), repoDir);
  assert.equal(r3.status, 42, `expected exit 42 for round 3, got ${r3.status}`);
  assert.match(r3.stderr, /MAX_ROUNDS_EXCEEDED/);

  // 6. Oversized production diff MUST fail fast with DIFF_TOO_LARGE before invoking codex
  const bigLines = Array.from({ length: 850 }, (_, i) => `export const v_${i} = ${i};`).join("\n") + "\n";
  fs.writeFileSync(path.join(repoDir, "oversized.js"), bigLines);
  assert.equal(run("node", cliArgs(["static"]), repoDir).status, 0);
  const r1Big = run("node", cliArgs(["audit", "--round", "1"]), repoDir);
  assert.equal(r1Big.status, 1, `expected exit 1 DIFF_TOO_LARGE, got ${r1Big.status}`);
  assert.match(r1Big.stderr, /DIFF_TOO_LARGE/);

  console.log("[smoke-cli] PASS — real CLI subprocess verified seal, stale invalidation, recovery, exit-42 cap, and diff-budget fail-fast.");
} finally {
  fs.rmSync(repoDir, { recursive: true, force: true });
  fs.rmSync(stateDir, { recursive: true, force: true });
}
